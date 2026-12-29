"""Recognize ordinary Windows processes so lists can hide them by default.

Hiding is a display decision: raw events, findings, and profiles are never removed.
A process name alone is never enough. A process counts as normal Windows only when
its full image path is the exact place Windows ships that file, its recorded parent
is the one Windows uses, any collected signature agrees, and nothing in the capture
has tampered with it. Whatever cannot be verified stays visible.
"""
from __future__ import annotations

import re
from pathlib import PureWindowsPath

from ..models import NormalizedEvent
from .baseline import ProcessTrust, has_directory, is_user_writable
from .models import Finding
from .profiles import COMMAND_INTERPRETERS
from .rules import AV_EDR_PROCESSES, _injection_detail, _is_high_risk_process_access, _strip_exe

_SYSTEM32 = r"[a-z]:\\windows\\(?:system32|syswow64)\\"
_SYSTEM_APPS = r"[a-z]:\\windows\\systemapps\\[^\\]+\\"
_DEFENDER = r"[a-z]:\\(?:programdata\\microsoft\\windows defender\\platform\\[^\\]+|program files\\windows defender)\\"

# Name -> parents Windows starts it from. Location defaults to System32/SysWOW64.
_PARENTS: dict[str, set[str]] = {
    "smss.exe": {"system", "smss.exe"}, "csrss.exe": {"smss.exe"}, "wininit.exe": {"smss.exe"},
    "winlogon.exe": {"smss.exe"}, "services.exe": {"wininit.exe"}, "lsass.exe": {"wininit.exe"},
    "lsaiso.exe": {"wininit.exe"}, "svchost.exe": {"services.exe"},
    "fontdrvhost.exe": {"wininit.exe", "winlogon.exe"}, "dwm.exe": {"winlogon.exe"},
    "userinit.exe": {"winlogon.exe"}, "explorer.exe": {"userinit.exe", "winlogon.exe"},
    "dllhost.exe": {"svchost.exe", "services.exe"}, "runtimebroker.exe": {"svchost.exe"},
    "taskhostw.exe": {"svchost.exe"}, "sihost.exe": {"svchost.exe"}, "ctfmon.exe": {"svchost.exe"},
    "wmiprvse.exe": {"svchost.exe"}, "audiodg.exe": {"svchost.exe"}, "smartscreen.exe": {"svchost.exe"},
    "backgroundtaskhost.exe": {"svchost.exe"}, "applicationframehost.exe": {"svchost.exe"},
    "mousocoreworker.exe": {"svchost.exe"}, "usoclient.exe": {"svchost.exe"},
    "compattelrunner.exe": {"svchost.exe", "compattelrunner.exe"},
    "searchindexer.exe": {"services.exe"}, "searchprotocolhost.exe": {"searchindexer.exe"},
    "searchfilterhost.exe": {"searchindexer.exe"}, "spoolsv.exe": {"services.exe"},
    "sppsvc.exe": {"services.exe"}, "vssvc.exe": {"services.exe"}, "wudfhost.exe": {"services.exe"},
    "securityhealthservice.exe": {"services.exe"}, "msmpeng.exe": {"services.exe"},
    "nissrv.exe": {"services.exe"}, "trustedinstaller.exe": {"services.exe"},
    "tiworker.exe": {"svchost.exe"}, "searchapp.exe": {"svchost.exe"}, "searchhost.exe": {"svchost.exe"},
    "startmenuexperiencehost.exe": {"svchost.exe"}, "shellexperiencehost.exe": {"svchost.exe"},
    "textinputhost.exe": {"svchost.exe"},
}
_LOCATIONS: dict[str, str] = {
    "explorer.exe": r"[a-z]:\\windows\\(?:syswow64\\)?",
    "wmiprvse.exe": _SYSTEM32 + r"wbem\\",
    "msmpeng.exe": _DEFENDER, "nissrv.exe": _DEFENDER,
    "trustedinstaller.exe": r"[a-z]:\\windows\\servicing\\",
    "tiworker.exe": r"[a-z]:\\windows\\winsxs\\[^\\]*servicingstack[^\\]*\\",
    "searchapp.exe": _SYSTEM_APPS, "searchhost.exe": _SYSTEM_APPS,
    "startmenuexperiencehost.exe": _SYSTEM_APPS, "shellexperiencehost.exe": _SYSTEM_APPS,
    "textinputhost.exe": _SYSTEM_APPS,
}
# These carry an embedded Microsoft signature, so "unsigned" contradicts the real file.
# Many other Windows files are catalog-signed and the agent may report them as unsigned.
_EMBEDDED_SIGNATURE = {"smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe"}
_KERNEL_PROCESSES = {"system", "registry", "memory compression", "secure system"}


def _clean(path: str | None) -> str:
    return (path or "").strip().strip('"').replace("/", "\\")


def _injection_targets(events: list[NormalizedEvent]) -> set[int]:
    targets: set[int] = set()
    for event in events:
        if event.category != "injection" or _strip_exe((event.process_name or "").lower()) in AV_EDR_PROCESSES:
            continue
        detail = _injection_detail(event)
        target = detail.get("target_pid")
        if event.action == "process_tampering" and event.process_pid:
            targets.add(event.process_pid)
        elif isinstance(target, int) and target != event.process_pid and (
            event.action == "remote_thread" or _is_high_risk_process_access(detail.get("granted_access"))
        ):
            targets.add(target)
    return targets


def normal_windows_processes(
    events: list[NormalizedEvent], findings: list[Finding],
    trust: dict[int, ProcessTrust], sample_pids: set[int],
) -> dict[int, dict[str, str]]:
    """PID -> the evidence that makes it an ordinary Windows process."""
    starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    # A system path proves nothing once the file there was written during the capture.
    replaced = {
        _clean(event.target).lower() for event in events
        if event.category == "file" and event.action in {"create", "write", "modify", "rename"} and event.target
    }
    foreign_module = {
        event.process_pid for event in events
        if event.category == "image" and event.action == "load" and is_user_writable(event.target)
    }
    tampered = _injection_targets(events) | foreign_module | sample_pids
    with_findings = {item.process_pid for item in findings}
    known: dict[int, dict[str, str] | None] = {}

    def identity(pid: int) -> dict[str, str] | None:
        if pid not in known:
            known[pid] = None  # a parent loop is not a Windows process tree
            known[pid] = verify(pid)
        return known[pid]

    def verify(pid: int) -> dict[str, str] | None:
        event = starts[pid]
        if pid in tampered:
            return None
        path = _clean(event.process_path)
        if not has_directory(path):
            if (event.process_name or "").lower() in _KERNEL_PROCESSES and (pid == 4 or event.process_ppid in {0, 4}):
                return {"location": "Windows kernel, no image file", "parent": "kernel", "signature": "not applicable"}
            return None
        name = PureWindowsPath(path).name.lower()
        if name in COMMAND_INTERPRETERS or path.lower() in replaced:
            return None
        if not re.fullmatch(_LOCATIONS.get(name, _SYSTEM32) + re.escape(name), path.lower()):
            return None

        context = trust.get(pid)
        signer = (context.signer_subject or "").lower() if context else ""
        verified = bool(context and context.signature_valid == "true")
        if verified and signer and "microsoft" not in signer:
            return None
        if context and context.signed is False and name in _EMBEDDED_SIGNATURE:
            return None
        microsoft = verified and "microsoft" in f"{signer} {(context.publisher or '') if not signer else ''}".lower()

        parent = starts.get(event.process_ppid or -1)
        # A parent that starts well after its child is a reused PID, not the parent.
        if parent and (parent.timestamp - event.timestamp).total_seconds() > 5:
            parent = None
        parent_name = (parent.process_name or "").lower() if parent else ""
        expected = _PARENTS.get(name)
        if expected is None:
            # Not a component we know by name: demand a Microsoft signature and a
            # verified Windows parent. Programs opened from Explorer are user activity.
            if not microsoft or not parent or parent_name == "explorer.exe" or identity(parent.process_pid) is None:
                return None
        elif parent and (parent_name not in expected or identity(parent.process_pid) is None):
            return None
        return {
            "location": str(PureWindowsPath(path).parent),
            "parent": f"started by {parent.process_name}" if parent else "parent not recorded",
            "signature": "Microsoft signature valid" if microsoft else "signature not verified",
        }

    return {
        pid: basis for pid in starts
        if pid not in with_findings and (basis := identity(pid)) is not None
    }
