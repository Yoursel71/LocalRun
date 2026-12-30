"""Recognize ordinary Windows processes and Windows' own housekeeping.

Hiding is a display decision: raw events, findings, and profiles are never removed.
A process name alone is never enough. A process counts as normal Windows only when
its full image path is the exact place Windows ships that file, its recorded parent
is the one Windows uses, any collected signature agrees, and nothing in the capture
has tampered with it. Whatever cannot be verified stays visible.
"""
from __future__ import annotations

import re
from dataclasses import replace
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
# Microsoft programs every Windows installs outside System32. They live in or start from
# folders malware also likes, so nothing short of a valid Microsoft signature will do.
_SIGNED_APPS = {
    name: (r"[a-z]:\\(?:users\\[^\\]+\\appdata\\local\\microsoft\\onedrive|program files(?: \(x86\))?\\microsoft onedrive)\\(?:[\d.]+\\)?")
    for name in ("onedrive.exe", "onedrivestandaloneupdater.exe", "filecoauth.exe", "microsoft.sharepoint.exe")
} | {
    name: r"[a-z]:\\program files(?: \(x86\))?\\microsoft\\(?:edgeupdate|temp\\eu[^\\]+)\\(?:[\d.]+\\)?"
    for name in ("microsoftedgeupdate.exe", "microsoftedgeupdatecore.exe", "microsoftedgecomregistershellarm64.exe")
}
_KERNEL_PROCESSES = {"system", "registry", "memory compression", "memcompression", "secure system"}


def _is_kernel_process(event: NormalizedEvent | None) -> bool:
    """These have no image file, no user code, and only the kernel as their parent."""
    return bool(event and (event.process_name or "").lower() in _KERNEL_PROCESSES and not has_directory(_clean(event.process_path))
                and (event.process_pid == 4 or event.process_ppid in {0, 4}))


def _clean(path: str | None) -> str:
    return (path or "").strip().strip('"').replace("/", "\\")


def _injections(events: list[NormalizedEvent]) -> list[tuple[int | None, int]]:
    """(source, target) of every thread, memory access, or image change that taints its target."""
    pairs: list[tuple[int | None, int]] = []
    for event in events:
        if event.category != "injection" or _strip_exe((event.process_name or "").lower()) in AV_EDR_PROCESSES:
            continue
        detail = _injection_detail(event)
        target = detail.get("target_pid")
        if event.action == "process_tampering" and event.process_pid:
            pairs.append((None, event.process_pid))
        elif isinstance(target, int) and target != event.process_pid and (
            event.action == "remote_thread" or _is_high_risk_process_access(detail.get("granted_access"))
        ):
            pairs.append((event.process_pid, target))
    return pairs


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
    def own_module(event: NormalizedEvent) -> bool:
        """OneDrive lives in AppData and loads its own libraries from there. One that was
        written during the capture is not taken for its own: that is how it gets abused."""
        path, start = _clean(event.target).lower(), starts.get(event.process_pid or -1)
        image = PureWindowsPath(_clean(start.process_path).lower()) if start else None
        folder = _SIGNED_APPS.get(image.name) if image else None
        return bool(folder and re.match(folder, path) and re.fullmatch(folder + re.escape(image.name), str(image)) and path not in replaced)

    foreign_module = {
        event.process_pid for event in events
        if event.category == "image" and event.action == "load" and is_user_writable(event.target) and not own_module(event)
    }
    tampered = foreign_module | sample_pids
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
            if _is_kernel_process(event):
                return {"location": "Windows kernel, no image file", "parent": "kernel", "signature": "not applicable"}
            return None
        name = PureWindowsPath(path).name.lower()
        app = _SIGNED_APPS.get(name)
        if name in COMMAND_INTERPRETERS or (path.lower() in replaced and not app):
            return None
        if not re.fullmatch((app or _LOCATIONS.get(name, _SYSTEM32)) + re.escape(name), path.lower()):
            return None

        context = trust.get(pid)
        signer = (context.signer_subject or "").lower() if context else ""
        verified = bool(context and context.signature_valid == "true")
        if verified and signer and "microsoft" not in signer:
            return None
        if context and context.signed is False and name in _EMBEDDED_SIGNATURE:
            return None
        microsoft = verified and "microsoft" in f"{signer} {(context.publisher or '') if not signer else ''}".lower()

        if app:
            # The signature is the proof here; what started a signed updater varies.
            return {"location": str(PureWindowsPath(path).parent), "parent": "any", "signature": "Microsoft signature valid"} if microsoft else None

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

    # csrss, services, and others touch processes all day. Such contact taints the target
    # only when its source is not itself a clean Windows process; taint then travels on.
    injections = [(source, target) for source, target in _injections(events) if not _is_kernel_process(starts.get(target))]
    clean = {pid for pid in starts if identity(pid) is not None}
    while True:
        tainted = {target for source, target in injections if source not in clean} - tampered
        if not tainted:
            break
        tampered |= tainted
        known.clear()
        clean = {pid for pid in starts if identity(pid) is not None}
    return {pid: basis for pid in starts if pid not in with_findings and (basis := identity(pid)) is not None}


# --------------------------------------------------------------------------- #
# Housekeeping: what an idle Windows does to itself                           #
# --------------------------------------------------------------------------- #

_OS_AREA = re.compile(
    r"^(?:[a-z]:)?\\(?:windows\\(?!temp\\)|program files(?: \(x86\))?\\|programdata\\microsoft\\|\$windows\.~\w+\\)"
)
_SERVICED_IMAGE = re.compile(
    r"^[a-z]:\\(?:windows\\(?:softwaredistribution|winsxs|systemtemp)\\|programdata\\microsoft\\windows defender\\|program files(?: \(x86\))?\\microsoft\\)"
)
_DEFENDER_DRIVER = re.compile(r"\\programdata\\microsoft\\windows defender\\definition updates\\[^\\]+\\mpks?l?\w*\.sys$")
_WINDOWS_TASK = re.compile(r"^\\?(?:microsoft\\(?:windows|office|edgeupdate)\\|microsoftedgeupdate|onedrive )")
# The class names that Windows makes up for Store apps, always written by its own AppX service.
_STORE_APP_CLASS = re.compile(r"_classes\\appx[0-9a-hjkmnp-tv-z]{32}\\shell\\open\\command$")
# PowerShell writes and deletes this at every start to learn whether scripts may run.
_POLICY_PROBE = re.compile(r"\\temp\\(__psscriptpolicytest_[a-z0-9]{8}\.[a-z0-9]{3}\.psm?1)$")
# Start links ("aliases") of Store apps. 8wekyb3d8bbwe is Microsoft's own publisher number; the
# package service writes each link twice, and only the second path says whose it is.
_ALIAS = re.compile(r"\\appdata\\local\\microsoft\\windowsapps\\(?:backup\\)?(?:([^\\]+)\\)?([^\\]+\.exe)$")
_SERVICING = {"system", "svchost", "tiworker", "trustedinstaller", "msmpeng", "mousocoreworker"} | {name[:-4] for name in _SIGNED_APPS}
_WRITE_RULES = {"EXISTING_EXECUTABLE_MODIFIED", "FILE_TEMP_DROP", "FILE_TEMP_DLL", "FILE_APPDATA_DROP", "SCRIPT_CREATED", "EXECUTABLE_QUICK_DELETE"}
_LOCATION_RULES = {"PROC_TEMP_EXEC", "PROC_APPDATA_EXEC", "PROC_USER_WRITABLE_EXEC", "USER_WRITABLE_NETWORK", "PROCESS_QUICK_NETWORK", "UNCOMMON_DEST_PORT", "REPEATED_DNS", "REGULAR_BEACON_INTERVAL", "DNS_NETWORK_CORRELATION"}
_LAUNCH_RULES = {"FILE_DROP_EXECUTED", "FILE_RENAME_EXECUTED", "DROPPED_EXEC_NETWORK", "PROCESS_QUICK_NETWORK"}


def _service_name(target: str | None) -> str | None:
    match = re.search(r"\\services\\([^\\]+)", (target or "").replace("/", "\\").lower())
    return match.group(1) if match else None


def suppress_windows_housekeeping(
    events: list[NormalizedEvent], findings: list[Finding], trust: dict[int, ProcessTrust],
    windows_pids: set[int], sample_pids: set[int], root_pid: int | None,
) -> tuple[list[Finding], list[Finding]]:
    """Move updates, service registration, and scheduled maintenance out of the findings.

    Windows does some of this on behalf of others: services.exe writes the registry for
    any program that installs a service. So once a sample is running, a service or task
    that is new stays visible even though a genuine Windows process wrote it.
    """
    starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    by_id = {event.id: event for event in events}
    trusted = windows_pids - sample_pids
    sample_start = starts[root_pid].timestamp if root_pid in starts else None
    writers: dict[str, set[int | None]] = {}
    new_services: set[str] = set()
    for event in events:
        if event.category == "file" and event.action in {"create", "write", "rename"} and event.target:
            writers.setdefault(_clean(event.target).lower(), set()).add(event.process_pid)
        if event.category == "registry" and event.action == "create" and (name := _service_name(event.target)):
            new_services.add(name)

    microsoft_aliases = {
        (event.process_pid, match.group(2)) for event in events
        if event.category == "file" and (match := _ALIAS.search(_clean(event.target).lower())) and (match.group(1) or "").endswith("_8wekyb3d8bbwe")
    }
    commands = " ".join((start.target or "").lower() for start in starts.values())

    def reason(item: Finding) -> str | None:
        path = _clean(item.target).lower()
        if item.rule_id in _WRITE_RULES | {"DOUBLE_EXTENSION_FILE"} and _strip_exe((item.process_name or "").lower()) in {"powershell", "pwsh"} and (probe := _POLICY_PROBE.search(path)) and probe.group(1) not in commands:
            return "PowerShell creates and deletes this test file at every start."
        trusted_actor = item.process_pid in trusted
        actor = _strip_exe((item.process_name or "").lower())
        before_sample = sample_start is None or item.timestamp < sample_start
        if item.rule_id in _WRITE_RULES and trusted_actor and actor in _SERVICING and (before_sample or _OS_AREA.match(path)):
            return "A verified Windows or Microsoft update process changed files that it maintains."
        if item.rule_id in _WRITE_RULES and trusted_actor and actor == "svchost" and (alias := _ALIAS.search(path)) and (item.process_pid, alias.group(2)) in microsoft_aliases:
            return "Windows updated the start link of a Microsoft Store app."
        if item.rule_id in {"SYSMON_REMOTE_THREAD", "SYSMON_PROCESS_ACCESS_SENSITIVE"} and trusted_actor:
            return "A verified Windows process manages other processes as part of its job."
        if item.rule_id == "SYSMON_REMOTE_THREAD" and _is_kernel_process(starts.get(item.evidence.get("target_pid") or -1)):
            return "The kernel started a thread of its own in one of its processes while this program was running."
        if item.rule_id in _LOCATION_RULES and trusted_actor:
            return "A Microsoft-signed program ran from the folder it is normally installed in."
        if item.rule_id in _LAUNCH_RULES and item.process_pid not in sample_pids:
            start, context = starts.get(item.process_pid), trust.get(item.process_pid or -1)
            image = _clean(start.process_path).lower() if start else ""
            signer = f"{(context.signer_subject or '')}".lower() if context else ""
            foreign = context is not None and context.signature_valid == "true" and signer and "microsoft" not in signer
            if _SERVICED_IMAGE.match(image) and writers.get(image) and writers[image] <= trusted and not foreign:
                return "Windows Update or a Microsoft updater placed this program in its own protected folder and ran it."
        if item.rule_id == "REG_PERSISTENCE" and trusted_actor:
            kind = item.evidence.get("classification")
            if kind == "Service executable value" and (before_sample or _service_name(item.target) not in new_services):
                return "Windows updated the settings of a service that already existed."
            if kind == "Shell open command" and before_sample:
                return "Windows registered a file type or link for an installed app."
            if kind == "Shell open command" and actor == "svchost" and _STORE_APP_CLASS.search(path):
                return "Windows registered a file type or link for an installed Store app."
            if kind == "Shell open command" and actor == "securityhealthservice" and path.endswith(r"\software\classes\wdmam\shell\open\command"):
                return "Windows Security registered its own link."
            if actor == "onedrive" and "onedrive" in f"{path} {item.evidence.get('detail') or ''}".lower():
                return "OneDrive registered its own startup entry."
        if item.rule_id == "TASK_CREATED" and (item.process_pid is None or trusted_actor) and before_sample and _WINDOWS_TASK.match(path):
            return "Windows registered one of its own maintenance tasks."
        if item.rule_id == "SERVICE_CREATED" and (item.process_pid is None or trusted_actor):
            if _DEFENDER_DRIVER.search(path):
                return "Microsoft Defender loaded its own driver after an update."
            image = re.sub(r"^(?:\\systemroot|system32(?=\\))", lambda match: r"c:\windows" + (r"\system32" if match.group().startswith("system32") else ""), path)
            if before_sample and _OS_AREA.match(image) and re.search(r"\.(?:sys|exe)$", image) and PureWindowsPath(image).name not in COMMAND_INTERPRETERS and image not in writers:
                return "Windows registered a service from a protected folder."
        return None

    visible, suppressed = [], []
    for item in findings:
        why = reason(item)
        if why: suppressed.append(replace(item, suppressed_reason=why))
        else: visible.append(item)
    return visible, suppressed
