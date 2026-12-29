from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from pathlib import PureWindowsPath
from typing import Any

from ..models import NormalizedEvent
from .models import Finding


SYSTEM_NAMES = {
    "svchost.exe", "services.exe", "lsass.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "smss.exe", "runtimebroker.exe", "searchapp.exe", "explorer.exe",
    "conhost.exe", "dllhost.exe", "taskhostw.exe", "sihost.exe", "ctfmon.exe",
    "wmiprvse.exe", "searchindexer.exe", "spoolsv.exe", "fontdrvhost.exe",
}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe"}
EXPECTED_PARENTS: dict[str, set[str]] = {
    "svchost.exe": {"services.exe"}, "services.exe": {"wininit.exe"},
    "lsass.exe": {"wininit.exe"}, "wininit.exe": {"smss.exe"},
    "winlogon.exe": {"smss.exe"}, "runtimebroker.exe": {"svchost.exe"},
}
KNOWN_WINDOWS_SERVICES = {
    "wuauserv", "bits", "cryptsvc", "eventlog", "windefend", "mpssvc", "dnscache",
    "dhcp", "lanmanworkstation", "trustedinstaller", "usosvc", "dosvc", "schedule",
}
RUNTIME_DLL = re.compile(
    r"^(?:vcruntime\d*(?:_\d+)?|msvcp\d+|python\d+|libcrypto[^\\]*|libssl[^\\]*|"
    r"api-ms-win-[^\\]+|ucrtbase|numpy[^\\]*)\.dll$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ProcessTrust:
    pid: int
    score: int
    trusted_context: tuple[str, ...]
    suspicious_context: tuple[str, ...]
    signed: bool | None = None
    signature_valid: str = "unknown"
    signer_subject: str | None = None
    publisher: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "process_pid": self.pid, "trust_score": self.score,
            "trusted_context": list(self.trusted_context),
            "suspicious_context": list(self.suspicious_context),
            "signed": self.signed, "signature_valid": self.signature_valid,
            "signer_subject": self.signer_subject, "publisher": self.publisher,
        }


def metadata(event: NormalizedEvent) -> dict[str, Any]:
    try:
        value = json.loads(event.detail or "{}")
        return value if isinstance(value, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


# With folder backup on, OneDrive names Desktop and Documents in the language of Windows
# ("Masaüstü", "Belgeler"), so the whole synchronized folder counts, whatever its parts are called.
_ONEDRIVE_FOLDER = re.compile(r"\\users\\[^\\]+\\onedrive(?: - [^\\]+)?\\")


def in_onedrive_folder(path: str) -> bool:
    return bool(_ONEDRIVE_FOLDER.search(path))


def is_user_writable(path: str | None) -> bool:
    value = (path or "").replace("/", "\\").lower()
    return any(part in value for part in ("\\appdata\\", "\\temp\\", "\\tmp\\", "\\downloads\\", "\\desktop\\", "\\users\\public\\")) or in_onedrive_folder(value)


def is_protected_windows_path(path: str | None) -> bool:
    # SystemApps hosts Windows' own built-in packaged UI components (Search, Cortana,
    # the immersive control panel, ...) -- TrustedInstaller-protected like System32,
    # not a third-party/Store app location. Missing it here misreads SearchApp.exe's
    # normal home as a masquerade.
    value = (path or "").replace("/", "\\").lower()
    return bool(re.match(r"^[a-z]:\\windows\\(?:system32|syswow64|winsxs|systemapps)\\", value))


# A few genuine Windows binaries live directly in C:\Windows\ rather than System32.
# Their expected directory is tracked explicitly so the masquerade check does not
# flag a legitimately located explorer.exe or regedit.exe.
WINDOWS_ROOT_BINARIES = {"explorer.exe", "regedit.exe", "hh.exe", "notepad.exe", "splwow64.exe", "fontview.exe"}


def is_expected_system_path(name: str | None, path: str | None) -> bool:
    """True when a known system binary is in a location Windows actually ships it from."""
    if is_protected_windows_path(path):
        return True
    value = (path or "").replace("/", "\\").lower()
    if (name or "").lower() in WINDOWS_ROOT_BINARIES:
        return bool(re.match(r"^[a-z]:\\windows\\[^\\]+$", value))
    return False


def has_directory(path: str | None) -> bool:
    """True when telemetry recorded a directory rather than only an image file name.

    Kernel ETW on several Windows builds reports just the file name. A missing
    directory is absent evidence, never evidence of an unexpected location.
    """
    return "\\" in (path or "").replace("/", "\\").strip()


# Boot/OS processes and the parents Windows actually starts them from. Used only to
# recognize an ordinary OS baseline when the image directory was not recorded.
OS_BASELINE_PARENTS: dict[str, set[str]] = {
    "smss.exe": set(), "csrss.exe": set(), "wininit.exe": set(), "winlogon.exe": set(),
    "services.exe": {"wininit.exe"}, "lsass.exe": {"wininit.exe"},
    "svchost.exe": {"services.exe"}, "fontdrvhost.exe": {"wininit.exe", "winlogon.exe"},
    "dllhost.exe": {"svchost.exe", "services.exe"}, "runtimebroker.exe": {"svchost.exe"},
    "taskhostw.exe": {"svchost.exe"}, "sihost.exe": {"svchost.exe"},
    "ctfmon.exe": {"svchost.exe"}, "wmiprvse.exe": {"svchost.exe"},
    "searchindexer.exe": {"services.exe"}, "spoolsv.exe": {"services.exe"},
    "searchapp.exe": {"svchost.exe"}, "explorer.exe": {"userinit.exe", "winlogon.exe"},
    "dwm.exe": {"winlogon.exe"}, "msmpeng.exe": {"services.exe"},
    "securityhealthservice.exe": {"services.exe"}, "nissrv.exe": {"services.exe"},
    "audiodg.exe": {"svchost.exe"}, "textinputhost.exe": {"svchost.exe"},
    "applicationframehost.exe": {"svchost.exe"}, "startmenuexperiencehost.exe": {"svchost.exe"},
    "shellexperiencehost.exe": {"svchost.exe"}, "usoclient.exe": {"svchost.exe"},
    "wudfhost.exe": {"services.exe"}, "trustedinstaller.exe": {"services.exe"},
    "tiworker.exe": {"svchost.exe"}, "memory compression": {"system"},
}
BOOT_CHAIN = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe"}


def is_os_baseline(name: str | None, parent_name: str | None) -> bool:
    """Known OS process started by the parent Windows normally uses."""
    allowed = OS_BASELINE_PARENTS.get((name or "").lower())
    if allowed is None:
        return False
    return True if not allowed else (parent_name or "").lower() in allowed


def is_windows_apps_path(path: str | None) -> bool:
    return "\\program files\\windowsapps\\" in (path or "").replace("/", "\\").lower()


def is_browser(name: str | None) -> bool:
    return (name or "").lower() in BROWSERS


def is_runtime_dll(path: str | None) -> bool:
    return bool(RUNTIME_DLL.match(PureWindowsPath(path or "").name))


def is_benign_sc_start(command: str | None) -> bool:
    match = re.search(r"(?:^|[\\\s])sc(?:\.exe)?\s+start\s+([\w.-]+)(?:\s|$)", command or "", re.IGNORECASE)
    return bool(match and match.group(1).lower() in KNOWN_WINDOWS_SERVICES)


def build_process_trust(events: list[NormalizedEvent]) -> dict[int, ProcessTrust]:
    starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    enrichments: dict[int, dict[str, Any]] = {}
    for event in events:
        if event.category == "process" and event.action in {"create", "metadata"} and event.process_pid:
            enrichments.setdefault(event.process_pid, {}).update(metadata(event))

    result: dict[int, ProcessTrust] = {}
    for pid, event in starts.items():
        info = {**metadata(event), **enrichments.get(pid, {})}
        name = (event.process_name or PureWindowsPath(event.process_path or "").name).lower()
        parent = starts.get(event.process_ppid)
        parent_name = (parent.process_name or "").lower() if parent else ""
        path = event.process_path or ""
        trusted: list[str] = []
        suspicious: list[str] = []
        score = 50
        if is_protected_windows_path(path): trusted.append("protected_windows_path"); score += 20
        if is_windows_apps_path(path): trusted.append("packaged_windows_application"); score += 12
        signed = info.get("signed") if isinstance(info.get("signed"), bool) else None
        signature_valid = str(info.get("signature_valid") or "unknown").lower()
        publisher = info.get("publisher") or info.get("file_company")
        signer = info.get("signer_subject")
        microsoft = "microsoft" in f"{publisher or ''} {signer or ''}".lower()
        if signed and signature_valid == "true": trusted.append("valid_authenticode_signature"); score += 15
        elif signed: trusted.append("authenticode_signed"); score += 8
        elif signed is False: suspicious.append("unsigned_executable"); score -= 12
        if microsoft: trusted.append("microsoft_publisher"); score += 12
        if name in SYSTEM_NAMES:
            if is_expected_system_path(name, path):
                trusted.append("known_system_binary_path"); score += 8
            elif not has_directory(path):
                # Only an image file name was captured. Unverified location is not a
                # masquerade; an OS process under its expected parent is the norm here.
                if signed is not False and is_os_baseline(name, parent_name):
                    trusted.append("os_baseline_process"); score += 25
                else:
                    trusted.append("system_binary_path_unknown")
            else:
                suspicious.append("system_looking_filename_outside_windows"); score -= 40
        # Recognized OS components whose directory was not captured are baseline too,
        # even when they are not in the masquerade-sensitive SYSTEM_NAMES list.
        if "os_baseline_process" not in trusted and not has_directory(path) and signed is not False and is_os_baseline(name, parent_name):
            trusted.append("os_baseline_process"); score += 25
        expected = EXPECTED_PARENTS.get(name)
        if expected and parent_name:
            if parent_name in expected: trusted.append("expected_parent"); score += 8
            else: suspicious.append(f"unexpected_parent:{parent_name}"); score -= 12
        if is_browser(parent_name) and name == parent_name and not is_user_writable(path):
            trusted.append("browser_subprocess"); score += 15
        if is_user_writable(path): suspicious.append("user_writable_executable_path"); score -= 28
        command = (event.target or "").lower()
        if any(token in command for token in (" -enc ", " -encodedcommand ", "javascript:", "frombase64string")):
            suspicious.append("suspicious_command_line"); score -= 20
        result[pid] = ProcessTrust(
            pid, max(0, min(100, score)), tuple(dict.fromkeys(trusted)), tuple(dict.fromkeys(suspicious)),
            signed, signature_valid, str(signer) if signer else None, str(publisher) if publisher else None,
        )
    return result


def suppress_background_findings(
    findings: list[Finding], trust: dict[int, ProcessTrust], events: list[NormalizedEvent],
    sample_pids: set[int] | None = None,
) -> tuple[list[Finding], list[Finding]]:
    sample_pids = sample_pids or set()
    starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    visible: list[Finding] = []
    suppressed: list[Finding] = []
    weak_network = {"FIRST_SEEN_DESTINATION", "PROCESS_QUICK_NETWORK", "DNS_NETWORK_CORRELATION", "REPEATED_DNS", "UNCOMMON_DEST_PORT", "REGULAR_BEACON_INTERVAL"}
    baseline_rules = weak_network | {"SERVICE_INTERACTIVE_CHILD", "FILE_TEMP_RUNTIME_DLL"}
    for item in findings:
        context = trust.get(item.process_pid or -1)
        process = starts.get(item.process_pid)
        reason: str | None = None
        if item.rule_id == "FIRST_SEEN_DESTINATION":
            reason = "First-seen destinations are retained as IOC context, not treated as suspicious evidence."
        elif item.rule_id == "FILE_TEMP_RUNTIME_DLL":
            reason = "Common runtime DLL extraction is background activity until execution, load, or another suspicious behavior is correlated."
        elif item.rule_id == "UNCOMMON_DEST_PORT" and item.process_pid not in sample_pids and not (context and context.suspicious_context):
            reason = "A non-standard destination port from a process with no other suspicious context is ordinary background traffic."
        elif item.rule_id == "NEW_EXEC_HASH" and item.process_pid not in sample_pids and not (context and context.suspicious_context):
            reason = "Executable hashes from processes outside the sample tree are retained as IOC context, not detections."
        elif item.rule_id in {"DNS_NETWORK_CORRELATION", "REPEATED_DNS"} and item.process_pid not in sample_pids and not (context and context.suspicious_context):
            reason = "DNS followed by a connection is how all networking starts; outside the sample tree it needs corroborating context."
        elif item.rule_id in weak_network and is_browser(item.process_name):
            reason = "Ordinary browser DNS/network activity has no suspicious child, persistence, or dropped-executable correlation."
        elif item.rule_id == "SERVICE_INTERACTIVE_CHILD" and process and is_benign_sc_start(process.target) and context and context.score >= 70 and context.signed is True:
            reason = "Trusted System32 sc.exe started a known Windows service with no suspicious correlated activity."
        elif context and context.score >= 80 and item.rule_id in baseline_rules:
            reason = "Trusted protected-path process with expected context and no high-confidence correlated activity."
        elif sample_pids and item.process_pid not in sample_pids and item.score < 20:
            reason = "Low-confidence observation is outside the selected sample process tree."
        if reason:
            suppressed.append(replace(item, suppressed_reason=reason))
        else:
            visible.append(item)
    return visible, suppressed
