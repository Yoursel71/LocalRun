from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any

from ..models import NormalizedEvent
from .baseline import ProcessTrust, in_onedrive_folder, is_runtime_dll
from .beaconing import detect_beacon_candidates
from .models import Finding, Severity


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    description: str
    severity: Severity
    score: int
    category: str


LOLBINS: dict[str, set[str]] = {
    "mshta.exe": {"http:", "https:", ".hta", "javascript:", "vbscript:"},
    "regsvr32.exe": {"/i:", "/s", "scrobj.dll", "http:", "https:"},
    "rundll32.exe": {"javascript:", "url.dll", "shell32.dll", "http:", "https:", "\\temp\\", "\\appdata\\"},
}
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"}
SERVICE_PARENTS = {"services.exe", "svchost.exe"}
INTERACTIVE_TOOLS = SHELLS | {"reg.exe", "schtasks.exe", "sc.exe"}
HIGH_INTEREST_EXTENSIONS = {".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr"}
EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr"}
SCRIPT_EXTENSIONS = {".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta"}
COMMON_PORTS = {53, 80, 123, 443, 445, 587, 993, 995, 3389}

# Browser families for credential/cookie-store detection. Grouped by family (not
# vendor) because CRED_MULTI_BROWSER_ENUM cares about a process touching more than
# one *engine's* store, which is what automated stealer enumeration actually does.
# Process names are stored WITHOUT ".exe" -- see _strip_exe().
BROWSER_STORE_FAMILIES: dict[str, dict[str, Any]] = {
    "chromium": {
        # msedgewebview2 is Edge's own engine embedded into other apps (e.g. WinRAR's
        # UI); it owns its EBWebView profile the same way chrome.exe owns User Data.
        "processes": {"chrome", "msedge", "msedgewebview2", "brave", "opera", "vivaldi", "chromium"},
        "path_fragments": ("\\user data\\", "\\ebwebview\\", "\\opera software\\"),
        "files": {"login data", "login data for account", "cookies", "local state", "web data"},
    },
    "firefox": {
        "processes": {"firefox"},
        "path_fragments": ("\\mozilla\\firefox\\",),
        "files": {"key4.db", "logins.json", "key3.db", "signons.sqlite"},
    },
}
# Sync/profile-migration helpers that legitimately open browser store files on behalf
# of the user. Deliberately a small explicit list, not a trust-score cutoff -- the
# entire point of CRED_BROWSER_STORE_ACCESS is to catch processes a score alone would
# not flag, so scoring cannot also be what exempts them.
# "system" (PID 4) is included because Windows' Cache Manager can attribute
# memory-mapped/lazy-writer I/O on a file to the kernel System process rather than
# the application that actually owns the mapping -- a telemetry artifact, not a
# real "the kernel is stealing credentials" story.
CRED_ACCESS_ALLOWLIST = {"searchindexer", "searchprotocolhost", "system"}
DPAPI_MASTERKEY_FILES = {"local state", "key4.db"}

# AV/EDR processes legitimately open handles to arbitrary other processes constantly
# (real-time scanning, behavior monitoring); Sysmon injection events from these are
# background noise, not a finding.
AV_EDR_PROCESSES = {"msmpeng", "nissrv", "mssense", "securityhealthservice", "sysmon", "sysmon64"}
PROCESS_VM_READ = 0x0010


def _strip_exe(name: str) -> str:
    """Process names are inconsistent across event sources: process/create events
    resolve a clean filename from the full image path (chrome.exe), but the .NET
    TraceEvent library's ProcessName on file/registry/network events omits the
    extension (chrome). Every process-identity comparison in this module normalizes
    through this so it doesn't silently miss half of live telemetry."""
    return name[:-4] if name.endswith(".exe") else name


def _browser_family_for_process(name: str) -> str | None:
    stripped = _strip_exe(name)
    for family, info in BROWSER_STORE_FAMILIES.items():
        if stripped in info["processes"]:
            return family
    return None


def _browser_family_for_target(path: str, filename: str) -> str | None:
    lowered = path.lower()
    for family, info in BROWSER_STORE_FAMILIES.items():
        if any(fragment in lowered for fragment in info["path_fragments"]):
            return family
    # Discord, Slack, VS Code, and every other Electron app keep files with the same
    # names in their own folders. With a directory that is no browser's, it is not
    # browser data; the stores that matter are listed in private_stores.
    if "\\" in lowered.replace("/", "\\"):
        return None
    # ETW sometimes reports only a file name with no directory. A missing directory
    # is absent evidence, not evidence of an unexpected owner -- fall back to the
    # filename's family so a path-less Cookies open by Chrome is still recognized
    # as Chrome's own store rather than flagged as cross-process access.
    for family, info in BROWSER_STORE_FAMILIES.items():
        if filename in info["files"]:
            return family
    return None


def _injection_detail(event: NormalizedEvent) -> dict[str, Any]:
    try:
        value = json.loads(event.detail or "{}")
        return value if isinstance(value, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _is_high_risk_process_access(granted_access: str | None) -> bool:
    """True when the access mask includes PROCESS_VM_READ, the right needed to read
    another process's memory -- the bit credential dumping and injection recon need,
    and one ordinary tools requesting PROCESS_QUERY_LIMITED_INFORMATION do not set."""
    if not granted_access:
        return False
    try:
        value = int(granted_access, 16) if str(granted_access).lower().startswith("0x") else int(granted_access)
    except (TypeError, ValueError):
        return False
    return bool(value & PROCESS_VM_READ)


def _spec(rule_id: str, title: str, description: str, severity: Severity, score: int, category: str) -> RuleSpec:
    return RuleSpec(rule_id, title, description, severity, score, category)


SPECS = {
    "PROC_TEMP_EXEC": _spec("PROC_TEMP_EXEC", "Execution from a temporary directory", "A process image was launched from a user-writable temporary directory.", "medium", 24, "process"),
    "PROC_APPDATA_EXEC": _spec("PROC_APPDATA_EXEC", "Execution from AppData", "A process image was launched from a user-writable AppData directory.", "medium", 26, "process"),
    "PROC_USER_WRITABLE_EXEC": _spec("PROC_USER_WRITABLE_EXEC", "Execution from a user-writable directory", "The executable path is commonly writable by a standard user.", "low", 14, "process"),
    "SYSTEM_NAME_MASQUERADE": _spec("SYSTEM_NAME_MASQUERADE", "System filename outside a Windows directory", "A process uses a Windows system filename from an unexpected, user-writable, or non-system path.", "high", 38, "process"),
    "UNSIGNED_USER_EXEC": _spec("UNSIGNED_USER_EXEC", "Unsigned executable launched from a user-writable path", "Authenticode context indicates that a user-writable executable is unsigned.", "high", 30, "process"),
    "POWERSHELL_ENCODED": _spec("POWERSHELL_ENCODED", "PowerShell encoded command", "PowerShell used an encoded-command argument, which is noteworthy and often used to obscure intent.", "high", 36, "process"),
    "POWERSHELL_OBFUSCATED": _spec("POWERSHELL_OBFUSCATED", "Long or obfuscated PowerShell command", "PowerShell used a long command line or multiple common obfuscation constructs.", "medium", 25, "process"),
    "POWERSHELL_HIDDEN": _spec("POWERSHELL_HIDDEN", "Hidden PowerShell window", "PowerShell was started with a hidden window style, which conceals execution from the user.", "medium", 22, "process"),
    "ATTRIB_HIDE": _spec("ATTRIB_HIDE", "File hidden with attrib +h/+s", "attrib was used to add hidden or system attributes, a common way to conceal dropped files.", "medium", 22, "process"),
    "DOWNLOAD_TOOL_EXEC": _spec("DOWNLOAD_TOOL_EXEC", "Built-in download tool usage", "certutil, bitsadmin, curl, or wget was used in a way associated with retrieving or decoding remote content.", "medium", 28, "process"),
    "SHADOW_COPY_DELETE": _spec("SHADOW_COPY_DELETE", "Volume shadow copy deletion", "A command attempted to delete volume shadow copies, which destroys recovery points and is a strong destructive-behavior signal.", "high", 48, "process"),
    "REG_TOOL_RUNKEY": _spec("REG_TOOL_RUNKEY", "Run key set via reg.exe", "reg.exe added a value under a CurrentVersion\\Run key, establishing startup persistence from the command line.", "medium", 26, "persistence"),
    "LOLBIN_MSHTA": _spec("LOLBIN_MSHTA", "Suspicious mshta usage", "mshta executed script, URL, or inline protocol content.", "high", 34, "process"),
    "LOLBIN_REGSVR32": _spec("LOLBIN_REGSVR32", "Suspicious regsvr32 usage", "regsvr32 used arguments associated with remote or scriptlet execution.", "high", 34, "process"),
    "LOLBIN_RUNDLL32": _spec("LOLBIN_RUNDLL32", "Suspicious rundll32 usage", "rundll32 used a URL, script protocol, or user-writable image path.", "medium", 28, "process"),
    "SCRIPT_HOST_EXEC": _spec("SCRIPT_HOST_EXEC", "Windows Script Host execution", "A Windows Script Host process launched a script file.", "medium", 20, "process"),
    "CMD_CHAINING": _spec("CMD_CHAINING", "Chained command-shell execution", "cmd.exe used multiple chained commands or a suspicious download/launch construct.", "medium", 22, "process"),
    "OFFICE_SHELL_CHILD": _spec("OFFICE_SHELL_CHILD", "Office application spawned a shell", "An Office process created a command or script interpreter.", "high", 38, "process"),
    "BROWSER_SHELL_CHILD": _spec("BROWSER_SHELL_CHILD", "Browser spawned a shell", "A browser process directly created a command or script interpreter.", "high", 34, "process"),
    "SERVICE_INTERACTIVE_CHILD": _spec("SERVICE_INTERACTIVE_CHILD", "Service process spawned an interactive tool", "A service-hosting process created an interactive administration or script tool.", "medium", 25, "process"),
    "FILE_TEMP_DROP": _spec("FILE_TEMP_DROP", "High-interest file created in Temp", "An executable or script was created in a temporary directory.", "medium", 22, "file"),
    "FILE_TEMP_DLL": _spec("FILE_TEMP_DLL", "DLL created in Temp", "A DLL was extracted into a temporary directory. It becomes more important if it is loaded or executed.", "low", 8, "file"),
    "FILE_TEMP_RUNTIME_DLL": _spec("FILE_TEMP_RUNTIME_DLL", "Runtime files created in Temp", "A common runtime DLL was extracted into a temporary directory.", "info", 3, "file"),
    "FILE_APPDATA_DROP": _spec("FILE_APPDATA_DROP", "High-interest file created in AppData", "An executable or script was created in AppData.", "medium", 24, "file"),
    "SCRIPT_CREATED": _spec("SCRIPT_CREATED", "Script file created", "A process created a PowerShell, command, JavaScript, VBScript, or HTA file.", "low", 12, "file"),
    "NEW_EXEC_HASH": _spec("NEW_EXEC_HASH", "New executable hash available", "A newly observed executable has a SHA-256 value available for investigation.", "info", 2, "file"),
    "REG_PERSISTENCE": _spec("REG_PERSISTENCE", "Startup/persistence registry change", "A process changed a specific registry value used for startup or persistence.", "medium", 24, "persistence"),
    "SERVICE_CREATED": _spec("SERVICE_CREATED", "Windows service created", "A new service was registered. Review its image path, account, and start type.", "medium", 24, "persistence"),
    "TASK_CREATED": _spec("TASK_CREATED", "Scheduled task created", "A scheduled task was registered and may provide recurring execution.", "medium", 24, "persistence"),
    "UNCOMMON_DEST_PORT": _spec("UNCOMMON_DEST_PORT", "Connection to an uncommon destination port", "A process contacted a destination port outside the common service set.", "low", 12, "network"),
    "FIRST_SEEN_DESTINATION": _spec("FIRST_SEEN_DESTINATION", "First-seen outbound destination", "This is the first connection from the process to the observed destination during the analysis.", "info", 3, "network"),
    "USER_WRITABLE_NETWORK": _spec("USER_WRITABLE_NETWORK", "User-writable executable made a network connection", "A process launched from Temp or AppData contacted a remote endpoint.", "high", 32, "network"),
    "REPEATED_DNS": _spec("REPEATED_DNS", "Repeated DNS activity", "A process issued many DNS queries in a short analysis window.", "low", 12, "dns"),
    "CRED_BROWSER_STORE_ACCESS": _spec("CRED_BROWSER_STORE_ACCESS", "Browser credential/cookie store accessed", "A non-browser process opened a browser's saved credential or cookie store file.", "medium", 30, "credential_access"),
    "CRED_DPAPI_MASTERKEY_ACCESS": _spec("CRED_DPAPI_MASTERKEY_ACCESS", "Browser DPAPI master key file accessed", "A non-browser process opened the file holding a browser's DPAPI-protected decryption key material.", "high", 38, "credential_access"),
    "CRED_MULTI_BROWSER_ENUM": _spec("CRED_MULTI_BROWSER_ENUM", "Multiple browsers' credential stores accessed", "A single process accessed saved credential or cookie stores belonging to more than one browser family, consistent with automated credential-stealer enumeration.", "high", 52, "credential_access"),
    "NETWORK_PROCESS_SHELL_CHILD": _spec("NETWORK_PROCESS_SHELL_CHILD", "Network-connected process spawned a shell", "A process with an active network connection, that is not a browser or Office application, created a command or script interpreter.", "high", 36, "process"),
    "RECURRING_NETWORK_COMMAND_PATTERN": _spec("RECURRING_NETWORK_COMMAND_PATTERN", "Recurring network-triggered shell spawn", "Inbound network data was repeatedly followed by the same process spawning a shell, consistent with remote command-and-control.", "high", 40, "network"),
    "REGULAR_BEACON_INTERVAL": _spec("REGULAR_BEACON_INTERVAL", "Regular network beacon interval", "A process connected to the same destination repeatedly at a strikingly regular interval. A sandbox run is too short to fully confirm beaconing; treat this as corroborating evidence only, never a standalone verdict driver.", "low", 10, "network"),
    "SYSMON_REMOTE_THREAD": _spec("SYSMON_REMOTE_THREAD", "Remote thread created in another process", "A process created a thread inside a different process, a common process-injection technique.", "high", 50, "injection"),
    "SYSMON_PROCESS_ACCESS_SENSITIVE": _spec("SYSMON_PROCESS_ACCESS_SENSITIVE", "High-risk handle opened to another process", "A process opened another process with memory-read access, consistent with credential dumping or injection reconnaissance.", "high", 52, "injection"),
    "SELF_REPLICATION": _spec("SELF_REPLICATION", "Sample copied itself to a new location", "A file matching the analyzed sample's own SHA-256 hash was written to a different path, consistent with self-replicating malware.", "high", 55, "file"),
    "REMOVABLE_DRIVE_WRITE": _spec("REMOVABLE_DRIVE_WRITE", "Executable written to a removable drive", "An executable was written to a drive letter never seen hosting an installed process during this analysis, consistent with spreading via removable media.", "high", 34, "file"),
    "NETWORK_SHARE_SPREAD": _spec("NETWORK_SHARE_SPREAD", "Executable written to a network share", "An executable was written to a UNC network share path, consistent with spreading across a network.", "high", 34, "file"),
    "AUTORUN_INF_DROP": _spec("AUTORUN_INF_DROP", "autorun.inf created at a drive root", "An autorun.inf file was created at a drive root, a classic mechanism for auto-launching from removable media.", "high", 32, "file"),
    "EXISTING_EXECUTABLE_MODIFIED": _spec("EXISTING_EXECUTABLE_MODIFIED", "Pre-existing executable was modified", "A write was observed to an executable or DLL that was never created during this analysis, consistent with infecting a file already on disk.", "high", 36, "file"),
    "MASS_FILE_MODIFICATION": _spec("MASS_FILE_MODIFICATION", "Mass file modification burst", "One process wrote or renamed many files across several directories within a short window, consistent with bulk file encryption.", "high", 50, "file"),
    "EXTENSION_FUNNELING": _spec("EXTENSION_FUNNELING", "Many files renamed to one new extension", "Multiple distinct files were renamed to the same unusual extension within a short, high-volume rewrite window, consistent with ransomware appending a fixed extension to encrypted files.", "high", 55, "file"),
    "HIGH_ENTROPY_REWRITE": _spec("HIGH_ENTROPY_REWRITE", "Recently written files show high entropy", "A sample of files rewritten during a mass-modification burst has near-random byte entropy, consistent with encryption. Corroborating only -- never a standalone trigger.", "medium", 20, "file"),
    "RANSOM_NOTE_DROPPED": _spec("RANSOM_NOTE_DROPPED", "Ransom note filename dropped", "A file was created with a name commonly used for a ransom note.", "medium", 26, "file"),
}


def stable_id(prefix: str, *parts: Any) -> str:
    digest = hashlib.sha1("|".join(str(part) for part in parts).encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"{prefix.lower()}-{digest}"


def finding(spec: RuleSpec, event: NormalizedEvent, *, target: str | None = None, evidence: dict[str, Any] | None = None, event_ids: list[int] | None = None) -> Finding:
    ids = event_ids or [event.id]
    return Finding(
        id=stable_id(spec.rule_id, *sorted(ids), event.process_pid, target or event.target),
        rule_id=spec.rule_id, title=spec.title, description=spec.description,
        severity=spec.severity, score=spec.score, category=spec.category,
        process_pid=event.process_pid, process_name=event.process_name,
        target=target or event.target or event.process_path, event_ids=ids,
        timestamp=event.timestamp, evidence=evidence or {},
    )


def _path(event: NormalizedEvent) -> str:
    path = ((event.process_path if event.category == "process" else event.target) or "").lower()
    # Windows accepts either separator; every rule below matches on backslashes.
    return path.replace("/", "\\") if event.category in {"process", "file", "image"} else path


def _command(event: NormalizedEvent) -> str:
    return (event.target or event.detail or "").lower()


def _is_temp(path: str) -> bool:
    return "\\temp\\" in path or "\\tmp\\" in path or path.startswith("c:\\windows\\temp\\")


def _is_appdata(path: str) -> bool:
    return "\\appdata\\local\\" in path or "\\appdata\\roaming\\" in path


def _is_user_writable(path: str) -> bool:
    return _is_temp(path) or _is_appdata(path) or "\\users\\public\\" in path or "\\downloads\\" in path or "\\desktop\\" in path or in_onedrive_folder(path)


# Real anti-ransomware heuristics (Controlled Folder Access, CryptoDrop, RWGuard)
# scope volume-based detection to a bounded set of user-content folders, not the
# whole filesystem, precisely because ordinary application housekeeping (browser
# cache, search index, Windows Update staging) constantly writes many files across
# many of ITS OWN directories -- that volume is not evidence of anything. Ransomware
# targets files it doesn't own, which live here.
USER_CONTENT_DIRECTORIES = ("\\documents\\", "\\desktop\\", "\\pictures\\", "\\videos\\", "\\music\\", "\\downloads\\", "\\users\\public\\")


def _is_user_content_path(path: str) -> bool:
    return any(fragment in path for fragment in USER_CONTENT_DIRECTORIES) or in_onedrive_folder(path)


def _extension(path: str) -> str:
    try:
        return PureWindowsPath(path).suffix.lower()
    except (TypeError, ValueError):
        return ""


def _drive_letter(path: str | None) -> str | None:
    match = re.match(r"^([a-zA-Z]):\\", (path or "").strip())
    return match.group(1).upper() if match else None


def _is_unc_path(path: str | None) -> bool:
    return (path or "").strip().replace("/", "\\").startswith("\\\\")


def _directory(path: str | None) -> str:
    try:
        return str(PureWindowsPath(path or "").parent).lower()
    except (TypeError, ValueError):
        return ""


# Ransomware heuristics, in the same "corroborate, don't guess" spirit as the rest of
# this module: velocity alone (zip extraction, backups, installers, `git clean`) is
# common and benign, so MASS_FILE_MODIFICATION requires both volume AND directory
# spread, and EXTENSION_FUNNELING/HIGH_ENTROPY_REWRITE only run inside that window.
MASS_MODIFICATION_THRESHOLD = 20
MASS_MODIFICATION_WINDOW_SECONDS = 60
MASS_MODIFICATION_MIN_DIRECTORIES = 3
EXTENSION_FUNNEL_MIN_FILES = 3
EXTENSION_FUNNEL_MIN_RATIO = 0.6
# Extensions a legitimate bulk-write burst commonly produces on its own (temp files,
# partial downloads, backups) -- excluded so they can never register as "funneling".
EXTENSION_FUNNEL_COMMON_EXTENSIONS = {"", ".tmp", ".bak", ".old", ".new", ".part", ".crdownload", ".log"}
HIGH_ENTROPY_SAMPLE_BYTES = 4096
HIGH_ENTROPY_MAX_FILES_SAMPLED = 20
HIGH_ENTROPY_THRESHOLD = 7.5
HIGH_ENTROPY_MIN_READABLE_FILES = 3
HIGH_ENTROPY_MIN_RATIO = 0.6
RANSOM_NOTE_PATTERN = re.compile(r"(?i)(read[_\-]?me|decrypt|how[_\-]?to[_\-]?(recover|restore|decrypt))")
# A ransom note is useless to the attacker unless the victim can double-click and
# read it, so real notes are always one of these. This also excludes the bare,
# extension-less "README" file Chromium-based profile directories ship as their own
# "this folder is managed by the browser" notice.
RANSOM_NOTE_EXTENSIONS = {".txt", ".html", ".htm", ".hta", ".rtf"}


def _mass_modification_candidate(rows: list[NormalizedEvent]) -> tuple[NormalizedEvent, list[NormalizedEvent]] | None:
    """Smallest 60s-or-less window with >=20 write/rename events across >=3 directories."""
    ordered = sorted(rows, key=lambda item: item.timestamp)
    left = 0
    for right in range(len(ordered)):
        while (ordered[right].timestamp - ordered[left].timestamp).total_seconds() > MASS_MODIFICATION_WINDOW_SECONDS:
            left += 1
        window = ordered[left : right + 1]
        if len(window) < MASS_MODIFICATION_THRESHOLD:
            continue
        directories = {_directory(row.target) for row in window if row.target}
        if len({value for value in directories if value}) >= MASS_MODIFICATION_MIN_DIRECTORIES:
            return ordered[right], window
    return None


def _extension_funnel_candidate(window: list[NormalizedEvent]) -> tuple[str, list[NormalizedEvent]] | None:
    renames = [row for row in window if row.action == "rename" and row.target]
    if len(renames) < EXTENSION_FUNNEL_MIN_FILES:
        return None
    by_extension: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for row in renames:
        by_extension[_extension(row.target)].append(row)
    extension, rows = max(by_extension.items(), key=lambda pair: len(pair[1]))
    if extension in EXTENSION_FUNNEL_COMMON_EXTENSIONS:
        return None
    if len(rows) >= EXTENSION_FUNNEL_MIN_FILES and len(rows) / len(renames) >= EXTENSION_FUNNEL_MIN_RATIO:
        return extension, rows
    return None


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in Counter(data).values())


def _high_entropy_rewrite_candidate(window: list[NormalizedEvent]) -> dict[str, Any] | None:
    """Best-effort: only samples paths readable from the backend host, same limitation
    YARA scanning already has. An unreadable file is absent evidence, not negative."""
    paths = list(dict.fromkeys(row.target for row in window if row.target))[:HIGH_ENTROPY_MAX_FILES_SAMPLED]
    high_entropy = 0
    readable = 0
    for path in paths:
        candidate = Path(path)
        if not candidate.is_file():
            continue
        try:
            with candidate.open("rb") as stream:
                sample = stream.read(HIGH_ENTROPY_SAMPLE_BYTES)
        except OSError:
            continue
        if not sample:
            continue
        readable += 1
        if _shannon_entropy(sample) >= HIGH_ENTROPY_THRESHOLD:
            high_entropy += 1
    if readable < HIGH_ENTROPY_MIN_READABLE_FILES or high_entropy / readable < HIGH_ENTROPY_MIN_RATIO:
        return None
    return {"sampled_files": readable, "high_entropy_files": high_entropy}


def _registry_value_name(event: NormalizedEvent) -> str | None:
    if not event.detail:
        return None
    try:
        detail = json.loads(event.detail)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(detail, dict):
        return None
    value = detail.get("value_name") or detail.get("ValueName")
    return str(value).strip() if value is not None else None


def event_persistence_kind(event: NormalizedEvent) -> str | None:
    """Kernel ETW calls opening an existing key "create" too, and Windows opens Run keys at
    every sign-in. Such an event has no value, and without one nothing starts."""
    value = _registry_value_name(event)
    if event.action == "create" and not value and "registry/create" in (event.detail or "").lower():
        return None
    return persistence_kind(event.target or "", value)


def persistence_kind(target: str, value_name: str | None = None) -> str | None:
    """Classify specific persistence values without flagging whole registry subtrees."""
    path = "\\" + target.strip().replace("/", "\\").strip("\\").lower()
    value = (value_name or "").strip().lower()

    if re.search(r"\\software\\(?:wow6432node\\)?microsoft\\windows\\currentversion\\run(?:once)?(?:\\[^\\]+)?$", path):
        return "Run/RunOnce value"
    if re.search(r"\\software\\microsoft\\windows\\currentversion\\policies\\explorer\\run(?:\\[^\\]+)?$", path):
        return "Explorer policy Run value"

    winlogon = re.search(r"\\software\\microsoft\\windows nt\\currentversion\\winlogon(?:\\([^\\]+))?$", path)
    if winlogon and ((winlogon.group(1) or value) in {"shell", "userinit", "taskman"}):
        return "Winlogon startup value"

    service_key = re.search(r"\\system\\(?:currentcontrolset|controlset\d{3})\\services\\[^\\]+(?:\\parameters)?(?:\\([^\\]+))?$", path)
    if service_key and ((service_key.group(1) or value) in {"imagepath", "servicedll"}):
        return "Service executable value"

    if re.search(r"\\image file execution options\\[^\\]+\\debugger$", path) or (
        "\\image file execution options\\" in path and value == "debugger"
    ):
        return "Image File Execution Options debugger"
    if path.endswith("\\windows\\appinit_dlls") or (path.endswith("\\windows") and value == "appinit_dlls"):
        return "AppInit DLLs value"
    if path.endswith("\\shell\\open\\command"):
        return "Shell open command"
    return None


def _is_uac_key(target: str | None) -> bool:
    from .behaviors import is_uac_hijack_key  # reported there as a UAC bypass, not as startup
    return is_uac_hijack_key(target)


def collapse_findings(findings: list[Finding]) -> list[Finding]:
    """Aggregate repeated observations into one explainable finding."""
    semantic_rules = {"FILE_TEMP_DLL", "FILE_TEMP_RUNTIME_DLL", "FIRST_SEEN_DESTINATION", "PROCESS_QUICK_NETWORK", "DNS_NETWORK_CORRELATION"}
    grouped: dict[tuple[str, int | None, str], list[Finding]] = {}
    for item in findings:
        target_key = "<semantic-group>" if item.rule_id in semantic_rules else (item.target or "").strip().lower()
        key = (item.rule_id, item.process_pid, target_key)
        grouped.setdefault(key, []).append(item)

    collapsed: list[Finding] = []
    for (rule_id, pid, target_key), items in grouped.items():
        ordered = sorted(items, key=lambda item: item.timestamp)
        first, last = ordered[0], ordered[-1]
        event_ids = sorted({event_id for item in ordered for event_id in item.event_ids})
        evidence = dict(first.evidence)
        targets = list(dict.fromkeys(item.target for item in ordered if item.target))
        if len(ordered) > 1:
            evidence.update({
                "occurrence_count": len(ordered),
                "first_seen": first.timestamp.isoformat(),
                "last_seen": last.timestamp.isoformat(),
            })
            if rule_id in semantic_rules: evidence["targets"] = targets[:100]
        display_target = f"{len(targets)} grouped targets (expand evidence)" if rule_id in semantic_rules and len(targets) > 1 else first.target
        collapsed.append(Finding(
            id=stable_id(rule_id, pid, target_key), rule_id=first.rule_id,
            title=first.title, description=first.description, severity=first.severity,
            score=first.score, category=first.category, process_pid=first.process_pid,
            process_name=first.process_name, target=display_target, event_ids=event_ids,
            timestamp=first.timestamp, evidence=evidence,
        ))
    return sorted(collapsed, key=lambda item: (-item.score, item.timestamp, item.id))


def evaluate_rules(events: list[NormalizedEvent], trust: dict[int, ProcessTrust] | None = None, root_process: dict[str, Any] | None = None, *, read_files: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    trust = trust or {}
    process_starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    dns_counts: dict[int, list[NormalizedEvent]] = {}
    destinations: set[tuple[int | None, str | None, int | None]] = set()
    cred_events_by_pid: dict[int, list[NormalizedEvent]] = {}
    cred_families_by_pid: dict[int, set[str]] = {}
    networks_by_pid: dict[int, list[NormalizedEvent]] = {}
    receives_by_pid: dict[int, list[NormalizedEvent]] = {}
    shell_children_by_parent_pid: dict[int, list[NormalizedEvent]] = {}
    file_writes_by_pid: dict[int, list[NormalizedEvent]] = {}
    NETWORK_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe"}

    created_paths = {_path(event) for event in events if event.category == "file" and event.action == "create"}
    fixed_drives = {"C"} | {letter for letter in (_drive_letter(event.process_path) for event in process_starts.values()) if letter}
    root_pid = root_process.get("pid") if root_process else None
    root_path_lower = (root_process.get("path") or "").strip().lower() if root_process else ""
    root_sha256 = None
    if root_pid is not None:
        root_sha256 = next((event.sha256 for event in events if event.category == "process" and event.action == "create" and event.process_pid == root_pid and event.sha256), None)
        if not root_sha256:
            root_sha256 = next((event.sha256 for event in events if event.category == "file" and event.sha256 and (event.target or "").strip().lower() == root_path_lower), None)

    for event in events:
        path, command = _path(event), _command(event)
        name = (event.process_name or "").lower()

        if root_sha256 and event.category == "file" and event.action in {"create", "write"} and event.sha256 == root_sha256 and path != root_path_lower:
            findings.append(finding(SPECS["SELF_REPLICATION"], event, evidence={"path": event.target, "sha256": event.sha256}))
        if event.category == "file" and event.action == "create" and PureWindowsPath(path).name == "autorun.inf" and re.match(r"^[a-z]:\\autorun\.inf$", path):
            findings.append(finding(SPECS["AUTORUN_INF_DROP"], event, evidence={"path": event.target}))
        if event.category == "file" and event.action == "create" and event.target and _extension(path) in RANSOM_NOTE_EXTENSIONS and RANSOM_NOTE_PATTERN.search(PureWindowsPath(event.target).name) and (_is_user_content_path(path) or _is_user_writable(path)):
            findings.append(finding(SPECS["RANSOM_NOTE_DROPPED"], event, evidence={"path": event.target}))
        if event.category == "file" and event.action in {"write", "rename"} and event.process_pid and _is_user_content_path(path):
            file_writes_by_pid.setdefault(event.process_pid, []).append(event)
        if event.category == "process" and event.action == "create":
            if _is_temp(path): findings.append(finding(SPECS["PROC_TEMP_EXEC"], event, evidence={"path": event.process_path}))
            elif _is_appdata(path): findings.append(finding(SPECS["PROC_APPDATA_EXEC"], event, evidence={"path": event.process_path}))
            elif _is_user_writable(path): findings.append(finding(SPECS["PROC_USER_WRITABLE_EXEC"], event, evidence={"path": event.process_path}))
            context = trust.get(event.process_pid or -1)
            if context and "system_looking_filename_outside_windows" in context.suspicious_context:
                findings.append(finding(SPECS["SYSTEM_NAME_MASQUERADE"], event, evidence=context.as_dict()))
            if context and context.signed is False and "user_writable_executable_path" in context.suspicious_context:
                findings.append(finding(SPECS["UNSIGNED_USER_EXEC"], event, evidence=context.as_dict()))

            if name in {"powershell.exe", "pwsh.exe"}:
                if re.search(r"(?:-|/)(?:enc|encodedcommand)\b", command):
                    findings.append(finding(SPECS["POWERSHELL_ENCODED"], event, evidence={"command_line": event.target}))
                if re.search(r"(?:-|/)w(?:indowstyle)?\s+hidden", command):
                    findings.append(finding(SPECS["POWERSHELL_HIDDEN"], event, evidence={"command_line": event.target}))
                obfuscation = sum(token in command for token in ("frombase64string", "iex(", "invoke-expression", "`", "${", "-join", "[char]"))
                if len(command) >= 350 or obfuscation >= 2:
                    findings.append(finding(SPECS["POWERSHELL_OBFUSCATED"], event, evidence={"command_length": len(command), "indicators": obfuscation}))

            if name == "attrib.exe" and re.search(r"\+\s*[hs]\b", command):
                findings.append(finding(SPECS["ATTRIB_HIDE"], event, evidence={"command_line": event.target}))
            if (
                (name == "certutil.exe" and any(token in command for token in ("urlcache", "-decode", "/decode")))
                or (name == "bitsadmin.exe" and "/transfer" in command)
                or (name in {"curl.exe", "wget.exe"} and "http" in command)
            ):
                findings.append(finding(SPECS["DOWNLOAD_TOOL_EXEC"], event, evidence={"command_line": event.target}))
            if ("vssadmin" in command and "delete" in command and "shadows" in command) or ("shadowcopy" in command and "delete" in command):
                findings.append(finding(SPECS["SHADOW_COPY_DELETE"], event, evidence={"command_line": event.target}))
            if name == "reg.exe" and re.search(r"\badd\b", command) and "\\currentversion\\run" in command:
                findings.append(finding(SPECS["REG_TOOL_RUNKEY"], event, evidence={"command_line": event.target}))

            if name in LOLBINS and any(token in command for token in LOLBINS[name]):
                findings.append(finding(SPECS[{"mshta.exe": "LOLBIN_MSHTA", "regsvr32.exe": "LOLBIN_REGSVR32", "rundll32.exe": "LOLBIN_RUNDLL32"}[name]], event, evidence={"command_line": event.target}))
            if name in {"wscript.exe", "cscript.exe"} and any(ext in command for ext in SCRIPT_EXTENSIONS):
                findings.append(finding(SPECS["SCRIPT_HOST_EXEC"], event, evidence={"command_line": event.target}))
            if name == "cmd.exe" and (command.count("&&") + command.count("||") + command.count("&") >= 2 or any(token in command for token in ("certutil", "bitsadmin", "curl ", "powershell"))):
                findings.append(finding(SPECS["CMD_CHAINING"], event, evidence={"command_line": event.target}))

            parent = process_starts.get(event.process_ppid)
            parent_name = (parent.process_name or "").lower() if parent else ""
            if name in SHELLS and parent_name in OFFICE:
                findings.append(finding(SPECS["OFFICE_SHELL_CHILD"], event, evidence={"parent_pid": event.process_ppid, "parent_name": parent_name}))
            if name in SHELLS and parent_name in BROWSERS:
                findings.append(finding(SPECS["BROWSER_SHELL_CHILD"], event, evidence={"parent_pid": event.process_ppid, "parent_name": parent_name}))
            if name in INTERACTIVE_TOOLS and parent_name in SERVICE_PARENTS:
                findings.append(finding(SPECS["SERVICE_INTERACTIVE_CHILD"], event, evidence={"parent_pid": event.process_ppid, "parent_name": parent_name}))
            if name in NETWORK_SHELLS and parent and parent.process_pid in networks_by_pid and parent_name not in BROWSERS and parent_name not in OFFICE:
                findings.append(finding(SPECS["NETWORK_PROCESS_SHELL_CHILD"], event, evidence={"parent_pid": event.process_ppid, "parent_name": parent_name, "parent_connection_count": len(networks_by_pid[parent.process_pid])}))
            if name in NETWORK_SHELLS and event.process_ppid:
                shell_children_by_parent_pid.setdefault(event.process_ppid, []).append(event)

        elif event.category == "file" and event.action == "create" and _extension(path) in HIGH_INTEREST_EXTENSIONS:
            extension = _extension(path)
            if _is_temp(path) and extension == ".dll":
                spec = SPECS["FILE_TEMP_RUNTIME_DLL"] if is_runtime_dll(path) else SPECS["FILE_TEMP_DLL"]
                findings.append(finding(spec, event, evidence={"path": event.target}))
            elif _is_temp(path): findings.append(finding(SPECS["FILE_TEMP_DROP"], event, evidence={"path": event.target}))
            elif _is_appdata(path): findings.append(finding(SPECS["FILE_APPDATA_DROP"], event, evidence={"path": event.target}))
            if _extension(path) in SCRIPT_EXTENSIONS: findings.append(finding(SPECS["SCRIPT_CREATED"], event, evidence={"path": event.target}))
            if _extension(path) in EXECUTABLE_EXTENSIONS and event.sha256: findings.append(finding(SPECS["NEW_EXEC_HASH"], event, evidence={"sha256": event.sha256}))
            if extension in EXECUTABLE_EXTENSIONS:
                if _is_unc_path(event.target):
                    findings.append(finding(SPECS["NETWORK_SHARE_SPREAD"], event, evidence={"path": event.target}))
                else:
                    drive = _drive_letter(event.target)
                    if drive and drive not in fixed_drives:
                        findings.append(finding(SPECS["REMOVABLE_DRIVE_WRITE"], event, evidence={"path": event.target, "drive": drive}))
        elif event.category == "file" and event.action == "write" and _extension(path) in EXECUTABLE_EXTENSIONS and path not in created_paths:
            findings.append(finding(SPECS["EXISTING_EXECUTABLE_MODIFIED"], event, evidence={"path": event.target}))
        elif event.category == "file" and event.action == "hash" and event.sha256:
            findings.append(finding(SPECS["NEW_EXEC_HASH"], event, evidence={"sha256": event.sha256}))
        elif event.category == "file" and event.action == "open_sensitive":
            filename = PureWindowsPath(event.target or "").name.lower()
            target_family = _browser_family_for_target(event.target or "", filename)
            accessing_family = _browser_family_for_process(name)
            if target_family is None and _path(event).count("\\"):
                pass  # not a browser store; private_stores covers other apps
            elif accessing_family and accessing_family == target_family:
                pass  # the owning browser reading its own store is never a finding
            elif _strip_exe(name) in CRED_ACCESS_ALLOWLIST:
                pass  # explicit allow-list of sync/profile-migration helpers
            else:
                spec = SPECS["CRED_DPAPI_MASTERKEY_ACCESS"] if filename in DPAPI_MASTERKEY_FILES else SPECS["CRED_BROWSER_STORE_ACCESS"]
                findings.append(finding(spec, event, evidence={"path": event.target, "accessing_process": event.process_name}))
                if event.process_pid:
                    cred_events_by_pid.setdefault(event.process_pid, []).append(event)
                    if target_family: cred_families_by_pid.setdefault(event.process_pid, set()).add(target_family)
        elif event.category == "injection":
            if _strip_exe(name) in AV_EDR_PROCESSES:
                pass  # AV/EDR legitimately opens handles to other processes constantly
            else:
                detail = _injection_detail(event)
                if event.action == "remote_thread" and detail.get("target_pid") != event.process_pid:
                    findings.append(finding(SPECS["SYSMON_REMOTE_THREAD"], event, evidence=detail))
                elif event.action == "process_access" and _is_high_risk_process_access(detail.get("granted_access")):
                    findings.append(finding(SPECS["SYSMON_PROCESS_ACCESS_SENSITIVE"], event, evidence=detail))
        elif event.category in {"registry", "persistence"} and event.action in {"create", "modify", "set", "enabled"}:
            kind = event_persistence_kind(event)
            if kind and not _is_uac_key(event.target):
                findings.append(finding(SPECS["REG_PERSISTENCE"], event, evidence={"classification": kind, "detail": event.detail}))
        elif event.category == "service" and event.action == "create":
            findings.append(finding(SPECS["SERVICE_CREATED"], event, evidence={"detail": event.detail, "image_path": event.target}))
        elif event.category == "task" and event.action == "create":
            findings.append(finding(SPECS["TASK_CREATED"], event, evidence={"detail": event.detail, "task": event.target}))
        elif event.category == "network":
            destination = (event.process_pid, event.dst_ip or event.domain, event.dst_port)
            if destination not in destinations:
                destinations.add(destination)
                findings.append(finding(SPECS["FIRST_SEEN_DESTINATION"], event, target=f"{event.domain or event.dst_ip}:{event.dst_port or ''}", evidence={"protocol": event.protocol}))
            if event.dst_port and event.dst_port not in COMMON_PORTS:
                findings.append(finding(SPECS["UNCOMMON_DEST_PORT"], event, target=f"{event.dst_ip}:{event.dst_port}", evidence={"protocol": event.protocol}))
            process = process_starts.get(event.process_pid)
            if process and _is_user_writable(_path(process)):
                findings.append(finding(SPECS["USER_WRITABLE_NETWORK"], event, target=f"{event.dst_ip}:{event.dst_port or ''}", evidence={"process_path": process.process_path}))
            if event.process_pid:
                networks_by_pid.setdefault(event.process_pid, []).append(event)
                if event.action == "receive": receives_by_pid.setdefault(event.process_pid, []).append(event)
        elif event.category == "dns" or event.protocol == "dns" or event.action in {"dns_query", "query"}:
            if event.process_pid: dns_counts.setdefault(event.process_pid, []).append(event)

    for pid, queries in dns_counts.items():
        if len(queries) >= 12:
            event = queries[-1]
            findings.append(finding(SPECS["REPEATED_DNS"], event, evidence={"query_count": len(queries), "unique_domains": len({row.domain for row in queries if row.domain})}, event_ids=[row.id for row in queries[-20:]]))

    for pid, families in cred_families_by_pid.items():
        if len(families) >= 2:
            accesses = cred_events_by_pid[pid]
            event = accesses[-1]
            findings.append(finding(SPECS["CRED_MULTI_BROWSER_ENUM"], event, evidence={"families": sorted(families), "access_count": len(accesses)}, event_ids=[row.id for row in accesses]))

    for pid, receives in receives_by_pid.items():
        children = shell_children_by_parent_pid.get(pid, [])
        pattern_events: list[tuple[NormalizedEvent, NormalizedEvent]] = []
        for child in children:
            candidates = [row for row in receives if 0 <= (child.timestamp - row.timestamp).total_seconds() <= 30]
            if candidates:
                pattern_events.append((candidates[-1], child))
        if len(pattern_events) >= 2:
            anchor = pattern_events[-1][1]
            event_ids = sorted({row.id for pair in pattern_events for row in pair})
            findings.append(finding(SPECS["RECURRING_NETWORK_COMMAND_PATTERN"], anchor, evidence={"pattern_count": len(pattern_events)}, event_ids=event_ids))

    events_by_id = {event.id: event for event in events}
    for candidate in detect_beacon_candidates(events):
        anchor = events_by_id[candidate.event_ids[-1]]
        findings.append(finding(SPECS["REGULAR_BEACON_INTERVAL"], anchor, target=candidate.destination, evidence={
            "observation_count": candidate.observation_count,
            "mean_interval_seconds": candidate.mean_interval_seconds,
            "coefficient_of_variation": candidate.coefficient_of_variation,
        }, event_ids=candidate.event_ids))

    for pid, rows in file_writes_by_pid.items():
        candidate = _mass_modification_candidate(rows)
        if not candidate:
            continue
        anchor, window = candidate
        directories = {value for value in (_directory(row.target) for row in window) if value}
        window_ids = [row.id for row in window]
        findings.append(finding(SPECS["MASS_FILE_MODIFICATION"], anchor, evidence={"event_count": len(window), "directory_count": len(directories)}, event_ids=window_ids))

        funnel = _extension_funnel_candidate(window)
        if funnel:
            extension, funneled_rows = funnel
            findings.append(finding(SPECS["EXTENSION_FUNNELING"], anchor, target=extension, evidence={"new_extension": extension, "file_count": len(funneled_rows)}, event_ids=[row.id for row in funneled_rows]))

        entropy = _high_entropy_rewrite_candidate(window) if read_files else None
        if entropy:
            findings.append(finding(SPECS["HIGH_ENTROPY_REWRITE"], anchor, evidence=entropy, event_ids=window_ids))

    return collapse_findings(findings)
