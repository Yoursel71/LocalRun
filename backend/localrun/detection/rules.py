from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Any

from ..models import NormalizedEvent
from .baseline import ProcessTrust, is_runtime_dll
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
    return ((event.process_path if event.category == "process" else event.target) or "").lower()


def _command(event: NormalizedEvent) -> str:
    return (event.target or event.detail or "").lower()


def _is_temp(path: str) -> bool:
    return "\\temp\\" in path or "\\tmp\\" in path or path.startswith("c:\\windows\\temp\\")


def _is_appdata(path: str) -> bool:
    return "\\appdata\\local\\" in path or "\\appdata\\roaming\\" in path


def _is_user_writable(path: str) -> bool:
    return _is_temp(path) or _is_appdata(path) or "\\users\\public\\" in path or "\\downloads\\" in path or "\\desktop\\" in path


def _extension(path: str) -> str:
    try:
        return PureWindowsPath(path).suffix.lower()
    except (TypeError, ValueError):
        return ""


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


def evaluate_rules(events: list[NormalizedEvent], trust: dict[int, ProcessTrust] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    trust = trust or {}
    process_starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    dns_counts: dict[int, list[NormalizedEvent]] = {}
    destinations: set[tuple[int | None, str | None, int | None]] = set()

    for event in events:
        path, command = _path(event), _command(event)
        name = (event.process_name or "").lower()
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

        elif event.category == "file" and event.action == "create" and _extension(path) in HIGH_INTEREST_EXTENSIONS:
            extension = _extension(path)
            if _is_temp(path) and extension == ".dll":
                spec = SPECS["FILE_TEMP_RUNTIME_DLL"] if is_runtime_dll(path) else SPECS["FILE_TEMP_DLL"]
                findings.append(finding(spec, event, evidence={"path": event.target}))
            elif _is_temp(path): findings.append(finding(SPECS["FILE_TEMP_DROP"], event, evidence={"path": event.target}))
            elif _is_appdata(path): findings.append(finding(SPECS["FILE_APPDATA_DROP"], event, evidence={"path": event.target}))
            if _extension(path) in SCRIPT_EXTENSIONS: findings.append(finding(SPECS["SCRIPT_CREATED"], event, evidence={"path": event.target}))
            if _extension(path) in EXECUTABLE_EXTENSIONS and event.sha256: findings.append(finding(SPECS["NEW_EXEC_HASH"], event, evidence={"sha256": event.sha256}))
        elif event.category == "file" and event.action == "hash" and event.sha256:
            findings.append(finding(SPECS["NEW_EXEC_HASH"], event, evidence={"sha256": event.sha256}))
        elif event.category in {"registry", "persistence"} and event.action in {"create", "modify", "set", "enabled"}:
            if kind := persistence_kind(event.target or "", _registry_value_name(event)):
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
        elif event.category == "dns" or event.protocol == "dns" or event.action in {"dns_query", "query"}:
            if event.process_pid: dns_counts.setdefault(event.process_pid, []).append(event)

    for pid, queries in dns_counts.items():
        if len(queries) >= 12:
            event = queries[-1]
            findings.append(finding(SPECS["REPEATED_DNS"], event, evidence={"query_count": len(queries), "unique_domains": len({row.domain for row in queries if row.domain})}, event_ids=[row.id for row in queries[-20:]]))

    return collapse_findings(findings)
