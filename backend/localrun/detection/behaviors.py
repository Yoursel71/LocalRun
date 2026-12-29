"""Detections for tampering, privilege, theft, discovery, and remote-control behavior.

Policy: a rule names what was recorded. A command line proves the command was run, not
that it worked; a registry write proves the write. Where telemetry omits something
(registry data, a URL path, the result of an open), the finding's evidence says so and
the story repeats it. Verified Windows processes outside the sample tree are exempt
where Windows itself does the same thing.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import replace
from pathlib import PureWindowsPath
from typing import Any, Iterable

from ..models import NormalizedEvent
from .baseline import ProcessTrust, is_browser, is_user_writable, metadata
from .models import Finding
from .private_stores import is_owner, private_store
from .rules import (
    AV_EDR_PROCESSES, CRED_ACCESS_ALLOWLIST, SCRIPT_EXTENSIONS, SHELLS, RuleSpec, _strip_exe, collapse_findings, finding,
)
from .scoring import SEVERITY_ORDER


def _spec(rule_id: str, title: str, description: str, severity: str, score: int, category: str) -> RuleSpec:
    return RuleSpec(rule_id, title, description, severity, score, category)  # type: ignore[arg-type]


BEHAVIOR_SPECS = {spec.rule_id: spec for spec in (
    _spec("DEFENDER_DISABLED", "Microsoft Defender turned off or weakened", "A command, registry value, or Defender's own log shows that a protection feature was switched off.", "high", 46, "defense"),
    _spec("DEFENDER_EXCLUSION", "Microsoft Defender exclusion added", "A path, process, or file type was excluded from Defender scans.", "high", 40, "defense"),
    _spec("FIREWALL_DISABLED", "Windows Firewall turned off", "A command or registry value switched off a Windows Firewall profile.", "high", 40, "defense"),
    _spec("EVENT_LOG_CLEARED", "Windows event log cleared", "An event log was cleared, which removes evidence of earlier activity.", "high", 44, "defense"),
    _spec("RECOVERY_DISABLED", "Backup or recovery disabled", "A command deleted backups or switched off Windows recovery options.", "high", 46, "process"),
    _spec("UAC_BYPASS_REGISTRY", "Registry hijack used to bypass UAC", "A per-user handler was set for a file type that an auto-elevating Windows program opens. This is a known way to get administrator rights without a prompt.", "high", 48, "privilege"),
    _spec("UAC_BYPASS_LAUNCH", "Auto-elevating Windows program started an unexpected process", "A Windows program that receives administrator rights without a prompt started a shell or a program from a user folder.", "high", 44, "privilege"),
    _spec("LSASS_DUMP", "LSASS memory dump", "A command or file name shows an attempt to save the memory of lsass.exe, which holds sign-in secrets.", "high", 56, "credential_access"),
    _spec("SAM_HIVE_ACCESS", "Windows password database accessed", "A process saved or opened the SAM, SECURITY, or SYSTEM registry hive, which together hold local password hashes.", "high", 50, "credential_access"),
    _spec("APP_SESSION_ACCESS", "App sign-in files accessed", "A process other than the app itself opened files that keep a Discord, Telegram, or Steam user signed in.", "high", 36, "credential_access"),
    _spec("WALLET_ACCESS", "Crypto wallet files accessed", "A process other than the wallet itself opened crypto wallet files.", "high", 42, "credential_access"),
    _spec("DISCOVERY_BURST", "Several system discovery commands in a row", "Four or more different commands that describe the computer, its users, or its network ran within a minute from the same origin.", "medium", 26, "discovery"),
    _spec("STARTUP_FOLDER_DROP", "File placed in the Startup folder", "A file was written to a Startup folder, so it opens at every sign-in.", "medium", 26, "persistence"),
    _spec("WMI_PERSISTENCE", "WMI event subscription created", "A permanent WMI subscription can run code when an event occurs and survives restarts.", "high", 38, "persistence"),
    _spec("USER_ACCOUNT_CREATED", "Local user account created", "A new local user account was added.", "medium", 28, "persistence"),
    _spec("USER_ACCOUNT_HIDDEN", "User account hidden from the sign-in screen", "A registry value hides an account from the Windows sign-in screen.", "high", 40, "persistence"),
    _spec("REMOTE_ACCESS_TOOL_INSTALLED", "Remote access tool started by a suspicious process", "A legitimate remote access program was created or started by a process that already has high-severity findings.", "high", 40, "network"),
    _spec("WEB_SERVICE_CONTACT", "Messaging, paste, or tunnel service contacted", "A process that is neither a browser nor the service's own app contacted a service that is often used to control or feed malware.", "medium", 28, "network"),
    _spec("DOUBLE_EXTENSION_EXEC", "File with a misleading double extension was opened", "The file name imitates a document or picture but the file is a program or script.", "high", 38, "process"),
    _spec("DOUBLE_EXTENSION_FILE", "File with a misleading double extension was created", "The file name imitates a document or picture but the file is a program or script.", "medium", 26, "file"),
    _spec("PROCESS_TAMPERING", "Process image was replaced in memory", "Sysmon reported that a process no longer matches its file on disk, as in process hollowing.", "high", 44, "injection"),
)}

POWERSHELL = {"powershell.exe", "pwsh.exe"}
_DEFENDER_SERVICES = r"(?:windefend|wdnissvc|wdnisdrv|wdfilter|wdboot|sense)"
_DEFENDER_OFF_VALUES = {
    "disableantispyware", "disableantivirus", "disablerealtimemonitoring", "disablebehaviormonitoring",
    "disableonaccessprotection", "disablescanonrealtimeenable", "disableioavprotection", "disablescriptscanning",
    "disableblockatfirstseen",
}
_UAC_KEYS = re.compile(
    r"(?:\\software\\classes|_classes)\\(?:ms-settings|mscfile|exefile|folder|appx82a6gwre4fdg3bt635tn5ctqjf8msdd2)"
    r"\\shell\\(?:open|runas)\\command(?:\\[^\\]*)?$"
)
_AUTO_ELEVATED = {"fodhelper.exe", "computerdefaults.exe", "eventvwr.exe", "sdclt.exe", "slui.exe", "wsreset.exe"}
_STARTUP = re.compile(r"\\start menu\\programs\\startup\\([^\\]+)$")
_DECOY = r"(?:pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|bmp|mp3|mp4|avi|mkv|mov|zip|rar|7z|html?)"
_DOUBLE_EXTENSION = re.compile(rf"([^\\/\"<>|:*?]*\.{_DECOY}[\s_]*\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|lnk|msi))$", re.IGNORECASE)
_DOUBLE_IN_COMMAND = re.compile(rf"([^\\/\"<>|:*?\s]*\.{_DECOY}[ _]*\.(?:bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1))(?=[\"'\s]|$)", re.IGNORECASE)

DISCOVERY_MIN_COMMANDS = 4
DISCOVERY_WINDOW_SECONDS = 60
_DISCOVERY: tuple[tuple[str, str, str | None, str], ...] = (
    # process, label, required pattern in the command line, technique
    ("whoami", "whoami", None, "T1033"), ("quser", "quser", None, "T1033"),
    ("systeminfo", "systeminfo", None, "T1082"), ("hostname", "hostname", None, "T1082"),
    ("ipconfig", "ipconfig", None, "T1016"), ("arp", "arp", None, "T1016"), ("route", "route print", r"\bprint\b", "T1016"),
    ("getmac", "getmac", None, "T1016"), ("tasklist", "tasklist", None, "T1057"), ("netstat", "netstat", None, "T1049"),
    ("nltest", "nltest", None, "T1482"),
    ("net", "net user", r"\busers?\b(?!.*/(?:add|delete|active))", "T1087.001"), ("net1", "net user", r"\busers?\b(?!.*/(?:add|delete|active))", "T1087.001"),
    ("net", "net localgroup", r"\blocalgroup\b(?!.*/(?:add|delete))", "T1069.001"), ("net1", "net localgroup", r"\blocalgroup\b(?!.*/(?:add|delete))", "T1069.001"),
    ("net", "net view", r"\bview\b", "T1018"), ("net1", "net view", r"\bview\b", "T1018"),
)

_REMOTE_TOOLS: tuple[tuple[str, str], ...] = (
    ("AnyDesk", r"^anydesk"), ("ScreenConnect", r"^(?:screenconnect|connectwisecontrol)"), ("TeamViewer", r"^(?:teamviewer|tv_w32|tv_x64)"),
    ("RustDesk", r"^rustdesk"), ("Atera", r"^ateraagent"), ("Splashtop", r"^(?:splashtop|srserver|srservice|srmanager|strwinclt)"),
    ("UltraViewer", r"^ultraviewer"), ("Supremo", r"^supremo"), ("Ammyy Admin", r"^(?:aa_v\d|ammyy)"), ("NetSupport", r"^(?:netsupport|client32$)"),
    ("Remote Utilities", r"^(?:rutserv|rfusclient)"), ("MeshAgent", r"^meshagent"), ("DWAgent", r"^dwag"), ("LogMeIn", r"^logmein"),
)
_WEB_SERVICES: tuple[tuple[str, str, str, str, str], ...] = (
    # key, host pattern, description, technique, the service's own processes
    ("telegram", r"(?:^|\.)api\.telegram\.org$", "the Telegram bot service", "T1102", ""),
    ("discord", r"(?:^|\.)(?:discord|discordapp)\.com$", "the Discord web service", "T1102", "discord discordcanary discordptb"),
    ("paste", r"(?:^|\.)(?:pastebin\.com|paste\.ee|rentry\.co)$", "a text-sharing site", "T1102", ""),
    ("tunnel", r"(?:^|\.)(?:ngrok\.(?:io|app|com|dev)|ngrok-free\.(?:app|dev)|trycloudflare\.com|argotunnel\.com|loca\.lt|serveo\.net|localhost\.run|portmap\.io|playit\.gg)$", "a tunnel service", "T1572", ""),
)
_HOOK_IN_COMMAND = re.compile(r"https?://((?:[\w-]+\.)*(?:discord(?:app)?\.com)/api/webhooks|api\.telegram\.org/bot|pastebin\.com/raw)", re.IGNORECASE)


def is_uac_hijack_key(target: str | None) -> bool:
    return bool(_UAC_KEYS.search((target or "").replace("/", "\\").rstrip("\\").lower()))


def web_service(host: str | None) -> tuple[str, str, str, str] | None:
    value = (host or "").strip().rstrip(".").lower()
    return next(((key, text, technique, owners) for key, pattern, text, technique, owners in _WEB_SERVICES if re.search(pattern, value)), None)


def double_extension(name: str | None) -> str | None:
    match = _DOUBLE_EXTENSION.search(PureWindowsPath((name or "").replace("/", "\\")).name)
    return match.group(1).strip() if match else None


def _registry_parts(event: NormalizedEvent) -> tuple[str, str]:
    """(key, value name). Native events carry the name apart; imports append it to the key."""
    path = "\\" + (event.target or "").replace("/", "\\").strip("\\").lower()
    info = metadata(event)
    value = info.get("value_name") or info.get("ValueName")
    if value:
        return path, str(value).lower()
    key, _separator, leaf = path.rpartition("\\")
    return key, leaf


def _registry_number(event: NormalizedEvent) -> int | None:
    """The written number, or None when the capture did not record it."""
    info = metadata(event)
    text = str(info["data"]) if info.get("data") is not None else "" if info else (event.detail or "")
    match = re.search(r"0x([0-9a-f]+)", text, re.IGNORECASE)
    if match:
        return int(match.group(1), 16)
    match = re.search(r"(?:data:\s*|^\s*)(\d+)\s*$", text, re.IGNORECASE)
    return int(match.group(1)) if match else None


def _reg_add_number(command: str) -> int | None:
    match = re.search(r"/d\s+\"?(0x[0-9a-f]+|\d+)", command)
    return int(match.group(1), 0 if match.group(1).startswith("0x") else 10) if match else None


def _command_matches(name: str, raw: str) -> Iterable[tuple[str, dict[str, Any]]]:
    """Rules a single command line satisfies. Only the tool that acts is matched, not the
    shell that merely carries its text, so one action is reported once."""
    tool, powershell = _strip_exe(name), name in POWERSHELL
    raw = re.sub(r"\s+", " ", raw)
    compact = raw.lower()
    reg_add = tool == "reg" and re.search(r"\badd\b", compact)
    stop_service = tool in {"sc", "net", "net1"} and re.search(r"\b(?:stop|delete)\b|start=\s*disabled", compact)

    if powershell and "set-mppreference" in compact and re.search(r"-disable\w+(?:\s+|:)(?:\$?true\b|1\b)", compact):
        yield "DEFENDER_DISABLED", {"via": "command"}
    elif stop_service and re.search(rf"\b{_DEFENDER_SERVICES}\b", compact):
        yield "DEFENDER_DISABLED", {"via": "command"}
    elif reg_add and "\\windows defender" in compact and "\\exclusions" not in compact and any(value in compact for value in _DEFENDER_OFF_VALUES) and _reg_add_number(compact) != 0:
        yield "DEFENDER_DISABLED", {"via": "command"}
    elif tool == "taskkill" and "msmpeng" in compact:
        yield "DEFENDER_DISABLED", {"via": "command"}
    if (powershell and re.search(r"\b(?:add|set)-mppreference\b.*-exclusion(?:path|process|extension|ipaddress)\b", compact)) \
            or (tool == "wmic" and "msft_mppreference" in compact and "exclusion" in compact) \
            or (reg_add and "\\windows defender\\exclusions" in compact):
        value = re.search(r"-exclusion\w+(?:\s+|:)(\"[^\"]+\"|'[^']+'|[^\s;]+)", raw, re.IGNORECASE)
        yield "DEFENDER_EXCLUSION", {"via": "command", "excluded": value.group(1).strip("\"'") if value else "something"}
    if (tool == "netsh" and re.search(r"advfirewall set \w+ state off|firewall set opmode (?:mode=)?disable", compact)) \
            or (powershell and "set-netfirewallprofile" in compact and re.search(r"-enabled(?:\s+|:)(?:\$?false\b|0\b)", compact)) \
            or (stop_service and re.search(r"\bmpssvc\b", compact)):
        yield "FIREWALL_DISABLED", {"via": "command"}
    if (tool == "wevtutil" and re.search(r"\b(?:cl|clear-log)\b", compact)) \
            or (powershell and re.search(r"\b(?:clear|remove)-eventlog\b|\.clearlog\(", compact)) \
            or (tool == "wmic" and "nteventlog" in compact and "cleareventlog" in compact):
        yield "EVENT_LOG_CLEARED", {"via": "command"}
    if (tool == "bcdedit" and re.search(r"recoveryenabled\s+(?:no|off|false|0)\b|bootstatuspolicy\s+ignoreallfailures", compact)) \
            or (tool == "wbadmin" and re.search(r"\bdelete\s+(?:catalog|systemstatebackup|backup)\b", compact)) \
            or (tool == "reagentc" and "/disable" in compact) or (powershell and "disable-computerrestore" in compact):
        yield "RECOVERY_DISABLED", {"via": "command", "action": "deleted backups" if tool == "wbadmin" else "turned off recovery"}
    if (tool == "rundll32" and "comsvcs" in compact and re.search(r"minidump|#\+?0*24\b", compact)) \
            or (tool in {"procdump", "procdump64"} and re.search(r"\blsass\b", compact)):
        yield "LSASS_DUMP", {"via": "command"}
    if tool == "reg" and (match := re.search(r"\b(?:save|export)\s+\"?(?:hklm|hkey_local_machine)\\(sam|system|security)\"?(?=\s|$)", compact)):
        yield "SAM_HIVE_ACCESS", {"via": "command", "hive": match.group(1).upper()}
    elif match := re.search(r"\\system32\\config\\(sam|system|security)\b(?!\.)", compact):
        if tool in {"esentutl", "robocopy", "xcopy", "cmd"} or powershell:
            yield "SAM_HIVE_ACCESS", {"via": "command", "hive": match.group(1).upper()}
    if (tool == "wmic" and "root\\subscription" in compact.replace("\\\\", "\\") and "create" in compact) \
            or (powershell and re.search(r"set-wmiinstance|new-ciminstance|\[wmiclass\]", compact) and re.search(r"__eventfilter|eventconsumer|__filtertoconsumerbinding", compact)):
        yield "WMI_PERSISTENCE", {"via": "command"}
    if (tool in {"net", "net1"} and (match := re.search(r"\buser\s+\"?([^\s\"/]+)\"?.*\s/add\b", compact))) \
            or (powershell and (match := re.search(r"\bnew-localuser\b(?:\s+-name)?\s+[\"']?([^\s\"']+)", compact))):
        yield "USER_ACCOUNT_CREATED", {"via": "command", "account": match.group(1)}
    if reg_add and "\\specialaccounts\\userlist" in compact and _reg_add_number(compact) in {0, None}:
        yield "USER_ACCOUNT_HIDDEN", {"via": "command"}


def _origin(pid: int, starts: dict[int, NormalizedEvent]) -> tuple[int | None, int | None]:
    """(nearest ancestor that is not a shell, outermost shell below it), so that
    `cmd /c whoami` counts for the program that asked for it."""
    seen: set[int] = set()
    shell: int | None = None
    current = starts.get(pid)
    while current and current.process_pid not in seen:
        seen.add(current.process_pid)
        parent = starts.get(current.process_ppid or -1)
        if parent is None or (parent.process_name or "").lower() not in SHELLS:
            return current.process_ppid, shell
        shell, current = parent.process_pid, parent
    return None, shell


def _typed_by_hand(shell: NormalizedEvent | None) -> bool:
    """A shell opened without a command or script is a person at a prompt."""
    command = (shell.target or "").lower() if shell else ""
    return bool(shell) and not re.search(r"\s[/-](?:c|k|r|command|enc|encodedcommand|ec|e|file|f)\b|\.(?:bat|cmd|ps1|js|vbs|hta)\b", command)


def _discovery_bursts(starts: dict[int, NormalizedEvent], sample_pids: set[int], windows_pids: set[int]) -> list[Finding]:
    groups: dict[tuple[int | None, int | None], list[tuple[NormalizedEvent, str, str]]] = defaultdict(list)
    for event in starts.values():
        name, command = _strip_exe((event.process_name or "").lower()), (event.target or "").lower()
        for tool, label, pattern, technique in _DISCOVERY:
            if name == tool and (pattern is None or re.search(pattern, command)):
                origin, shell = _origin(event.process_pid, starts)
                known = origin in starts and (origin in sample_pids or origin not in windows_pids)
                if known: groups[(origin, None)].append((event, label, technique))
                elif shell and (shell in sample_pids or not _typed_by_hand(starts.get(shell))): groups[(shell, shell)].append((event, label, technique))
                break
    findings = []
    for (caller, _shell), rows in groups.items():
        rows.sort(key=lambda row: row[0].timestamp)
        best: list[tuple[NormalizedEvent, str, str]] = []
        for index, first in enumerate(rows):
            window = [row for row in rows[index:] if (row[0].timestamp - first[0].timestamp).total_seconds() <= DISCOVERY_WINDOW_SECONDS]
            if len({row[1] for row in window}) > len({row[1] for row in best}): best = window
        labels = list(dict.fromkeys(row[1] for row in best))
        if len(labels) < DISCOVERY_MIN_COMMANDS:
            continue
        item = finding(BEHAVIOR_SPECS["DISCOVERY_BURST"], starts[caller], target=", ".join(labels), event_ids=[row[0].id for row in best], evidence={
            "commands": labels, "techniques": list(dict.fromkeys(row[2] for row in best)),
            "seconds": round((best[-1][0].timestamp - best[0][0].timestamp).total_seconds(), 1),
        })
        findings.append(replace(item, timestamp=best[0][0].timestamp))
    return findings


def evaluate_behaviors(
    events: list[NormalizedEvent], trust: dict[int, ProcessTrust], sample_pids: set[int], windows_pids: set[int],
) -> list[Finding]:
    findings: list[Finding] = []
    starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    contacted: dict[tuple[int, str], list[NormalizedEvent]] = defaultdict(list)

    def add(rule_id: str, event: NormalizedEvent, **evidence: Any) -> None:
        target = evidence.pop("target", None)
        findings.append(finding(BEHAVIOR_SPECS[rule_id], event, target=target, evidence=evidence))

    for event in events:
        name, target = (event.process_name or "").lower(), (event.target or "").replace("/", "\\")
        path, pid = target.lower(), event.process_pid
        windows = pid in windows_pids and pid not in sample_pids

        if event.category == "process" and event.action == "create":
            parent = starts.get(event.process_ppid)
            parent_name = (parent.process_name or "").lower() if parent else ""
            for rule_id, evidence in _command_matches(name, event.target or ""):
                # net.exe hands its arguments to net1.exe; report the action once.
                if name == "net1.exe" and parent_name == "net.exe": continue
                add(rule_id, event, command_line=event.target, **evidence)
            if parent_name in _AUTO_ELEVATED and (name in SHELLS or is_user_writable(event.process_path)):
                add("UAC_BYPASS_LAUNCH", event, target=event.process_path, parent_name=parent_name, parent_pid=event.process_ppid)
            decoy = double_extension(event.process_path or event.process_name)
            if not decoy and name in SHELLS and (match := _DOUBLE_IN_COMMAND.search(event.target or "")): decoy = match.group(1)
            if decoy: add("DOUBLE_EXTENSION_EXEC", event, target=decoy, file_name=decoy)
            if match := _HOOK_IN_COMMAND.search(event.target or ""):
                service = web_service(match.group(1).split("/")[0])
                if service: add("WEB_SERVICE_CONTACT", event, target=match.group(1).split("/")[0].lower(), via="command", host=match.group(1).split("/")[0].lower(), service=service[0], description=service[1], techniques=[service[2]])

        elif event.category in {"registry", "persistence"} and event.action in {"create", "modify", "set"}:
            key, value = _registry_parts(event)
            number = _registry_number(event)
            if is_uac_hijack_key(path):
                if not windows: add("UAC_BYPASS_REGISTRY", event, via="registry")
            elif "\\windows defender" in key and value in _DEFENDER_OFF_VALUES:
                # Without the data, a write by Windows itself says nothing about on or off.
                if number not in {0, None} or (number is None and not windows):
                    add("DEFENDER_DISABLED", event, via="registry", value_name=value, data=number)
            elif re.search(r"\\windows defender\\exclusions\\(?:paths|processes|extensions|ipaddresses)$", key) and value:
                if not windows: add("DEFENDER_EXCLUSION", event, via="registry", value_name=value)
            elif re.search(r"\\firewallpolicy\\(?:domain|standard|public)profile$", key) and value == "enablefirewall":
                if number == 0: add("FIREWALL_DISABLED", event, via="registry", value_name=value, data=0)
            elif key.endswith("\\winlogon\\specialaccounts\\userlist") and value:
                if number in {0, None}: add("USER_ACCOUNT_HIDDEN", event, via="registry", account=value, data=number)

        elif event.category == "defense":
            # Windows' own logs. They report the change but not which process made it.
            if event.action == "event_log_cleared": add("EVENT_LOG_CLEARED", event, via="log", log=event.target)
            elif event.action == "defender_disabled": add("DEFENDER_DISABLED", event, via="log", detail=event.detail)
            elif event.action == "defender_exclusion_added": add("DEFENDER_EXCLUSION", event, via="log", excluded=event.target)

        elif event.category == "account" and event.action == "create":
            if not re.match(r"(?:defaultuser\d+|wdagutilityaccount)$", path): add("USER_ACCOUNT_CREATED", event, via="log", account=event.target)

        elif event.category == "wmi" and event.action == "create":
            # Windows ships one subscription of its own, which every machine reports.
            if "scm event log" not in f"{path} {(event.detail or '').lower()}": add("WMI_PERSISTENCE", event, via="log")

        elif event.category == "file":
            if event.action in {"create", "write", "rename"}:
                if (match := _STARTUP.search(path)) and match.group(1) != "desktop.ini" and not match.group(1).endswith((".tmp", "~")) and not windows:
                    add("STARTUP_FOLDER_DROP", event, target=event.target)
                if re.search(r"(?:^|\\)lsass[^\\]*\.dmp$", path): add("LSASS_DUMP", event, via="file")
                if not windows and (decoy := double_extension(event.target)): add("DOUBLE_EXTENSION_FILE", event, file_name=decoy)
            elif event.action == "open_sensitive" and (store := private_store(event.target)):
                process, owner = _strip_exe(name), starts.get(pid)
                if windows or process in CRED_ACCESS_ALLOWLIST | AV_EDR_PROCESSES | {"registry", "vssvc"}: continue
                if is_owner(store, process, owner.process_path if owner else None): continue
                add({"app": "APP_SESSION_ACCESS", "wallet": "WALLET_ACCESS", "hive": "SAM_HIVE_ACCESS"}[store.kind], event, via="file", app=store.label, hive=store.label, techniques=[store.technique])

        elif event.category == "injection" and event.action == "process_tampering":
            # Browsers and AV replace their own image during normal startup and updates.
            if not is_browser(name) and _strip_exe(name) not in AV_EDR_PROCESSES | {"msedgewebview2"} and not windows: add("PROCESS_TAMPERING", event, type=event.detail)

        if event.domain and pid and event.category in {"network", "dns"} and not windows and (service := web_service(event.domain)):
            process, start = _strip_exe(name), starts.get(pid)
            image = (start.process_path if start else None) or ""
            browser = (is_browser(name) or is_browser(name + ".exe") or process == "msedgewebview2") and not re.search(r"\\(?:temp|downloads)\\", image.lower())
            own = process in service[3].split() and ("\\" not in image or "\\discord" in str(PureWindowsPath(image).parent).lower())
            # The DNS Client service asks on behalf of other programs.
            if not browser and not own and process != "svchost":
                contacted[(pid, service[0])].append(event)

    for (_pid, key), rows in contacted.items():
        host = (rows[0].domain or "").lower().rstrip(".")
        _key, text, technique, _owners = web_service(host)  # type: ignore[misc]
        findings.append(finding(BEHAVIOR_SPECS["WEB_SERVICE_CONTACT"], rows[0], target=host, event_ids=[row.id for row in rows], evidence={
            "host": host, "service": key, "description": text, "techniques": [technique], "connected": any(row.category == "network" and row.protocol != "dns" for row in rows),
        }))
    return collapse_findings(findings + _discovery_bursts(starts, sample_pids, windows_pids))


def remote_access_findings(events: list[NormalizedEvent], findings: list[Finding]) -> list[Finding]:
    """Remote access tools are ordinary software. They count only when a process that already
    has high-severity findings created the file or started it."""
    starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    creators: dict[str, NormalizedEvent] = {}
    for event in events:
        if event.category == "file" and event.action in {"create", "rename"} and event.target:
            creators.setdefault(event.target.replace("/", "\\").lower(), event)
    suspicious = {item.process_pid for item in findings if item.process_pid and SEVERITY_ORDER[item.severity] >= SEVERITY_ORDER["high"]}

    def tool(event: NormalizedEvent | None) -> str | None:
        name = _strip_exe((event.process_name or "").lower()) if event else ""
        return next((label for label, pattern in _REMOTE_TOOLS if re.search(pattern, name)), None)

    result = []
    for event in starts.values():
        label = tool(event)
        if not label:
            continue
        chain: list[tuple[int, list[int]]] = []
        created = creators.get((event.process_path or "").replace("/", "\\").lower())
        if created and created.process_pid: chain.append((created.process_pid, [created.id]))
        seen, parent = {event.process_pid}, starts.get(event.process_ppid)
        while parent and parent.process_pid not in seen:
            seen.add(parent.process_pid)
            chain.append((parent.process_pid, [parent.id]))
            parent = starts.get(parent.process_ppid)
        source = next(((pid, ids) for pid, ids in chain if pid in suspicious and tool(starts.get(pid)) is None), None)
        if source:
            origin = starts.get(source[0])
            result.append(finding(BEHAVIOR_SPECS["REMOTE_ACCESS_TOOL_INSTALLED"], event, target=label, event_ids=sorted({*source[1], event.id}), evidence={
                "tool": label, "source_pid": source[0], "source_name": origin.process_name if origin else None, "created": bool(created and created.process_pid == source[0]),
            }))
    return result
