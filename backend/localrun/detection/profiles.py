"""Process-centric correlation model.

Builds one ProcessProfile per observed PID so the investigation UX can treat
the process as the primary object: aggregated file/registry/network behavior,
normalized registry operations, semantic command-line tags, relevance
classification, and a per-process behavior timeline. Profiles are derived from
normalized telemetry; raw stored events are never modified.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import PureWindowsPath
from typing import Any

from ..models import NormalizedEvent
from .baseline import ProcessTrust, is_protected_windows_path, is_user_writable, metadata as event_metadata
from .models import Finding, ProcessRisk
from .rules import HIGH_INTEREST_EXTENSIONS, event_persistence_kind
from .scoring import severity_for_score

MAX_FILES = 400
MAX_REGISTRY = 400
MAX_DNS = 200
MAX_CONNECTIONS = 300
MAX_MODULES = 150
MAX_TIMELINE = 300

COMMAND_INTERPRETERS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "schtasks.exe", "sc.exe", "attrib.exe", "certutil.exe",
    "bitsadmin.exe", "curl.exe", "wget.exe", "reg.exe", "wmic.exe", "msiexec.exe",
    "python.exe", "pythonw.exe", "forfiles.exe", "installutil.exe", "msbuild.exe",
}
FILE_WRITE_ACTIONS = {"create", "write", "modify"}
DNS_ACTIONS = {"query", "dns_query"}


def registry_operation(action: str, value_name: str | None) -> str:
    """Normalize raw registry actions into analyst-friendly operations."""
    action = (action or "").lower()
    if action in {"modify", "set"}:
        return "SetValue"
    if action == "create":
        return "SetValue" if value_name else "CreateKey"
    if action == "delete":
        return "DeleteValue" if value_name else "DeleteKey"
    return action or "unknown"


# Tag -> MITRE ATT&CK mapping + analyst-facing description, shown as a signature
# card under the command line (ANY.RUN-style "Process details" behavior list).
TAG_SIGNATURES: dict[str, dict[str, str]] = {
    "Encoded PowerShell": {"mitre": "T1059.001", "mitre_name": "PowerShell", "severity": "medium", "description": "Runs a Base64-encoded command, hiding the real instructions from a plain command-line view."},
    "ExecutionPolicy bypass": {"mitre": "T1059.001", "mitre_name": "PowerShell", "severity": "medium", "description": "Disables PowerShell's script execution restrictions for this session."},
    "Hidden window": {"mitre": "T1564.003", "mitre_name": "Hidden Window", "severity": "medium", "description": "Runs with no visible window so the user does not see the command executing."},
    "No PowerShell profile": {"mitre": "T1059.001", "mitre_name": "PowerShell", "severity": "info", "description": "Skips the user's PowerShell profile script, a common way to run cleanly outside normal user context."},
    "Download cradle": {"mitre": "T1105", "mitre_name": "Ingress Tool Transfer", "severity": "high", "description": "Downloads and typically executes remote content directly in memory."},
    "Invoke-Expression": {"mitre": "T1059.001", "mitre_name": "PowerShell", "severity": "medium", "description": "Dynamically evaluates a string as code, often used to run obfuscated or downloaded payloads."},
    "Base64 decoding": {"mitre": "T1140", "mitre_name": "Deobfuscate/Decode Files or Information", "severity": "medium", "description": "Decodes Base64 content at runtime, a common obfuscation step before execution."},
    "Chained shell commands": {"mitre": "T1059.003", "mitre_name": "Windows Command Shell", "severity": "low", "description": "Chains multiple shell commands together in a single invocation."},
    "Hides file attributes (+h/+s)": {"mitre": "T1564.001", "mitre_name": "Hidden Files and Directories", "severity": "medium", "description": "Marks a file hidden and/or system so it is not shown in normal directory listings."},
    "Creates scheduled task": {"mitre": "T1053.005", "mitre_name": "Scheduled Task", "severity": "high", "description": "Registers a scheduled task, a common persistence mechanism."},
    "Creates/configures service": {"mitre": "T1543.003", "mitre_name": "Windows Service", "severity": "high", "description": "Creates or reconfigures a Windows service, a common persistence and privilege mechanism."},
    "Sets startup registry value": {"mitre": "T1547.001", "mitre_name": "Registry Run Keys", "severity": "high", "description": "Writes a Run-key value so a program launches automatically at logon."},
    "Certutil download/decode": {"mitre": "T1140", "mitre_name": "Deobfuscate/Decode Files or Information", "severity": "high", "description": "Abuses the built-in certutil.exe to download or decode a payload instead of a normal tool."},
    "BITS download": {"mitre": "T1197", "mitre_name": "BITS Jobs", "severity": "medium", "description": "Uses the Background Intelligent Transfer Service to fetch a file, which can survive reboots and evade some monitoring."},
    "Command-line downloader": {"mitre": "T1105", "mitre_name": "Ingress Tool Transfer", "severity": "medium", "description": "Fetches a remote file from the command line."},
    "MSHTA script/URL execution": {"mitre": "T1218.005", "mitre_name": "Mshta", "severity": "high", "description": "Uses the signed mshta.exe binary to execute a script or remote HTML application."},
    "Regsvr32 scriptlet execution": {"mitre": "T1218.010", "mitre_name": "Regsvr32", "severity": "high", "description": "Uses regsvr32.exe to execute a remote or local scriptlet, a known signed-binary proxy technique."},
    "Suspicious rundll32 target": {"mitre": "T1218.011", "mitre_name": "Rundll32", "severity": "high", "description": "Invokes rundll32.exe against a script, URL, or user-writable path rather than a normal installed DLL."},
    "Windows Script Host": {"mitre": "T1059.005", "mitre_name": "Visual Basic", "severity": "medium", "description": "Executes a VBScript/JScript file through the Windows Script Host."},
    "Runs JAR from user-writable path": {"mitre": "T1204.002", "mitre_name": "Malicious File", "severity": "medium", "description": "Runs a Java archive from a user-writable directory rather than an installed application path."},
    "Deletes volume shadow copies": {"mitre": "T1490", "mitre_name": "Inhibit System Recovery", "severity": "critical", "description": "Deletes shadow copies, removing a common recovery path — strongly associated with ransomware."},
    "Launches payload from user-writable path": {"mitre": "T1204.002", "mitre_name": "Malicious File", "severity": "high", "description": "Executes a file from a user-writable location such as Temp, Downloads, or AppData."},
    "Checks for VM/sandbox artifacts": {"mitre": "T1497.001", "mitre_name": "System Checks", "severity": "medium", "description": "Queries for known virtualization or sandbox artifacts before deciding whether to continue — a common anti-analysis check."},
    "Suppresses errors silently": {"mitre": "T1059.001", "mitre_name": "PowerShell", "severity": "info", "description": "Hides errors and continues executing the command without stopping."},
}


def command_signatures(tags: list[str]) -> list[dict[str, str]]:
    """Expand semantic tags into MITRE-mapped signature cards for the UI."""
    return [{"tag": tag, **TAG_SIGNATURES[tag]} for tag in tags if tag in TAG_SIGNATURES]


# Deliberately limited to explicit product/tool names. Generic WMI calls
# (Get-CimInstance, Get-WmiObject, Win32_BIOS, ...) are common in ordinary
# inventory scripts and must NOT trigger this on their own — that would just
# reintroduce the false-positive problem this project already fixed once.
VM_SANDBOX_MARKERS = (
    "vmware", "virtualbox", "vbox", "qemu", "sandboxie", "sbiedll",
    "vboxservice", "vboxtray", "vmtoolsd", "vmusrvc", "vmwareservice",
    "identifyvm", "isvirtualmachine", "iswindowscontainerenvironment",
)


def derive_command_tags(name: str | None, command: str | None) -> list[str]:
    """Semantic tags for command execution behavior. Tags support triage; they are not verdicts."""
    tags: list[str] = []
    lowered = (command or "").lower()
    binary = (name or "").lower()
    if not lowered and not binary:
        return tags

    def has(*tokens: str) -> bool:
        return any(token in lowered for token in tokens)

    powershell = binary in {"powershell.exe", "pwsh.exe"} or "powershell" in lowered
    if powershell:
        if re.search(r"(?:-|/)(?:enc|encodedcommand)\b", lowered): tags.append("Encoded PowerShell")
        if re.search(r"(?:-|/)e(?:xecutionpolicy|p)\s+bypass", lowered): tags.append("ExecutionPolicy bypass")
        if re.search(r"(?:-|/)w(?:indowstyle)?\s+hidden", lowered): tags.append("Hidden window")
        if re.search(r"(?:-|/)nop(?:rofile)?\b", lowered): tags.append("No PowerShell profile")
        if has("downloadstring", "downloadfile", "invoke-webrequest", "start-bitstransfer", "net.webclient", "iwr "): tags.append("Download cradle")
        if has("invoke-expression", "iex(", "iex "): tags.append("Invoke-Expression")
        if has("frombase64string"): tags.append("Base64 decoding")
        if "silentlycontinue" in lowered: tags.append("Suppresses errors silently")
    if binary == "cmd.exe":
        if lowered.count("&&") + lowered.count("||") + lowered.count("&") >= 2: tags.append("Chained shell commands")
    if binary == "attrib.exe" and re.search(r"\+\s*[hs]\b", lowered): tags.append("Hides file attributes (+h/+s)")
    if binary == "schtasks.exe" and "/create" in lowered: tags.append("Creates scheduled task")
    if binary == "sc.exe" and re.search(r"\b(create|config)\b", lowered): tags.append("Creates/configures service")
    if binary == "reg.exe" and re.search(r"\badd\b", lowered) and "\\currentversion\\run" in lowered: tags.append("Sets startup registry value")
    if binary == "certutil.exe" and has("urlcache", "-decode", "/decode"): tags.append("Certutil download/decode")
    if binary == "bitsadmin.exe" and "/transfer" in lowered: tags.append("BITS download")
    if binary in {"curl.exe", "wget.exe"} and "http" in lowered: tags.append("Command-line downloader")
    if binary == "mshta.exe" and has("http:", "https:", "javascript:", "vbscript:", ".hta"): tags.append("MSHTA script/URL execution")
    if binary == "regsvr32.exe" and has("/i:", "scrobj", "http:", "https:"): tags.append("Regsvr32 scriptlet execution")
    if binary == "rundll32.exe" and has("javascript:", "http:", "https:", "\\appdata\\", "\\temp\\"): tags.append("Suspicious rundll32 target")
    if binary in {"wscript.exe", "cscript.exe"}: tags.append("Windows Script Host")
    if binary in {"java.exe", "javaw.exe"} and "-jar" in lowered and is_user_writable(lowered): tags.append("Runs JAR from user-writable path")
    if ("vssadmin" in lowered and "delete" in lowered and "shadows" in lowered) or ("shadowcopy" in lowered and "delete" in lowered):
        tags.append("Deletes volume shadow copies")
    if has(*VM_SANDBOX_MARKERS): tags.append("Checks for VM/sandbox artifacts")
    if binary in {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "explorer.exe"}:
        for match in re.finditer(r"[a-z]:\\[^\s\"';|&<>]+", lowered):
            path = match.group(0)
            if is_user_writable(path) and PureWindowsPath(path).suffix in HIGH_INTEREST_EXTENSIONS:
                tags.append("Launches payload from user-writable path")
                break
    return list(dict.fromkeys(tags))


@dataclass
class _FileRow:
    path: str
    created: int = 0
    modified: int = 0
    deleted: int = 0
    renamed: int = 0
    executed: int = 0
    module_loads: int = 0
    sha256: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    yara: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path, "extension": PureWindowsPath(self.path).suffix.lower(),
            "created": self.created, "modified": self.modified, "deleted": self.deleted,
            "renamed": self.renamed, "executed": self.executed, "module_loads": self.module_loads,
            "high_interest": PureWindowsPath(self.path).suffix.lower() in HIGH_INTEREST_EXTENSIONS,
            "user_writable": is_user_writable(self.path), "sha256": self.sha256,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
            "yara": self.yara,
        }


@dataclass
class _RegistryRow:
    key: str
    value_name: str | None
    operation: str
    count: int = 0
    persistence: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key, "value_name": self.value_name, "operation": self.operation,
            "count": self.count, "persistence": self.persistence,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
        }


@dataclass
class ProcessProfile:
    pid: int
    ppid: int | None = None
    name: str | None = None
    image_path: str | None = None
    command_line: str | None = None
    username: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    state: str = "unknown"  # running | terminated | pre-existing | unknown
    parent_name: str | None = None
    children: list[int] = field(default_factory=list)
    counters: dict[str, int] = field(default_factory=dict)
    score: int = 0
    severity: str = "info"
    verdict: str = "none"  # clean | none | suspicious | malicious
    trust_score: int = 50
    signed: bool | None = None
    signature_valid: str = "unknown"
    publisher: str | None = None
    signer_subject: str | None = None
    sha256: str | None = None
    sample_tree: bool = False
    is_root: bool = False
    interpreter: bool = False
    tags: list[str] = field(default_factory=list)
    signatures: list[dict[str, str]] = field(default_factory=list)
    yara: list[dict[str, Any]] = field(default_factory=list)
    relevant: bool = False
    relevance_reasons: list[str] = field(default_factory=list)
    display_class: str = "background"  # sample | suspicious | active | trusted | background
    windows_normal: bool = False  # verified ordinary Windows process, see windows_noise.py
    windows_basis: dict[str, str] | None = None
    finding_count: int = 0
    background_finding_count: int = 0
    first_activity: datetime | None = None
    last_activity: datetime | None = None
    # detail sections (bounded)
    files: list[dict[str, Any]] = field(default_factory=list)
    registry: list[dict[str, Any]] = field(default_factory=list)
    persistence: list[dict[str, Any]] = field(default_factory=list)
    dns: list[dict[str, Any]] = field(default_factory=list)
    connections: list[dict[str, Any]] = field(default_factory=list)
    modules: list[dict[str, Any]] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)

    SUMMARY_FIELDS = (
        "pid", "ppid", "name", "image_path", "command_line", "username", "start_time", "end_time",
        "state", "parent_name", "children", "counters", "score", "severity", "verdict",
        "trust_score", "signed", "signature_valid", "publisher", "signer_subject", "sha256",
        "sample_tree", "is_root", "interpreter", "tags", "signatures", "yara", "relevant", "relevance_reasons",
        "display_class", "windows_normal", "windows_basis", "finding_count", "background_finding_count", "first_activity", "last_activity",
    )

    def as_summary(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.SUMMARY_FIELDS}

    def as_detail(self) -> dict[str, Any]:
        return {
            **self.as_summary(),
            "files": self.files, "registry": self.registry, "persistence": self.persistence,
            "dns": self.dns, "connections": self.connections, "modules": self.modules,
            "timeline": self.timeline, "finding_ids": self.finding_ids,
        }


def _touch(row: _FileRow | _RegistryRow | dict, timestamp: datetime) -> None:
    first = row.first_seen if not isinstance(row, dict) else row.get("first_seen")
    last = row.last_seen if not isinstance(row, dict) else row.get("last_seen")
    first = timestamp if first is None or timestamp < first else first
    last = timestamp if last is None or timestamp > last else last
    if isinstance(row, dict):
        row["first_seen"], row["last_seen"] = first, last
    else:
        row.first_seen, row.last_seen = first, last


class _Builder:
    def __init__(self, pid: int):
        self.profile = ProcessProfile(pid=pid)
        self.files: dict[str, _FileRow] = {}
        self.registry: dict[tuple[str, str | None, str], _RegistryRow] = {}
        self.dns: dict[str, dict[str, Any]] = {}
        self.connections: dict[tuple[str, int | None, str], dict[str, Any]] = {}
        self.modules: dict[str, dict[str, Any]] = {}
        self.timeline: list[dict[str, Any]] = []
        self.timeline_seen: set[tuple[str, str]] = set()

    def activity(self, timestamp: datetime) -> None:
        profile = self.profile
        if profile.first_activity is None or timestamp < profile.first_activity:
            profile.first_activity = timestamp
        if profile.last_activity is None or timestamp > profile.last_activity:
            profile.last_activity = timestamp

    def count(self, key: str, increment: int = 1) -> None:
        self.profile.counters[key] = self.profile.counters.get(key, 0) + increment

    def mark(self, timestamp: datetime, kind: str, title: str, detail: str | None = None, event_id: int | None = None, dedupe_key: str | None = None) -> None:
        key = (kind, dedupe_key if dedupe_key is not None else title)
        if key in self.timeline_seen:
            return
        self.timeline_seen.add(key)
        if len(self.timeline) < MAX_TIMELINE * 2:
            self.timeline.append({"timestamp": timestamp, "kind": kind, "title": title, "detail": detail, "event_id": event_id})


def _counters_template() -> dict[str, int]:
    return {key: 0 for key in (
        "files_created", "files_modified", "files_deleted", "files_renamed", "files_executed",
        "registry_created", "registry_set", "registry_deleted", "persistence_events",
        "dns_queries", "network_connections", "network_traffic", "command_interpreter_events",
        "services_created", "scheduled_tasks_created", "modules_loaded", "children_spawned",
        "yara_hits", "total_events",
    )}


def build_process_profiles(
    events: list[NormalizedEvent],
    findings: list[Finding],
    suppressed: list[Finding],
    trust: dict[int, ProcessTrust],
    risks: list[ProcessRisk],
    sample_pids: set[int],
    root_pid: int | None,
    yara_matches: list[dict[str, Any]] | None = None,
    normal_windows: dict[int, dict[str, str]] | None = None,
) -> list[ProcessProfile]:
    builders: dict[int, _Builder] = {}
    starts: dict[int, NormalizedEvent] = {}

    def builder(pid: int) -> _Builder:
        item = builders.get(pid)
        if item is None:
            item = _Builder(pid)
            item.profile.counters = _counters_template()
            builders[pid] = item
        return item

    # Pass 1: aggregate per-PID behavior from normalized telemetry.
    for event in events:
        pid = event.process_pid
        if not pid:
            continue
        item = builder(pid)
        profile = item.profile
        item.activity(event.timestamp)
        item.count("total_events")
        if event.process_name and not profile.name:
            profile.name = event.process_name
        if event.process_ppid and not profile.ppid:
            profile.ppid = event.process_ppid
        category, action = event.category, (event.action or "").lower()

        if category == "process":
            if action == "create":
                starts[pid] = event
                profile.name = event.process_name or profile.name
                profile.image_path = event.process_path or profile.image_path
                profile.command_line = event.target or profile.command_line
                profile.ppid = event.process_ppid or profile.ppid
                profile.start_time = event.timestamp
                profile.state = "running"
                info = event_metadata(event)
                profile.username = str(info.get("username") or info.get("user") or "") or profile.username
                item.mark(event.timestamp, "start", "Process started", event.target or event.process_path, event.id)
            elif action == "terminate":
                profile.end_time = event.timestamp
                profile.state = "terminated"
                item.mark(event.timestamp, "exit", "Process exited", None, event.id)
            elif action == "metadata":
                info = event_metadata(event)
                profile.username = str(info.get("username") or info.get("user") or "") or profile.username
        elif category == "file":
            path = (event.target or "").strip()
            if not path or action == "hash":
                if action == "hash" and event.sha256 and path:
                    row = item.files.get(path.lower())
                    if row: row.sha256 = row.sha256 or event.sha256
                continue
            row = item.files.get(path.lower())
            if row is None:
                if len(item.files) >= MAX_FILES * 4:
                    continue
                row = item.files.setdefault(path.lower(), _FileRow(path=path))
            _touch(row, event.timestamp)
            if event.sha256: row.sha256 = row.sha256 or event.sha256
            if action == "create":
                row.created += 1; item.count("files_created")
                if PureWindowsPath(path).suffix.lower() in HIGH_INTEREST_EXTENSIONS:
                    item.mark(event.timestamp, "file", f"Created {PureWindowsPath(path).name}", path, event.id, dedupe_key=f"create|{path.lower()}")
            elif action in {"write", "modify"}:
                row.modified += 1; item.count("files_modified")
            elif action == "delete":
                row.deleted += 1; item.count("files_deleted")
                item.mark(event.timestamp, "file", f"Deleted {PureWindowsPath(path).name}", path, event.id, dedupe_key=f"delete|{path.lower()}")
            elif action == "rename":
                row.renamed += 1; item.count("files_renamed")
        elif category in {"registry", "persistence"}:
            key = (event.target or "").strip()
            if not key:
                continue
            value_name = None
            info = event_metadata(event)
            raw_value = info.get("value_name") or info.get("ValueName")
            if raw_value not in (None, ""):
                value_name = str(raw_value)
            operation = registry_operation(action, value_name)
            row_key = (key.lower(), (value_name or "").lower() or None, operation)
            row = item.registry.get(row_key)
            if row is None:
                if len(item.registry) >= MAX_REGISTRY * 4:
                    continue
                row = item.registry.setdefault(row_key, _RegistryRow(key=key, value_name=value_name, operation=operation))
            row.count += 1
            _touch(row, event.timestamp)
            if operation == "CreateKey": item.count("registry_created")
            elif operation == "SetValue": item.count("registry_set")
            else: item.count("registry_deleted")
            kind = event_persistence_kind(event)
            if kind:
                row.persistence = kind
                if row.count == 1:
                    item.count("persistence_events")
                    item.mark(event.timestamp, "persistence", kind, f"{operation} {key}" + (f" [{value_name}]" if value_name else ""), event.id, dedupe_key=f"{key.lower()}|{value_name}|{operation}")
        elif category == "dns" or event.protocol == "dns" or action in DNS_ACTIONS:
            domain = (event.domain or event.target or "").strip().lower()
            if not domain:
                continue
            row = item.dns.get(domain)
            if row is None:
                if len(item.dns) >= MAX_DNS * 2:
                    continue
                row = item.dns.setdefault(domain, {"domain": domain, "count": 0, "first_seen": None, "last_seen": None})
                item.mark(event.timestamp, "dns", f"DNS query {domain}", None, event.id, dedupe_key=domain)
            row["count"] += 1
            _touch(row, event.timestamp)
            item.count("dns_queries")
        elif category == "network":
            endpoint = ((event.dst_ip or event.domain or "").strip(), event.dst_port, (event.protocol or "").lower())
            if not endpoint[0]:
                continue
            row = item.connections.get(endpoint)
            if row is None:
                if len(item.connections) >= MAX_CONNECTIONS * 2:
                    continue
                row = item.connections.setdefault(endpoint, {
                    "remote": endpoint[0], "port": endpoint[1], "protocol": endpoint[2] or None,
                    "connect_count": 0, "traffic_count": 0, "first_seen": None, "last_seen": None,
                })
                label = f"{endpoint[0]}{f':{endpoint[1]}' if endpoint[1] else ''}"
                item.mark(event.timestamp, "network", f"Connection to {label}", event.protocol, event.id, dedupe_key=label)
            _touch(row, event.timestamp)
            if action in {"connect", "connection"}:
                row["connect_count"] += 1; item.count("network_connections")
            else:
                row["traffic_count"] += 1; item.count("network_traffic")
        elif category == "image" and action == "load":
            path = (event.target or "").strip()
            if not path:
                continue
            row = item.modules.get(path.lower())
            if row is None:
                if len(item.modules) >= MAX_MODULES * 3:
                    continue
                row = item.modules.setdefault(path.lower(), {"path": path, "count": 0, "user_writable": is_user_writable(path), "first_seen": None, "last_seen": None})
                if is_user_writable(path):
                    item.mark(event.timestamp, "module", f"Loaded module from user-writable path", path, event.id, dedupe_key=path.lower())
            row["count"] += 1
            _touch(row, event.timestamp)
            item.count("modules_loaded")
        elif category == "service" and action == "create":
            item.count("services_created")
            item.mark(event.timestamp, "service", "Service created", event.target, event.id, dedupe_key=(event.target or str(event.id)))
        elif category == "task" and action in {"create", "enabled"}:
            item.count("scheduled_tasks_created")
            item.mark(event.timestamp, "task", "Scheduled task registered", event.target, event.id, dedupe_key=(event.target or str(event.id)))

    # Pass 2: parent/child relationships and dropped-file execution.
    creates_by_image: dict[str, list[NormalizedEvent]] = {}
    for pid, start in starts.items():
        image = (start.process_path or "").strip().lower()
        if image:
            creates_by_image.setdefault(image, []).append(start)
        parent = builders.get(start.process_ppid or -1)
        if parent is not None:
            parent.profile.children.append(pid)
            parent.count("children_spawned")
            name = (start.process_name or "process").strip()
            if name.lower() in COMMAND_INTERPRETERS:
                parent.count("command_interpreter_events")
            parent.mark(start.timestamp, "child", f"Spawned {name} (PID {pid})", start.target or start.process_path, start.id, dedupe_key=f"child|{pid}")

    for item in builders.values():
        for row in item.files.values():
            executions = creates_by_image.get(row.path.lower(), [])
            if not executions or not (row.created or row.renamed or row.modified):
                continue
            eligible = [start for start in executions if row.first_seen and start.timestamp >= row.first_seen]
            if eligible:
                row.executed = len(eligible)
                item.count("files_executed")
                item.mark(eligible[0].timestamp, "file", f"Dropped file executed: {PureWindowsPath(row.path).name}", row.path, eligible[0].id, dedupe_key=f"exec|{row.path.lower()}")

    # YARA matches indexed by owning process and by artifact for attachment.
    yara_by_pid: dict[int, list[dict[str, Any]]] = {}
    yara_by_path: dict[str, list[dict[str, Any]]] = {}
    yara_by_sha: dict[str, list[dict[str, Any]]] = {}
    for match in yara_matches or []:
        summary = {
            "rule": match.get("rule"), "namespace": match.get("namespace"),
            "severity": match.get("severity", "medium"), "score": int(match.get("score", 35)),
            "description": str(match.get("meta", {}).get("description", "")),
            "sha256": match.get("sha256"), "file": match.get("file"),
        }
        pid = match.get("process_pid")
        if pid:
            yara_by_pid.setdefault(pid, []).append(summary)
        if match.get("file"):
            yara_by_path.setdefault(str(match["file"]).lower(), []).append(summary)
        if match.get("sha256"):
            yara_by_sha.setdefault(str(match["sha256"]).lower(), []).append(summary)

    # Pass 3: findings, trust, risk, verdict, relevance.
    risk_by_pid = {risk.process_pid: risk for risk in risks}
    findings_by_pid: dict[int, list[Finding]] = {}
    for finding in findings:
        if finding.process_pid:
            findings_by_pid.setdefault(finding.process_pid, []).append(finding)
    suppressed_by_pid: dict[int, int] = {}
    for finding in suppressed:
        if finding.process_pid:
            suppressed_by_pid[finding.process_pid] = suppressed_by_pid.get(finding.process_pid, 0) + 1

    profiles: list[ProcessProfile] = []
    for pid, item in builders.items():
        profile = item.profile
        start = starts.get(pid)
        if start is None and profile.state == "unknown":
            profile.state = "pre-existing"
        parent_start = starts.get(profile.ppid or -1)
        profile.parent_name = parent_start.process_name if parent_start else None
        context = trust.get(pid)
        if context:
            profile.trust_score = context.score
            profile.signed = context.signed
            profile.signature_valid = context.signature_valid
            profile.publisher = context.publisher
            profile.signer_subject = context.signer_subject
        risk = risk_by_pid.get(pid)
        if risk:
            profile.score = risk.score
            profile.severity = risk.severity
            profile.sha256 = risk.sha256
        else:
            profile.severity = severity_for_score(profile.score)
        pid_findings = findings_by_pid.get(pid, [])
        profile.finding_count = len(pid_findings)
        profile.background_finding_count = suppressed_by_pid.get(pid, 0)
        profile.finding_ids = [finding.id for finding in sorted(pid_findings, key=lambda value: -value.score)[:50]]
        profile.sample_tree = pid in sample_pids
        profile.is_root = pid == root_pid
        profile.windows_basis = (normal_windows or {}).get(pid)
        profile.windows_normal = profile.windows_basis is not None
        profile.interpreter = (profile.name or "").lower() in COMMAND_INTERPRETERS
        profile.tags = derive_command_tags(profile.name, profile.command_line)
        profile.signatures = command_signatures(profile.tags)
        # Attach YARA matches to the file rows they belong to, then to the process.
        for row in item.files.values():
            hits = yara_by_path.get(row.path.lower(), [])
            if not hits and row.sha256:
                hits = yara_by_sha.get(row.sha256.lower(), [])
            if hits:
                row.yara = hits
        process_yara = list(yara_by_pid.get(pid, []))
        seen_rules = {(hit["rule"], hit["sha256"]) for hit in process_yara}
        for row in item.files.values():
            for hit in row.yara:
                if (hit["rule"], hit["sha256"]) not in seen_rules:
                    seen_rules.add((hit["rule"], hit["sha256"]))
                    process_yara.append(hit)
        profile.yara = process_yara
        if process_yara:
            profile.counters["yara_hits"] = len(process_yara)
            best = max(process_yara, key=lambda hit: hit["score"])
            marker_time = profile.first_activity or profile.start_time
            if marker_time is not None:
                item.mark(
                    marker_time, "yara", f"YARA match: {best['rule']}",
                    best.get("description") or None, dedupe_key=f"yara|{best['rule']}",
                )
        for row in sorted(item.registry.values(), key=lambda value: _time_key(value.first_seen))[:MAX_REGISTRY]:
            profile.registry.append(row.as_dict())
            if row.persistence:
                profile.persistence.append(row.as_dict())
        profile.files = [row.as_dict() for row in sorted(
            item.files.values(),
            key=lambda value: (-(int(value.executed > 0)), -(int(PureWindowsPath(value.path).suffix.lower() in HIGH_INTEREST_EXTENSIONS)), _time_key(value.first_seen)),
        )[:MAX_FILES]]
        profile.dns = sorted(item.dns.values(), key=lambda value: _time_key(value["first_seen"]))[:MAX_DNS]
        profile.connections = sorted(item.connections.values(), key=lambda value: _time_key(value["first_seen"]))[:MAX_CONNECTIONS]
        profile.modules = sorted(item.modules.values(), key=lambda value: (-int(value["user_writable"]), _time_key(value["first_seen"])))[:MAX_MODULES]
        profile.timeline = sorted(item.timeline, key=lambda value: value["timestamp"])[:MAX_TIMELINE]
        profiles.append(profile)

    _classify(profiles, trust)
    profiles.sort(key=lambda value: (*_time_key(value.start_time or value.first_activity), value.pid))
    return profiles


def _time_key(value: datetime | None) -> tuple[bool, float]:
    """Sort key that never compares naive and aware datetimes directly."""
    return (value is None, value.timestamp() if value else 0.0)


def _verdict(profile: ProcessProfile, context: ProcessTrust | None) -> str:
    if profile.score >= 70:
        return "malicious"
    if profile.score >= 40:
        return "suspicious"
    if context and context.score >= 75 and not context.suspicious_context and profile.score < 20:
        return "clean"
    return "none"


def _classify(profiles: list[ProcessProfile], trust: dict[int, ProcessTrust]) -> None:
    by_pid = {profile.pid: profile for profile in profiles}
    for profile in profiles:
        profile.verdict = _verdict(profile, trust.get(profile.pid))

    suspicious_pids = {profile.pid for profile in profiles if profile.verdict in {"suspicious", "malicious"}}
    linked: set[int] = set()
    for profile in profiles:
        if profile.pid in suspicious_pids:
            parent = by_pid.get(profile.ppid or -1)
            if parent is not None:
                linked.add(parent.pid)
            linked.update(child for child in profile.children)

    for profile in profiles:
        counters = profile.counters
        context = trust.get(profile.pid)
        os_baseline = bool(context and "os_baseline_process" in context.trusted_context)
        reasons: list[str] = []
        if profile.is_root: reasons.append("sample root")
        elif profile.sample_tree: reasons.append("sample descendant")
        if profile.verdict in {"suspicious", "malicious"}: reasons.append(f"{profile.verdict} score {profile.score}")
        if profile.pid in linked and not os_baseline: reasons.append("linked to suspicious process")
        if profile.finding_count: reasons.append(f"{profile.finding_count} finding(s)")
        if profile.interpreter or counters.get("command_interpreter_events"): reasons.append("command/script execution")
        if counters.get("files_created") or counters.get("files_modified") or counters.get("files_deleted") or counters.get("files_executed"):
            reasons.append("file activity")
        if counters.get("registry_set") or counters.get("registry_created") or counters.get("registry_deleted"):
            reasons.append("registry changes")
        if counters.get("persistence_events"): reasons.append("persistence")
        if counters.get("dns_queries") or counters.get("network_connections"): reasons.append("network activity")
        if counters.get("services_created"): reasons.append("service created")
        if counters.get("scheduled_tasks_created"): reasons.append("scheduled task")
        if profile.signed is False and is_user_writable(profile.image_path): reasons.append("unsigned in user-writable path")
        if profile.tags: reasons.append("tagged command line")
        if counters.get("yara_hits"): reasons.append("YARA match")
        profile.relevance_reasons = reasons
        profile.relevant = bool(reasons)

        behavioral = bool(
            counters.get("persistence_events") or counters.get("files_executed")
            or counters.get("services_created") or counters.get("scheduled_tasks_created")
            or counters.get("yara_hits") or profile.finding_count or profile.tags
        )
        # Proximity to a suspicious process promotes a normal process, but an ordinary
        # OS baseline process must not be dragged in: otherwise one bad child paints
        # the whole boot chain and the tree fills with svchost noise.
        strong = (
            profile.is_root or profile.sample_tree or profile.pid in suspicious_pids
            or (profile.pid in linked and not os_baseline)
        )
        trusted_noise = (
            profile.trust_score >= 75
            and not (context.suspicious_context if context else ())
            and not strong and not behavioral
            and profile.score < 20
        )
        # Contextual trust also applies to unenriched protected-path Windows binaries
        # and to recognized OS baseline processes, so imported and path-less captures
        # collapse the same background noise.
        if not trusted_noise and not strong and not behavioral and profile.score < 20 and not profile.interpreter:
            trusted_noise = os_baseline or is_protected_windows_path(profile.image_path)

        if profile.is_root or profile.sample_tree:
            profile.display_class = "sample"
        elif profile.verdict in {"suspicious", "malicious"}:
            profile.display_class = "suspicious"
        elif trusted_noise or profile.windows_normal:
            profile.display_class = "trusted"
        elif profile.relevant:
            profile.display_class = "active"
        else:
            profile.display_class = "background"
