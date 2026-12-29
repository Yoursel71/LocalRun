"""The "What happened" story: plain sentences in time order, built from findings.

Rules for every sentence in this module:
- It comes from visible findings and their events. No finding, no sentence.
- It states what was recorded, not intent or outcome: "read", never "stole".
- What telemetry cannot show (file contents, a command's result) goes in ``note``.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import PureWindowsPath
from typing import Any, Callable

from ..models import NormalizedEvent
from .baseline import metadata
from .mitre import RULE_TECHNIQUES, TACTICS, TECHNIQUES, persistence_technique
from .models import Finding, Severity
from .rules import DPAPI_MASTERKEY_FILES, OFFICE, stable_id
from .scoring import SEVERITY_ORDER

MAX_STEPS = 200
MAX_STEP_EVENTS = 100
MAX_DESTINATIONS = 4

COMMAND_NOTE = "Based on the command line. Whether the command succeeded is not recorded."
OPEN_NOTE = "The capture shows the file being opened. It does not show what was copied from it."
TRAFFIC_NOTE = "Connection details only. The content that was sent is not recorded."
LOG_NOTE = "Taken from a Windows event log, which does not say which process made the change."
REGISTRY_NOTE = "The capture shows the registry write but not the value that was written."
PATTERN_NOTE = "This pattern fits file encryption, but the file contents were not checked."


@dataclass(frozen=True)
class StoryStep:
    id: str
    timestamp: datetime
    offset_seconds: float
    offset_label: str
    process_pid: int | None
    process_name: str
    kind: str  # execution | persistence | defense | privilege | credentials | discovery | network | file | impact | injection | spread | cleanup | yara
    text: str  # everything after the process name
    severity: Severity
    techniques: list[dict[str, str]]
    finding_ids: list[str]
    event_ids: list[int]
    event_count: int
    sample_tree: bool
    note: str | None = None
    indicators: list[str] = field(default_factory=list)  # domains and IPs used in ``text``

    @property
    def sentence(self) -> str:
        return f"{self.process_name} {self.text}"

    def as_dict(self) -> dict[str, Any]:
        return {**self.__dict__, "sentence": self.sentence}


@dataclass(frozen=True)
class Story:
    headline: str
    headline_indicators: list[str]
    steps: list[StoryStep]
    omitted_steps: int
    matrix: list[dict[str, Any]]
    normal_windows_count: int

    def as_dict(self) -> dict[str, Any]:
        return {**self.__dict__, "steps": [step.as_dict() for step in self.steps]}


@dataclass
class _Beat:
    """One sentence in the making, plus what the headline may reuse from it."""
    text: str
    kind: str
    techniques: list[str] = field(default_factory=list)
    note: str | None = None
    indicators: list[str] = field(default_factory=list)
    summary: tuple[str, Any] | None = None
    events: list[NormalizedEvent] | None = None  # default: events of the findings
    at: datetime | None = None
    actor: str | None = None  # when a Windows log, not a process, is the witness


# --------------------------------------------------------------------------- #
# Wording helpers                                                             #
# --------------------------------------------------------------------------- #

def _short(value: Any, limit: int = 80) -> str:
    text = re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+", " ", str(value or "")).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _file(path: str | None) -> str:
    return _short(PureWindowsPath((path or "").replace("/", "\\")).name or path or "a file", 60)


def _folder(path: str | None) -> str | None:
    value = (path or "").replace("/", "\\").lower()
    for fragment, label in (
        ("\\startup\\", "the Startup folder"), ("\\temp\\", "a Temp folder"), ("\\tmp\\", "a Temp folder"),
        ("\\appdata\\", "AppData"), ("\\downloads\\", "the Downloads folder"), ("\\desktop\\", "the Desktop"),
        ("\\users\\public\\", "the Public folder"),
    ):
        if fragment in value:
            return label
    if value.startswith("\\\\"):
        return "a network share"
    drive = re.match(r"^([d-z]):\\", value)
    return f"drive {drive.group(1).upper()}:" if drive else None


def _join(parts: list[str]) -> str:
    parts = list(dict.fromkeys(parts))
    if len(parts) < 2:
        return "".join(parts)
    return f"{', '.join(parts[:-1])}{',' if len(parts) > 2 else ''} and {parts[-1]}"


def _names(paths: list[str | None], limit: int = 3) -> str:
    names = list(dict.fromkeys(_file(path) for path in paths))
    return _join(names) if len(names) <= limit else f"{', '.join(names[:limit])} and {len(names) - limit} more"


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _seconds(first: datetime, second: datetime) -> str:
    return f"{max(0, round((second - first).total_seconds()))} s"


def _offset(seconds: float) -> str:
    whole = max(0, int(seconds))
    hours, minutes = whole // 3600, whole % 3600 // 60
    return f"{hours}:{minutes:02}:{whole % 60:02}" if hours else f"{minutes:02}:{whole % 60:02}"


class _Context:
    def __init__(self, events: list[NormalizedEvent], findings: list[Finding], root_pid: int | None):
        self.events = {event.id: event for event in events}
        self.starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
        self.root_pid = root_pid
        self.names = {pid: event.process_name for pid, event in self.starts.items() if event.process_name}
        for event in events:
            if event.process_pid and event.process_name:
                self.names.setdefault(event.process_pid, event.process_name)

    def name(self, pid: int | None, fallback: str | None = None) -> str:
        return _short(self.names.get(pid) or fallback or "An unidentified process", 60)

    def of(self, findings: list[Finding]) -> list[NormalizedEvent]:
        ids = {event_id for item in findings for event_id in item.event_ids}
        return sorted((self.events[value] for value in ids if value in self.events), key=lambda event: (event.timestamp, event.id))

    def parent_of(self, pid: int | None) -> NormalizedEvent | None:
        start = self.starts.get(pid)
        return self.starts.get(start.process_ppid) if start else None


def _rules(findings: list[Finding]) -> set[str]:
    return {item.rule_id for item in findings}


# --------------------------------------------------------------------------- #
# Beats: one function per kind of sentence                                    #
# --------------------------------------------------------------------------- #

def _start(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    rules, start = _rules(items), ctx.starts.get(pid)
    path = start.process_path if start else items[0].target
    folder = _folder(path)
    created = next((event for event in reversed(ctx.of([item for item in items if item.rule_id == "FILE_DROP_EXECUTED"])) if event.category == "file"), None)
    text = f"ran from {folder}" if folder else "started"
    if "SYSTEM_NAME_MASQUERADE" in rules:
        text = f"used the name of a Windows system file but ran from {folder or 'outside the Windows folder'}"
    if created and start:
        creator = "it was created" if created.process_pid in {None, pid} else f"{ctx.name(created.process_pid, created.process_name)} created it"
        text += f", {_seconds(created.timestamp, start.timestamp)} after {creator}"
    elif "FILE_RENAME_EXECUTED" in rules:
        text += ", shortly after the file was renamed"
    if "UNSIGNED_USER_EXEC" in rules:
        text += " (unsigned)"
    decoy = next((str(item.evidence.get("file_name")) for item in items if item.rule_id == "DOUBLE_EXTENSION_EXEC"), None)
    if decoy:
        looks = decoy.rstrip(" _").rsplit(".", 2)[-2].strip(" _").upper()
        own = decoy.lower() == ctx.name(pid).lower()
        text += f"; its name makes it look like a {looks} file" if own else f" and opened {_short(decoy, 60)}, a script whose name makes it look like a {looks} file"
    return _Beat(
        text, "execution", events=ctx.of(items), at=start.timestamp if start else None,
        summary=("dropped", ctx.name(pid)) if created and pid != ctx.root_pid else None,
    )


def _command(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    """Everything a single process launch says through its command line and parent."""
    rules, start = _rules(items), ctx.starts.get(pid)
    command = ((start.target if start else None) or "").lower()
    did: list[str] = []
    kind, summary, extra = "execution", None, []

    if "SHADOW_COPY_DELETE" in rules:
        did.append("ran a command to delete Windows shadow copies (restore points)")
        kind, summary = "impact", ("impact", "ran a command to delete Windows shadow copies")
    if "REG_TOOL_RUNKEY" in rules:
        did.append("ran a command to add a program to startup")
        kind, summary = "persistence", ("autostart", 1)
    if "DOWNLOAD_TOOL_EXEC" in rules:
        did.append("ran a command to decode a file" if "decode" in command and "urlcache" not in command else "ran a command to download a file")
        kind, summary = "network", ("command", did[-1])
    if "ATTRIB_HIDE" in rules:
        did.append("ran a command to hide files")
    if "LOLBIN_MSHTA" in rules:
        did.append("was given a script or web page to run")
    if "LOLBIN_REGSVR32" in rules:
        remote = any(token in command for token in ("/i:", "scrobj", "http:", "https:"))
        did.append("was told to load a script component" if remote else "registered a DLL without showing a window")
    if "LOLBIN_RUNDLL32" in rules:
        if any(token in command for token in ("javascript:", "http:", "https:")): did.append("was given a script or web address to run")
        elif any(token in command for token in ("\\temp\\", "\\appdata\\")): did.append("was told to run a DLL from a user folder")
        else: did.append("was used to call a Windows shell function")
    if rules & {"POWERSHELL_ENCODED", "POWERSHELL_OBFUSCATED", "POWERSHELL_HIDDEN"}:
        what = "an encoded command" if "POWERSHELL_ENCODED" in rules else "a long or obfuscated command" if "POWERSHELL_OBFUSCATED" in rules else "a command"
        did.append(f"ran {what}{' in a hidden window' if 'POWERSHELL_HIDDEN' in rules else ''}")
        summary = summary or ("command", f"ran {what.replace(' command', ' PowerShell command')}")
    if "SCRIPT_HOST_EXEC" in rules:
        script = re.search(r"([^\\/\"\s]+\.(?:ps1|bat|cmd|vbs|js|hta))\b", (start.target if start else None) or "", re.IGNORECASE)
        did.append(f"ran the script {_short(script.group(1), 60)}" if script else "ran a script file")
        extra.append("T1059.007" if ".js" in command else "T1059.005")
    if "CMD_CHAINING" in rules and not did:
        tool = next((name for name in ("certutil", "bitsadmin", "curl", "powershell") if name in command), None)
        did.append(f"ran a command line that calls {tool}" if tool else "ran several commands in one line")

    note = COMMAND_NOTE if did else None
    if pid == ctx.root_pid and not rules & {"OFFICE_SHELL_CHILD", "BROWSER_SHELL_CHILD", "NETWORK_PROCESS_SHELL_CHILD", "SERVICE_INTERACTIVE_CHILD"}:
        parent = None  # what opened the sample is not part of what the sample did
    else:
        parent = ctx.parent_of(pid)
    if parent:
        name = ctx.name(parent.process_pid)
        role = ""
        if "OFFICE_SHELL_CHILD" in rules and name.lower() in OFFICE: role = ", an Office program"
        elif "BROWSER_SHELL_CHILD" in rules: role = ", a web browser"
        elif "NETWORK_PROCESS_SHELL_CHILD" in rules: role = ", which already had network connections"
        started = f"started by {name}{role}"
        text = f"{_join(did)}, {started}" if did else f"was {started}"
    else:
        text = _join(did) or "started"
    return _Beat(text, kind, extra, note, summary=summary)


def _remote_control(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    count = max(int(item.evidence.get("pattern_count", 2)) for item in items)
    return _Beat(
        f"opened a command shell {count} times, each within 30 s of receiving network data", "network",
        summary=("impact", "repeatedly opened a command shell after receiving network data"),
    )


def _drop(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    paths = [event.target for event in ctx.of(items) if event.category == "file" and event.target]
    folders = _join([label for label in (_folder(path) for path in paths) if label])
    return _Beat(f"created {_names(paths)}{f' in {folders}' if folders else ''}", "file", summary=("created", len(set(paths))))


def _persist(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    item, event = items[0], ctx.of(items)[0]
    kind = str(item.evidence.get("classification") or "")
    info, target = metadata(event), (item.target or "").replace("/", "\\").strip("\\")
    value = str(info.get("value_name") or info.get("ValueName") or "").strip()
    leaf = target.rsplit("\\", 1)[-1]
    summary: tuple[str, Any] | None = ("autostart", 1)
    if kind in {"Run/RunOnce value", "Explorer policy Run value"}:
        label = value or (leaf if leaf.lower() not in {"run", "runonce"} else "")
        own = ctx.starts.get(pid)
        own_path = ((own.process_path if own else None) or "").lower()
        written = f"{info.get('data') or ''} {event.detail or ''}".lower().replace("\\\\", "\\")
        itself = bool(own_path and "\\" in own_path and own_path in written)
        text = f"{'set itself' if itself else 'set a program'} to start when the user signs in (Run key{f' “{_short(label, 60)}”' if label else ''})"
    elif kind == "Winlogon startup value":
        text = f"changed what Windows starts at sign-in (Winlogon “{_short(value or leaf, 40)}”)"
    elif kind == "Service executable value":
        match = re.search(r"\\services\\([^\\]+)", target, re.IGNORECASE)
        text = f"set which program the Windows service “{_short(match.group(1) if match else leaf, 60)}” runs"
    elif kind == "Image File Execution Options debugger":
        match = re.search(r"image file execution options\\([^\\]+)", target, re.IGNORECASE)
        text = f"set another program to run whenever {_short(match.group(1) if match else 'a program', 60)} starts"
    elif kind == "AppInit DLLs value":
        text = "changed the list of DLLs that Windows loads into programs (AppInit_DLLs)"
    else:
        text, summary = "changed which program opens a file type or link", ("command", "changed a file association")
    return _Beat(text, "persistence", [persistence_technique(kind)], summary=summary)


def _service(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    return _Beat(f"registered the Windows service “{_file(items[0].target)}”", "persistence", summary=("autostart", 1))


def _task(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    name = (items[0].target or "").strip("\\")
    return _Beat(f"registered the scheduled task “{_short(name, 60)}”", "persistence", summary=("autostart", 1))


def _browser(path: str | None) -> str:
    value = (path or "").replace("/", "\\").lower()
    for fragment, label in (
        ("\\google\\chrome", "Chrome"), ("\\microsoft\\edge", "Edge"), ("\\bravesoftware\\", "Brave"),
        ("\\opera software\\", "Opera"), ("\\mozilla\\firefox\\", "Firefox"), ("\\vivaldi\\", "Vivaldi"),
    ):
        if fragment in value:
            return label
    return "browser"


def _store_kind(path: str | None) -> str:
    name = PureWindowsPath((path or "").replace("/", "\\")).name.lower()
    if name == "cookies": return "cookies"
    if name == "web data": return "form data"
    if name in DPAPI_MASTERKEY_FILES: return "encryption key"
    return "passwords"


_STORE_ORDER = ["passwords", "cookies", "form data", "encryption key"]


def _credentials(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    own = [item for item in items if item.rule_id != "CRED_MULTI_BROWSER_ENUM"]
    events = ctx.of(own)
    browser = _browser(events[0].target)
    kinds = sorted({_store_kind(event.target) for event in events}, key=_STORE_ORDER.index)
    techniques = (["T1555.003"] if set(kinds) - {"cookies"} else []) + (["T1539"] if "cookies" in kinds else [])
    return _Beat(f"read saved {browser} {_join(kinds)}", "credentials", techniques, OPEN_NOTE, summary=("credentials", (browser, kinds)), events=events)


_BEHAVIOR_TEXT: dict[str, dict[str, str]] = {
    "DEFENDER_DISABLED": {"command": "ran a command to turn off Microsoft Defender protection", "registry": "set a registry value that turns off Microsoft Defender protection ({value_name})", "log": "reported that real-time protection was turned off"},
    "DEFENDER_EXCLUSION": {"command": "ran a command to exclude {excluded} from Microsoft Defender scans", "registry": "added “{value_name}” to the Microsoft Defender exclusions", "log": "reported a new scan exclusion: {excluded}"},
    "FIREWALL_DISABLED": {"command": "ran a command to turn off Windows Firewall", "registry": "turned off a Windows Firewall profile in the registry"},
    "EVENT_LOG_CLEARED": {"command": "ran a command to clear a Windows event log", "log": "recorded that the {log} event log was cleared"},
    "RECOVERY_DISABLED": {"command": "ran a command to disable Windows backup or recovery"},
    "UAC_BYPASS_REGISTRY": {"registry": "changed what a Windows program with automatic administrator rights will open"},
    "WMI_PERSISTENCE": {"command": "ran a command to create a WMI event subscription", "log": "recorded a new permanent WMI event subscription"},
    "USER_ACCOUNT_CREATED": {"command": "ran a command to add the user account “{account}”", "log": "recorded that the user account “{account}” was created"},
    "USER_ACCOUNT_HIDDEN": {"command": "ran a command to hide a user account from the sign-in screen", "registry": "hid the user account “{account}” from the sign-in screen"},
    "LSASS_DUMP": {"command": "ran a command to save the memory of lsass.exe, where Windows keeps sign-in secrets", "file": "created a memory dump file of lsass.exe ({file})"},
}
_BEHAVIOR_KIND = {
    "RECOVERY_DISABLED": "impact", "UAC_BYPASS_REGISTRY": "privilege", "WMI_PERSISTENCE": "persistence", "USER_ACCOUNT_CREATED": "persistence",
    "USER_ACCOUNT_HIDDEN": "persistence", "LSASS_DUMP": "credentials",
}
_BEHAVIOR_SUMMARY: dict[str, tuple[str, Any]] = {
    "DEFENDER_DISABLED": ("major", "acted to turn off Microsoft Defender"), "DEFENDER_EXCLUSION": ("major", "added a Microsoft Defender exclusion"),
    "FIREWALL_DISABLED": ("major", "acted to turn off Windows Firewall"), "EVENT_LOG_CLEARED": ("major", "cleared an event log"),
    "RECOVERY_DISABLED": ("impact", "ran a command to disable Windows recovery"), "UAC_BYPASS_REGISTRY": ("major", "set up a way around the administrator prompt"),
    "WMI_PERSISTENCE": ("autostart", 1), "USER_ACCOUNT_CREATED": ("major", "added a user account"), "USER_ACCOUNT_HIDDEN": ("major", "hid a user account"),
    "LSASS_DUMP": ("private", "Windows sign-in secrets in lsass.exe"),
}


def _behavior(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    item = items[0]
    rule, via = item.rule_id, str(item.evidence.get("via") or "command")
    words = {key: _short(value, 60) for key, value in item.evidence.items() if isinstance(value, (str, int))}
    text = _BEHAVIOR_TEXT[rule][via].format_map(defaultdict(lambda: "unknown", {**words, "file": _file(item.target)}))
    note, actor = None, None
    if via == "command":
        note = COMMAND_NOTE
        parent = ctx.parent_of(pid) if pid != ctx.root_pid else None
        if parent: text += f", started by {ctx.name(parent.process_pid)}"
    elif via == "log":
        note, actor = LOG_NOTE, "Microsoft Defender" if rule.startswith("DEFENDER_") else "Windows"
    elif via == "registry" and rule in {"DEFENDER_DISABLED", "USER_ACCOUNT_HIDDEN"} and item.evidence.get("data") is None:
        note = REGISTRY_NOTE
    summary = _BEHAVIOR_SUMMARY[rule]
    if via == "command" and rule in {"DEFENDER_EXCLUSION", "EVENT_LOG_CLEARED", "USER_ACCOUNT_CREATED", "USER_ACCOUNT_HIDDEN"}:
        did = {"DEFENDER_EXCLUSION": "add a Microsoft Defender exclusion", "EVENT_LOG_CLEARED": "clear an event log", "USER_ACCOUNT_CREATED": "add a user account", "USER_ACCOUNT_HIDDEN": "hide a user account"}[rule]
        summary = (summary[0], f"ran a command to {did}")
    elif via == "command" and rule == "LSASS_DUMP":
        summary = ("major", "ran a command to save the memory of lsass.exe")
    return _Beat(text, _BEHAVIOR_KIND.get(rule, "defense"), note=note, summary=summary, actor=actor)


def _elevated(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    parent = _short(items[0].evidence.get("parent_name") or "a Windows program", 60)
    return _Beat(
        f"was started by {parent}, a Windows program that gets administrator rights without asking", "privilege",
        note="The capture does not record whether administrator rights were granted.", summary=("major", "used a way around the administrator prompt"),
    )


def _private(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    item = items[0]
    label, via = _short(item.evidence.get("app") or item.evidence.get("hive") or "", 40), item.evidence.get("via")
    if item.rule_id == "SAM_HIVE_ACCESS":
        hives = _join(sorted({str(row.evidence.get("hive")) for row in items}))
        if via == "command":
            return _Beat(f"ran a command to copy the {hives} registry {'hive' if len(items) == 1 else 'hives'}, used to recover Windows passwords", "credentials", note=COMMAND_NOTE, summary=("major", "ran a command to copy the Windows password database"))
        return _Beat(f"opened the {hives} registry {'hive file' if len(items) == 1 else 'hive files'}, used to recover Windows passwords", "credentials",
                     note="Windows normally keeps these files locked. The capture does not show whether opening them succeeded.", summary=("private", "the Windows password database"))
    what = f"{label} wallet files" if item.rule_id == "WALLET_ACCESS" else f"{label} sign-in files"
    return _Beat(f"read {what}", "credentials", note=OPEN_NOTE, summary=("apps", label))


def _discover(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    evidence = items[0].evidence
    commands = [str(value) for value in evidence.get("commands", [])]
    shown = ", ".join(commands[:5]) + (f" and {len(commands) - 5} more" if len(commands) > 5 else "")
    return _Beat(
        f"ran {len(commands)} commands that describe the computer and its users within {max(1, round(float(evidence.get('seconds', 0))))} s ({shown})",
        "discovery", summary=("looked", "looked up system and user details"),
    )


def _startup(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    return _Beat(f"put {_names([item.target for item in items])} in the Startup folder, so it opens at every sign-in", "persistence", summary=("autostart", 1))


def _remote_tool(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    evidence = items[0].evidence
    source = _short(evidence.get("source_name") or "a suspicious process", 60)
    return _Beat(
        f"started; it is the remote access tool {_short(evidence.get('tool'), 40)}, {'placed there' if evidence.get('created') else 'launched'} by {source}", "network",
        note="The tool itself is legitimate software. It is listed because of the process that brought it.", summary=("major", f"started the remote access tool {_short(evidence.get('tool'), 40)}"),
    )


def _web_service(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    evidence = items[0].evidence
    host, text = _short(evidence.get("host"), 80), evidence.get("description")
    if evidence.get("via") == "command":
        return _Beat(f"was given a command that uses {host}, {text}", "network", note=COMMAND_NOTE, indicators=[host], summary=("connected", []))
    return _Beat(f"looked up the address of {host}, {text}", "network", note="Only the host name is recorded, not the page or account.", indicators=[host], summary=("connected", []))


def _endpoint(event: NormalizedEvent) -> str:
    return event.dst_ip or event.domain or "an unknown address"


def _network(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    events = ctx.of(items)
    traffic = [event for event in events if event.category == "network" and event.protocol != "dns" and event.process_pid == pid]
    connects = [event for event in traffic if event.action in {"connect", "connection"}]
    first = (connects or traffic)[0]
    indicators: list[str] = []
    labels: dict[tuple[str, int | None], str] = {}
    for event in traffic:
        key = (_endpoint(event), event.dst_port)
        port = f":{event.dst_port}" if event.dst_port else ""
        if event.domain and event.dst_ip: label = f"{event.domain} ({event.dst_ip}{port})"
        else: label = f"{_endpoint(event)}{port}"
        if key not in labels or (event.domain and "(" not in labels[key]): labels[key] = label
        indicators += [value for value in (event.domain, event.dst_ip) if value]
    verb = "connected to" if connects else "sent data to" if any(event.action == "send" for event in traffic) else "received data from"
    targets = list(labels.values())
    service = next((item for item in items if item.rule_id == "WEB_SERVICE_CONTACT"), None)
    if service and len(targets) == 1: targets = [f"{service.evidence.get('description')} at {targets[0]}"]
    if len(targets) > MAX_DESTINATIONS:
        text = f"{verb} {len(targets)} addresses, including {_join(targets[:2])}"
    else:
        text = f"{verb} {_join(targets)}"
    if len(connects) > 1 and len(targets) == 1:
        beacon = next((item for item in items if item.rule_id == "REGULAR_BEACON_INTERVAL"), None)
        every = f", about every {round(float(beacon.evidence.get('mean_interval_seconds', 0)))} s" if beacon else ""
        text += f" {len(connects)} times{every}"
    if not first.domain and len(targets) == 1:
        lookup = next((item.evidence.get("domain") for item in items if item.rule_id == "DNS_NETWORK_CORRELATION" and first.id in item.event_ids), None)
        if lookup:
            text += f" after looking up {_short(lookup)}"
            indicators.append(str(lookup))
    egress = next((item for item in items if item.rule_id == "CRED_STORE_ACCESS_THEN_EGRESS" and first.id in item.event_ids), None)
    if egress:
        text += f", {round(float(egress.evidence.get('seconds_after_access', 0)))} s after reading saved sign-in data"
    names = list(dict.fromkeys(event.domain or _endpoint(event) for event in traffic))
    evidence = [event for event in events if event.category in {"network", "dns"}]
    return _Beat(text, "network", note=TRAFFIC_NOTE, indicators=list(dict.fromkeys(indicators)), summary=("connected", names), events=evidence, at=first.timestamp)


def _lookups(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    evidence = items[0].evidence
    domains = int(evidence.get("unique_domains", 0))
    text = f"made {evidence.get('query_count', len(items[0].event_ids))} DNS lookups"
    return _Beat(text + (f" for {_plural(domains, 'domain')}" if domains else ""), "network")


def _inject(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    detail = items[0].evidence
    target = _file(str(detail.get("target_image") or items[0].target or "another process"))
    text = []
    if "PROCESS_TAMPERING" in _rules(items):
        return _Beat("no longer matches its program file in memory, which happens when its code is replaced", "injection", ["T1055.012"], "Seen through an imported Sysmon log.", summary=("process", target))
    if "SYSMON_REMOTE_THREAD" in _rules(items): text.append(f"started a thread inside {target}")
    if "SYSMON_PROCESS_ACCESS_SENSITIVE" in _rules(items): text.append(f"opened {target} with permission to read its memory")
    lsass = target.lower() == "lsass.exe"
    return _Beat(
        _join(text), "credentials" if lsass else "injection", ["T1003.001"] if lsass else ["T1055"],
        "What was read or written is not recorded.", summary=("process", target),
    )


def _spread(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    rules, path = _rules(items), items[0].target
    where = _folder(path) or "another folder"
    if "AUTORUN_INF_DROP" in rules: text = f"created autorun.inf on {where}"
    elif "SELF_REPLICATION" in rules: text = f"wrote a copy of the sample to {where} as {_file(path)}"
    else: text = f"wrote the program {_file(path)} to {where}"
    return _Beat(text, "spread", summary=("impact", "wrote copies of itself to other locations" if "SELF_REPLICATION" in rules else f"wrote files to {where}"))


def _infect(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    paths = [item.target for item in items]
    return _Beat(f"changed {_plural(len(set(paths)), 'program file')} that already existed ({_names(paths)})", "file", summary=("impact", "changed existing program files"))


def _mass(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    by_rule = {item.rule_id: item for item in items}
    mass, funnel = by_rule.get("MASS_FILE_MODIFICATION"), by_rule.get("EXTENSION_FUNNELING")
    events = ctx.of(items)
    text = f"changed {len({(event.target or '').lower() for event in events})} files"
    if mass: text += f" in {_plural(int(mass.evidence.get('directory_count', 0)), 'folder')}"
    if len(events) > 1: text += f" within {_seconds(events[0].timestamp, events[-1].timestamp)}"
    if funnel: text += f" and renamed {funnel.evidence.get('file_count')} of them to {_short(funnel.evidence.get('new_extension'), 20)}"
    checked = "HIGH_ENTROPY_REWRITE" in by_rule
    if checked: text += "; the files that could be checked look encrypted"
    return _Beat(text, "impact", note=None if checked else PATTERN_NOTE, summary=("impact", re.split(r" in | within ", text)[0]))


def _note(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    paths = [item.target for item in items]
    return _Beat(f"created {_plural(len(paths), 'file')} named like a ransom note ({_names(paths)})", "impact", summary=("impact", "created a file named like a ransom note"))


def _cleanup(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    events = ctx.of(items)
    deleted = next((event for event in reversed(events) if event.category == "file"), events[-1])
    started = next((event for event in events if event.category == "process"), None)
    when = f" {_seconds(started.timestamp, deleted.timestamp)} after it started" if started else ""
    return _Beat(f"deleted {_file(items[0].target)}{when}", "cleanup", at=deleted.timestamp)


def _yara(ctx: _Context, pid: int | None, items: list[Finding]) -> _Beat:
    evidence = items[0].evidence
    named = re.findall(r"T\d{4}(?:\.\d{3})?", str((evidence.get("meta") or {}).get("mitre", "")))
    return _Beat(f"handled {_file(items[0].target)}, which matches the YARA rule {_short(evidence.get('rule'), 60)}", "yara", [value for value in named if value in TECHNIQUES])


_Builder = Callable[[_Context, "int | None", list[Finding]], _Beat]
_BEATS: dict[str, tuple[_Builder, tuple[str, ...]]] = {
    "start": (_start, ("PROC_TEMP_EXEC", "PROC_APPDATA_EXEC", "PROC_USER_WRITABLE_EXEC", "UNSIGNED_USER_EXEC", "FILE_DROP_EXECUTED", "FILE_RENAME_EXECUTED", "DOWNLOAD_DROP_EXECUTE", "SYSTEM_NAME_MASQUERADE", "DOUBLE_EXTENSION_EXEC")),
    "command": (_command, (
        "SHADOW_COPY_DELETE", "REG_TOOL_RUNKEY", "DOWNLOAD_TOOL_EXEC", "ATTRIB_HIDE", "LOLBIN_MSHTA", "LOLBIN_REGSVR32", "LOLBIN_RUNDLL32",
        "POWERSHELL_ENCODED", "POWERSHELL_OBFUSCATED", "POWERSHELL_HIDDEN", "SCRIPT_HOST_EXEC", "CMD_CHAINING",
        "OFFICE_SHELL_CHILD", "BROWSER_SHELL_CHILD", "SERVICE_INTERACTIVE_CHILD", "NETWORK_PROCESS_SHELL_CHILD",
    )),
    "remote_control": (_remote_control, ("RECURRING_NETWORK_COMMAND_PATTERN",)),
    "drop": (_drop, ("FILE_TEMP_DROP", "FILE_APPDATA_DROP", "FILE_TEMP_DLL", "SCRIPT_CREATED", "DOUBLE_EXTENSION_FILE")),
    "behavior": (_behavior, tuple(_BEHAVIOR_TEXT)),
    "elevated": (_elevated, ("UAC_BYPASS_LAUNCH",)),
    "discover": (_discover, ("DISCOVERY_BURST",)),
    "startup": (_startup, ("STARTUP_FOLDER_DROP",)),
    "private": (_private, ("APP_SESSION_ACCESS", "WALLET_ACCESS", "SAM_HIVE_ACCESS")),
    "remote_tool": (_remote_tool, ("REMOTE_ACCESS_TOOL_INSTALLED",)),
    "web_service": (_web_service, ("WEB_SERVICE_CONTACT",)),
    "persist": (_persist, ("REG_PERSISTENCE",)),
    "service": (_service, ("SERVICE_CREATED",)),
    "task": (_task, ("TASK_CREATED",)),
    "credentials": (_credentials, ("CRED_BROWSER_STORE_ACCESS", "CRED_DPAPI_MASTERKEY_ACCESS", "CRED_MULTI_BROWSER_ENUM")),
    "network": (_network, (
        "USER_WRITABLE_NETWORK", "UNCOMMON_DEST_PORT", "PROCESS_QUICK_NETWORK", "DROPPED_EXEC_NETWORK",
        "DNS_NETWORK_CORRELATION", "CRED_STORE_ACCESS_THEN_EGRESS", "REGULAR_BEACON_INTERVAL",
    )),
    "lookups": (_lookups, ("REPEATED_DNS",)),
    "inject": (_inject, ("SYSMON_REMOTE_THREAD", "SYSMON_PROCESS_ACCESS_SENSITIVE", "PROCESS_TAMPERING")),
    "spread": (_spread, ("SELF_REPLICATION", "REMOVABLE_DRIVE_WRITE", "NETWORK_SHARE_SPREAD", "AUTORUN_INF_DROP")),
    "infect": (_infect, ("EXISTING_EXECUTABLE_MODIFIED",)),
    "mass": (_mass, ("MASS_FILE_MODIFICATION", "EXTENSION_FUNNELING", "HIGH_ENTROPY_REWRITE")),
    "note": (_note, ("RANSOM_NOTE_DROPPED",)),
    "cleanup": (_cleanup, ("EXECUTABLE_QUICK_DELETE",)),
    "yara": (_yara, ("YARA_MATCH",)),
}
BEAT_BY_RULE = {rule: beat for beat, (_builder, rules) in _BEATS.items() for rule in rules}
# Context for the analyst, not something that happened. Visible in the findings list only.
RULES_WITHOUT_SENTENCE = {"NEW_EXEC_HASH", "FIRST_SEEN_DESTINATION", "FILE_TEMP_RUNTIME_DLL"}
_ORDER = {beat: index for index, beat in enumerate(_BEATS)}


def _group(ctx: _Context, findings: list[Finding]) -> dict[tuple[int | None, str, str], list[Finding]]:
    groups: dict[tuple[int | None, str, str], list[Finding]] = defaultdict(list)
    # A file that was dropped and then launched is told once, by the launch.
    launched = {event_id for item in findings if item.rule_id == "FILE_DROP_EXECUTED" for event_id in item.event_ids}
    # The same for reg.exe: its command line and the value it wrote are one autostart entry.
    wrote_value = {item.process_pid for item in findings if item.rule_id == "REG_PERSISTENCE"}
    enumerations: list[Finding] = []
    for item in findings:
        beat, pid = BEAT_BY_RULE.get(item.rule_id), item.process_pid
        if beat is None:
            continue
        if item.rule_id == "REG_TOOL_RUNKEY" and pid in wrote_value: continue
        target = (item.target or "").lower()
        if beat == "drop":
            if launched.intersection(item.event_ids): continue
            groups[(pid, beat, "")].append(item)
        elif item.rule_id == "CRED_MULTI_BROWSER_ENUM":
            enumerations.append(item)
        elif beat == "credentials":
            groups[(pid, beat, _browser(item.target))].append(item)
        elif beat == "behavior":
            groups[(pid, beat, f"{item.rule_id}|{item.evidence.get('via')}|{target if item.evidence.get('via') != 'command' else ''}")].append(item)
        elif beat == "private":
            groups[(pid, beat, f"{item.rule_id}|{'' if item.rule_id == 'SAM_HIVE_ACCESS' else item.evidence.get('app')}")].append(item)
        elif beat == "web_service" and item.evidence.get("connected"):
            for event in ctx.of([item]):
                if event.category == "network" and event.protocol != "dns":
                    groups[(pid, "network", f"{_endpoint(event)}|{event.dst_port}")].append(item)
        elif beat == "network":
            traffic = [event for event in ctx.of([item]) if event.category == "network" and event.protocol != "dns" and event.process_pid == pid]
            for key in {f"{_endpoint(event)}|{event.dst_port}" for event in traffic}:
                groups[(pid, beat, key)].append(item)
        elif beat == "remote_control":
            parent = ctx.parent_of(pid)
            groups[(parent.process_pid if parent else pid, beat, "")].append(item)
        elif beat == "inject":
            groups[(pid, beat, str(item.evidence.get("target_pid") or target))].append(item)
        elif beat in {"persist", "service", "task", "spread", "cleanup", "startup"}:
            groups[(pid, beat, target)].append(item)
        elif beat == "yara":
            groups[(pid, beat, str(item.evidence.get("rule")))].append(item)
        else:
            groups[(pid, beat, "")].append(item)
    for item in enumerations:
        for key in [key for key in groups if key[:2] == (item.process_pid, "credentials")]:
            groups[key].append(item)

    by_pid: dict[int | None, list[tuple[int | None, str, str]]] = defaultdict(list)
    for key in groups:
        if key[1] == "network": by_pid[key[0]].append(key)
    for pid, keys in by_pid.items():
        if len(keys) > MAX_DESTINATIONS:
            merged = {item.id: item for key in keys for item in groups.pop(key)}
            groups[(pid, "network", "")] = list(merged.values())
    return groups


def _only_destination(ctx: _Context, sub: str) -> _Context:
    """A finding can span destinations; keep only this sentence's destination as evidence."""
    if not sub:
        return ctx
    view = _Context.__new__(_Context)
    view.__dict__.update(ctx.__dict__)
    view.events = {
        key: event for key, event in ctx.events.items()
        if event.category != "network" or event.protocol == "dns" or f"{_endpoint(event)}|{event.dst_port}" == sub
    }
    return view


# --------------------------------------------------------------------------- #
# Headline and matrix                                                         #
# --------------------------------------------------------------------------- #

def _headline(ctx: _Context, told: list[tuple[StoryStep, _Beat]], event_total: int) -> tuple[str, list[str]]:
    if not told:
        return f"No suspicious behavior was found in {event_total:,} recorded events.", []
    inside = [row for row in told if row[0].sample_tree]
    scope = inside or told
    pids = list(dict.fromkeys(step.process_pid for step, _beat in scope))
    if inside:
        subject = ctx.name(ctx.root_pid)
        if set(pids) - {ctx.root_pid}: subject += " and the processes it started"
    else:
        subject = ctx.name(pids[0], scope[0][0].process_name) if len(pids) == 1 else f"{len(pids)} processes"

    facts: dict[str, list[Any]] = defaultdict(list)
    for _step, beat in scope:
        if beat.summary: facts[beat.summary[0]].append(beat.summary[1])

    did: list[str] = [str(value) for value in facts["impact"]]
    if facts["dropped"]:
        names = list(dict.fromkeys(facts["dropped"]))
        did.append(f"dropped and ran {_join(names) if len(names) <= 2 else f'{len(names)} programs'}")
    did += [str(value) for value in facts["major"]]
    if facts["autostart"]:
        count = len(facts["autostart"])
        did.append("added an autostart entry" if count == 1 else f"added {count} autostart entries")
    if len(did) < 2: did += [str(value) for value in facts["command"]]
    if facts["created"] and not did: did.append(f"created {_plural(sum(facts['created']), 'program or script file')}")
    if facts["looked"] and len(did) < 2: did += facts["looked"]
    clauses = list(dict.fromkeys(did))[:3]

    if facts["credentials"]:
        browsers = list(dict.fromkeys(browser for browser, _kinds in facts["credentials"]))
        # Only claim what was read from every browser named; the steps carry the rest.
        shared = set.intersection(*(set(kinds) for _browser_name, kinds in facts["credentials"]))
        kinds = [kind for kind in _STORE_ORDER if kind in shared and (kind != "encryption key" or len(shared) == 1)]
        apps = list(dict.fromkeys(facts["apps"]))
        clauses.append(f"read saved {_join(browsers)} {_join(kinds) or 'data'}" + (f" plus {_join(apps)} data" if apps else ""))
    elif facts["apps"]:
        clauses.append(f"read {_join(facts['apps'])} data")
    if facts["private"]:
        labels = list(dict.fromkeys(facts["private"]))
        clauses.append(f"read {_join(labels) if len(labels) <= 3 else f'{_join(labels[:2])} and {len(labels) - 2} other private stores'}")
    if facts["process"]:
        clauses.append(f"accessed {_join(facts['process'][:2])}")
    indicators: list[str] = []
    if facts["connected"]:
        names = list(dict.fromkeys(name for group in facts["connected"] for name in group))
        shown = names[:2]
        indicators = shown
        clauses.append(f"connected to {_join(shown) if len(names) <= 2 else f'{shown[0]} and {len(names) - 1} other addresses'}")
    if not clauses:
        first = scope[0][0]
        return f"{first.sentence}.", first.indicators
    return f"{subject} {_join(clauses)}.", indicators


def _matrix(steps: list[StoryStep]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for step in steps:
        for technique in step.techniques:
            row = seen.setdefault(technique["id"], {**technique, "severity": step.severity, "step_ids": []})
            row["step_ids"].append(step.id)
            if SEVERITY_ORDER[step.severity] > SEVERITY_ORDER[row["severity"]]: row["severity"] = step.severity
    return [
        {"tactic_id": tactic_id, "tactic": tactic, "techniques": techniques}
        for tactic_id, tactic in TACTICS
        if (techniques := [row for row in seen.values() if row["tactic"] == tactic])
    ]


def build_story(
    events: list[NormalizedEvent], findings: list[Finding], root_pid: int | None,
    sample_pids: set[int], normal_windows_count: int = 0, event_total: int | None = None,
) -> Story:
    ctx = _Context(events, findings, root_pid)
    drafts: list[tuple[datetime, int, tuple[int | None, str, str], list[Finding], _Beat, list[NormalizedEvent]]] = []
    for (pid, name, sub), items in _group(ctx, findings).items():
        view = _only_destination(ctx, sub) if name == "network" else ctx
        evidence = view.of(items)
        if not evidence:
            continue
        beat = _BEATS[name][0](view, pid, items)
        evidence = beat.events or evidence
        drafts.append((beat.at or evidence[0].timestamp, _ORDER[name], (pid, name, sub), items, beat, evidence))
    drafts.sort(key=lambda row: (row[0], row[1], str(row[2])))

    # Clock zero is the sample's own start, so every time reads "since it was opened".
    root = ctx.starts.get(root_pid)
    zero = min([root.timestamp] if root else [row[0] for row in drafts[:1]], default=None)
    told: list[tuple[StoryStep, _Beat]] = []
    for at, _order, key, items, beat, evidence in drafts:
        techniques = list(beat.techniques)
        if key[1] not in {"persist", "credentials", "inject", "yara"}:
            techniques += [value for item in items for value in item.evidence.get("techniques") or RULE_TECHNIQUES[item.rule_id] if value in TECHNIQUES]
            if "T1059.007" in techniques: techniques = [value for value in techniques if value != "T1059.005"]
            # A specific technique makes its generic neighbor redundant.
            if any(value.startswith("T1059.") for value in techniques): techniques = [value for value in techniques if value != "T1059"]
        offset = (at - zero).total_seconds()
        pid = key[0]
        told.append((StoryStep(
            id=stable_id("step", *key), timestamp=at, offset_seconds=round(offset, 3),
            offset_label=("-" if offset <= -1 else "") + _offset(abs(offset)),
            process_pid=pid, process_name=beat.actor or ctx.name(pid, items[0].process_name), kind=beat.kind, text=beat.text,
            severity=max((item.severity for item in items), key=lambda value: SEVERITY_ORDER[value]),
            techniques=[TECHNIQUES[value].as_dict() for value in dict.fromkeys(techniques)],
            finding_ids=list(dict.fromkeys(item.id for item in items)),
            event_ids=[event.id for event in evidence[:MAX_STEP_EVENTS]], event_count=len(evidence),
            sample_tree=pid in sample_pids, note=beat.note, indicators=beat.indicators,
        ), beat))

    headline, indicators = _headline(ctx, told, event_total if event_total is not None else len(events))
    steps = [step for step, _beat in told]
    if len(steps) > MAX_STEPS:
        keep = {step.id for step in sorted(steps, key=lambda step: (-SEVERITY_ORDER[step.severity], step.timestamp))[:MAX_STEPS]}
        steps = [step for step in steps if step.id in keep]
    return Story(headline, indicators, steps, len(told) - len(steps), _matrix(steps), normal_windows_count)
