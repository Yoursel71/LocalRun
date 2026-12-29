"""Analyst reporting and Sigma-style detection export.

Turns a cached DetectionResult into (1) a structured/Markdown investigation
report and (2) Sigma-like detection rules derived from confirmed behaviors.
These are analyst aids for an isolated-VM analysis; they never execute samples
and the Sigma output is a starting point for detection engineering, not a
validated production rule.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import TYPE_CHECKING, Any

from .profiles import ProcessProfile

if TYPE_CHECKING:
    from .engine import DetectionResult

_VERDICT_RANK = {"malicious": 3, "suspicious": 2, "clean": 1, "none": 0}


def _fmt(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _defang(value: str) -> str:
    value = re.sub(r"^https?://", lambda m: m.group(0).replace(":", "[:]"), value, flags=re.IGNORECASE)
    value = value.replace(".", "[.]")
    return value


def _md(value: Any) -> str:
    """Sample-controlled names must not turn into links, images, or HTML in a report."""
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", str(value))


def _defanged_md(text: str, indicators: list[str]) -> str:
    safe = _md(text)
    for indicator in sorted(set(indicators), key=len, reverse=True):
        safe = safe.replace(_md(indicator), _defang(_md(indicator)))
    return safe


def _what_happened(story: dict[str, Any]) -> list[str]:
    lines = ["## What happened", "", f"**{_defanged_md(story['headline'], story['headline_indicators'])}**", ""]
    if story["steps"]:
        lines += ["| Time | What happened | Severity | MITRE ATT&CK |", "| --- | --- | --- | --- |"]
        for step in story["steps"]:
            techniques = ", ".join(f"{item['id']} {item['name']}" for item in step["techniques"]) or "no matching technique"
            lines.append(
                f"| {step['offset_label']} | **{_md(step['process_name'])}** (PID {_fmt(step['process_pid'])}) "
                f"{_defanged_md(step['text'], step['indicators'])} | {step['severity']} | {techniques} |"
            )
        lines.append("")
        notes = list(dict.fromkeys(step["note"] for step in story["steps"] if step["note"]))
        lines += [*(f"- {note}" for note in notes), ""] if notes else []
    if story["omitted_steps"]:
        lines += [f"{story['omitted_steps']} lower-severity steps are not listed.", ""]
    if story["normal_windows_count"]:
        lines += [f"{story['normal_windows_count']} normal Windows processes are left out. Their events are kept in the analysis.", ""]
    if story["matrix"]:
        lines += ["### MITRE ATT&CK techniques seen", ""]
        for column in story["matrix"]:
            lines.append(f"- **{column['tactic']}** ({column['tactic_id']}): " + ", ".join(f"{item['id']} {item['name']}" for item in column["techniques"]))
        lines.append("")
    return lines


def build_report(analysis_name: str, analysis_id: int, result: "DetectionResult") -> dict[str, Any]:
    """Structured investigation report suitable for JSON or Markdown rendering."""
    verdict = result.verdict
    profiles = sorted(
        result.process_profiles,
        key=lambda p: (-_VERDICT_RANK.get(p.verdict, 0), -p.score),
    )
    suspicious = [p for p in profiles if p.verdict in {"suspicious", "malicious"}]
    persistence = [
        {"pid": p.pid, "process": p.name, "items": p.persistence}
        for p in profiles if p.persistence
    ]
    key_iocs = [
        ioc for ioc in result.iocs
        if ioc.get("sample_tree") or ioc.get("finding_count") or ioc.get("risk_level") in {"high", "critical"}
    ]

    def profile_block(p: ProcessProfile) -> dict[str, Any]:
        counters = {k: v for k, v in (p.counters or {}).items() if v and k != "total_events"}
        return {
            "pid": p.pid, "ppid": p.ppid, "name": p.name, "verdict": p.verdict, "score": p.score,
            "image_path": p.image_path, "command_line": p.command_line, "parent": p.parent_name,
            "signature": _signature_text(p), "sha256": p.sha256, "tags": p.tags,
            "counters": counters, "relevance_reasons": p.relevance_reasons,
            "yara": [hit.get("rule") for hit in p.yara],
        }

    return {
        "analysis_id": analysis_id,
        "analysis_name": analysis_name,
        "generated_from_events": result.raw_event_count,
        "verdict": {
            "score": verdict.score, "level": verdict.level, "confidence": verdict.confidence,
            "explanation": verdict.explanation, "primary_reasons": verdict.primary_reasons,
            "high_critical_findings": verdict.high_critical_findings,
            "suspicious_processes": verdict.suspicious_processes,
            "persistence_findings": verdict.persistence_findings,
            "network_indicators": verdict.network_indicators, "ioc_count": verdict.ioc_count,
        },
        "root_process": result.root_process,
        "what_happened": result.story.as_dict(),
        "suspicious_processes": [profile_block(p) for p in suspicious],
        "chains": [chain.as_dict() for chain in result.chains],
        "persistence": persistence,
        "key_iocs": [
            {"type": ioc["type"], "value": ioc["value"], "risk": ioc["risk_level"],
             "sample_tree": ioc.get("sample_tree", False), "finding_count": ioc.get("finding_count", 0)}
            for ioc in key_iocs
        ],
        "yara_matches": [
            {"rule": m.get("rule"), "severity": m.get("severity"), "sha256": m.get("sha256"),
             "process_pid": m.get("process_pid")}
            for m in result.yara_matches
        ],
        "top_findings": verdict.top_findings,
    }


def _signature_text(p: ProcessProfile) -> str:
    if p.signed is True:
        parts = ["signed"]
        if p.signature_valid == "true":
            parts.append("valid")
        if p.publisher:
            parts.append(p.publisher)
        return " · ".join(parts)
    if p.signed is False:
        return "unsigned"
    return "unknown"


def render_markdown(report: dict[str, Any]) -> str:
    verdict = report["verdict"]
    lines: list[str] = []
    lines.append(f"# LocalRun investigation report — {report['analysis_name']}")
    lines.append("")
    lines += _what_happened(report["what_happened"])
    lines.append(f"**Verdict:** {verdict['level']} · {verdict['score']}/100 "
                 f"(confidence: {verdict['confidence']})")
    lines.append("")
    lines.append(verdict["explanation"])
    lines.append("")
    lines.append(f"- Analysis ID: {report['analysis_id']}")
    lines.append(f"- Events analyzed: {report['generated_from_events']}")
    lines.append(f"- Suspicious processes: {verdict['suspicious_processes']}")
    lines.append(f"- High/critical findings: {verdict['high_critical_findings']}")
    lines.append(f"- Persistence findings: {verdict['persistence_findings']}")
    lines.append(f"- Network indicators: {verdict['network_indicators']}")
    root = report.get("root_process")
    if root:
        lines.append(f"- Sample root: {root.get('name')} (PID {root.get('pid')})"
                     f"{' — inferred' if root.get('inferred') else ''}")
    lines.append("")

    if verdict["primary_reasons"]:
        lines.append("## Why this verdict")
        for reason in verdict["primary_reasons"]:
            lines.append(f"- {reason}")
        lines.append("")

    lines.append("## Suspicious processes")
    if not report["suspicious_processes"]:
        lines.append("No process scored as suspicious. Review findings and raw telemetry before concluding.")
    for block in report["suspicious_processes"]:
        lines.append("")
        lines.append(f"### {block['name']} (PID {block['pid']}) — {block['verdict'].upper()} {block['score']}/100")
        if block["parent"]:
            lines.append(f"- Launched by: {block['parent']}")
        lines.append(f"- Image: `{_fmt(block['image_path'])}`")
        lines.append(f"- Command line: `{_fmt(block['command_line'])}`")
        lines.append(f"- Signature: {block['signature']}")
        if block["sha256"]:
            lines.append(f"- SHA-256: `{block['sha256']}`")
        if block["tags"]:
            lines.append(f"- Tags: {', '.join(block['tags'])}")
        if block["yara"]:
            lines.append(f"- YARA: {', '.join(filter(None, block['yara']))}")
        if block["counters"]:
            behaviors = ", ".join(f"{k.replace('_', ' ')}={v}" for k, v in block["counters"].items())
            lines.append(f"- Behavior: {behaviors}")
    lines.append("")

    if report["persistence"]:
        lines.append("## Persistence")
        for row in report["persistence"]:
            lines.append(f"- **{row['process']}** (PID {row['pid']})")
            for item in row["items"]:
                value = f" → {item['value_name']}" if item.get("value_name") else ""
                lines.append(f"  - {item.get('persistence')}: `{item['key']}{value}` ({item['operation']})")
        lines.append("")

    if report["chains"]:
        lines.append("## Correlated behavior chains")
        for chain in report["chains"]:
            proc = " → ".join(f"{p.get('name') or 'process'} ({p.get('pid')})" for p in chain["processes"])
            lines.append(f"- **{chain['title']}** ({chain['severity']} {chain['score']}) — {proc}")
        lines.append("")

    if report["yara_matches"]:
        lines.append("## YARA matches")
        for match in report["yara_matches"]:
            lines.append(f"- `{match['rule']}` ({match['severity']}) — PID {_fmt(match['process_pid'])}, "
                         f"SHA-256 `{_fmt(match['sha256'])}`")
        lines.append("")

    if report["key_iocs"]:
        lines.append("## Key indicators (defanged)")
        lines.append("")
        lines.append("| Type | Indicator | Risk | Sample tree |")
        lines.append("| --- | --- | --- | --- |")
        for ioc in report["key_iocs"]:
            value = ioc["value"]
            if ioc["type"] in {"domain", "ip"}:
                value = _defang(value)
            lines.append(f"| {ioc['type']} | `{value}` | {ioc['risk']} | {'yes' if ioc['sample_tree'] else 'no'} |")
        lines.append("")

    lines.append("---")
    lines.append("*Generated by LocalRun. A finding is an investigation aid, not automatic proof of malware. "
                 "LocalRun observes an isolated VM and never executes samples.*")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Sigma-style export                                                          #
# --------------------------------------------------------------------------- #

def _yaml_scalar(value: str) -> str:
    text = str(value)
    if text == "" or re.search(r"[:#\-\{\}\[\],&*!|>'\"%@`]", text) or text.strip() != text:
        return "'" + text.replace("'", "''") + "'"
    return text


def _sigma_document(fields: dict[str, Any]) -> str:
    """Minimal, dependency-free YAML emitter for the flat Sigma shape we produce."""
    lines: list[str] = []

    def emit(node: Any, indent: int) -> None:
        pad = "    " * indent
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, dict):
                    lines.append(f"{pad}{key}:")
                    emit(value, indent + 1)
                elif isinstance(value, list):
                    lines.append(f"{pad}{key}:")
                    for item in value:
                        lines.append(f"{pad}    - {_yaml_scalar(item)}")
                else:
                    lines.append(f"{pad}{key}: {_yaml_scalar(value)}")

    emit(fields, 0)
    return "\n".join(lines)


def _sigma_id(seed: str) -> str:
    import hashlib

    digest = hashlib.sha1(seed.encode("utf-8", "replace")).hexdigest()
    return f"{digest[0:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def build_sigma_rules(analysis_name: str, result: "DetectionResult") -> list[dict[str, Any]]:
    """Derive Sigma-style process/registry/network detections from confirmed behaviors.

    Only confirmed (non-suppressed) findings on suspicious processes seed rules,
    so the output reflects observed malicious behavior rather than raw noise.
    """
    profiles = {p.pid: p for p in result.process_profiles}
    rules: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(title: str, level: str, logsource: dict[str, str], detection: dict[str, Any],
            description: str, refs: list[str]) -> None:
        key = f"{title}|{sorted(detection.items())}"
        if key in seen:
            return
        seen.add(key)
        rule_id = _sigma_id(f"{analysis_name}|{title}|{key}")
        condition = "selection and not filter" if "filter" in detection else "selection"
        document = _sigma_document({
            "title": title,
            "id": rule_id,
            "status": "experimental",
            "description": description,
            "references": refs or [f"LocalRun analysis: {analysis_name}"],
            "author": "LocalRun",
            "tags": ["localrun.derived"],
            "logsource": logsource,
            "detection": {**detection, "condition": condition},
            "level": level,
            "falsepositives": ["Legitimate administrative tools may match; validate before deployment."],
        })
        rules.append({"title": title, "id": rule_id, "level": level, "sigma": document})

    for finding in result.findings:
        profile = profiles.get(finding.process_pid or -1)
        image = (profile.image_path if profile else None) or ""
        name = (profile.name if profile else finding.process_name) or ""
        command = (profile.command_line if profile else None) or ""
        rule = finding.rule_id

        if rule in {"POWERSHELL_ENCODED", "POWERSHELL_HIDDEN", "POWERSHELL_OBFUSCATED"} and command:
            contains = []
            lowered = command.lower()
            for token in ("-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden", "bypass", "frombase64string"):
                if token in lowered:
                    contains.append(token)
            add(
                f"Suspicious PowerShell execution ({rule.split('_')[-1].lower()})", "high",
                {"category": "process_creation", "product": "windows"},
                {"selection": {"Image|endswith": "\\powershell.exe", **({"CommandLine|contains|all": contains} if contains else {})}},
                finding.description, [],
            )
        elif rule in {"ATTRIB_HIDE"}:
            add("File hidden with attrib +h/+s", "medium",
                {"category": "process_creation", "product": "windows"},
                {"selection": {"Image|endswith": "\\attrib.exe", "CommandLine|contains|all": ["+s", "+h"]}},
                finding.description, [])
        elif rule in {"DOWNLOAD_TOOL_EXEC"} and name:
            add(f"Built-in download tool usage ({name})", "medium",
                {"category": "process_creation", "product": "windows"},
                {"selection": {"Image|endswith": f"\\{name.lower()}"}},
                finding.description, [])
        elif rule in {"SHADOW_COPY_DELETE"}:
            add("Volume shadow copy deletion", "high",
                {"category": "process_creation", "product": "windows"},
                {"selection": {"CommandLine|contains|all": ["vssadmin", "delete", "shadows"]}},
                finding.description, [])
        elif rule in {"REG_PERSISTENCE", "REG_TOOL_RUNKEY"} and finding.target:
            add("Registry startup persistence", "high",
                {"category": "registry_set", "product": "windows"},
                {"selection": {"TargetObject|contains": _sigma_registry_fragment(finding.target)}},
                finding.description, [])
        elif rule in {"PROC_APPDATA_EXEC", "PROC_TEMP_EXEC", "UNSIGNED_USER_EXEC", "FILE_DROP_EXECUTED"} and image:
            folder = "\\AppData\\" if "appdata" in image.lower() else "\\Temp\\" if "temp" in image.lower() else "\\Users\\"
            add("Execution from user-writable directory", "high",
                {"category": "process_creation", "product": "windows"},
                {"selection": {"Image|contains": folder}},
                finding.description, [])
        elif rule in {"SYSTEM_NAME_MASQUERADE"} and name:
            add(f"System binary name from unexpected path ({name})", "high",
                {"category": "process_creation", "product": "windows"},
                {"selection": {"Image|endswith": f"\\{name.lower()}"},
                 "filter": {"Image|startswith": "C:\\Windows\\"}},
                finding.description, [])
        elif rule in {"DROPPED_EXEC_NETWORK", "USER_WRITABLE_NETWORK"} and image:
            add("Network connection from user-writable executable", "high",
                {"category": "network_connection", "product": "windows"},
                {"selection": {"Image|contains": "\\AppData\\" if "appdata" in image.lower() else "\\Temp\\"}},
                finding.description, [])

    return rules


def _sigma_registry_fragment(target: str) -> str:
    normalized = target.replace("/", "\\")
    match = re.search(r"(CurrentVersion\\Run(?:Once)?|Winlogon|Image File Execution Options|Services\\[^\\]+)", normalized, re.IGNORECASE)
    return match.group(1) if match else normalized
