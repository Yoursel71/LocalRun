from __future__ import annotations

from collections import defaultdict

from ..models import NormalizedEvent
from .models import BehaviorChain, Finding, ProcessRisk, Severity, Verdict

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def severity_for_score(score: int) -> Severity:
    if score >= 80: return "critical"
    if score >= 60: return "high"
    if score >= 40: return "medium"
    if score >= 20: return "low"
    return "info"


def _bounded_score(points: list[int]) -> int:
    probability = 1.0
    for point in sorted(set(points), reverse=True)[:8]:
        probability *= 1 - min(point, 55) / 100
    return min(100, round((1 - probability) * 100))


def score_processes(events: list[NormalizedEvent], findings: list[Finding]) -> list[ProcessRisk]:
    starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    stops = {event.process_pid: event for event in events if event.category == "process" and event.action == "terminate" and event.process_pid}
    hashes_by_path = {(event.target or "").lower(): event.sha256 for event in events if event.category == "file" and event.target and event.sha256}
    by_pid: dict[int, list[Finding]] = defaultdict(list)
    for item in findings:
        if item.process_pid: by_pid[item.process_pid].append(item)
    result: list[ProcessRisk] = []
    for pid in sorted(set(starts) | set(by_pid)):
        process, items = starts.get(pid), by_pid.get(pid, [])
        score = _bounded_score([item.score for item in items if item.score > 2])
        reasons = [{"rule_id": item.rule_id, "title": item.title, "score": item.score, "severity": item.severity, "finding_id": item.id} for item in sorted(items, key=lambda value: -value.score)[:8]]
        result.append(ProcessRisk(
            process_pid=pid, process_name=process.process_name if process else (items[0].process_name if items else None),
            process_path=process.process_path if process else None, parent_process_id=process.process_ppid if process else None,
            command_line=process.target if process else None, start_timestamp=process.timestamp if process else None,
            stop_timestamp=stops[pid].timestamp if pid in stops else None,
            sha256=(process.sha256 if process else None) or hashes_by_path.get((process.process_path or "").lower()) if process else None,
            score=score,
            severity=severity_for_score(score), reasons=reasons, finding_count=len(items),
        ))
    return sorted(result, key=lambda item: (-item.score, item.start_timestamp or starts[next(iter(starts))].timestamp if starts else ""))


def score_verdict(findings: list[Finding], chains: list[BehaviorChain], process_risks: list[ProcessRisk], *, persistence_count: int, network_indicators: int, ioc_count: int) -> Verdict:
    meaningful = sorted((item for item in findings if item.score >= 10), key=lambda item: -item.score)
    strongest_by_rule: dict[str, Finding] = {}
    for item in meaningful:
        if item.rule_id not in strongest_by_rule or item.score > strongest_by_rule[item.rule_id].score:
            strongest_by_rule[item.rule_id] = item
    contributors = sorted(strongest_by_rule.values(), key=lambda item: -item.score)
    weights = (1.0, 0.55, 0.35, 0.2, 0.1, 0.05)
    finding_score = min(100, round(sum(item.score * weights[index] for index, item in enumerate(contributors[:len(weights)]))))
    chain_score = max((chain.score for chain in chains), default=0)
    score = max(finding_score, chain_score)
    if score < 20: level, severity = "Clean / Low activity", "info"
    elif score < 40: level, severity = "Noteworthy", "low"
    elif score < 60: level, severity = "Suspicious", "medium"
    elif score < 80: level, severity = "High risk", "high"
    else: level, severity = "Malicious-like behavior", "critical"
    top = [{"id": item.id, "rule_id": item.rule_id, "title": item.title, "score": item.score, "severity": item.severity} for item in meaningful[:5]]
    explanation = "No high-confidence suspicious behavior was correlated." if not meaningful else f"Score is driven by {len(meaningful)} explainable finding(s) and {len(chains)} correlated behavior chain(s)."
    return Verdict(
        score=score, level=level, severity=severity, explanation=explanation, top_findings=top,
        high_critical_findings=sum(item.severity in {"high", "critical"} for item in findings),
        suspicious_processes=sum(item.score >= 40 for item in process_risks), persistence_findings=persistence_count,
        network_indicators=network_indicators, ioc_count=ioc_count,
    )
