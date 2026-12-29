from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from ..models import NormalizedEvent
from .models import BehaviorChain, Finding
from .rules import RuleSpec, collapse_findings, finding, stable_id
from .scoring import severity_for_score

CORRELATION_SPECS = {
    "FILE_DROP_EXECUTED": RuleSpec("FILE_DROP_EXECUTED", "Newly dropped executable was launched", "An executable was created and then launched from the same path within five minutes.", "high", 38, "process"),
    "FILE_RENAME_EXECUTED": RuleSpec("FILE_RENAME_EXECUTED", "Renamed executable was launched", "An executable path was observed in a rename event shortly before process creation.", "medium", 26, "file"),
    "EXECUTABLE_QUICK_DELETE": RuleSpec("EXECUTABLE_QUICK_DELETE", "Executable deleted shortly after launch", "A launched executable was deleted from disk shortly afterward.", "medium", 24, "file"),
    "PROCESS_QUICK_NETWORK": RuleSpec("PROCESS_QUICK_NETWORK", "Process connected shortly after launch", "A process made a network connection within thirty seconds of starting.", "low", 12, "network"),
    "DROPPED_EXEC_NETWORK": RuleSpec("DROPPED_EXEC_NETWORK", "Newly dropped executable established network access", "A recently created and launched executable contacted a remote endpoint.", "high", 36, "network"),
    "DNS_NETWORK_CORRELATION": RuleSpec("DNS_NETWORK_CORRELATION", "DNS query followed by network connection", "A process queried DNS and then connected within sixty seconds.", "low", 10, "network"),
    "CRED_STORE_ACCESS_THEN_EGRESS": RuleSpec("CRED_STORE_ACCESS_THEN_EGRESS", "Credential store access followed by network egress", "A process that accessed saved credentials, app sign-in files, or a wallet made a network connection shortly afterward.", "high", 44, "network"),
    "DOWNLOAD_DROP_EXECUTE": RuleSpec("DOWNLOAD_DROP_EXECUTE", "Downloaded content was dropped and executed", "A built-in download tool ran shortly before a file was created and then launched from the same path.", "high", 42, "process"),
}


def _path(value: str | None) -> str:
    return (value or "").strip().replace("/", "\\").lower()


def _seconds(first: datetime, second: datetime) -> float:
    return (second - first).total_seconds()


def correlate(events: list[NormalizedEvent], atomic_findings: list[Finding], root_pid: int | None = None) -> tuple[list[Finding], list[BehaviorChain]]:
    process_starts = [event for event in events if event.category == "process" and event.action == "create"]
    file_creates = defaultdict(list)
    file_renames = defaultdict(list)
    file_deletes = defaultdict(list)
    networks = defaultdict(list)
    dns = defaultdict(list)
    for event in events:
        if event.category == "file":
            target = _path(event.target)
            if event.action == "create": file_creates[target].append(event)
            elif event.action == "rename": file_renames[target].append(event)
            elif event.action == "delete": file_deletes[target].append(event)
        elif event.category == "network": networks[event.process_pid].append(event)
        elif event.category == "dns" or event.protocol == "dns" or event.action in {"dns_query", "query"}:
            dns[event.process_pid].append(event)

    download_findings = sorted((item for item in atomic_findings if item.rule_id == "DOWNLOAD_TOOL_EXEC"), key=lambda item: item.timestamp)

    correlated: list[Finding] = []
    dropped_by_pid: dict[int, Finding] = {}
    for process in process_starts:
        image = _path(process.process_path)
        creates = [event for event in file_creates.get(image, []) if 0 <= _seconds(event.timestamp, process.timestamp) <= 300]
        if creates:
            source = creates[-1]
            item = finding(CORRELATION_SPECS["FILE_DROP_EXECUTED"], process, target=process.process_path, evidence={"created_at": source.timestamp, "executed_at": process.timestamp, "sha256": source.sha256}, event_ids=[source.id, process.id])
            correlated.append(item)
            if process.process_pid: dropped_by_pid[process.process_pid] = item
            download_candidates = [dl for dl in download_findings if 0 <= _seconds(dl.timestamp, source.timestamp) <= 300]
            if download_candidates:
                dl = download_candidates[-1]
                correlated.append(finding(CORRELATION_SPECS["DOWNLOAD_DROP_EXECUTE"], process, target=process.process_path, evidence={"download_tool": dl.process_name, "dropped_path": process.process_path}, event_ids=sorted(set(dl.event_ids + [source.id, process.id]))))
        renames = [event for event in file_renames.get(image, []) if 0 <= _seconds(event.timestamp, process.timestamp) <= 120]
        if renames:
            source = renames[-1]
            correlated.append(finding(CORRELATION_SPECS["FILE_RENAME_EXECUTED"], process, target=process.process_path, evidence={"renamed_at": source.timestamp}, event_ids=[source.id, process.id]))
        deletes = [event for event in file_deletes.get(image, []) if 0 <= _seconds(process.timestamp, event.timestamp) <= 120]
        if deletes:
            deleted = deletes[0]
            correlated.append(finding(CORRELATION_SPECS["EXECUTABLE_QUICK_DELETE"], deleted, target=process.process_path, evidence={"executed_at": process.timestamp, "deleted_at": deleted.timestamp}, event_ids=[process.id, deleted.id]))

        for network in networks.get(process.process_pid, []):
            elapsed = _seconds(process.timestamp, network.timestamp)
            if 0 <= elapsed <= 30:
                correlated.append(finding(CORRELATION_SPECS["PROCESS_QUICK_NETWORK"], network, target=f"{network.dst_ip}:{network.dst_port or ''}", evidence={"seconds_after_launch": round(elapsed, 3)}, event_ids=[process.id, network.id]))
                if process.process_pid in dropped_by_pid:
                    drop = dropped_by_pid[process.process_pid]
                    correlated.append(finding(CORRELATION_SPECS["DROPPED_EXEC_NETWORK"], network, target=f"{network.dst_ip}:{network.dst_port or ''}", evidence={"process_path": process.process_path}, event_ids=sorted(set(drop.event_ids + [network.id]))))

    for pid, queries in dns.items():
        for network in networks.get(pid, []):
            candidates = [query for query in queries if 0 <= _seconds(query.timestamp, network.timestamp) <= 60]
            if candidates:
                query = candidates[-1]
                correlated.append(finding(CORRELATION_SPECS["DNS_NETWORK_CORRELATION"], network, target=network.domain or network.dst_ip, evidence={"domain": query.domain, "remote_ip": network.dst_ip}, event_ids=[query.id, network.id]))
                break

    for item in atomic_findings:
        if item.category != "credential_access" or not item.process_pid:
            continue
        for network in networks.get(item.process_pid, []):
            elapsed = _seconds(item.timestamp, network.timestamp)
            if 0 <= elapsed <= 120:
                correlated.append(finding(CORRELATION_SPECS["CRED_STORE_ACCESS_THEN_EGRESS"], network, target=f"{network.dst_ip}:{network.dst_port or ''}", evidence={"credential_finding": item.rule_id, "seconds_after_access": round(elapsed, 3)}, event_ids=sorted(set(item.event_ids + [network.id]))))
                break

    all_findings = collapse_findings(atomic_findings + correlated)
    chains = build_chains(events, all_findings, root_pid)
    return all_findings, chains


def build_chains(events: list[NormalizedEvent], findings: list[Finding], root_pid: int | None = None) -> list[BehaviorChain]:
    processes = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    parent_by_pid = {pid: event.process_ppid for pid, event in processes.items()}
    meaningful_pids = {item.process_pid for item in findings if item.process_pid and item.score >= 10}

    def descends_from(pid: int, ancestor: int) -> bool:
        seen: set[int] = set()
        while pid not in seen:
            if pid == ancestor: return True
            seen.add(pid)
            parent = parent_by_pid.get(pid)
            if not parent: return False
            pid = parent
        return False

    def anchor(pid: int) -> int:
        if root_pid and (descends_from(pid, root_pid) or descends_from(root_pid, pid)): return root_pid
        seen: set[int] = set()
        while pid not in seen:
            seen.add(pid)
            parent = parent_by_pid.get(pid)
            if not parent or parent not in meaningful_pids: return pid
            pid = parent
        return pid

    by_pid: dict[int, list[Finding]] = defaultdict(list)
    for item in findings:
        if item.process_pid: by_pid[anchor(item.process_pid)].append(item)
    chains: list[BehaviorChain] = []
    for pid, items in by_pid.items():
        meaningful = [item for item in items if item.score >= 10]
        strongest_by_rule: dict[str, Finding] = {}
        for item in meaningful:
            if item.rule_id not in strongest_by_rule or item.score > strongest_by_rule[item.rule_id].score:
                strongest_by_rule[item.rule_id] = item
        meaningful = list(strongest_by_rule.values())
        categories = {item.category for item in meaningful}
        if len(meaningful) < 2 or len(categories) < 2:
            continue
        weak_context = {"PROCESS_QUICK_NETWORK", "DNS_NETWORK_CORRELATION", "UNCOMMON_DEST_PORT", "REPEATED_DNS", "REGULAR_BEACON_INTERVAL"}
        strong_rules = {item.rule_id for item in meaningful if item.rule_id not in weak_context}
        if len(strong_rules) < 2:
            continue
        scores = sorted((item.score for item in meaningful), reverse=True)
        score = min(100, round(10 + scores[0] + sum(scores[1:4]) * 0.35 + (len(categories) - 1) * 5))
        rule_ids = {item.rule_id for item in meaningful}
        if {"FILE_DROP_EXECUTED", "DROPPED_EXEC_NETWORK"} <= rule_ids:
            title = "Dropped executable launched and established network access"
        elif "REG_PERSISTENCE" in rule_ids and any(item.category == "network" and item.score >= 30 for item in meaningful):
            title = "Process established persistence and network access"
        elif any(rule.startswith("OFFICE_") or rule.startswith("BROWSER_") for rule in rule_ids):
            title = "Suspicious parent-child execution chain with follow-on activity"
        else:
            title = "Correlated suspicious behavior across telemetry categories"
        event_ids = sorted({event_id for item in meaningful for event_id in item.event_ids})
        started, ended = min(item.timestamp for item in meaningful), max(item.timestamp for item in meaningful)
        involved_pids = {item.process_pid for item in meaningful if item.process_pid}
        if pid in processes: involved_pids.add(pid)
        ordered_processes = sorted(
            (processes[value] for value in involved_pids if value in processes),
            key=lambda event: event.timestamp,
        )
        process = processes.get(pid) or (ordered_processes[0] if ordered_processes else None)
        chains.append(BehaviorChain(
            chain_id=stable_id("chain", pid, *event_ids), score=score, severity=severity_for_score(score),
            title=title, description=f"{len(meaningful)} findings across {len(categories)} categories are associated with the same process.",
            processes=[{"pid": row.process_pid, "name": row.process_name, "path": row.process_path} for row in ordered_processes]
            or [{"pid": pid, "name": process.process_name if process else meaningful[0].process_name, "path": process.process_path if process else None}],
            event_ids=event_ids, findings=[item.id for item in meaningful], started_at=started, ended_at=ended,
        ))
    return sorted(chains, key=lambda chain: (-chain.score, chain.started_at))
