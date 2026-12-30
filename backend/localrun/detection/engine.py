from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
import os
from pathlib import Path
from threading import Lock, RLock
from time import perf_counter
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..models import Analysis, NormalizedEvent, SandboxRun
from ..yara import get_yara_engine
from .behaviors import evaluate_behaviors, remote_access_findings
from .baseline import BOOT_CHAIN, build_process_trust, is_browser, is_user_writable, suppress_background_findings
from .classification import CategorySignal, classify_categories
from .correlations import build_chains, correlate
from .models import BehaviorChain, Finding, ProcessRisk, Verdict
from .profiles import ProcessProfile, build_process_profiles
from .rules import HIGH_INTEREST_EXTENSIONS, evaluate_rules, event_persistence_kind, stable_id
from .scoring import SEVERITY_ORDER, score_processes, score_verdict, severity_for_score
from .story import Story, build_story
from .windows_noise import normal_windows_processes, suppress_windows_housekeeping


@dataclass(frozen=True)
class DetectionResult:
    findings: list[Finding]
    suppressed_findings: list[Finding]
    chains: list[BehaviorChain]
    process_risks: list[ProcessRisk]
    verdict: Verdict
    iocs: list[dict[str, Any]]
    raw_event_count: int
    normalized_event_count: int
    trust_contexts: dict[int, dict[str, Any]]
    process_groups: list[dict[str, Any]]
    root_process: dict[str, Any] | None
    yara_matches: list[dict[str, Any]]
    yara_status: dict[str, Any]
    process_profiles: list[ProcessProfile]
    category_signals: list[CategorySignal]
    story: Story


_cache: dict[int, tuple[int, DetectionResult]] = {}
_cache_lock = RLock()
_analysis_locks: dict[int, Lock] = {}


def _event_generation(db: Session, analysis_id: int) -> int:
    # Events are append-only. The latest ID therefore changes for every ingest
    # without requiring COUNT(*) to scan a large analysis on cache hits.
    maximum = db.scalar(
        select(func.max(NormalizedEvent.id)).where(
            NormalizedEvent.analysis_id == analysis_id
        )
    )
    return int(maximum or 0)


def _analysis_lock(analysis_id: int) -> Lock:
    with _cache_lock:
        return _analysis_locks.setdefault(analysis_id, Lock())


def invalidate_analysis_cache(analysis_id: int) -> None:
    with _cache_lock: _cache.pop(analysis_id, None)


def _perf_log(started: float, cache_hit: bool) -> None:
    if os.getenv("LOCALRUN_PERF_LOG", "").lower() not in {"1", "true", "yes", "on"}:
        return
    elapsed = (perf_counter() - started) * 1000
    print(f"[perf] triage analyze: {elapsed:.0f}ms cache={'hit' if cache_hit else 'miss'}")


def _bucket(event: NormalizedEvent) -> int:
    timestamp = event.timestamp
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return int(timestamp.timestamp() * 20)  # 50 ms windows


def normalize_for_detection(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """Reduce detection noise without modifying or deleting stored raw telemetry."""
    normalized: list[NormalizedEvent] = []
    seen: set[tuple[Any, ...]] = set()
    for event in events:
        detail = (event.detail or "").lower()
        if event.category == "registry" and any(noise in detail for noise in ("kcbcreate", "kcbdelete", "registry/open", "registry/query")):
            continue
        key = (
            _bucket(event), event.category, event.action, event.process_pid,
            (event.target or "").lower(), event.domain, event.dst_ip, event.dst_port,
        )
        if key in seen:
            continue
        seen.add(key)
        normalized.append(event)
    return normalized


def _ioc_rows(
    events: list[NormalizedEvent], findings: list[Finding], risks: list[ProcessRisk],
    sample_pids: set[int], yara_matches: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    risk_by_pid = {item.process_pid: item for item in risks}
    finding_by_event: dict[int, list[Finding]] = {}
    for item in findings:
        for event_id in item.event_ids:
            finding_by_event.setdefault(event_id, []).append(item)
    values: dict[tuple[str, str], dict[str, Any]] = {}

    def add(kind: str, value: str | int | None, event: NormalizedEvent) -> None:
        if value in (None, ""): return
        text = str(value)
        key = (kind, text.lower())
        related = finding_by_event.get(event.id, [])
        severity = max((item.severity for item in related), key=lambda item: SEVERITY_ORDER[item], default="info")
        row = values.setdefault(key, {
            "type": kind, "value": text, "first_seen": event.timestamp, "last_seen": event.timestamp,
            "processes": set(), "finding_ids": set(), "risk_level": severity,
            "connection_count": 0, "sample_tree": False, "signers": set(), "yara_matches": [],
        })
        row["first_seen"] = min(row["first_seen"], event.timestamp)
        row["last_seen"] = max(row["last_seen"], event.timestamp)
        if event.process_pid:
            risk = risk_by_pid.get(event.process_pid)
            row["processes"].add((event.process_pid, event.process_name or (risk.process_name if risk else None)))
            row["sample_tree"] = row["sample_tree"] or event.process_pid in sample_pids
            if risk and (risk.publisher or risk.signer_subject): row["signers"].add(risk.publisher or risk.signer_subject)
        if event.category == "network": row["connection_count"] += 1
        row["finding_ids"].update(item.id for item in related)
        if SEVERITY_ORDER[severity] > SEVERITY_ORDER[row["risk_level"]]: row["risk_level"] = severity

    for event in events:
        add("sha256", event.sha256, event)
        add("domain", event.domain, event)
        add("ip", event.dst_ip, event)
        if event.dst_port: add("port", event.dst_port, event)
        if event.category == "process" and event.action == "create" and event.process_path and any(event.process_path.lower().endswith(ext) for ext in HIGH_INTEREST_EXTENSIONS):
            add("executable_path", event.process_path, event)
        if event.category in {"registry", "persistence"} and event.target and event_persistence_kind(event):
            add("registry_key", event.target, event)
    result = []
    yara_by_hash: dict[str, list[dict[str, Any]]] = {}
    for match in yara_matches: yara_by_hash.setdefault(str(match.get("sha256", "")).lower(), []).append(match)
    for row in values.values():
        result.append({
            **row, "processes": [{"pid": pid, "name": name} for pid, name in sorted(row["processes"], key=lambda value: (value[0], value[1] or ""))],
            "finding_count": len(row["finding_ids"]), "finding_ids": sorted(row["finding_ids"]),
            "signers": sorted(row["signers"]),
            "yara_matches": yara_by_hash.get(row["value"].lower(), []) if row["type"] == "sha256" else [],
        })
    return sorted(result, key=lambda row: (-SEVERITY_ORDER[row["risk_level"]], row["type"], row["value"].lower()))


def _root_context(events: list[NormalizedEvent], explicit_pid: int | None, trust: dict[int, Any], windows_pids: set[int]) -> tuple[dict[str, Any] | None, set[int]]:
    starts = {event.process_pid: event for event in events if event.category == "process" and event.action == "create" and event.process_pid}
    root_pid = explicit_pid if explicit_pid in starts else None
    if explicit_pid and explicit_pid % 4 == 0:
        # The agent numbers a later owner of the same PID +1, +2, +3. The sandbox runner knows
        # only the PID; the process that it started itself is the one it means.
        opened = (pid for pid in range(explicit_pid, explicit_pid + 4) if pid in starts and (parent := starts.get(starts[pid].process_ppid)) and (parent.process_name or "").lower() == "localrun.runner.exe")
        root_pid = next(opened, root_pid)
    inferred = False
    if root_pid is None:
        candidates = []
        for event in starts.values():
            context = trust.get(event.process_pid)
            name = (event.process_name or "").lower()
            # The OS boot chain is never the analyzed sample, even if a rule fired on it.
            # Nor is a verified Windows file: catalog-signed ones can be reported unsigned.
            if name in BOOT_CHAIN or event.process_pid in windows_pids or (context and "os_baseline_process" in context.trusted_context):
                continue
            score = (25 if is_user_writable(event.process_path) else 0) + (20 if context and context.signed is False else 0)
            score += (15 if context and context.suspicious_context else 0)
            if score: candidates.append((score, -event.timestamp.timestamp(), event.process_pid))
        if candidates: root_pid = max(candidates)[2]; inferred = True
    if root_pid is None: return None, set()
    if inferred:
        # ANY.RUN-style root: climb from the strongest candidate to the top of its
        # chain so a winword -> powershell -> payload family is captured whole.
        # Launchers (boot chain, explorer, browsers, OS baseline) end the climb.
        climbed: set[int] = set()
        while True:
            parent = starts.get(starts[root_pid].process_ppid or -1)
            if parent is None or parent.process_pid in climbed: break
            parent_name = (parent.process_name or "").lower()
            parent_context = trust.get(parent.process_pid)
            if parent_name in BOOT_CHAIN or parent_name in {"explorer.exe", "userinit.exe"} or is_browser(parent_name) or parent.process_pid in windows_pids:
                break
            if parent_context and "os_baseline_process" in parent_context.trusted_context:
                break
            climbed.add(parent.process_pid); root_pid = parent.process_pid
    children: dict[int, list[int]] = {}
    for event in starts.values():
        if event.process_ppid: children.setdefault(event.process_ppid, []).append(event.process_pid)
    family, pending = set(), [root_pid]
    while pending:
        pid = pending.pop()
        if pid in family: continue
        family.add(pid); pending.extend(children.get(pid, []))
    event = starts[root_pid]
    return {"pid": root_pid, "name": event.process_name, "path": event.process_path, "inferred": inferred}, family


def _scan_yara(events: list[NormalizedEvent], sample_pids: set[int]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    engine = get_yara_engine()
    matches: list[dict[str, Any]] = []
    seen: set[str] = set()
    candidates = [event for event in events if event.category == "file" and event.target and Path(event.target).suffix.lower() in HIGH_INTEREST_EXTENSIONS]
    candidates.sort(key=lambda event: (event.process_pid not in sample_pids, not is_user_writable(event.target), Path(event.target or "").suffix.lower() == ".dll", event.timestamp))
    for event in candidates[:1000]:
        if len(seen) >= 64: break
        path = str(event.target)
        key = (event.sha256 or path).lower()
        if key in seen or not Path(path).is_file(): continue
        seen.add(key)
        for match in engine.scan_file(path, event.sha256):
            matches.append({**match, "process_pid": event.process_pid, "event_id": event.id})
    return matches, engine.status()


def _yara_findings(matches: list[dict[str, Any]], events: list[NormalizedEvent]) -> list[Finding]:
    by_id = {event.id: event for event in events}
    result: list[Finding] = []
    for match in matches:
        event = by_id.get(match.get("event_id"))
        if not event: continue
        score = int(match.get("score", 35))
        result.append(Finding(
            id=stable_id("YARA_MATCH", match.get("sha256"), match.get("rule")), rule_id="YARA_MATCH",
            title=f"YARA match: {match.get('rule')}", description=str(match.get("meta", {}).get("description", "A defensive YARA rule matched this artifact.")),
            severity=severity_for_score(score), score=score, category="yara", process_pid=event.process_pid,
            process_name=event.process_name, target=event.target, event_ids=[event.id], timestamp=event.timestamp,
            evidence=match,
        ))
    return result


def _process_groups(events: list[NormalizedEvent], risks: list[ProcessRisk]) -> list[dict[str, Any]]:
    starts = [event for event in events if event.category == "process" and event.action == "create" and event.process_pid]
    counts: dict[int, int] = {}
    for event in events:
        if event.process_pid: counts[event.process_pid] = counts.get(event.process_pid, 0) + 1
    risk_by_pid = {risk.process_pid: risk for risk in risks}
    groups: dict[str, dict[str, Any]] = {}
    for event in starts:
        risk = risk_by_pid.get(event.process_pid)
        suspicious = bool(risk and risk.score >= 40)
        name = (event.process_name or "process").lower()
        groupable = not suspicious and (is_browser(name) or name in {"svchost.exe", "runtimebroker.exe", "searchapp.exe"} or (risk and risk.trust_score >= 75))
        key = name if groupable else f"pid:{event.process_pid}"
        row = groups.setdefault(key, {"name": event.process_name, "pids": [], "instance_count": 0, "event_count": 0, "high_risk_findings": 0, "trusted": groupable, "breakout": not groupable})
        row["pids"].append(event.process_pid); row["instance_count"] += 1; row["event_count"] += counts.get(event.process_pid, 0)
        if risk: row["high_risk_findings"] += sum(reason["severity"] in {"high", "critical"} for reason in risk.reasons)
    return sorted(groups.values(), key=lambda row: (row["breakout"], -row["event_count"], (row["name"] or "").lower()))


def analyze_with_cache_status(db: Session, analysis_id: int) -> tuple[DetectionResult, bool]:
    started = perf_counter()
    generation = _event_generation(db, analysis_id)
    with _cache_lock:
        cached = _cache.get(analysis_id)
        if cached and cached[0] == generation:
            _perf_log(started, True)
            return cached[1], True

    # Only one request computes a generation. Concurrent legacy endpoints wait
    # and reuse that result instead of scanning the same analysis in parallel.
    with _analysis_lock(analysis_id):
        generation = _event_generation(db, analysis_id)
        with _cache_lock:
            cached = _cache.get(analysis_id)
            if cached and cached[0] == generation:
                _perf_log(started, True)
                return cached[1], True

        detail = func.lower(func.coalesce(NormalizedEvent.detail, ""))
        low_value_registry = (
            (NormalizedEvent.category == "registry")
            & or_(
                detail.like("%kcbcreate%"), detail.like("%kcbdelete%"),
                detail.like("%registry/open%"), detail.like("%registry/query%"),
                detail.like("%registry/enumerate%"),
            )
        )
        raw = list(db.scalars(
            select(NormalizedEvent).where(
                NormalizedEvent.analysis_id == analysis_id,
                ~low_value_registry,
            ).order_by(NormalizedEvent.timestamp, NormalizedEvent.id)
        ).all())
        raw_event_count = db.scalar(
            select(func.count(NormalizedEvent.id)).where(
                NormalizedEvent.analysis_id == analysis_id
            )
        ) or 0
        events = normalize_for_detection(raw)
        trust = build_process_trust(events)
        analysis = db.get(Analysis, analysis_id)
        # Hiding a row needs a clean identity. Silencing a finding needs more: the parent or
        # the signature must have been seen, not merely be free of contradictions.
        windows_pids = {
            pid for pid, basis in normal_windows_processes(events, [], trust, set()).items()
            if basis["parent"] != "parent not recorded" or basis["signature"] == "Microsoft signature valid"
        }
        root_process, sample_pids = _root_context(events, analysis.root_process_pid if analysis else None, trust, windows_pids)
        # In a sandbox run the paths belong to the guest, and the sample chooses them.
        # Opening them here would read files of this computer that only share the name.
        from_guest = db.scalar(select(SandboxRun.id).where(SandboxRun.analysis_id == analysis_id).limit(1)) is not None
        yara_matches, yara_status = _scan_yara([] if from_guest else events, sample_pids)
        root_pid = root_process["pid"] if root_process else None
        atomic = evaluate_rules(events, trust, root_process, read_files=not from_guest) + evaluate_behaviors(events, trust, sample_pids, windows_pids) + _yara_findings(yara_matches, events)
        all_findings, _ = correlate(events, atomic, root_pid)
        all_findings, housekeeping = suppress_windows_housekeeping(events, all_findings, trust, windows_pids, sample_pids, root_pid)
        findings, suppressed = suppress_background_findings(all_findings, trust, events, sample_pids)
        suppressed += housekeeping
        findings += remote_access_findings(events, findings)
        chains = build_chains(events, findings, root_pid)
        process_risks = score_processes(events, findings, trust, sample_pids)
        category_signals = classify_categories(chains, findings, process_risks)
        normal_windows = normal_windows_processes(events, findings, trust, sample_pids)
        profiles = build_process_profiles(events, findings, suppressed, trust, process_risks, sample_pids, root_pid, yara_matches, normal_windows)
        story = build_story(events, findings, root_pid, sample_pids, len(normal_windows), raw_event_count)
        iocs = _ioc_rows(events, findings, process_risks, sample_pids, yara_matches)
        persistence_count = sum(item.category == "persistence" for item in findings)
        network_indicators = len({(event.dst_ip, event.dst_port, event.domain) for event in events if event.category == "network" or event.domain})
        verdict = score_verdict(findings, chains, process_risks, persistence_count=persistence_count, network_indicators=network_indicators, ioc_count=len(iocs), suppressed_count=len(suppressed), yara_matches=yara_matches)
        result = DetectionResult(
            findings, suppressed, chains, process_risks, verdict, iocs, raw_event_count, len(events),
            {pid: item.as_dict() for pid, item in trust.items()}, _process_groups(events, process_risks),
            root_process, yara_matches, yara_status, profiles, category_signals, story,
        )
        with _cache_lock:
            _cache[analysis_id] = (generation, result)
            if len(_cache) > 32:
                oldest = next(iter(_cache))
                _cache.pop(oldest)
        _perf_log(started, False)
        return result, False


def analyze(db: Session, analysis_id: int) -> DetectionResult:
    return analyze_with_cache_status(db, analysis_id)[0]
