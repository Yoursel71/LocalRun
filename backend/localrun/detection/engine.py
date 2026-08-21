from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
import os
from threading import Lock, RLock
from time import perf_counter
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..models import NormalizedEvent
from .correlations import correlate
from .models import BehaviorChain, Finding, ProcessRisk, Verdict
from .rules import HIGH_INTEREST_EXTENSIONS, evaluate_rules, persistence_kind
from .scoring import SEVERITY_ORDER, score_processes, score_verdict


@dataclass(frozen=True)
class DetectionResult:
    findings: list[Finding]
    chains: list[BehaviorChain]
    process_risks: list[ProcessRisk]
    verdict: Verdict
    iocs: list[dict[str, Any]]
    raw_event_count: int
    normalized_event_count: int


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


def _ioc_rows(events: list[NormalizedEvent], findings: list[Finding], risks: list[ProcessRisk]) -> list[dict[str, Any]]:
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
        })
        row["first_seen"] = min(row["first_seen"], event.timestamp)
        row["last_seen"] = max(row["last_seen"], event.timestamp)
        if event.process_pid:
            risk = risk_by_pid.get(event.process_pid)
            row["processes"].add((event.process_pid, event.process_name or (risk.process_name if risk else None)))
        row["finding_ids"].update(item.id for item in related)
        if SEVERITY_ORDER[severity] > SEVERITY_ORDER[row["risk_level"]]: row["risk_level"] = severity

    for event in events:
        add("sha256", event.sha256, event)
        add("domain", event.domain, event)
        add("ip", event.dst_ip, event)
        if event.dst_port: add("port", event.dst_port, event)
        if event.category == "process" and event.action == "create" and event.process_path and any(event.process_path.lower().endswith(ext) for ext in HIGH_INTEREST_EXTENSIONS):
            add("executable_path", event.process_path, event)
        if event.category in {"registry", "persistence"} and event.target and persistence_kind(event.target):
            add("registry_key", event.target, event)
    result = []
    for row in values.values():
        result.append({
            **row, "processes": [{"pid": pid, "name": name} for pid, name in sorted(row["processes"], key=lambda value: (value[0], value[1] or ""))],
            "finding_count": len(row["finding_ids"]), "finding_ids": sorted(row["finding_ids"]),
        })
    return sorted(result, key=lambda row: (-SEVERITY_ORDER[row["risk_level"]], row["type"], row["value"].lower()))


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
        atomic = evaluate_rules(events)
        findings, chains = correlate(events, atomic)
        process_risks = score_processes(events, findings)
        iocs = _ioc_rows(events, findings, process_risks)
        persistence_count = sum(item.category == "persistence" for item in findings)
        network_indicators = len({(event.dst_ip, event.dst_port, event.domain) for event in events if event.category == "network" or event.domain})
        verdict = score_verdict(findings, chains, process_risks, persistence_count=persistence_count, network_indicators=network_indicators, ioc_count=len(iocs))
        result = DetectionResult(findings, chains, process_risks, verdict, iocs, raw_event_count, len(events))
        with _cache_lock:
            _cache[analysis_id] = (generation, result)
            if len(_cache) > 32:
                oldest = next(iter(_cache))
                _cache.pop(oldest)
        _perf_log(started, False)
        return result, False


def analyze(db: Session, analysis_id: int) -> DetectionResult:
    return analyze_with_cache_status(db, analysis_id)[0]
