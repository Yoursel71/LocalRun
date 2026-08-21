from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Literal

Severity = Literal["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class Finding:
    id: str
    rule_id: str
    title: str
    description: str
    severity: Severity
    score: int
    category: str
    process_pid: int | None
    process_name: str | None
    target: str | None
    event_ids: list[int]
    timestamp: datetime
    evidence: dict[str, Any] = field(default_factory=dict)
    suppressed_reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BehaviorChain:
    chain_id: str
    score: int
    severity: Severity
    title: str
    description: str
    processes: list[dict[str, Any]]
    event_ids: list[int]
    findings: list[str]
    started_at: datetime
    ended_at: datetime

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ProcessRisk:
    process_pid: int
    process_name: str | None
    process_path: str | None
    parent_process_id: int | None
    command_line: str | None
    start_timestamp: datetime | None
    stop_timestamp: datetime | None
    sha256: str | None
    score: int
    severity: Severity
    reasons: list[dict[str, Any]]
    finding_count: int
    trust_score: int = 50
    trusted_context: list[str] = field(default_factory=list)
    suspicious_context: list[str] = field(default_factory=list)
    signed: bool | None = None
    signature_valid: str = "unknown"
    signer_subject: str | None = None
    publisher: str | None = None
    sample_tree: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Verdict:
    score: int
    level: str
    severity: Severity
    explanation: str
    top_findings: list[dict[str, Any]]
    high_critical_findings: int
    suspicious_processes: int
    persistence_findings: int
    network_indicators: int
    ioc_count: int
    confidence: Literal["low", "medium", "high"] = "low"
    suppressed_findings: int = 0
    primary_reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
