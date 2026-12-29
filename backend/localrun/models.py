from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, TypeDecorator
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UtcDateTime(TypeDecorator):
    """SQLite drops the time zone, and a browser takes a time without one for local time.
    So every time is stored as UTC and says so when it is read."""
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return value.astimezone(timezone.utc) if value and value.tzinfo else value

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value


class Analysis(Base):
    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    source_name: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)
    root_process_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    events: Mapped[list["NormalizedEvent"]] = relationship(cascade="all, delete-orphan")
    lab_context: Mapped["LabContext | None"] = relationship(cascade="all, delete-orphan", uselist=False)


class LabContext(Base):
    __tablename__ = "lab_contexts"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"), unique=True)
    environment_type: Mapped[str] = mapped_column(String(30), default="unknown")
    hostname: Mapped[str | None] = mapped_column(String(255))
    os_name: Mapped[str | None] = mapped_column(String(255))
    os_build: Mapped[str | None] = mapped_column(String(100))
    network_mode: Mapped[str] = mapped_column(String(30), default="unknown")
    checkpoint_name: Mapped[str | None] = mapped_column(String(255))
    checkpoint_created_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    sysmon_installed: Mapped[bool | None] = mapped_column(Boolean)
    sysmon_running: Mapped[bool | None] = mapped_column(Boolean)
    collector_versions_json: Mapped[str | None] = mapped_column(Text)
    captured_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    raw_json: Mapped[str] = mapped_column(Text)


class NormalizedEvent(Base):
    __tablename__ = "events"
    __table_args__ = (
        Index("idx_events_analysis_id", "analysis_id", "id"),
        Index("idx_events_analysis_ts", "analysis_id", "timestamp"),
        Index("idx_events_analysis_category", "analysis_id", "category"),
        Index("idx_events_analysis_pid", "analysis_id", "process_pid"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"))
    timestamp: Mapped[datetime] = mapped_column(UtcDateTime)
    source: Mapped[str] = mapped_column(String(40))
    category: Mapped[str] = mapped_column(String(40))
    action: Mapped[str] = mapped_column(String(100))
    process_pid: Mapped[int | None] = mapped_column(Integer)
    process_ppid: Mapped[int | None] = mapped_column(Integer)
    process_name: Mapped[str | None] = mapped_column(String(300))
    process_path: Mapped[str | None] = mapped_column(Text)
    target: Mapped[str | None] = mapped_column(Text)
    detail: Mapped[str | None] = mapped_column(Text)
    protocol: Mapped[str | None] = mapped_column(String(30))
    src_ip: Mapped[str | None] = mapped_column(String(80))
    src_port: Mapped[int | None] = mapped_column(Integer)
    dst_ip: Mapped[str | None] = mapped_column(String(80))
    dst_port: Mapped[int | None] = mapped_column(Integer)
    domain: Mapped[str | None] = mapped_column(String(500))
    md5: Mapped[str | None] = mapped_column(String(32))
    sha1: Mapped[str | None] = mapped_column(String(40))
    sha256: Mapped[str | None] = mapped_column(String(64))
    raw_json: Mapped[str | None] = mapped_column(Text)


class AgentSession(Base):
    __tablename__ = "agent_sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(String(36), unique=True, index=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"), unique=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    agent_version: Mapped[str | None] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(20), default="capturing")
    started_at: Mapped[datetime] = mapped_column(UtcDateTime)
    stopped_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    last_seen_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)


class AgentEventReceipt(Base):
    __tablename__ = "agent_event_receipts"
    __table_args__ = (UniqueConstraint("session_id", "event_uid", name="uq_agent_event_receipt"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(String(36), index=True)
    event_uid: Mapped[str] = mapped_column(String(64))


class SandboxRun(Base):
    __tablename__ = "sandbox_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    kind: Mapped[str] = mapped_column(String(20))  # analysis or self_test
    state: Mapped[str] = mapped_column(String(20), index=True)
    session_id: Mapped[str] = mapped_column(String(36))
    analysis_id: Mapped[int | None] = mapped_column(ForeignKey("analyses.id", ondelete="SET NULL"), index=True)
    file_name: Mapped[str | None] = mapped_column(String(200))
    sha256: Mapped[str | None] = mapped_column(String(64))
    size: Mapped[int | None] = mapped_column(Integer)
    duration: Mapped[int] = mapped_column(Integer, default=0)
    boot_id: Mapped[str] = mapped_column(String(64))
    isolation_json: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    deadline_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime)

    def as_dict(self) -> dict:
        return {
            "id": self.id, "kind": self.kind, "state": self.state, "analysis_id": self.analysis_id,
            "file_name": self.file_name, "sha256": self.sha256, "size": self.size, "duration": self.duration,
            "isolation": json.loads(self.isolation_json) if self.isolation_json else [], "error": self.error,
            "created_at": self.created_at, "started_at": self.started_at,
            "deadline_at": self.deadline_at, "finished_at": self.finished_at,
        }
