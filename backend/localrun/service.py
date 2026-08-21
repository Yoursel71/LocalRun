from __future__ import annotations

import json
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AgentEventReceipt, AgentSession, Analysis, NormalizedEvent
from .schemas import AgentEvent, EventCreate


def store_analysis(db: Session, name: str, source_name: str, events: Iterable[EventCreate]) -> Analysis:
    analysis = Analysis(name=name, source_name=source_name)
    db.add(analysis)
    db.flush()
    db.add_all(
        NormalizedEvent(analysis_id=analysis.id, **event.model_dump())
        for event in events
    )
    db.commit()
    db.refresh(analysis)
    return analysis


def store_agent_events(db: Session, session: AgentSession, events: list[AgentEvent]) -> tuple[int, int]:
    event_ids = [event.event_id for event in events]
    existing = set(db.scalars(
        select(AgentEventReceipt.event_uid).where(
            AgentEventReceipt.session_id == session.session_id,
            AgentEventReceipt.event_uid.in_(event_ids),
        )
    ).all())
    accepted = 0
    for event in events:
        if event.event_id in existing:
            continue
        metadata = dict(event.metadata)
        if event.command_line:
            metadata.setdefault("command_line", event.command_line)
        target = event.registry_key or event.path
        if event.category == "process" and event.command_line:
            target = event.command_line
        db.add(NormalizedEvent(
            analysis_id=session.analysis_id, timestamp=event.timestamp, source="native-agent",
            category=event.category, action=event.action, process_pid=event.process_id,
            process_ppid=event.parent_process_id, process_name=event.process_name,
            process_path=event.path if event.category == "process" else None, target=target,
            detail=json.dumps(metadata, separators=(",", ":")) if metadata else None,
            protocol=event.protocol, src_ip=event.local_ip, src_port=event.local_port,
            dst_ip=event.remote_ip, dst_port=event.remote_port, domain=event.domain,
            md5=event.md5, sha1=event.sha1, sha256=event.sha256,
            raw_json=event.model_dump_json(),
        ))
        db.add(AgentEventReceipt(session_id=session.session_id, event_uid=event.event_id))
        existing.add(event.event_id)
        accepted += 1
    return accepted, len(events) - accepted

