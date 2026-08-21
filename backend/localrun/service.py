from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy.orm import Session

from .models import Analysis, NormalizedEvent
from .schemas import EventCreate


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

