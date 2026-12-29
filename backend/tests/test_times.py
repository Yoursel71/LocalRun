"""A time without a zone is local time to a browser, so every time must say that it is UTC."""
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from localrun.db import SessionLocal
from localrun.main import app
from localrun.models import NormalizedEvent

from test_detection import create_analysis, event


def test_times_leave_the_api_as_utc():
    analysis_id = create_analysis("times", [event(1, "process", "create", pid=10, name="a.exe", path=r"C:\a.exe", target="a.exe")])
    with TestClient(app) as client:
        summary = client.get(f"/api/analyses/{analysis_id}/summary").json()
        row, = client.get(f"/api/analyses/{analysis_id}/events").json()
        listed = next(item for item in client.get("/api/analyses").json() if item["id"] == analysis_id)
    for value in (summary["first_event"], row["timestamp"], listed["created_at"]):
        assert datetime.fromisoformat(value.replace("Z", "+00:00")).utcoffset() == timedelta(0), value


def test_a_time_with_another_zone_is_not_shifted():
    moment = datetime(2026, 5, 1, 15, 0, tzinfo=timezone(timedelta(hours=3)))
    row = event(1, "process", "create", pid=11, name="b.exe", target="b.exe")
    row.timestamp = moment
    analysis_id = create_analysis("times-zone", [row])
    with SessionLocal() as db:
        assert db.scalar(select(NormalizedEvent.timestamp).where(NormalizedEvent.analysis_id == analysis_id)) == moment
