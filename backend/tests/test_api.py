from fastapi.testclient import TestClient
from datetime import datetime, timezone
from uuid import uuid4

from localrun.main import app


def test_demo_api():
    with TestClient(app) as client:
        analyses = client.get("/api/analyses")
        assert analyses.status_code == 200
        assert analyses.json()
        analysis_id = analyses.json()[0]["id"]
        summary = client.get(f"/api/analyses/{analysis_id}/summary")
        assert summary.status_code == 200
        assert summary.json()["total_events"] > 0


def test_rejects_unknown_upload():
    with TestClient(app) as client:
        response = client.post("/api/ingest", files={"file": ("sample.exe", b"MZ")})
        assert response.status_code == 415


def test_lab_context_readiness():
    with TestClient(app) as client:
        analysis_id = client.get("/api/analyses").json()[0]["id"]
        payload = {
            "schema": "localrun.lab-context/v1", "environment_type": "hyper-v",
            "hostname": "LAB-WIN11", "network_mode": "external",
            "checkpoint_name": "clean-baseline", "sysmon_installed": True, "sysmon_running": True,
        }
        response = client.put(f"/api/analyses/{analysis_id}/lab-context", json=payload)
        assert response.status_code == 200
        assert response.json()["checks"]["isolation"] == "warn"
        assert response.json()["overall"] == "review"


def test_rejects_unknown_lab_context_schema():
    with TestClient(app) as client:
        analysis_id = client.get("/api/analyses").json()[0]["id"]
        response = client.put(f"/api/analyses/{analysis_id}/lab-context", json={"schema": "unknown/v1"})
        assert response.status_code == 422


def test_native_agent_session_ingest_and_deduplicate():
    session_id = str(uuid4())
    now = datetime.now(timezone.utc).isoformat()
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        started = client.post("/api/agent/sessions", json={
            "session_id": session_id, "hostname": "LAB-WIN11",
            "agent_version": "0.1.0", "started_at": now,
        })
        assert started.status_code == 200
        analysis_id = started.json()["id"]
        batch = {"session_id": session_id, "events": [{
            "event_id": "event-1", "timestamp": now, "category": "process", "action": "create",
            "process_id": 4242, "parent_process_id": 100, "process_name": "example.exe",
            "command_line": "example.exe --benign-test", "path": "C:\\Lab\\example.exe",
        }]}
        first = client.post("/api/agent/events", json=batch)
        second = client.post("/api/agent/events", json=batch)
        assert first.json()["accepted"] == 1
        assert second.json()["duplicates"] == 1
        triage_before = client.get(f"/api/analyses/{analysis_id}/triage").json()
        follow_up = {"session_id": session_id, "events": [{
            "event_id": "event-2", "timestamp": now, "category": "file", "action": "write",
            "process_id": 4242, "process_name": "example.exe", "path": "C:\\Lab\\notes.txt",
        }]}
        assert client.post("/api/agent/events", json=follow_up).json()["accepted"] == 1
        triage_after = client.get(f"/api/analyses/{analysis_id}/triage").json()
        assert triage_after["raw_event_count"] == triage_before["raw_event_count"] + 1
        processes = client.get(f"/api/analyses/{analysis_id}/processes").json()
        assert processes[0]["pid"] == 4242
        assert processes[0]["command_line"] == "example.exe --benign-test"
        assert client.get(f"/api/analyses/{analysis_id}/lab-context").json()["safety"]["agent_version"] == "0.1.0"
        stopped = client.post(f"/api/agent/sessions/{session_id}/stop", json={"stopped_at": now})
        assert stopped.json()["status"] == "stopped"


def test_stealer_demo_tells_the_whole_story_once():
    with TestClient(app) as client:
        client.post("/api/demo")
        demos = [item for item in client.get("/api/analyses").json() if item["name"].startswith("DEMO:")]
        assert len(demos) == 1
        triage = client.get(f"/api/analyses/{demos[0]['id']}/triage").json()
        assert triage["verdict"]["severity"] == "critical"
        assert triage["root_process"]["name"] == "GamepadBridgeSetup.exe"
        assert "stealer" in {item["category"] for item in triage["category_signals"]}
