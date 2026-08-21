from fastapi.testclient import TestClient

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
