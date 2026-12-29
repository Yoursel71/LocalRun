from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from localrun.main import app, resolve_static

VM = ("10.10.10.25", 50000)
HOST = ("127.0.0.1", 50000)
START = {"session_id": "security-test-session", "started_at": "2026-12-29T10:00:00Z", "hostname": "VM"}


@pytest.fixture(autouse=True)
def default_access(monkeypatch):
    monkeypatch.delenv("LOCALRUN_ALLOW_REMOTE_UI", raising=False)
    monkeypatch.delenv("LOCALRUN_AGENT_TOKEN", raising=False)


def test_static_paths_cannot_escape_the_frontend(tmp_path: Path):
    root = tmp_path / "dist"
    root.mkdir()
    (root / "index.html").write_text("ok")
    secret = tmp_path / "secret.txt"
    secret.write_text("no")
    assert resolve_static(root, "index.html") == (root / "index.html").resolve()
    for attempt in ("../secret.txt", str(secret), "/etc/passwd", "a/../../secret.txt", "bad\0name"):
        assert resolve_static(root, attempt) is None


def test_vm_cannot_read_analyses_but_host_can():
    with TestClient(app, client=VM) as client:
        assert client.get("/api/analyses").status_code == 403
        assert client.put("/api/analyses/1/root-process", json={"process_pid": None}).status_code == 403
    with TestClient(app, client=HOST) as client:
        assert client.get("/api/analyses").status_code == 200


def test_remote_agent_needs_a_configured_and_matching_token(monkeypatch):
    with TestClient(app, client=VM) as client:
        assert client.post("/api/agent/sessions", json=START).status_code == 401
        monkeypatch.setenv("LOCALRUN_AGENT_TOKEN", "lab")
        assert client.post("/api/agent/sessions", json=START, headers={"X-LocalRun-Token": "wrong"}).status_code == 401
        assert client.post("/api/agent/sessions", json=START, headers={"X-LocalRun-Token": "lab"}).status_code == 200
