"""The run state machine, cleanup, and access rules, with a fake virtual machine."""
from __future__ import annotations

import json
import os
import stat
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from localrun.db import SessionLocal
from localrun.main import app
from localrun.models import SandboxRun
from localrun.sandbox.controller import ControllerStatus, UnavailableController
from localrun.sandbox.gateway import GuestGateway
from localrun.sandbox.isolation import EXPECTED, evaluate
from localrun.sandbox.manager import RunManager, RunRefused, Timings
from localrun.sandbox.samples import SampleRejected, SampleWriter, clean_file_name, private_dir, socket_dir

GOOD = [{"name": name, "reachable": allowed, "status": 403 if name == "dashboard_refused" else None} for name, (_label, allowed) in EXPECTED.items()]
PNG = b"\x89PNG fake "
HOST = {"base_url": "http://127.0.0.1:8000", "client": ("127.0.0.1", 50000)}


class FakeController:
    """Boots nothing. A thread plays the guest and talks through the real gateway."""

    def __init__(self, checks=GOOD, script="normal") -> None:
        self.checks, self.script = checks, script
        self.machines: dict[str, Path] = {}
        self.destroyed: list[str] = []
        self.cleaned = 0
        self.fail_destroy = False
        self.answers: dict[str, int] = {}
        self.shots = 0

    def status(self): return ControllerStatus(True)
    def alive(self, run_id): return run_id in self.machines
    def vnc_socket(self, run_id): return None

    def screenshot(self, run_id):
        self.shots += 1
        return PNG + (b"a" if self.shots < 3 else b"b")

    def start(self, run):
        self.machines[run.run_id] = run.media
        (run.directory / "overlay.qcow2").write_bytes(b"x")
        self.manifest = json.loads(run.media.read_text())
        threading.Thread(target=self.guest, args=(run.run_id,), daemon=True).start()

    def destroy(self, run_id):
        if self.fail_destroy: raise OSError("busy")
        self.machines.pop(run_id, None)
        self.destroyed.append(run_id)

    def cleanup_leftovers(self):
        self.cleaned += 1
        return []

    def guest(self, run_id):
        if self.script == "silent": return
        if self.script == "dies":
            self.machines.pop(run_id)
            return
        manifest, base = self.manifest, f"/api/agent/runs/{run_id}"
        client = TestClient(GuestGateway(app), headers={"X-LocalRun-Token": manifest["token"]})
        session = {"session_id": manifest["session_id"], "started_at": "2026-12-29T10:00:00Z", "hostname": "SANDBOX", "name": "chosen by the guest"}
        self.answers["dashboard"] = client.get("/api/analyses").status_code
        self.answers["early session"] = client.post("/api/agent/sessions", json=session).status_code
        client.post(f"{base}/isolation", json={"checks": self.checks, "os_name": "Windows 11"})
        while (state := client.get(base)).status_code == 200 and not state.json()["capture"]:
            if state.json()["stop"]: return
            time.sleep(0.01)
        if state.status_code != 200: return
        self.answers["foreign session"] = client.post("/api/agent/sessions", json={**session, "session_id": "somebody-else"}).status_code
        self.answers["session"] = client.post("/api/agent/sessions", json=session).status_code
        if self.script == "cannot open":
            client.post(f"{base}/failed", json={"message": "No program opens this file."})
            return
        client.post("/api/agent/events", json={"session_id": manifest["session_id"], "events": [
            {"event_id": "1", "timestamp": "2026-12-29T10:00:01Z", "category": "process", "action": "create", "process_id": 4242, "process_name": "tool.exe", "path": r"C:\Users\labuser\Downloads\tool.exe"}]})
        self.answers["launched"] = client.post(f"{base}/launched", json={"pid": 4242}).status_code
        self.answers["launched again"] = client.post(f"{base}/launched", json={"pid": 1}).status_code
        self.answers["second self-test"] = client.post(f"{base}/isolation", json={"checks": GOOD}).status_code
        while (state := client.get(base)).status_code == 200 and not state.json()["stop"]: time.sleep(0.01)
        client.post(f"{base}/finished")


def fake_media(output: Path, manifest: Path, sample: Path | None) -> None:
    output.write_text(manifest.read_text())


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    monkeypatch.delenv("LOCALRUN_ALLOW_REMOTE_UI", raising=False)
    monkeypatch.delenv("LOCALRUN_AGENT_TOKEN", raising=False)
    previous = app.state.runs
    with SessionLocal() as db:
        db.query(SandboxRun).delete()
        db.commit()

    def build(controller=None, **options):
        timings = options.pop("timings", Timings(boot=3, launch=3, collect=1, frame=0.03))
        app.state.runs = RunManager(controller or FakeController(), root=tmp_path / "sandbox", timings=timings, media=fake_media, **options)
        return app.state.runs

    yield build
    app.state.runs.shutdown()
    app.state.runs = previous


@pytest.fixture
def client():
    return TestClient(app, **HOST)


def wait_for(client, run_id, *states):
    limit = time.monotonic() + 8
    while time.monotonic() < limit:
        run = client.get(f"/api/runs/{run_id}").json()
        if run["state"] in states and (run["state"] in {"running", "queued", "preparing", "testing_isolation"} or app.state.runs._active is None):
            return run
        time.sleep(0.01)
    raise AssertionError(f"run stayed in {run['state']}: {run['error']}")


def self_test(client):
    run = client.post("/api/sandbox/self-test")
    assert run.status_code == 202, run.text
    return wait_for(client, run.json()["id"], "finished", "failed")


def submit(client, name="tool.exe", body=b"MZ harmless", duration=60, **options):
    return client.post("/api/runs", params={"name": name, "duration": duration}, content=body, **options)


def test_a_complete_run(sandbox, client, tmp_path):
    controller = FakeController()
    runs = sandbox(controller)
    assert submit(client).status_code == 409  # nothing before the self-test
    assert not (tmp_path / "sandbox" / "samples").exists()
    assert self_test(client)["state"] == "finished"
    assert client.get("/api/sandbox").json()["can_submit"]

    response = submit(client, name=r"C:\fakepath\tool.exe")
    assert response.status_code == 202
    run_id = response.json()["id"]
    run = wait_for(client, run_id, "running")
    assert run["deadline_at"] and run["analysis_id"] and all(item["passed"] for item in run["isolation"])
    assert submit(client).status_code == 409  # one at a time
    time.sleep(0.2)
    assert client.post(f"/api/runs/{run_id}/stop").status_code == 200
    run = wait_for(client, run_id, "finished", "failed", "cancelled")
    assert (run["state"], run["error"]) == ("finished", None)

    # The guest got through exactly the doors it needs.
    assert controller.answers == {"dashboard": 403, "early session": 403, "foreign session": 403, "session": 200, "launched": 200, "launched again": 409, "second self-test": 409}
    # The file is inert data with owner-only access, and nothing else of the run is left.
    stored = list((tmp_path / "sandbox" / "samples").iterdir())
    assert [path.name for path in stored] == [f"{run['sha256']}.bin"]
    if os.name == "posix":
        assert stat.S_IMODE(stored[0].stat().st_mode) == 0o600
    assert controller.machines == {} and not (runs.root / "runs" / run_id / "work").exists()
    assert not socket_dir(run_id).exists()
    # The result is an ordinary analysis with the opened file as its root.
    analysis = next(item for item in client.get("/api/analyses").json() if item["id"] == run["analysis_id"])
    assert (analysis["name"], analysis["root_process_pid"]) == ("tool.exe", 4242)
    lab = client.get(f"/api/analyses/{run['analysis_id']}/lab-context").json()
    assert lab["environment_type"] == "qemu" and lab["safety"]["warnings"] == []
    # Unchanged screenshots are not kept.
    frames = client.get(f"/api/analyses/{run['analysis_id']}/run").json()["frames"]
    assert len(frames) == 2
    image = client.get(f"/api/runs/{run_id}/frames/{frames[0]}")
    assert image.content.startswith(PNG) and image.headers["content-type"] == "image/png"


@pytest.mark.parametrize("broken", list(EXPECTED))
def test_any_failed_or_missing_check_aborts_and_blocks(sandbox, client, broken):
    controller = FakeController(checks=[{**item, "reachable": not item["reachable"], "status": 200} if item["name"] == broken else item for item in GOOD])
    sandbox(controller)
    run = self_test(client)
    assert run["state"] == "failed" and EXPECTED[broken][0] in run["error"]
    assert submit(client).status_code == 409 and controller.machines == {}
    assert not evaluate({item["name"]: item for item in GOOD if item["name"] != broken})[list(EXPECTED).index(broken)]["passed"]


def test_a_check_that_breaks_later_stops_the_file_from_opening(sandbox, client):
    controller = FakeController()
    sandbox(controller)
    self_test(client)
    controller.checks = [{**item, "reachable": True} if item["name"] == "internet" else item for item in GOOD]
    controller.answers.clear()
    run = wait_for(client, submit(client).json()["id"], "failed", "finished")
    assert run["state"] == "failed" and "was not opened" in run["error"] and run["analysis_id"] is None
    assert "session" not in controller.answers and "launched" not in controller.answers
    assert not client.get("/api/sandbox").json()["can_submit"]


def test_a_self_test_counts_only_until_the_computer_restarts(sandbox, client):
    boot = ["first"]
    sandbox(boot_id=lambda: boot[0])
    self_test(client)
    assert client.get("/api/sandbox").json()["isolation"]["passed"]
    boot[0] = "second"
    status = client.get("/api/sandbox").json()
    assert not status["can_submit"] and not status["isolation"]["passed"]
    assert submit(client).status_code == 409


def test_extend_and_the_hard_limit(sandbox, client):
    sandbox()
    self_test(client)
    run_id = submit(client, duration=300).json()["id"]
    before = wait_for(client, run_id, "running")
    after = client.post(f"/api/runs/{run_id}/extend").json()
    assert after["deadline_at"] > before["deadline_at"]
    codes = [client.post(f"/api/runs/{run_id}/extend").status_code for _ in range(5)]
    assert codes == [200, 200, 200, 200, 409]  # 300 s + 5 x 60 s is the 10 minute limit
    active = app.state.runs._active
    assert active.deadline <= active.limit


def test_time_runs_out(sandbox, client):
    runs = sandbox()
    self_test(client)
    run_id = submit(client).json()["id"]
    wait_for(client, run_id, "running")
    with runs._active.changed:
        runs._active.deadline = time.monotonic()
    assert wait_for(client, run_id, "finished", "failed")["state"] == "finished"
    assert client.post(f"/api/runs/{run_id}/extend").status_code == 409


@pytest.mark.parametrize(("script", "state", "text"), [
    ("silent", "failed", "did not report its self-test"), ("dies", "failed", "stopped unexpectedly"), ("cannot open", "failed", "No program opens this file"),
])
def test_guest_problems_end_the_run_and_the_machine(sandbox, client, script, state, text):
    controller = FakeController()
    sandbox(controller, timings=Timings(boot=0.4, launch=2, collect=0.3, frame=0.03))
    self_test(client)
    controller.script = script
    run = wait_for(client, submit(client).json()["id"], "failed", "finished", "cancelled")
    assert run["state"] == state and text in run["error"]
    assert controller.machines == {} and run["id"] in controller.destroyed


def test_stopping_before_the_file_is_open_cancels(sandbox, client):
    controller = FakeController()
    sandbox(controller)
    self_test(client)
    controller.script = "silent"
    run_id = submit(client).json()["id"]
    wait_for(client, run_id, "testing_isolation")
    client.post(f"/api/runs/{run_id}/stop")
    assert wait_for(client, run_id, "cancelled", "failed")["state"] == "cancelled" and controller.machines == {}


def test_restart_after_a_crash_removes_what_was_left(sandbox, client, tmp_path):
    controller = FakeController()
    runs = sandbox(controller)
    with SessionLocal() as db:
        db.add(SandboxRun(id="crashed-run", kind="analysis", state="running", session_id="s", boot_id="b", duration=60))
        db.commit()
    work = tmp_path / "sandbox" / "runs" / "crashed-run" / "work"
    work.mkdir(parents=True)
    (work / "overlay.qcow2").write_bytes(b"x")
    controller.machines["crashed-run"] = work
    runs.recover()
    assert controller.machines == {} and controller.cleaned == 1 and not work.exists()
    run = client.get("/api/runs/crashed-run").json()
    assert run["state"] == "failed" and "restarted" in run["error"]


def test_a_machine_that_cannot_be_removed_blocks_new_runs(sandbox, client):
    controller = FakeController()
    runs = sandbox(controller)
    self_test(client)
    controller.fail_destroy = True
    run_id = submit(client).json()["id"]
    wait_for(client, run_id, "running")
    client.post(f"/api/runs/{run_id}/stop")
    run = wait_for(client, run_id, "failed", "finished")
    assert run["state"] == "failed" and "could not be removed" in run["error"]
    assert not socket_dir(run_id).exists()
    assert not client.get("/api/sandbox").json()["ready"] and client.post("/api/sandbox/self-test").status_code == 409
    controller.fail_destroy = False
    runs.recover()
    assert client.get("/api/sandbox").json()["ready"]


def test_without_an_image_nothing_can_start(sandbox, client):
    sandbox(UnavailableController())
    status = client.get("/api/sandbox").json()
    assert not status["ready"] and "has not been set up" in status["reason"]
    assert client.post("/api/sandbox/self-test").status_code == 409 and submit(client).status_code == 409


@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.example"}, {"Origin": "http://127.0.0.1:9999"}, {"Origin": "null"}, {"Origin": "https://127.0.0.1:8000"},
    {"Host": "evil.example:8000"}, {"Host": "127.0.0.1.evil.example"}, {"Host": "localhost@evil.example"}, {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
])
def test_other_websites_cannot_use_the_sandbox(sandbox, client, headers):
    runs = sandbox()
    self_test(client)
    for method, path in (("POST", "/api/runs?name=a.exe"), ("POST", "/api/sandbox/self-test"), ("GET", "/api/sandbox"), ("POST", "/api/runs/x/stop"), ("POST", "/api/runs/x/extend")):
        assert client.request(method, path, headers=headers).status_code == 403
    assert runs._active is None


def test_other_computers_cannot_use_the_sandbox_even_with_remote_reading(sandbox, monkeypatch):
    sandbox()
    monkeypatch.setenv("LOCALRUN_ALLOW_REMOTE_UI", "1")
    for address in ("192.168.1.20", "10.10.10.2"):
        remote = TestClient(app, base_url="http://127.0.0.1:8000", client=(address, 1))
        assert remote.get("/api/analyses").status_code == 200
        assert remote.get("/api/sandbox").status_code == 403 and submit(remote).status_code == 403


def test_the_dashboards_own_origins_are_accepted(sandbox, client):
    sandbox()
    for origin in ("http://127.0.0.1:8000", "http://localhost:5173", "http://127.0.0.1:5173"):
        assert client.get("/api/sandbox", headers={"Origin": origin}).status_code == 200


def test_the_desktop_socket_checks_the_caller_itself(sandbox, client):
    sandbox()
    for headers in ({}, {"Origin": "https://evil.example"}, {"Origin": "http://127.0.0.1:8000"}):  # the last one: no active run
        with pytest.raises(WebSocketDisconnect), client.websocket_connect("/api/runs/x/vnc", headers=headers):
            pass
    remote = TestClient(app, base_url="http://127.0.0.1:8000", client=("10.10.10.2", 1))
    with pytest.raises(WebSocketDisconnect), remote.websocket_connect("/api/runs/x/vnc", headers={"Origin": "http://127.0.0.1:8000"}):
        pass


def test_the_guest_door_is_narrow(sandbox, monkeypatch):
    sandbox()
    # Even the operator's own agent token does not work from inside the sandbox.
    monkeypatch.setenv("LOCALRUN_AGENT_TOKEN", "lab")
    guest = TestClient(GuestGateway(app), headers={"X-LocalRun-Token": "lab"})
    assert guest.post("/api/agent/sessions", json={"session_id": "abcdefgh", "started_at": "2026-12-29T10:00:00Z"}).status_code == 401
    for path in ("/", "/api/analyses", "/api/runs", "/api/sandbox", "/api/agent/../analyses", "/api/agent/%2e%2e/analyses", "/api/agent//x"):
        assert guest.get(path).status_code in {403, 404}
    assert guest.get("/api/analyses").status_code == 403
    small = TestClient(GuestGateway(app, max_request=100))
    assert small.post("/api/agent/events", content=b"x" * 500).status_code == 413
    total = TestClient(GuestGateway(app, max_run=150))
    assert [total.post("/api/agent/events", content=b"x" * 100).status_code for _ in range(2)] == [401, 413]


def test_uploads_are_checked_and_leave_nothing_when_refused(sandbox, client, tmp_path, monkeypatch):
    sandbox()
    self_test(client)
    for name in ("a.txt", "noextension", "exe", "con.exe", "a.exe.", "../../x.sh", ""):
        assert submit(client, name=name).status_code == (202 if name == "a.exe." else 422), name
        if name == "a.exe.":
            run_id = client.get("/api/sandbox").json()["active_run"]
            client.post(f"/api/runs/{run_id}/stop")
            wait_for(client, run_id, "cancelled", "finished", "failed")
    assert submit(client, body=b"").status_code == 422
    samples = tmp_path / "sandbox" / "samples"
    writer = SampleWriter(samples, limit=10)
    with pytest.raises(SampleRejected):
        writer.write(b"x" * 11)
    writer.discard()
    assert all(path.suffix == ".bin" for path in samples.iterdir())
    assert clean_file_name("..\\..\\fatura.pdf.exe") == "fatura.pdf.exe"


def test_samples_never_enter_a_repository(tmp_path):
    (tmp_path / ".git").mkdir()
    with pytest.raises(SampleRejected):
        private_dir(tmp_path / "deep" / "samples")


def test_durations_are_fixed(sandbox, client):
    runs = sandbox()
    self_test(client)
    assert submit(client, duration=3600).status_code == 409
    with pytest.raises(RunRefused):
        runs.extend("nothing")


@pytest.mark.skipif(not __import__("shutil").which("xorriso"), reason="xorriso is not installed")
def test_the_run_disc_holds_the_file_only_as_data(tmp_path):
    from localrun.sandbox.samples import build_run_iso
    manifest, sample = tmp_path / "run.json", tmp_path / "abc.bin"
    manifest.write_text('{"version":1}')
    sample.write_bytes(b"MZ" + b"x" * 5000)
    build_run_iso(tmp_path / "run.iso", manifest, sample)
    data = (tmp_path / "run.iso").read_bytes()
    assert b"LOCALRUN_RUN" in data and sample.read_bytes() in data
    assert "sample.bin".encode("utf-16-be") in data and "run.json".encode("utf-16-be") in data
