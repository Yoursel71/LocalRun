"""One analysis at a time, from an upload to a destroyed virtual machine."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import shutil
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from ..db import SessionLocal
from ..models import Analysis, LabContext, SandboxRun
from . import isolation
from .controller import VmController, VmRun
from .samples import StoredSample, build_run_iso, private_dir, sandbox_path, socket_dir

log = logging.getLogger("localrun.sandbox")

ACTIVE_STATES = ("queued", "preparing", "testing_isolation", "running", "collecting")
DURATIONS = (60, 120, 300)
EXTENSION_SECONDS = 60
MAX_RUNNING_SECONDS = 600
MAX_FRAMES = 300
AGENT_ENDPOINT = "http://10.10.10.1:8000/"


class RunRefused(RuntimeError):
    """The request cannot be carried out now; the message is shown to the user."""


class _Failed(Exception):
    pass


class _Cancelled(Exception):
    pass


@dataclass(frozen=True)
class Timings:
    boot: float = 300.0  # until the guest reports its self-test
    launch: float = 120.0  # until the sample is open
    collect: float = 30.0  # for the agent to send what is left
    frame: float = 2.0


@dataclass
class _Active:
    run_id: str
    session_id: str
    kind: str
    token: str
    file_name: str | None
    duration: int
    sample: StoredSample | None
    changed: threading.Condition = field(default_factory=threading.Condition)
    checks: list[dict] | None = None
    guest: dict = field(default_factory=dict)
    analysis_id: int | None = None
    launched: dict | None = None
    guest_error: str | None = None
    guest_finished: bool = False
    stop: bool = False
    may_launch: bool = False
    deadline: float | None = None
    limit: float | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


class RunManager:
    def __init__(
        self, controller: VmController, *, root: Path | None = None, timings: Timings = Timings(),
        media: Callable[[Path, Path, Path | None], None] = build_run_iso,
        gateway: Callable[[Path], AbstractContextManager] = lambda _directory: nullcontext(),
        boot_id: Callable[[], str] = isolation.boot_id,
    ) -> None:
        self.controller, self.timings, self.media, self.gateway, self.boot_id = controller, timings, media, gateway, boot_id
        self._root = root
        self._lock = threading.Lock()
        self._active: _Active | None = None
        self._thread: threading.Thread | None = None
        self._leftover: str | None = None

    @property
    def root(self) -> Path:
        return private_dir(self._root or sandbox_path())

    def _directory(self, run_id: str) -> Path:
        return self.root / "runs" / run_id

    # ---- start and restart -------------------------------------------------

    def recover(self) -> None:
        """After a crash no machine, overlay, or run disc may remain."""
        with SessionLocal() as db:
            unfinished = db.scalars(select(SandboxRun).where(SandboxRun.state.in_(ACTIVE_STATES))).all()
            for run in unfinished:
                run.state, run.error, run.finished_at = "failed", "LocalRun was restarted during this run.", _now()
            db.commit()
            identifiers = [run.id for run in unfinished]
        self._cleanup(identifiers)

    def _cleanup(self, identifiers: list[str]) -> None:
        try:
            for run_id in identifiers:
                self.controller.destroy(run_id)
                shutil.rmtree(socket_dir(run_id), ignore_errors=True)
            self.controller.cleanup_leftovers()
            for work in ((self._root or sandbox_path()) / "runs").glob("*/work"):
                shutil.rmtree(work)
            self._leftover = None
        except Exception:  # a leftover machine must block new runs, not the whole application
            log.exception("cleaning up an old sandbox run failed")
            self._leftover = "An earlier virtual machine could not be removed. New runs are blocked until it is."

    def shutdown(self) -> None:
        active, thread = self._active, self._thread
        if active:
            with active.changed:
                active.stop = True
                active.changed.notify_all()
        if thread:
            thread.join(self.timings.collect + 15)

    # ---- the user's side ---------------------------------------------------

    def status(self) -> dict:
        controller = self.controller.status()
        with SessionLocal() as db:
            last = db.scalar(select(SandboxRun).where(SandboxRun.isolation_json.is_not(None)).order_by(SandboxRun.created_at.desc()).limit(1))
            checks = json.loads(last.isolation_json) if last else []
            current = bool(last and last.boot_id == self.boot_id())
        passed = current and bool(checks) and all(item["passed"] for item in checks)
        reason = self._leftover or (None if controller.ready else controller.reason)
        if not reason and not passed:
            reason = "The isolation self-test failed. Submitting files is blocked." if current else "Run the isolation self-test first. It is needed once after every start of this computer."
        active = self._active
        return {
            "ready": controller.ready and not self._leftover, "can_submit": reason is None and active is None, "reason": reason,
            "steps": controller.steps, "durations": list(DURATIONS), "active_run": active.run_id if active else None,
            "isolation": {"passed": passed, "current": current, "checked_at": last.created_at if last else None, "checks": checks},
        }

    def submit(self, sample: StoredSample, file_name: str, duration: int) -> str:
        if duration not in DURATIONS:
            raise RunRefused("Choose 60, 120, or 300 seconds.")
        state = self.status()
        if state["reason"]:
            raise RunRefused(state["reason"])
        return self._launch("analysis", sample, file_name, duration)

    def self_test(self) -> str:
        state = self.status()
        if not state["ready"]:
            raise RunRefused(state["reason"] or "The sandbox is not ready.")
        return self._launch("self_test", None, None, 0)

    def _launch(self, kind: str, sample: StoredSample | None, file_name: str | None, duration: int) -> str:
        with self._lock:
            if self._active:
                raise RunRefused("Another run is in progress. Only one can run at a time.")
            active = _Active(str(uuid.uuid4()), str(uuid.uuid4()), kind, secrets.token_urlsafe(32), file_name, duration, sample)
            with SessionLocal() as db:
                db.add(SandboxRun(
                    id=active.run_id, kind=kind, state="queued", session_id=active.session_id, file_name=file_name,
                    sha256=sample.sha256 if sample else None, size=sample.size if sample else None,
                    duration=duration, boot_id=self.boot_id(), created_at=_now(),
                ))
                db.commit()
            self._active = active
            self._thread = threading.Thread(target=self._execute, args=(active,), name="localrun-run", daemon=True)
            self._thread.start()
        return active.run_id

    def _require(self, run_id: str) -> _Active:
        active = self._active
        if not active or active.run_id != run_id:
            raise RunRefused("This run is not active.")
        return active

    def stop(self, run_id: str) -> None:
        active = self._require(run_id)
        with active.changed:
            active.stop = True
            active.changed.notify_all()

    def extend(self, run_id: str) -> None:
        active = self._require(run_id)
        with active.changed:
            if active.deadline is None or active.limit is None or active.stop:
                raise RunRefused("Time can be added only while the file is running.")
            if active.deadline >= active.limit:
                raise RunRefused("A run cannot last longer than 10 minutes.")
            added = min(EXTENSION_SECONDS, active.limit - active.deadline)
            active.deadline += added
            active.changed.notify_all()
        with SessionLocal() as db:
            run = db.get(SandboxRun, run_id)
            if run and run.deadline_at:
                run.deadline_at = run.deadline_at + timedelta(seconds=added)
                db.commit()

    def vnc_socket(self, run_id: str) -> Path | None:
        active = self._active
        return self.controller.vnc_socket(run_id) if active and active.run_id == run_id else None

    # ---- the guest's side --------------------------------------------------

    def authorize(self, token: str | None) -> _Active | None:
        active = self._active
        if active and token and hmac.compare_digest(token.encode(), active.token.encode()):
            return active
        return None

    def report_isolation(self, active: _Active, reported: list[dict], guest: dict) -> None:
        with active.changed:
            # Asked once, before the sample exists on the guest's disk. Later answers may be its own.
            if active.checks is not None:
                raise RunRefused("The self-test was already reported.")
            active.checks, active.guest = isolation.evaluate({item["name"]: item for item in reported}), guest
            active.changed.notify_all()

    def check_session(self, active: _Active, session_id: str) -> None:
        """A run token opens one session, and only after the self-test passed."""
        if not active.may_launch or session_id != active.session_id:
            raise RunRefused("This token belongs to another session.")

    def session_started(self, active: _Active, analysis_id: int) -> None:
        with active.changed:
            active.analysis_id = analysis_id
            active.changed.notify_all()
        with SessionLocal() as db:
            run = db.get(SandboxRun, active.run_id)
            if run:
                run.analysis_id = analysis_id
                db.commit()

    def guest_state(self, active: _Active) -> dict:
        with active.changed:
            return {"launch": active.may_launch and active.analysis_id is not None and not active.stop, "capture": active.may_launch and not active.stop, "stop": active.stop}

    def sample_launched(self, active: _Active, pid: int | None) -> None:
        with active.changed:
            if active.launched is not None or not active.may_launch:
                raise RunRefused("The file was already opened.")
            active.launched = {"pid": pid}
            active.changed.notify_all()

    def guest_failed(self, active: _Active, message: str) -> None:
        with active.changed:
            active.guest_error = message[:500]
            active.changed.notify_all()

    def guest_finished(self, active: _Active) -> None:
        with active.changed:
            active.guest_finished = True
            active.changed.notify_all()

    # ---- the run -----------------------------------------------------------

    def _update(self, run_id: str, **values) -> None:
        with SessionLocal() as db:
            run = db.get(SandboxRun, run_id)
            if run:
                for name, value in values.items():
                    setattr(run, name, value)
                db.commit()

    def _wait(self, active: _Active, ready: Callable[[], bool], seconds: float, problem: str) -> None:
        deadline = time.monotonic() + seconds
        while True:
            with active.changed:
                if active.stop:
                    raise _Cancelled
                if active.guest_error:
                    raise _Failed(f"The guest reported a problem: {active.guest_error}")
                if ready():
                    return
                active.changed.wait(min(1.0, max(0.01, deadline - time.monotonic())))
                if ready():
                    continue
            if not self.controller.alive(active.run_id):
                raise _Failed("The virtual machine stopped unexpectedly.")
            if time.monotonic() > deadline:
                raise _Failed(problem)

    def _execute(self, active: _Active) -> None:
        outcome, error = "failed", None
        directory = self._directory(active.run_id)
        work = directory / "work"
        sockets = socket_dir(active.run_id)
        try:
            self._update(active.run_id, state="preparing")
            private_dir(directory.parent)
            private_dir(directory)
            private_dir(work)
            sockets.mkdir(mode=0o700)  # fails if something else already owns the name
            media = self._make_media(active, work)
            if active.stop:
                raise _Cancelled
            with self.gateway(sockets):
                self.controller.start(VmRun(active.run_id, work, media, sockets))
                self._update(active.run_id, state="testing_isolation")
                self._wait(active, lambda: active.checks is not None, self.timings.boot, "Windows did not report its self-test in time.")
                self._update(active.run_id, isolation_json=json.dumps(active.checks))
                broken = [item["label"] for item in active.checks or [] if not item["passed"]]
                if broken:
                    raise _Failed(f"The isolation self-test failed: {', '.join(broken)}. The file was not opened.")
                if active.kind == "analysis":
                    self._watch(active, directory)
            outcome = "finished"
        except _Cancelled:
            outcome = "cancelled"
        except _Failed as exc:
            error = str(exc)
        except Exception as exc:  # the machine must be destroyed whatever happened
            log.exception("sandbox run failed")
            error = f"The run could not be completed: {exc}"[:500]
        finally:
            try:
                self.controller.destroy(active.run_id)
                if work.exists():
                    shutil.rmtree(work)
            except Exception:
                log.exception("removing the virtual machine failed")
                self._leftover = "The last virtual machine could not be removed. New runs are blocked until it is."
                outcome, error = "failed", self._leftover
            shutil.rmtree(sockets, ignore_errors=True)
            # The final state is written last, so "finished" means that nothing remains.
            try:
                self._update(active.run_id, state=outcome, error=error, finished_at=_now(), deadline_at=None)
            finally:
                with self._lock:
                    self._active = None

    def _make_media(self, active: _Active, work: Path) -> Path:
        manifest = work / "run.json"
        manifest.touch(mode=0o600)
        manifest.write_text(json.dumps({
            "version": 1, "kind": active.kind, "run_id": active.run_id, "session_id": active.session_id, "token": active.token,
            "endpoint": AGENT_ENDPOINT, "file_name": active.file_name, "sha256": active.sample.sha256 if active.sample else None,
            "duration": active.duration, "lan_gateway": isolation.lan_gateway(),
        }), encoding="utf-8")
        if active.sample and _sha256(active.sample.path) != active.sample.sha256:
            raise _Failed("The stored file changed after it was uploaded.")
        media = work / "run.iso"
        self.media(media, manifest, active.sample.path if active.sample else None)
        manifest.unlink()
        return media

    def _watch(self, active: _Active, directory: Path) -> None:
        with active.changed:
            active.may_launch = True
        self._wait(active, lambda: active.launched is not None and active.analysis_id is not None, self.timings.launch, "The guest did not open the file in time.")
        started = time.monotonic()
        with active.changed:
            active.limit, active.deadline = started + MAX_RUNNING_SECONDS, started + active.duration
        begun = _now()
        self._update(active.run_id, state="running", started_at=begun, deadline_at=begun + timedelta(seconds=active.duration))
        self._describe(active)
        frames = _Frames(private_dir(directory / "frames"))
        while True:
            with active.changed:
                if active.stop or time.monotonic() >= active.deadline:
                    break
            if not self.controller.alive(active.run_id):
                raise _Failed("The virtual machine stopped while the file was running. What was recorded until then is kept.")
            frames.add(self.controller.screenshot(active.run_id), time.monotonic() - started)
            with active.changed:
                if not active.stop:
                    active.changed.wait(max(0.01, min(self.timings.frame, active.deadline - time.monotonic())))
        with active.changed:
            active.stop, active.deadline = True, None
        self._update(active.run_id, state="collecting", deadline_at=None)
        limit = time.monotonic() + self.timings.collect
        with active.changed:
            while not active.guest_finished and time.monotonic() < limit:
                active.changed.wait(max(0.01, limit - time.monotonic()))

    def _describe(self, active: _Active) -> None:
        """Make the opened file the root process and record how the lab was isolated."""
        guest = active.guest
        with SessionLocal() as db:
            analysis = db.get(Analysis, active.analysis_id)
            if not analysis:
                return
            analysis.root_process_pid = (active.launched or {}).get("pid")
            db.merge(LabContext(
                id=db.scalar(select(LabContext.id).where(LabContext.analysis_id == analysis.id)), analysis_id=analysis.id,
                environment_type="qemu", hostname=guest.get("hostname"), os_name=guest.get("os_name"), os_build=guest.get("os_build"),
                network_mode="internal", checkpoint_name="Fresh copy of the clean image", checkpoint_created_at=_now(), captured_at=_now(),
                collector_versions_json="{}",
                raw_json=json.dumps({"network_isolated": True, "internet_access": False, "default_gateway_present": False, "dns_present": False, "shared_resources_enabled": False, "isolation_checks": active.checks}),
            ))
            db.commit()
            from ..detection.engine import invalidate_analysis_cache
            invalidate_analysis_cache(analysis.id)

    # ---- reading results ---------------------------------------------------

    def frames(self, run_id: str) -> list[int]:
        directory = self._directory(run_id) / "frames"
        return sorted(int(path.stem) for path in directory.glob("*.png") if path.stem.isdigit()) if directory.is_dir() else []

    def frame_path(self, run_id: str, offset: int) -> Path | None:
        path = self._directory(run_id) / "frames" / f"{offset:08d}.png"
        return path if path.is_file() else None


class _Frames:
    """Keeps a screenshot only when the screen changed."""

    def __init__(self, directory: Path) -> None:
        self.directory, self.previous, self.count = directory, b"", 0

    def add(self, image: bytes | None, seconds: float) -> None:
        if not image or not image.startswith(b"\x89PNG") or self.count >= MAX_FRAMES:
            return
        digest = hashlib.sha256(image).digest()
        if digest == self.previous:
            return
        self.previous, self.count = digest, self.count + 1
        (self.directory / f"{int(seconds * 1000):08d}.png").write_bytes(image)


def _sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()
