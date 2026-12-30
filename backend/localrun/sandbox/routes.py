from __future__ import annotations

import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from ..db import SessionLocal
from ..models import SandboxRun
from .access import refusal, require_dashboard
from .manager import RunManager, RunRefused
from .samples import MAX_SAMPLE, SampleRejected, SampleWriter, clean_file_name

dashboard = APIRouter(dependencies=[Depends(require_dashboard)])
live = APIRouter()
guest = APIRouter(prefix="/api/agent/runs")


def manager_of(request: Request) -> RunManager:
    return request.app.state.runs


Runs = Annotated[RunManager, Depends(manager_of)]


def _describe(run_id: str) -> dict:
    with SessionLocal() as db:
        run = db.get(SandboxRun, run_id)
        if not run:
            raise HTTPException(404, "Run not found")
        return run.as_dict()


@dashboard.get("/api/sandbox")
def sandbox_status(runs: Runs):
    return runs.status()


@dashboard.post("/api/sandbox/self-test", status_code=202)
def self_test(runs: Runs):
    try:
        return _describe(runs.self_test())
    except RunRefused as exc:
        raise HTTPException(409, str(exc)) from exc


@dashboard.post("/api/runs", status_code=202)
async def submit(request: Request, runs: Runs, name: Annotated[str, Query(max_length=400)], duration: int = 60):
    """The body is the raw file, hashed while it streams to disk. It is never unpacked or opened."""
    try:
        # Refuse before anything is written.
        file_name = clean_file_name(name)
        state = await run_in_threadpool(runs.status)
        if not state["can_submit"]:
            raise RunRefused(state["reason"] or "Another run is in progress. Only one can run at a time.")
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > MAX_SAMPLE:
            raise HTTPException(413, f"The file is larger than {MAX_SAMPLE // (1024 * 1024)} MB.")
        writer = SampleWriter(runs.root / "samples")
        try:
            async for chunk in request.stream():
                await run_in_threadpool(writer.write, chunk)
            sample = await run_in_threadpool(writer.commit)
        except BaseException:
            writer.discard()
            raise
        return _describe(await run_in_threadpool(runs.submit, sample, file_name, duration))
    except SampleRejected as exc:
        raise HTTPException(422, str(exc)) from exc
    except RunRefused as exc:
        raise HTTPException(409, str(exc)) from exc


@dashboard.get("/api/runs/{run_id}")
def run_detail(run_id: str):
    return _describe(run_id)


@dashboard.post("/api/runs/{run_id}/extend")
def extend(run_id: str, runs: Runs):
    try:
        runs.extend(run_id)
    except RunRefused as exc:
        raise HTTPException(409, str(exc)) from exc
    return _describe(run_id)


@dashboard.post("/api/runs/{run_id}/stop")
def stop(run_id: str, runs: Runs):
    try:
        runs.stop(run_id)
    except RunRefused as exc:
        raise HTTPException(409, str(exc)) from exc
    return _describe(run_id)


@dashboard.get("/api/analyses/{analysis_id}/run")
def run_of_analysis(analysis_id: int, runs: Runs):
    with SessionLocal() as db:
        run = db.scalar(select(SandboxRun).where(SandboxRun.analysis_id == analysis_id))
        if not run:
            return {"run": None, "frames": []}
        return {"run": run.as_dict(), "frames": runs.frames(run.id)}


@dashboard.get("/api/runs/{run_id}/frames/{offset}")
def frame(run_id: str, offset: int, runs: Runs):
    _describe(run_id)  # only identifiers from the database ever become a path
    path = runs.frame_path(run_id, offset)
    if not path:
        raise HTTPException(404, "Screenshot not found")
    return FileResponse(path, media_type="image/png", headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=3600"})


@live.websocket("/api/runs/{run_id}/vnc")
async def desktop(websocket: WebSocket, run_id: str):
    """Carries the guest's screen, mouse, and keyboard. Nothing else is offered."""
    if refusal(websocket, origin_required=True):
        await websocket.close(1008)
        return
    socket = websocket.app.state.runs.vnc_socket(run_id)
    if not socket:
        await websocket.close(1008)
        return
    try:
        reader, writer = await asyncio.open_unix_connection(str(socket))
    except (OSError, AttributeError):
        await websocket.close(1011)
        return
    await websocket.accept(subprotocol="binary" if "binary" in websocket.scope.get("subprotocols", []) else None)

    async def to_guest():
        while True:
            writer.write(await websocket.receive_bytes())
            await writer.drain()

    async def to_browser():
        while data := await reader.read(65536):
            await websocket.send_bytes(data)

    tasks = [asyncio.create_task(to_guest()), asyncio.create_task(to_browser())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        writer.close()
        if not any(isinstance(item, WebSocketDisconnect) for item in results):
            try:
                await websocket.close()
            except RuntimeError:
                pass


# ---- the guest --------------------------------------------------------------


class IsolationCheck(BaseModel):
    name: str = Field(max_length=40)
    reachable: bool
    status: int | None = None
    detail: str | None = Field(default=None, max_length=200)


class IsolationReport(BaseModel):
    checks: list[IsolationCheck] = Field(max_length=30)
    hostname: str | None = Field(default=None, max_length=255)
    os_name: str | None = Field(default=None, max_length=255)
    os_build: str | None = Field(default=None, max_length=100)


class Launched(BaseModel):
    pid: int | None = Field(default=None, ge=1)


class GuestProblem(BaseModel):
    message: str = Field(max_length=500)


def _guest_run(run_id: str, runs: Runs, x_localrun_token: Annotated[str | None, Header()] = None):
    active = runs.authorize(x_localrun_token)
    if not active or active.run_id != run_id:
        raise HTTPException(401, "Invalid run token")
    return active


GuestRun = Annotated[object, Depends(_guest_run)]


@guest.post("/{run_id}/isolation")
def isolation_report(report: IsolationReport, active: GuestRun, runs: Runs):
    try:
        runs.report_isolation(active, [item.model_dump() for item in report.checks], report.model_dump(include={"hostname", "os_name", "os_build"}))
    except RunRefused as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"status": "received"}


@guest.get("/{run_id}")
def guest_state(active: GuestRun, runs: Runs):
    return runs.guest_state(active)


@guest.post("/{run_id}/launched")
def launched(payload: Launched, active: GuestRun, runs: Runs):
    try:
        runs.sample_launched(active, payload.pid)
    except RunRefused as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"status": "received"}


@guest.post("/{run_id}/failed")
def failed(payload: GuestProblem, active: GuestRun, runs: Runs):
    runs.guest_failed(active, payload.message)
    return {"status": "received"}


@guest.post("/{run_id}/finished")
def finished(active: GuestRun, runs: Runs):
    runs.guest_finished(active)
    return {"status": "received"}
