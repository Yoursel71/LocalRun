from __future__ import annotations

import os
import json
import shutil
import tempfile
from collections import Counter
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .db import SessionLocal, init_db
from .ingest import parse_autoruns_csv, parse_fakenet_log, parse_pcap, parse_procmon_csv, parse_regshot_diff, parse_sysmon_evtx
from .models import Analysis, LabContext, NormalizedEvent
from .schemas import AnalysisRead, EventRead, LabContextImport
from .seed import ensure_demo
from .service import store_analysis

MAX_UPLOAD = 500 * 1024 * 1024
PARSERS = {".evtx": parse_sysmon_evtx, ".pcap": parse_pcap, ".pcapng": parse_pcap}


def _parser_for(path: Path):
    if path.suffix.lower() in PARSERS:
        return PARSERS[path.suffix.lower()]
    preview = path.read_text(encoding="utf-8-sig", errors="replace")[:16_384]
    if path.suffix.lower() == ".csv":
        return parse_autoruns_csv if "Entry Location" in preview and ("Autorun Entry" in preview or '"Entry"' in preview) else parse_procmon_csv
    if path.suffix.lower() in {".txt", ".log"}:
        return parse_regshot_diff if any(section in preview.lower() for section in ("keys added", "values modified", "files added")) else parse_fakenet_log
    return None

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    ensure_demo()
    yield


app = FastAPI(title="LocalRun API", version="0.2.0", description="Local log viewer; never executes samples.", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    with SessionLocal() as db:
        yield db


Db = Annotated[Session, Depends(get_db)]


@app.get("/api/health")
def health() -> dict[str, str | bool]:
    return {"status": "ok", "tshark": bool(os.getenv("TSHARK_PATH") or shutil.which("tshark"))}


@app.get("/api/analyses", response_model=list[AnalysisRead])
def analyses(db: Db):
    return db.scalars(select(Analysis).order_by(Analysis.created_at.desc())).all()


@app.post("/api/demo", response_model=AnalysisRead)
def create_demo():
    return ensure_demo()


@app.post("/api/ingest", response_model=AnalysisRead)
def ingest(file: Annotated[UploadFile, File()], db: Db, name: str | None = None):
    original = Path(file.filename or "upload")
    suffix = original.suffix.lower()
    if suffix not in {".evtx", ".csv", ".pcap", ".pcapng", ".txt", ".log"}:
        raise HTTPException(415, "Supported files: EVTX, Procmon/Autoruns CSV, PCAP/PCAPNG, Regshot/FakeNet-NG TXT/LOG")
    written = 0
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp:
            temp_path = Path(temp.name)
            while chunk := file.file.read(1024 * 1024):
                written += len(chunk)
                if written > MAX_UPLOAD:
                    raise HTTPException(413, "Upload exceeds 500 MB")
                temp.write(chunk)
        parser = _parser_for(temp_path)
        if not parser:
            raise HTTPException(415, "Unsupported export format")
        events = parser(temp_path)
        if not events:
            raise HTTPException(422, "No supported events were found")
        return store_analysis(db, name or original.stem, original.name, events)
    except HTTPException:
        raise
    except (ValueError, RuntimeError, OSError) as exc:
        raise HTTPException(422, str(exc)) from exc
    finally:
        if temp_path:
            temp_path.unlink(missing_ok=True)


def _analysis_or_404(db: Session, analysis_id: int) -> Analysis:
    analysis = db.get(Analysis, analysis_id)
    if not analysis:
        raise HTTPException(404, "Analysis not found")
    return analysis


@app.get("/api/analyses/{analysis_id}/events", response_model=list[EventRead])
def events(
    analysis_id: int,
    db: Db,
    category: Literal["process", "file", "registry", "network", "service", "task", "persistence", "telemetry"] | None = None,
    search: str | None = None,
    limit: int = Query(1000, ge=1, le=5000),
):
    _analysis_or_404(db, analysis_id)
    query = select(NormalizedEvent).where(NormalizedEvent.analysis_id == analysis_id)
    if category:
        query = query.where(NormalizedEvent.category.in_(["persistence", "service", "task"])) if category == "persistence" else query.where(NormalizedEvent.category == category)
    if search:
        needle = f"%{search}%"
        query = query.where(or_(
            NormalizedEvent.process_name.like(needle), NormalizedEvent.target.like(needle),
            NormalizedEvent.detail.like(needle), NormalizedEvent.domain.like(needle),
            NormalizedEvent.dst_ip.like(needle),
        ))
    return db.scalars(query.order_by(NormalizedEvent.timestamp).limit(limit)).all()


@app.get("/api/analyses/{analysis_id}/summary")
def summary(analysis_id: int, db: Db):
    _analysis_or_404(db, analysis_id)
    rows = db.scalars(select(NormalizedEvent).where(NormalizedEvent.analysis_id == analysis_id)).all()
    categories = Counter(row.category for row in rows)
    domains = sorted({row.domain for row in rows if row.domain})
    ips = sorted({ip for row in rows for ip in (row.src_ip, row.dst_ip) if ip})
    ports = sorted({row.dst_port for row in rows if row.dst_port})
    hashes = sorted({digest for row in rows for digest in (row.md5, row.sha1, row.sha256) if digest})
    sources = Counter(row.source for row in rows)
    timestamps = [row.timestamp for row in rows]
    return {
        "total_events": len(rows), "categories": categories, "domains": domains, "ips": ips,
        "ports": ports, "hashes": hashes, "files_changed": sum(1 for r in rows if r.category == "file" and r.action in {"create", "modify", "delete"}),
        "processes": len({r.process_pid for r in rows if r.category == "process" and r.process_pid}),
        "connections": sum(1 for r in rows if r.category == "network"),
        "sources": sources,
        "first_event": min(timestamps) if timestamps else None,
        "last_event": max(timestamps) if timestamps else None,
    }


@app.put("/api/analyses/{analysis_id}/lab-context")
def put_lab_context(analysis_id: int, context: LabContextImport, db: Db):
    _analysis_or_404(db, analysis_id)
    raw = context.model_dump_for_storage()
    record = db.scalar(select(LabContext).where(LabContext.analysis_id == analysis_id))
    if not record:
        record = LabContext(analysis_id=analysis_id, raw_json="{}")
        db.add(record)
    for field in ("environment_type", "hostname", "os_name", "os_build", "network_mode", "checkpoint_name", "checkpoint_created_at", "sysmon_installed", "sysmon_running", "captured_at"):
        setattr(record, field, getattr(context, field))
    record.collector_versions_json = json.dumps(context.collector_versions)
    record.raw_json = json.dumps(raw, default=str)
    db.commit()
    return lab_context(analysis_id, db)


@app.get("/api/analyses/{analysis_id}/lab-context")
def lab_context(analysis_id: int, db: Db):
    _analysis_or_404(db, analysis_id)
    record = db.scalar(select(LabContext).where(LabContext.analysis_id == analysis_id))
    event_rows = db.scalars(select(NormalizedEvent).where(NormalizedEvent.analysis_id == analysis_id)).all()
    coverage = dict(Counter(row.source for row in event_rows))
    if not record:
        return {
            "present": False, "overall": "unknown", "environment_type": "unknown", "network_mode": "unknown",
            "checks": {"isolation": "unknown", "checkpoint": "unknown", "sysmon": "pass" if coverage.get("sysmon") else "unknown", "tshark": "pass" if shutil.which("tshark") else "unknown"},
            "coverage": coverage,
        }
    isolation = "pass" if record.network_mode in {"private", "internal"} else "warn" if record.network_mode in {"external", "default_switch"} else "unknown"
    checkpoint = "pass" if record.checkpoint_name else "unknown"
    sysmon = "pass" if record.sysmon_installed and record.sysmon_running else "fail" if record.sysmon_installed is False or record.sysmon_running is False else "unknown"
    known = [isolation, checkpoint, sysmon]
    overall = "review" if any(value in {"warn", "fail"} for value in known) else "ready" if all(value == "pass" for value in known) else "unknown"
    return {
        "present": True, "overall": overall, "environment_type": record.environment_type,
        "hostname": record.hostname, "os_name": record.os_name, "os_build": record.os_build,
        "network_mode": record.network_mode, "checkpoint_name": record.checkpoint_name,
        "checkpoint_created_at": record.checkpoint_created_at, "sysmon_installed": record.sysmon_installed,
        "sysmon_running": record.sysmon_running, "collector_versions": json.loads(record.collector_versions_json or "{}"),
        "captured_at": record.captured_at,
        "checks": {"isolation": isolation, "checkpoint": checkpoint, "sysmon": sysmon, "tshark": "pass" if shutil.which("tshark") else "unknown"},
        "coverage": coverage,
    }


@app.get("/api/analyses/{analysis_id}/processes")
def processes(analysis_id: int, db: Db):
    _analysis_or_404(db, analysis_id)
    rows = db.scalars(select(NormalizedEvent).where(
        NormalizedEvent.analysis_id == analysis_id,
        NormalizedEvent.category == "process",
        NormalizedEvent.action == "create",
    ).order_by(NormalizedEvent.timestamp)).all()
    return [{"pid": row.process_pid, "ppid": row.process_ppid, "name": row.process_name, "path": row.process_path, "command_line": row.target, "timestamp": row.timestamp} for row in rows]


frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if frontend_dist.exists():
    app.mount("/assets", StaticFiles(directory=frontend_dist / "assets"), name="assets")

    @app.get("/{path:path}")
    def spa(path: str):
        candidate = frontend_dist / path
        return FileResponse(candidate if candidate.is_file() else frontend_dist / "index.html")
