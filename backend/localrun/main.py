from __future__ import annotations

import hmac
import ipaddress
import os
import json
import shutil
import tempfile
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from time import monotonic, perf_counter
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .db import SessionLocal, init_db
from .detection import analyze
from .detection.engine import analyze_with_cache_status, invalidate_analysis_cache
from .ingest import parse_autoruns_csv, parse_fakenet_log, parse_pcap, parse_procmon_csv, parse_regshot_diff, parse_sysmon_evtx
from .models import AgentSession, Analysis, LabContext, NormalizedEvent
from .schemas import AgentEventBatch, AgentSessionStart, AgentSessionStop, AnalysisRead, EventRead, LabContextImport, RootProcessUpdate
from .sandbox import routes as sandbox_routes
from .sandbox.gateway import serve_guest
from .sandbox.manager import RunManager, RunRefused
from .sandbox.qemu import Image, QemuController
from .sandbox.samples import sandbox_path
from .seed import ensure_demo
from .service import store_agent_events, store_analysis

MAX_UPLOAD = 500 * 1024 * 1024
PARSERS = {".evtx": parse_sysmon_evtx, ".pcap": parse_pcap, ".pcapng": parse_pcap}
PERF_LOG_ENABLED = os.getenv("LOCALRUN_PERF_LOG", "").lower() in {"1", "true", "yes", "on"}
SUMMARY_CACHE_SECONDS = 8.0
_summary_cache: dict[tuple[int, bool], tuple[float, dict]] = {}
_summary_cache_lock = RLock()


def _perf_log(name: str, started: float, *, cache_hit: bool | None = None) -> None:
    if not PERF_LOG_ENABLED:
        return
    suffix = "" if cache_hit is None else f" cache={'hit' if cache_hit else 'miss'}"
    print(f"[perf] {name}: {(perf_counter() - started) * 1000:.0f}ms{suffix}")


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
    runs: RunManager = _app.state.runs
    runs.recover()
    yield
    runs.shutdown()


app = FastAPI(title="LocalRun API", version="0.5.0", description="Local telemetry and behavioral-analysis platform; samples only ever run inside the isolated virtual machine.", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


app.state.runs = RunManager(QemuController(Image(sandbox_path() / "image")), gateway=lambda directory: serve_guest(app, directory / "agent.sock"))


def _is_local_client(host: str | None) -> bool:
    if host is None:  # unix socket
        return True
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return (mapped or address).is_loopback


@app.middleware("http")
async def restrict_remote_clients(request: Request, call_next):
    """The analysis VM reaches this server, so anything running in it does too.

    Remote clients may only use the token-protected agent endpoints. Without this a
    sample could read, relabel, or poison the operator's analyses.
    """
    allow_remote = os.getenv("LOCALRUN_ALLOW_REMOTE_UI", "").lower() in {"1", "true", "yes", "on"}
    host = request.client.host if request.client else None
    if not allow_remote and not _is_local_client(host) and not request.url.path.startswith("/api/agent/"):
        return JSONResponse({"detail": "The dashboard is only available on the LocalRun host. Set LOCALRUN_ALLOW_REMOTE_UI=1 to override."}, status_code=403)
    return await call_next(request)


def get_db():
    with SessionLocal() as db:
        yield db


Db = Annotated[Session, Depends(get_db)]


def require_agent_token(request: Request, x_localrun_token: Annotated[str | None, Header()] = None):
    """Returns the sandbox run the caller belongs to, or None for an agent the user started."""
    if active := request.app.state.runs.authorize(x_localrun_token):
        return active
    if request.scope.get("localrun.guest"):
        raise HTTPException(401, "Invalid run token")
    expected = os.getenv("LOCALRUN_AGENT_TOKEN")
    if not expected:
        if _is_local_client(request.client.host if request.client else None):
            return
        raise HTTPException(401, "Set LOCALRUN_AGENT_TOKEN on the host before accepting remote agents")
    if not hmac.compare_digest((x_localrun_token or "").encode(), expected.encode()):
        raise HTTPException(401, "Invalid agent token")


AgentAuth = Annotated[object, Depends(require_agent_token)]


def _own_session(auth, session_id: str) -> None:
    if auth:
        try:
            app.state.runs.check_session(auth, session_id)
        except RunRefused as exc:
            raise HTTPException(403, str(exc)) from exc


@app.get("/api/health")
def health() -> dict[str, str | bool]:
    return {"status": "ok", "tshark": bool(os.getenv("TSHARK_PATH") or shutil.which("tshark"))}


@app.get("/api/analyses", response_model=list[AnalysisRead])
def analyses(db: Db):
    return db.scalars(select(Analysis).order_by(Analysis.created_at.desc())).all()


@app.post("/api/demo", response_model=AnalysisRead)
def create_demo():
    return ensure_demo()


@app.post("/api/agent/sessions", response_model=AnalysisRead)
def start_agent_session(payload: AgentSessionStart, db: Db, auth: AgentAuth):
    _own_session(auth, payload.session_id)
    existing = db.scalar(select(AgentSession).where(AgentSession.session_id == payload.session_id))
    if existing:
        return db.get(Analysis, existing.analysis_id)
    analysis = Analysis(
        name=(auth.file_name if auth else payload.name) or f"Live capture · {payload.hostname or payload.session_id[:8]}",
        source_name=f"native-agent:{payload.session_id}",
    )
    db.add(analysis)
    db.flush()
    db.add(AgentSession(
        session_id=payload.session_id, analysis_id=analysis.id, hostname=payload.hostname,
        agent_version=payload.agent_version, status="capturing", started_at=payload.started_at,
        last_seen_at=datetime.now(timezone.utc),
    ))
    db.commit()
    db.refresh(analysis)
    if auth:
        app.state.runs.session_started(auth, analysis.id)
    return analysis


@app.post("/api/agent/events")
def ingest_agent_events(payload: AgentEventBatch, db: Db, auth: AgentAuth):
    _own_session(auth, payload.session_id)
    if any(event.session_id and event.session_id != payload.session_id for event in payload.events):
        raise HTTPException(422, "Event session_id does not match batch session_id")
    session = db.scalar(select(AgentSession).where(AgentSession.session_id == payload.session_id))
    if not session:
        raise HTTPException(404, "Agent session not found; start the session first")
    if session.status == "stopped":
        raise HTTPException(409, "Agent session is already stopped")
    accepted, duplicates = store_agent_events(db, session, payload.events)
    session.last_seen_at = datetime.now(timezone.utc)
    db.commit()
    return {"accepted": accepted, "duplicates": duplicates, "analysis_id": session.analysis_id}


@app.post("/api/agent/sessions/{session_id}/stop")
def stop_agent_session(session_id: str, payload: AgentSessionStop, db: Db, auth: AgentAuth):
    _own_session(auth, session_id)
    session = db.scalar(select(AgentSession).where(AgentSession.session_id == session_id))
    if not session:
        raise HTTPException(404, "Agent session not found")
    session.status = "stopped"
    session.stopped_at = payload.stopped_at
    session.last_seen_at = datetime.now(timezone.utc)
    db.commit()
    return {"status": session.status, "analysis_id": session.analysis_id}


@app.get("/api/analyses/{analysis_id}/capture")
def capture_status(analysis_id: int, db: Db):
    _analysis_or_404(db, analysis_id)
    session = db.scalar(select(AgentSession).where(AgentSession.analysis_id == analysis_id))
    if not session:
        return {"native": False, "status": "imported"}
    return {
        "native": True, "session_id": session.session_id, "status": session.status,
        "hostname": session.hostname, "agent_version": session.agent_version,
        "started_at": session.started_at, "stopped_at": session.stopped_at,
        "last_seen_at": session.last_seen_at,
    }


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
    category: Literal["process", "file", "registry", "network", "dns", "image", "service", "task", "persistence", "telemetry", "injection", "defense", "account", "wmi"] | None = None,
    search: str | None = None,
    process_pid: int | None = Query(default=None, ge=1),
    ids: str | None = Query(default=None, max_length=4000, pattern=r"^\d{1,18}(,\d{1,18})*$"),
    after_id: int | None = Query(default=None, ge=0),
    before_id: int | None = Query(default=None, ge=1),
    limit: int = Query(1000, ge=1, le=5000),
):
    started = perf_counter()
    _analysis_or_404(db, analysis_id)
    if after_id is not None and before_id is not None:
        raise HTTPException(422, "after_id and before_id cannot be combined")
    query = select(NormalizedEvent).where(NormalizedEvent.analysis_id == analysis_id)
    if ids:
        query = query.where(NormalizedEvent.id.in_([int(value) for value in ids.split(",")]))
    if category:
        query = query.where(NormalizedEvent.category == category)
    if process_pid:
        query = query.where(NormalizedEvent.process_pid == process_pid)
    if after_id is not None:
        query = query.where(NormalizedEvent.id > after_id)
    if before_id is not None:
        query = query.where(NormalizedEvent.id < before_id)
    if search:
        needle = f"%{search}%"
        query = query.where(or_(
            NormalizedEvent.process_name.like(needle), NormalizedEvent.target.like(needle),
            NormalizedEvent.detail.like(needle), NormalizedEvent.domain.like(needle),
            NormalizedEvent.dst_ip.like(needle),
        ))
    if after_id is not None:
        rows = list(db.scalars(query.order_by(NormalizedEvent.id).limit(limit)).all())
    else:
        rows = list(reversed(db.scalars(query.order_by(NormalizedEvent.id.desc()).limit(limit)).all()))
    _perf_log("events", started)
    return rows


@app.get("/api/analyses/{analysis_id}/summary")
def summary(analysis_id: int, db: Db, compact: bool = False):
    started = perf_counter()
    _analysis_or_404(db, analysis_id)
    cache_key = (analysis_id, compact)
    with _summary_cache_lock:
        cached = _summary_cache.get(cache_key)
        if cached and cached[0] > monotonic():
            _perf_log("summary", started, cache_hit=True)
            return cached[1]
    condition = NormalizedEvent.analysis_id == analysis_id
    total, first_event, last_event = db.execute(select(
        func.count(NormalizedEvent.id), func.min(NormalizedEvent.timestamp), func.max(NormalizedEvent.timestamp),
    ).where(condition)).one()
    categories = dict(db.execute(select(NormalizedEvent.category, func.count(NormalizedEvent.id)).where(condition).group_by(NormalizedEvent.category)).all())
    sources = dict(db.execute(select(NormalizedEvent.source, func.count(NormalizedEvent.id)).where(condition).group_by(NormalizedEvent.source)).all())
    domains: list[str] = []
    src_ips: set[str] = set()
    dst_ips: set[str] = set()
    ports: list[int] = []
    hashes: list[str] = []
    if not compact:
        domains = sorted(db.scalars(select(NormalizedEvent.domain).where(condition, NormalizedEvent.domain.is_not(None)).distinct()).all())
        src_ips = set(db.scalars(select(NormalizedEvent.src_ip).where(condition, NormalizedEvent.src_ip.is_not(None)).distinct()).all())
        dst_ips = set(db.scalars(select(NormalizedEvent.dst_ip).where(condition, NormalizedEvent.dst_ip.is_not(None)).distinct()).all())
        ports = sorted(db.scalars(select(NormalizedEvent.dst_port).where(condition, NormalizedEvent.dst_port.is_not(None)).distinct()).all())
        hashes = sorted({digest for column in (NormalizedEvent.md5, NormalizedEvent.sha1, NormalizedEvent.sha256) for digest in db.scalars(select(column).where(condition, column.is_not(None)).distinct()).all()})
    files_changed = db.scalar(select(func.count(NormalizedEvent.id)).where(condition, NormalizedEvent.category == "file", NormalizedEvent.action.in_(["create", "modify", "write", "rename", "delete"]))) or 0
    processes_count = db.scalar(select(func.count(func.distinct(NormalizedEvent.process_pid))).where(condition, NormalizedEvent.category == "process", NormalizedEvent.process_pid.is_not(None))) or 0
    connections = db.scalar(select(func.count(NormalizedEvent.id)).where(condition, NormalizedEvent.category == "network")) or 0
    result = {
        "total_events": total, "categories": categories, "domains": domains, "ips": sorted(src_ips | dst_ips),
        "ports": ports, "hashes": hashes, "files_changed": files_changed,
        "processes": processes_count, "connections": connections,
        "sources": sources,
        "first_event": first_event, "last_event": last_event,
    }
    with _summary_cache_lock:
        _summary_cache[cache_key] = (monotonic() + SUMMARY_CACHE_SECONDS, result)
        if len(_summary_cache) > 64:
            _summary_cache.pop(next(iter(_summary_cache)))
    _perf_log("summary", started, cache_hit=False)
    return result


@app.get("/api/analyses/{analysis_id}/triage")
def triage(analysis_id: int, db: Db, finding_limit: int = Query(1000, ge=1, le=5000)):
    _analysis_or_404(db, analysis_id)
    result, cache_hit = analyze_with_cache_status(db, analysis_id)
    return {
        "findings": [item.as_dict() for item in result.findings[:finding_limit]],
        "finding_total": len(result.findings),
        "verdict": {**result.verdict.as_dict(), "raw_event_count": result.raw_event_count, "normalized_event_count": result.normalized_event_count},
        "chains": [item.as_dict() for item in result.chains[:1000]],
        "process_risks": [item.as_dict() for item in result.process_risks[:5000]],
        "iocs": result.iocs[:2000],
        "suppressed_findings": [item.as_dict() for item in result.suppressed_findings[:1000]],
        "suppressed_total": len(result.suppressed_findings),
        "trust_contexts": result.trust_contexts,
        "process_groups": result.process_groups,
        "root_process": result.root_process,
        "process_profiles": [item.as_summary() for item in result.process_profiles[:5000]],
        "yara_matches": result.yara_matches[:500],
        "yara_status": result.yara_status,
        "category_signals": [item.as_dict() for item in result.category_signals],
        "story": result.story.as_dict(),
        "raw_event_count": result.raw_event_count,
        "normalized_event_count": result.normalized_event_count,
        "cache_hit": cache_hit,
    }


@app.get("/api/analyses/{analysis_id}/story")
def story(analysis_id: int, db: Db):
    _analysis_or_404(db, analysis_id)
    return analyze(db, analysis_id).story.as_dict()


@app.get("/api/analyses/{analysis_id}/findings")
def findings(
    analysis_id: int, db: Db, severity: str | None = None, category: str | None = None,
    process_pid: int | None = Query(default=None, ge=1), search: str | None = None,
    offset: int = Query(0, ge=0), limit: int = Query(200, ge=1, le=1000),
    include_suppressed: bool = False,
):
    _analysis_or_404(db, analysis_id)
    result = analyze(db, analysis_id)
    rows = result.findings + (result.suppressed_findings if include_suppressed else [])
    if severity:
        allowed = {value.strip().lower() for value in severity.split(",")}
        rows = [item for item in rows if item.severity in allowed]
    if category: rows = [item for item in rows if item.category == category]
    if process_pid: rows = [item for item in rows if item.process_pid == process_pid]
    if search:
        needle = search.lower()
        rows = [item for item in rows if needle in " ".join(filter(None, (item.title, item.description, item.process_name, item.target))).lower()]
    return {
        "total": len(rows), "items": [item.as_dict() for item in rows[offset:offset + limit]],
        "raw_event_count": result.raw_event_count, "normalized_event_count": result.normalized_event_count,
    }


@app.get("/api/analyses/{analysis_id}/findings/{finding_id}")
def finding_detail(analysis_id: int, finding_id: str, db: Db):
    _analysis_or_404(db, analysis_id)
    result = analyze(db, analysis_id)
    item = next((item for item in result.findings + result.suppressed_findings if item.id == finding_id), None)
    if not item: raise HTTPException(404, "Finding not found")
    return item.as_dict()


@app.get("/api/analyses/{analysis_id}/verdict")
def verdict(analysis_id: int, db: Db):
    _analysis_or_404(db, analysis_id)
    result = analyze(db, analysis_id)
    return {**result.verdict.as_dict(), "raw_event_count": result.raw_event_count, "normalized_event_count": result.normalized_event_count}


@app.get("/api/analyses/{analysis_id}/chains")
def chains(analysis_id: int, db: Db, minimum_score: int = Query(0, ge=0, le=100)):
    _analysis_or_404(db, analysis_id)
    return [item.as_dict() for item in analyze(db, analysis_id).chains if item.score >= minimum_score]


@app.get("/api/analyses/{analysis_id}/process-risk")
def process_risk(analysis_id: int, db: Db, process_pid: int | None = Query(default=None, ge=1)):
    _analysis_or_404(db, analysis_id)
    return [item.as_dict() for item in analyze(db, analysis_id).process_risks if process_pid is None or item.process_pid == process_pid]


@app.get("/api/analyses/{analysis_id}/iocs")
def iocs(analysis_id: int, db: Db, type: str | None = None, minimum_risk: str | None = None, search: str | None = None):
    _analysis_or_404(db, analysis_id)
    rows = analyze(db, analysis_id).iocs
    if type: rows = [item for item in rows if item["type"] == type]
    if minimum_risk:
        levels = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        threshold = levels.get(minimum_risk, 0)
        rows = [item for item in rows if levels[item["risk_level"]] >= threshold]
    if search:
        needle = search.lower()
        rows = [item for item in rows if needle in item["value"].lower()]
    return rows


@app.put("/api/analyses/{analysis_id}/root-process")
def set_root_process(analysis_id: int, update: RootProcessUpdate, db: Db):
    analysis = _analysis_or_404(db, analysis_id)
    if update.process_pid is not None:
        exists = db.scalar(select(func.count(NormalizedEvent.id)).where(
            NormalizedEvent.analysis_id == analysis_id, NormalizedEvent.category == "process",
            NormalizedEvent.action == "create", NormalizedEvent.process_pid == update.process_pid,
        ))
        if not exists: raise HTTPException(404, "Process not found in this analysis")
    analysis.root_process_pid = update.process_pid
    db.commit()
    invalidate_analysis_cache(analysis_id)
    return {"analysis_id": analysis_id, "root_process_pid": update.process_pid}


@app.get("/api/analyses/{analysis_id}/process-profiles")
def process_profiles(analysis_id: int, db: Db, relevant_only: bool = False):
    _analysis_or_404(db, analysis_id)
    rows = analyze(db, analysis_id).process_profiles
    if relevant_only:
        rows = [item for item in rows if item.relevant]
    return [item.as_summary() for item in rows[:5000]]


@app.get("/api/analyses/{analysis_id}/process-profiles/{process_pid}")
def process_profile_detail(analysis_id: int, process_pid: int, db: Db):
    _analysis_or_404(db, analysis_id)
    profile = next((item for item in analyze(db, analysis_id).process_profiles if item.pid == process_pid), None)
    if not profile:
        raise HTTPException(404, "Process not found in this analysis")
    return profile.as_detail()


def _slugify(value: str) -> str:
    slug = "".join(char if char.isalnum() else "-" for char in value.lower()).strip("-")
    return slug or "localrun"


@app.get("/api/analyses/{analysis_id}/report")
def analysis_report(analysis_id: int, db: Db, format: Literal["json", "markdown"] = "json"):
    from .detection.reporting import build_report, render_markdown
    analysis = _analysis_or_404(db, analysis_id)
    result = analyze(db, analysis_id)
    report = build_report(analysis.name, analysis_id, result)
    if format == "markdown":
        return PlainTextResponse(
            render_markdown(report), media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{_slugify(analysis.name)}-report.md"'},
        )
    return report


@app.get("/api/analyses/{analysis_id}/sigma")
def analysis_sigma(analysis_id: int, db: Db, download: bool = False):
    from .detection.reporting import build_sigma_rules
    analysis = _analysis_or_404(db, analysis_id)
    result = analyze(db, analysis_id)
    rules = build_sigma_rules(analysis.name, result)
    if download:
        combined = "\n---\n".join(rule["sigma"] for rule in rules) or "# No confirmed behaviors produced a Sigma rule.\n"
        return PlainTextResponse(
            combined, media_type="text/yaml",
            headers={"Content-Disposition": f'attachment; filename="{_slugify(analysis.name)}-sigma.yml"'},
        )
    return {"count": len(rules), "rules": rules}


@app.get("/api/yara/status")
def yara_status():
    from .yara import get_yara_engine
    return get_yara_engine().status()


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
    agent_session = db.scalar(select(AgentSession).where(AgentSession.analysis_id == analysis_id))
    coverage = dict(db.execute(select(NormalizedEvent.source, func.count(NormalizedEvent.id)).where(NormalizedEvent.analysis_id == analysis_id).group_by(NormalizedEvent.source)).all())
    if not record:
        return {
            "present": False, "overall": "unknown", "environment_type": "unknown", "network_mode": "unknown",
            "checks": {"isolation": "unknown", "checkpoint": "unknown", "sysmon": "pass" if coverage.get("sysmon") else "unknown", "tshark": "pass" if shutil.which("tshark") else "unknown"},
            "safety": {"overall": "unknown", "warnings": ["Isolation state is unknown", "No checkpoint metadata"], "agent_version": agent_session.agent_version if agent_session else None},
            "coverage": coverage,
        }
    raw = json.loads(record.raw_json or "{}")
    isolation = "pass" if record.network_mode in {"private", "internal"} else "warn" if record.network_mode in {"external", "default_switch"} else "unknown"
    checkpoint = "pass" if record.checkpoint_name else "unknown"
    sysmon = "pass" if record.sysmon_installed and record.sysmon_running else "fail" if record.sysmon_installed is False or record.sysmon_running is False else "unknown"
    known = [isolation, checkpoint, sysmon]
    overall = "review" if any(value in {"warn", "fail"} for value in known) else "ready" if all(value == "pass" for value in known) else "unknown"
    warnings: list[str] = []
    if raw.get("internet_access") is True: warnings.append("Internet access detected")
    if raw.get("default_gateway_present") is True: warnings.append("Default gateway present")
    if raw.get("network_isolated") is False: warnings.append("Guest network is not isolated")
    if raw.get("network_isolated") is None: warnings.append("Isolation state is unknown")
    if not record.checkpoint_name: warnings.append("No checkpoint metadata")
    if raw.get("shared_resources_enabled") is True: warnings.append("Shared host resources are enabled")
    return {
        "present": True, "overall": overall, "environment_type": record.environment_type,
        "hostname": record.hostname, "os_name": record.os_name, "os_build": record.os_build,
        "network_mode": record.network_mode, "checkpoint_name": record.checkpoint_name,
        "checkpoint_created_at": record.checkpoint_created_at, "sysmon_installed": record.sysmon_installed,
        "sysmon_running": record.sysmon_running, "collector_versions": json.loads(record.collector_versions_json or "{}"),
        "captured_at": record.captured_at,
        "checks": {"isolation": isolation, "checkpoint": checkpoint, "sysmon": sysmon, "tshark": "pass" if shutil.which("tshark") else "unknown"},
        "safety": {
            "overall": "warn" if warnings else "ready", "warnings": warnings,
            "network_isolated": raw.get("network_isolated"), "internet_access": raw.get("internet_access"),
            "default_gateway_present": raw.get("default_gateway_present"), "dns_present": raw.get("dns_present"),
            "checkpoint_age": raw.get("checkpoint_age"), "shared_resources_enabled": raw.get("shared_resources_enabled"),
            "agent_version": raw.get("agent_version") or (agent_session.agent_version if agent_session else None),
        },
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


app.include_router(sandbox_routes.dashboard)
app.include_router(sandbox_routes.live)
app.include_router(sandbox_routes.guest)

frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"


def resolve_static(root: Path, requested: str) -> Path | None:
    """Map a URL path to a file inside root; absolute and ../ paths never escape it."""
    try:
        candidate = (root / requested).resolve()
        if candidate.is_relative_to(root.resolve()) and candidate.is_file():
            return candidate
    except (OSError, ValueError):
        pass
    return None


if frontend_dist.exists():
    app.mount("/assets", StaticFiles(directory=frontend_dist / "assets"), name="assets")

    @app.get("/{path:path}")
    def spa(path: str):
        return FileResponse(resolve_static(frontend_dist, path) or frontend_dist / "index.html")
