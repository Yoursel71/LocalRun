from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from localrun.db import SessionLocal
from localrun.detection import analyze
from localrun.main import app
from localrun.models import NormalizedEvent
from localrun.schemas import EventCreate
from localrun.service import store_analysis

START = datetime(2026, 8, 21, 12, 0, tzinfo=timezone.utc)


def event(seconds: float, category: str, action: str, *, pid: int | None = None, ppid: int | None = None, name: str | None = None, path: str | None = None, target: str | None = None, domain: str | None = None, dst_ip: str | None = None, dst_port: int | None = None, protocol: str | None = None, sha256: str | None = None, detail: str | None = None) -> EventCreate:
    return EventCreate(
        timestamp=START + timedelta(seconds=seconds), source="synthetic-test", category=category, action=action,
        process_pid=pid, process_ppid=ppid, process_name=name, process_path=path, target=target,
        domain=domain, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol, sha256=sha256, detail=detail,
    )


def suspicious_events() -> list[EventCreate]:
    digest = "a" * 64
    dropped = r"C:\Users\analyst\AppData\Roaming\updater.exe"
    return [
        event(0, "process", "create", pid=100, ppid=50, name="winword.exe", path=r"C:\Program Files\Microsoft Office\winword.exe", target="winword.exe document.docx"),
        event(1, "process", "create", pid=200, ppid=100, name="powershell.exe", path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", target="powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="),
        event(2, "file", "create", pid=200, name="powershell.exe", target=dropped, sha256=digest),
        event(3, "process", "create", pid=300, ppid=200, name="updater.exe", path=dropped, target=f'"{dropped}" --background'),
        event(4, "registry", "modify", pid=300, name="updater.exe", target=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater", detail=f'{{"data":"{dropped}"}}'),
        event(5, "dns", "query", pid=300, name="updater.exe", domain="telemetry.invalid", target="telemetry.invalid", protocol="dns"),
        event(8, "network", "connect", pid=300, name="updater.exe", domain="telemetry.invalid", dst_ip="203.0.113.50", dst_port=8443, protocol="tcp"),
        event(9, "service", "create", pid=300, name="updater.exe", target=dropped),
        event(10, "task", "create", pid=300, name="updater.exe", target=r"\UpdaterCheck"),
        event(20, "file", "delete", pid=300, name="updater.exe", target=dropped),
    ]


def benign_events() -> list[EventCreate]:
    return [
        event(0, "process", "create", pid=500, ppid=50, name="notepad.exe", path=r"C:\Windows\System32\notepad.exe", target="notepad.exe notes.txt"),
        event(1, "file", "create", pid=500, name="notepad.exe", target=r"C:\Users\analyst\Documents\notes.txt"),
        event(2, "registry", "modify", pid=500, name="notepad.exe", target=r"HKCU\Software\LocalRunTest\RecentFile"),
        event(5, "network", "connect", pid=500, name="notepad.exe", dst_ip="192.0.2.10", dst_port=443, protocol="tcp"),
    ]


def create_analysis(name: str, rows: list[EventCreate]) -> int:
    with SessionLocal() as db:
        return store_analysis(db, name, "synthetic-test", rows).id


def rules_for(analysis_id: int) -> set[str]:
    with SessionLocal() as db:
        return {item.rule_id for item in analyze(db, analysis_id).findings}


def test_high_quality_rules_and_correlations():
    analysis_id = create_analysis("suspicious-detection-fixture", suspicious_events())
    rules = rules_for(analysis_id)
    assert {"POWERSHELL_ENCODED", "OFFICE_SHELL_CHILD", "PROC_APPDATA_EXEC", "FILE_APPDATA_DROP"} <= rules
    assert {"REG_PERSISTENCE", "SERVICE_CREATED", "TASK_CREATED"} <= rules
    assert {"FILE_DROP_EXECUTED", "DROPPED_EXEC_NETWORK", "DNS_NETWORK_CORRELATION"} <= rules


def test_process_risk_and_explainable_verdict():
    analysis_id = create_analysis("risk-score-fixture", suspicious_events())
    with SessionLocal() as db:
        result = analyze(db, analysis_id)
    updater = next(item for item in result.process_risks if item.process_pid == 300)
    assert updater.score >= 60
    assert updater.score <= 100
    assert updater.sha256 == "a" * 64
    assert next(item for item in result.process_risks if item.process_pid == 200).sha256 is None
    assert any(reason["rule_id"] == "REG_PERSISTENCE" for reason in updater.reasons)
    assert result.verdict.score >= 60
    assert result.verdict.level in {"High risk", "Malicious-like behavior"}
    assert result.verdict.top_findings
    assert any(chain.score >= 60 for chain in result.chains)


def test_basic_normal_activity_is_not_high_risk():
    analysis_id = create_analysis("benign-detection-fixture", benign_events())
    with SessionLocal() as db:
        result = analyze(db, analysis_id)
    assert result.verdict.score < 40
    assert result.verdict.level in {"Clean / Low activity", "Noteworthy"}
    assert not any(item.severity in {"high", "critical"} for item in result.findings)


def test_temp_and_appdata_execution_rules_are_distinct():
    rows = [
        event(0, "process", "create", pid=610, name="temp-tool.exe", path=r"C:\Users\analyst\AppData\Local\Temp\temp-tool.exe"),
        event(1, "process", "create", pid=611, name="roaming-tool.exe", path=r"C:\Users\analyst\AppData\Roaming\roaming-tool.exe"),
    ]
    rules = rules_for(create_analysis("writable-path-fixture", rows))
    assert "PROC_TEMP_EXEC" in rules
    assert "PROC_APPDATA_EXEC" in rules


def test_duplicate_registry_noise_is_deduplicated_for_detection():
    rows = suspicious_events()
    rows.append(event(4.01, "registry", "modify", pid=300, name="updater.exe", target=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"))
    analysis_id = create_analysis("duplicate-fixture", rows)
    with SessionLocal() as db:
        result = analyze(db, analysis_id)
    assert result.raw_event_count == 11
    assert result.normalized_event_count == 10
    assert sum(item.rule_id == "REG_PERSISTENCE" for item in result.findings) == 1


def test_detection_cache_updates_when_live_events_arrive():
    analysis_id = create_analysis("live-update-fixture", benign_events())
    with SessionLocal() as db:
        before = analyze(db, analysis_id)
        db.add(NormalizedEvent(
            analysis_id=analysis_id, timestamp=START + timedelta(seconds=30), source="native-agent",
            category="process", action="create", process_pid=900, process_ppid=50,
            process_name="powershell.exe", process_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            target="powershell.exe -enc SQBFAFgA", detail=None, protocol=None, src_ip=None, src_port=None,
            dst_ip=None, dst_port=None, domain=None, md5=None, sha1=None, sha256=None, raw_json=None,
        ))
        db.commit()
        after = analyze(db, analysis_id)
    assert after.raw_event_count == before.raw_event_count + 1
    assert any(item.rule_id == "POWERSHELL_ENCODED" for item in after.findings)


def test_triage_api_endpoints_and_old_analysis_compatibility():
    suspicious_id = create_analysis("api-suspicious-fixture", suspicious_events())
    old_id = create_analysis("old-analysis-fixture", benign_events())
    with TestClient(app) as client:
        findings = client.get(f"/api/analyses/{suspicious_id}/findings", params={"severity": "high,critical"})
        assert findings.status_code == 200
        assert findings.json()["items"]
        finding_id = findings.json()["items"][0]["id"]
        assert client.get(f"/api/analyses/{suspicious_id}/findings/{finding_id}").status_code == 200
        assert client.get(f"/api/analyses/{suspicious_id}/verdict").json()["score"] >= 60
        assert client.get(f"/api/analyses/{suspicious_id}/chains").json()
        assert client.get(f"/api/analyses/{suspicious_id}/process-risk").json()
        assert client.get(f"/api/analyses/{suspicious_id}/iocs").json()
        assert client.get(f"/api/analyses/{suspicious_id}/events", params={"process_pid": 300}).status_code == 200
        old_verdict = client.get(f"/api/analyses/{old_id}/verdict")
        assert old_verdict.status_code == 200
        assert old_verdict.json()["score"] < 40
