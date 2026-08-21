from __future__ import annotations

from fastapi.testclient import TestClient

from localrun.db import SessionLocal
from localrun.detection import analyze
from localrun.detection.reporting import build_report, build_sigma_rules, render_markdown
from localrun.main import app

from test_detection import create_analysis, suspicious_events


def result_for(analysis_id: int):
    with SessionLocal() as db:
        return analyze(db, analysis_id)


def test_markdown_report_covers_the_attack():
    analysis_id = create_analysis("report-fixture", suspicious_events())
    result = result_for(analysis_id)
    report = build_report("report-fixture", analysis_id, result)
    assert report["verdict"]["score"] >= 60
    assert report["suspicious_processes"]
    assert any(block["command_line"] for block in report["suspicious_processes"])
    assert report["persistence"]
    markdown = render_markdown(report)
    assert "# LocalRun investigation report" in markdown
    assert "## Suspicious processes" in markdown
    assert "## Persistence" in markdown
    # Indicators are defanged so a report can be shared safely.
    assert "telemetry[.]invalid" in markdown


def test_sigma_export_derives_rules_from_confirmed_behavior():
    analysis_id = create_analysis("sigma-fixture", suspicious_events())
    result = result_for(analysis_id)
    rules = build_sigma_rules("sigma-fixture", result)
    assert rules
    titles = {rule["title"] for rule in rules}
    assert any("PowerShell" in title for title in titles)
    assert any("persistence" in title.lower() for title in titles)
    for rule in rules:
        assert "title:" in rule["sigma"]
        assert "logsource:" in rule["sigma"]
        assert "detection:" in rule["sigma"]
        assert "condition:" in rule["sigma"]
        assert rule["level"] in {"low", "medium", "high", "critical"}


def test_report_and_sigma_endpoints():
    analysis_id = create_analysis("export-api-fixture", suspicious_events())
    with TestClient(app) as client:
        json_report = client.get(f"/api/analyses/{analysis_id}/report")
        assert json_report.status_code == 200
        assert json_report.json()["verdict"]["score"] >= 60

        md = client.get(f"/api/analyses/{analysis_id}/report", params={"format": "markdown"})
        assert md.status_code == 200
        assert md.headers["content-type"].startswith("text/markdown")
        assert "attachment" in md.headers["content-disposition"]
        assert md.text.startswith("# LocalRun investigation report")

        sigma = client.get(f"/api/analyses/{analysis_id}/sigma")
        assert sigma.status_code == 200
        assert sigma.json()["count"] >= 1

        sigma_download = client.get(f"/api/analyses/{analysis_id}/sigma", params={"download": True})
        assert sigma_download.headers["content-type"].startswith("text/yaml")
        assert "title:" in sigma_download.text
