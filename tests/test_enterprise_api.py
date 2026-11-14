"""Unit tests for the unified FastAPI backend endpoints in backend/api.py."""
import pytest
from fastapi.testclient import TestClient
from pathlib import Path
from backend.api import app, PROJECT_ROOT


@pytest.fixture
def client():
    return TestClient(app)


def test_api_status(client):
    res = client.get("/api/status")
    assert res.status_code == 200
    data = res.json()
    assert data["aegis"] is True
    assert "agentgg" in data
    assert "shannon" in data
    assert "semgrep" in data


def test_api_v1_status(client):
    res = client.get("/api/v1/status")
    assert res.status_code == 200
    data = res.json()
    assert "engines" in data
    assert "aegis" in data["engines"]


def test_start_scan_validation_failure(client):
    res = client.post("/api/v1/scan", json={"target": "/nonexistent/path/that/does/not/exist"})
    assert res.status_code == 400


def test_external_engine_reuses_complete_ai_config_without_mixing_credentials(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import ai.config
    from backend.api import ScanRequest, _resolve_scan_request
    for key in ("AEGIS_LLM_BASE_URL", "AEGIS_LLM_API_KEY", "AEGIS_LLM_MODEL"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(ai.config, "get_settings", lambda: SimpleNamespace(
        base_url="https://example.invalid/v1", api_key="test-only-key", model_auditor="model-a"))
    _, _, _, base, key, model = _resolve_scan_request(ScanRequest(target=str(tmp_path), engines=["agentgg"]))
    assert (base, key, model) == ("https://example.invalid/v1", "test-only-key", "model-a")
    _, _, _, base, key, model = _resolve_scan_request(ScanRequest(
        target=str(tmp_path), engines=["agentgg"], base_url="https://different.invalid"))
    assert (base, key, model) == ("https://different.invalid", "", "")


def test_save_and_retrieve_disposition(client):
    fingerprint = "fp_test_12345"
    res = client.post(
        f"/api/v1/findings/{fingerprint}/disposition",
        json={"disposition": "confirmed", "note": "Verified exploit trace.", "reviewer": "soc-analyst-1"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["fingerprint"] == fingerprint
    assert data["disposition"] == "confirmed"


def test_list_scans(client):
    res = client.get("/api/scans")
    assert res.status_code == 200
    data = res.json()
    assert "scans" in data
    assert isinstance(data["scans"], list)


def test_api_passes_ai_review_limit_to_pipeline(tmp_path):
    from backend.api import ScanRequest, _resolve_scan_request

    request = ScanRequest(target=str(tmp_path), ai_triage=True, ai_triage_limit=3)
    _target, _engines, options, *_provider = _resolve_scan_request(request)
    assert options.ai_triage is True
    assert options.ai_triage_limit == 3


def test_incomplete_scan_stays_failed_after_reload(tmp_path, monkeypatch, client):
    import backend.api as api

    monkeypatch.setattr(api, "OUTPUT_DIR", tmp_path)
    monkeypatch.setattr(api, "JOBS", {})
    monkeypatch.setattr(api, "run_enterprise_scan", lambda **_kwargs: {
        "findings": [{"id": "partial-finding"}],
        "summary": {"by_severity": {"high": 1}},
        "engines": [{"engine": "aegis", "status": "error"}],
        "gate": {"gate": "INCOMPLETE: aegis", "exit_code": 2},
    })
    scan_id = "incomplete-scan"
    api.JOBS[scan_id] = api.ScanJob(scan_id, str(tmp_path), ["aegis"])
    api._execute_scan_job(scan_id, tmp_path, ["aegis"], api.EnterpriseOptions(),
                          "", "", "", tmp_path / scan_id)

    live = client.get(f"/api/v1/scan/{scan_id}/status").json()
    assert live["status"] == "failed"
    assert live["error"] == "INCOMPLETE: aegis"
    result = client.get(f"/api/v1/scan/{scan_id}/results").json()
    assert result["findings"][0]["id"] == "partial-finding"
    assert result["gate"]["exit_code"] == 2

    api.JOBS.clear()
    restored = client.get(f"/api/v1/scan/{scan_id}/status").json()
    assert restored["status"] == "failed"
    assert restored["error"] == "INCOMPLETE: aegis"


def test_job_exposes_engine_and_ai_failure_status_after_reload(tmp_path, monkeypatch, client):
    import backend.api as api

    monkeypatch.setattr(api, "OUTPUT_DIR", tmp_path)
    monkeypatch.setattr(api, "JOBS", {})
    monkeypatch.setattr(api, "run_enterprise_scan", lambda **_kwargs: {
        "findings": [], "summary": {},
        "engines": [{"engine": "agentgg", "status": "timeout", "error": "timeout"}],
        "triage": {"enabled": True, "total": 2, "triaged": 2,
                   "results": {"one": {"llm_failed": True}, "two": {"llm_failed": False}}},
        "gate": {"gate": "INCOMPLETE: agentgg", "exit_code": 2},
    })
    scan_id = "engine-status"
    api.JOBS[scan_id] = api.ScanJob(scan_id, str(tmp_path), ["agentgg"])
    api._execute_scan_job(scan_id, tmp_path, ["agentgg"], api.EnterpriseOptions(ai_triage=True),
                          "", "", "", tmp_path / scan_id)
    for reload_from_disk in (False, True):
        if reload_from_disk:
            api.JOBS.clear()
        result = client.get(f"/api/v1/scan/{scan_id}/status").json()["result"]
        assert result["engine_metadata"]["engine_results"][0]["status"] == "timeout"
        assert result["triage_summary"]["llm_failed_count"] == 1
