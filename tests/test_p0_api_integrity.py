"""API/storage/export tests; subprocess is mocked except the opt-in real-engine test."""
import json
import os
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from aegis_sast.api import routes
from aegis_sast.orchestration.nodes import AuditorNode
from tests.test_semgrep_integrity import match, output


def test_partial_job_survives_restart_and_exports(monkeypatch, tmp_path):
    target = tmp_path / "vulnerable.py"
    target.write_text("import subprocess\nuser = input()\nsubprocess.run(user, shell=True)\n", encoding="utf-8")
    output(monkeypatch, {"results": [match(str(target))], "errors": [{"message": "One file skipped"}],
                        "paths": {"scanned": [str(target)]}}, 2)
    client = TestClient(routes.app)
    created = client.post("/api/v1/scan", json={"path": str(target)})
    assert created.status_code == 202
    scan_id = created.json()["scan_id"]
    routes.store.executor.shutdown(wait=True)
    job = client.get(f"/api/v1/scan/{scan_id}/status").json()
    assert job["status"] == "partial", job
    result = client.get(f"/api/v1/scan/{scan_id}/results")
    assert result.status_code == 200
    data = result.json()
    assert data["summary"]["errors"]
    assert len(data["findings"]) == 1
    assert data["findings"][0]["fingerprint"] == "stable-fingerprint"
    assert data["workflow_metadata"]["semgrep_exit_code"] == 2
    assert data["workflow_metadata"]["scan_completeness"] == "PARTIAL"
    assert data["started_at"] == job["started_at"]
    disk_report = json.loads(Path(data["exported_reports"]["json"]).read_text(encoding="utf-8"))
    assert disk_report["workflow_summary"]["scan_completeness"] == "PARTIAL"
    restarted = routes.ScanJobStore(routes.store.storage_dir)
    monkeypatch.setattr(routes, "store", restarted)
    try:
        sarif = client.get(f"/api/v1/scan/{scan_id}/export/sarif")
        assert sarif.status_code == 200
        run = sarif.json()["runs"][0]
        assert run["invocations"][0]["executionSuccessful"] is False
        assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 3
        assert run["properties"]["workflow_summary"]["semgrep_exit_code"] == 2
        assert client.get(f"/api/v1/scan/api:{scan_id}/export/sarif").status_code == 404
        assert client.get(f"/api/v1/scan/{scan_id}/export/markdown").status_code == 200
    finally:
        restarted.executor.shutdown(wait=True)


def test_failed_engine_is_not_completed(monkeypatch, tmp_path):
    target = tmp_path / "safe.py"
    target.write_text("value = 42\n", encoding="utf-8")
    output(monkeypatch, {"results": [], "errors": [{"message": "Invalid rule"}]}, 2)
    job = routes.store.create(routes.ScanPipelineRequestModel(path=str(target)))
    routes.store.executor.shutdown(wait=True)
    assert job.status == "failed"
    assert job.result is None
    assert job.progress[-1]["scan_completeness"] == "FAILED"
    client = TestClient(routes.app)
    assert client.get(f"/api/v1/scan/{job.scan_id}/results").status_code == 422
    assert client.get(f"/api/v1/scan/{job.scan_id}/export/sarif").status_code == 404


def test_missing_target_is_validation_error():
    assert TestClient(routes.app).post("/api/v1/scan", json={}).status_code == 422


def test_history_and_status_do_not_embed_large_scan_results(tmp_path):
    job = routes.ScanJob(
        scan_id="12345678-1234-1234-1234-123456789012",
        target_path=str(tmp_path),
        status="completed",
        started_at="2026-11-01T00:00:00+00:00",
        result={
            "scan_id": "12345678-1234-1234-1234-123456789012",
            "findings": [{"fingerprint": "finding"}],
            "summary": {"target": str(tmp_path)},
        },
    )
    routes.store.jobs[job.scan_id] = job
    client = TestClient(routes.app)
    history = client.get("/api/v1/scans")
    status = client.get(f"/api/v1/scan/{job.scan_id}/status")
    assert history.status_code == status.status_code == 200
    assert history.json()[0]["result"] is None
    assert status.json()["result"] is None
    assert routes.store.get(job.scan_id).result["findings"]


def test_family_hypothesis_does_not_claim_exploit_execution():
    from types import SimpleNamespace
    notes = AuditorNode._build_attack_observations(SimpleNamespace(vulnerability_type="SQL_INJECTION"))
    assert "Inferred hypothesis" in notes[0]
    assert "not an observed exploit" in notes[1]
    assert not any("validated attack" in item for item in notes)


@pytest.mark.skipif(os.environ.get("AEGIS_TEST_REAL_SEMGREP") != "1", reason="Set AEGIS_TEST_REAL_SEMGREP=1 to invoke the real binary")
@pytest.mark.parametrize("vulnerable", [True, False])
def test_real_semgrep_scan_and_sarif(tmp_path, monkeypatch, vulnerable):
    # No subprocess mocking. Only static scan: the fixture code is never executed.
    monkeypatch.setenv("SEMGREP_SEND_METRICS", "off")
    monkeypatch.setenv("SEMGREP_ENABLE_VERSION_CHECK", "0")
    monkeypatch.setenv("SEMGREP_SETTINGS_FILE", str(tmp_path / "semgrep-settings.yml"))
    target = tmp_path / ("vulnerable.py" if vulnerable else "safe.py")
    target.write_text("import subprocess\nuser = input()\nsubprocess.run(user, shell=True)\n" if vulnerable else
                      "import subprocess\nsubprocess.run(['echo', 'hello'], shell=False)\n", encoding="utf-8")
    rules = Path(__file__).resolve().parents[1] / "rules/semgrep/python_security.yaml"
    client = TestClient(routes.app)
    response = client.post("/api/v1/scan", json={"path": str(target), "config": {"rules_path": str(rules), "enable_ai_verification": False}})
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]
    routes.store.executor.shutdown(wait=True)
    job = routes.store.get(scan_id)
    assert job.status == "completed", job.error
    data = client.get(f"/api/v1/scan/{scan_id}/results").json()
    assert data["workflow_metadata"]["scan_engine_used"] == "semgrep"
    assert data["workflow_metadata"]["semgrep_exit_code"] == 0
    assert data["workflow_metadata"]["semgrep_version"]
    assert data["summary"]["files_scanned"] == 1
    assert bool(data["findings"]) is vulnerable
    if vulnerable:
        assert "CWE-78" in data["findings"][0]["metadata"]["cwe"]
        assert data["findings"][0]["file"] == str(target)
    sarif = client.get(f"/api/v1/scan/{scan_id}/export/sarif").json()
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert bool(sarif["runs"][0]["results"]) is vulnerable
