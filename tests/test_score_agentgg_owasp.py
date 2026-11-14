import json
import sys

import pytest

from scripts.score_agentgg_owasp import main, normalize_agentgg


def test_agentgg_validation_does_not_hide_findings_or_become_ground_truth():
    result = {"status": "completed", "metadata": {"files_scanned": 1230}, "findings": [
        {"rule_id": "sql-review", "vuln_type": "SQL Injection", "file": "BenchmarkTest00001.py",
         "title": "SQL injection", "triage_status": "false-positive"},
        {"rule_id": "other", "vuln_type": "unmapped issue", "file": "BenchmarkTest00002.py"},
    ]}
    report = normalize_agentgg(result)
    assert len(report["findings"]) == 2
    assert report["findings"][0]["type"] == "SQL_INJECTION"
    assert report["findings"][0]["triage_status"] == "needs-review"
    assert report["findings"][0]["agentgg_validation"] == "false-positive"
    assert report["findings"][1]["type"] == "UNMAPPED ISSUE"
    assert report["scan_metadata"]["files_scanned"] == 1230
    assert "duration_seconds" not in report["scan_metadata"]


def test_refuses_to_score_mismatched_coverage(tmp_path, monkeypatch):
    result = tmp_path / "result.json"
    result.write_text(json.dumps({"status": "completed", "metadata": {
        "coverage_request": "all_candidates", "files_scanned": 300}}), encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"families": ["SQL_INJECTION"], "files_scanned": 1230}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["score", "--agentgg-result", str(result),
                                    "--baseline-summary", str(baseline),
                                    "--expected-results", str(tmp_path / "labels.csv"),
                                    "--output-dir", str(tmp_path / "score")])
    with pytest.raises(SystemExit):
        main()
