import json
import sys

import pytest

from scripts.score_agentgg_owasp import main, mapping_diagnostics, normalize_agentgg
from scripts.score_owasp_benchmark import ExpectedCase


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


def test_mapping_diagnostics_counts_unscored_and_unknown_cases():
    report = {"findings": [
        {"type": "SQL_INJECTION", "file": "BenchmarkTest00001.py"},
        {"type": "SQL_INJECTION", "file": "no-case.py"},
        {"type": "SQL_INJECTION", "file": "BenchmarkTest99999.py"},
        {"type": "XSS", "file": "no-case.py"},
    ]}
    cases = [ExpectedCase("BenchmarkTest00001", "sqli", "SQL_INJECTION", True)]
    result = mapping_diagnostics(report, ["SQL_INJECTION"], cases)
    assert result["selected_family_finding_count"] == 3
    assert result["missing_case_id_count"] == 1
    assert result["case_id_absent_from_labels_count"] == 1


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
