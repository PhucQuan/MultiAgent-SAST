from scripts.score_agentgg_owasp import normalize_agentgg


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
