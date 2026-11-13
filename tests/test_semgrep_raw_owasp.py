import pytest

from scripts.score_semgrep_raw_owasp import convert_raw


def test_raw_baseline_keeps_matches_without_dfg_and_maps_cwe_exactly():
    raw = {"results": [
        {"path": "a.py", "check_id": "unknown", "start": {"line": 2},
         "extra": {"metadata": {"cwe": ["CWE-614"]}}},
        {"path": "b.py", "check_id": "x", "start": {"line": 3},
         "extra": {"metadata": {"cwe": ["CWE-798"]}}},
    ], "errors": [], "paths": {"scanned": ["a.py", "b.py"]}}
    report = convert_raw(raw, "target")
    assert report["scan_metadata"]["files_scanned"] == 2
    assert [f["type"] for f in report["findings"]] == ["INSECURE_COOKIE"]


def test_raw_baseline_rejects_incomplete_scan():
    with pytest.raises(ValueError):
        convert_raw({"results": [], "errors": [{"message": "failed"}]}, "target")
