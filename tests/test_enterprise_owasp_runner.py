import json
import sys

from scripts import run_enterprise_owasp_full as runner


def test_runner_preserves_untriaged_findings_in_ai_overlay(tmp_path, monkeypatch):
    expected = tmp_path / "expected.csv"
    expected.write_text("# header\nBenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,sqli,false,89\n", encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir()
    output = tmp_path / "results"
    report = {"scan_metadata": {"target": str(target), "files_scanned": 2}, "findings": [
        {"id": "one", "type": "SQL_INJECTION", "file": "BenchmarkTest00001.py", "triage_status": "likely"},
        {"id": "two", "type": "SQL_INJECTION", "file": "BenchmarkTest00002.py", "triage_status": "likely"},
    ]}
    def fake_scan(_target, output_dir, **_kwargs):
        core_path = tmp_path / "core.json"
        core_path.write_text(json.dumps(report), encoding="utf-8")
        return {"gate": {"exit_code": 0}, "engines": [{"engine": "aegis", "status": "completed",
                "metadata": {"report_path": str(core_path)}}], "triage": {"enabled": True, "results": {
                    "one": {"applies_to_output": True, "ai_triage_state": "suppressed"}}}}
    monkeypatch.setattr(runner, "run_enterprise_scan", fake_scan)
    monkeypatch.setattr(sys, "argv", ["runner", "--target", str(target), "--expected-results", str(expected),
                                      "--output-dir", str(output)])
    assert runner.main() == 0
    overlay = json.loads(next(output.glob("*/ai_overlay.json")).read_text(encoding="utf-8"))
    assert len(overlay["findings"]) == 2
    assert overlay["findings"][0]["triage_status"] == "suppressed"
    assert overlay["findings"][1]["triage_status"] == "likely"
