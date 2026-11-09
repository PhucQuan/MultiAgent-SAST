"""Contract tests use mocked subprocess output, not a real Semgrep invocation."""
import json
import subprocess

import pytest

from aegis_sast.integrations.semgrep_runner import SemgrepExecutionError, SemgrepRunner


def match(path="vulnerable.py"):
    return {"check_id": "test.command-injection", "path": path,
            "start": {"line": 3, "col": 1}, "end": {"line": 3, "col": 33},
            "fingerprint": "stable-fingerprint", "extra": {
                "message": "Untrusted shell command", "severity": "ERROR",
                "lines": "subprocess.run(user, shell=True)",
                "metadata": {"cwe": ["CWE-78"], "languages": ["python"]}}}


@pytest.fixture
def runner(monkeypatch):
    instance = SemgrepRunner(timeout_seconds=2)
    monkeypatch.setattr(instance, "_resolve_config_args", lambda: ["--config", "test-rules.yaml"])
    return instance


def output(monkeypatch, payload, code=0):
    def run(command, **kwargs):
        assert kwargs["timeout"] > 0
        return subprocess.CompletedProcess(command, code, json.dumps(payload), "diagnostic stderr")
    monkeypatch.setattr("aegis_sast.integrations.semgrep_runner.subprocess.run", run)


@pytest.mark.parametrize("findings", [[], [match()]])
def test_complete_with_and_without_findings(runner, monkeypatch, findings):
    output(monkeypatch, {"results": findings, "errors": [], "version": "test", "paths": {"scanned": ["vulnerable.py"]}})
    result = runner.run("vulnerable.py")
    assert len(result) == len(findings)
    assert runner.last_status == "COMPLETE"
    assert runner.last_error is None
    assert runner.execution_metadata()["semgrep_version"] == "test"
    if findings:
        assert result[0].fingerprint == "stable-fingerprint"
        assert result[0].metadata["cwe"] == ["CWE-78"]


@pytest.mark.parametrize("code, errors", [(0, [{"type": "ParseError", "message": "File skipped"}]), (2, []), (1, [])])
def test_partial_keeps_findings_and_provenance(runner, monkeypatch, code, errors):
    output(monkeypatch, {"results": [match()], "errors": errors}, code)
    findings = runner.run("vulnerable.py")
    assert len(findings) == 1
    assert runner.last_status == "PARTIAL"
    assert runner.last_error
    assert runner.return_code == code
    assert runner.raw_output["results"][0] == match()


def test_errors_without_findings_are_not_clean(runner, monkeypatch):
    output(monkeypatch, {"results": [], "errors": [{"message": "Parse failure"}], "paths": {"scanned": ["safe.py"]}})
    assert runner.run("safe.py") == []
    assert runner.last_status == "PARTIAL"
    assert "Parse failure" in runner.last_error


def test_nonzero_without_usable_output_fails(runner, monkeypatch):
    output(monkeypatch, {"results": [], "errors": []}, 2)
    with pytest.raises(SemgrepExecutionError, match="code 2") as exc:
        runner.run("safe.py")
    assert exc.value.metadata["scan_completeness"] == "FAILED"


@pytest.mark.parametrize("failure, code", [
    (FileNotFoundError(), "ENGINE_UNAVAILABLE"),
    (subprocess.TimeoutExpired("semgrep", 2), "ENGINE_TIMEOUT"),
])
def test_unavailable_or_timeout(runner, monkeypatch, failure, code):
    def run(*args, **kwargs):
        raise failure
    monkeypatch.setattr("aegis_sast.integrations.semgrep_runner.subprocess.run", run)
    with pytest.raises(SemgrepExecutionError) as exc:
        runner.run("safe.py")
    assert any(item["type"] == code for item in exc.value.metadata["semgrep_errors"])


def test_timeout_retains_complete_captured_results(runner, monkeypatch):
    def run(*args, **kwargs):
        raise subprocess.TimeoutExpired("semgrep", 2, output=json.dumps({"results": [match()]}).encode())
    monkeypatch.setattr("aegis_sast.integrations.semgrep_runner.subprocess.run", run)
    assert len(runner.run("vulnerable.py")) == 1
    assert runner.last_status == "PARTIAL"


@pytest.mark.parametrize("payload", [None, [], {}, {"results": {}}, {"results": None}])
def test_invalid_structure_fails(runner, monkeypatch, payload):
    output(monkeypatch, payload)
    with pytest.raises(SemgrepExecutionError):
        runner.run("safe.py")


def test_invalid_json_fails(runner, monkeypatch):
    monkeypatch.setattr("aegis_sast.integrations.semgrep_runner.subprocess.run",
                        lambda *a, **kw: subprocess.CompletedProcess(a, 0, "not json", ""))
    with pytest.raises(SemgrepExecutionError, match="invalid or empty JSON"):
        runner.run("safe.py")


def test_bad_result_does_not_discard_valid_result(runner, monkeypatch):
    output(monkeypatch, {"results": [None, match()], "errors": "invalid"})
    assert len(runner.run("vulnerable.py")) == 1
    assert runner.last_status == "PARTIAL"


def test_reused_runner_clears_previous_diagnostics(runner, monkeypatch):
    output(monkeypatch, {"results": [match()], "errors": [{"message": "skipped"}]})
    runner.run("vulnerable.py")
    output(monkeypatch, {"results": []})
    assert runner.run("safe.py") == []
    assert runner.last_status == "COMPLETE"
    assert runner.last_match_count == 0
    assert runner.diagnostics == []
