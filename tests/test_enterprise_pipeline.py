"""Tests for the enterprise multi-engine pipeline (backend/orchestrator).

Hermetic by design: no external engine (semgrep/npx/skillspector) and no LLM
are invoked. The Aegis core engine is stubbed at the runner level so the
pipeline wiring (merge, gate, triage attach) is covered end to end.
"""
from __future__ import annotations

import sys
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(REPO_ROOT), str(REPO_ROOT / "backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from orchestrator import merge  # noqa: E402
from orchestrator.engines import EngineResult, EngineRunner  # noqa: E402
from orchestrator.pipeline import (  # noqa: E402
    EnterpriseOptions,
    _apply_triage,
    _final_status,
    run_enterprise_scan,
)


def test_failed_selected_engine_never_reports_a_clean_gate(tmp_path, monkeypatch):
    monkeypatch.setattr(
        EngineRunner, "run_aegis",
        lambda *_args, **_kwargs: EngineResult(
            engine="aegis", status="error", error="synthetic failure"),
    )
    result = run_enterprise_scan(
        str(tmp_path), str(tmp_path / "out"), engines=["aegis"],
        options=EnterpriseOptions(fail_on="none"),
    )
    assert result["engines"][0]["status"] == "error"
    assert result["gate"]["gate"].startswith("INCOMPLETE")
    assert result["gate"]["exit_code"] != 0


def test_parallel_engines_overlap_and_preserve_partial_results(tmp_path, monkeypatch):
    from threading import Barrier
    barrier = Barrier(2, timeout=5)
    events = []

    def aegis(*_args, **_kwargs):
        barrier.wait()
        return EngineResult(engine="aegis", status="completed", findings=[{
            "id": "a1", "file": "app.py", "line": 3,
            "title": "SQL injection", "severity": "high", "vuln_type": "SQL_INJECTION",
        }])

    def semgrep(*_args, **_kwargs):
        barrier.wait()
        raise RuntimeError("engine failure")

    monkeypatch.setattr(EngineRunner, "run_aegis", aegis)
    monkeypatch.setattr(EngineRunner, "run_semgrep", semgrep)
    result = run_enterprise_scan(
        str(tmp_path), str(tmp_path / "out"), ["aegis", "semgrep"],
        EnterpriseOptions(parallel_engines=True), progress_callback=events.append,
    )
    assert result["execution"]["parallel_used"] is True
    assert [e["status"] for e in result["engines"]] == ["completed", "error"]
    assert result["findings"] and result["gate"]["gate"].startswith("INCOMPLETE")
    assert {(e["engine"], e["status"]) for e in events} >= {
        ("aegis", "running"), ("semgrep", "running"), ("semgrep", "error")}


def test_duplicate_engine_does_not_share_output_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(EngineRunner, "run_aegis", lambda *_args, **_kwargs: pytest.fail("must not run"))
    result = run_enterprise_scan(str(tmp_path), str(tmp_path / "out"), ["aegis", "aegis"],
                                 EnterpriseOptions(parallel_engines=True))
    assert result["gate"]["gate"].startswith("INCOMPLETE")
    assert result["execution"]["parallel_used"] is False


def test_shannon_described_poc_is_not_confirmed(tmp_path):
    import json
    (tmp_path / "report.json").write_text(json.dumps({"vulnerabilities": [{
        "title": "SQL injection", "poc": "example request"
    }]}), encoding="utf-8")
    result = EngineRunner(tmp_path)._parse_shannon(str(tmp_path))
    assert result[0]["triage_status"] == "needs-review"


def test_shannon_markdown_only_reads_success_section_without_promoting(tmp_path):
    report = tmp_path / "Security-Assessment-Report.md"
    report.write_text(
        "## Unsuccessful attempts\n### INJ-VULN-1: Failed\nNo exploit.\n"
        "## Successfully Exploited Vulnerabilities\n"
        "### INJ-VULN-2: SQL injection\n- **Vulnerable location:** `/api/query`\n"
        "- **Severity:** High\nEvidence from report.\n"
        "## Other\n### XSS-VULN-3: Not confirmed\nFailed.\n",
        encoding="utf-8",
    )
    findings = EngineRunner(tmp_path)._parse_shannon(str(tmp_path))
    assert [f["id"] for f in findings] == ["INJ-VULN-2"]
    assert findings[0]["severity"] == "high"
    assert findings[0]["dynamic_location"] == "`/api/query`"
    assert findings[0]["file"] == "" and findings[0]["triage_status"] == "needs-review"


def test_unlocated_findings_have_distinct_stable_ids():
    from backend.orchestrator.merge import merge_findings

    findings = [
        {"engine": "shannon", "id": "INJ-VULN-1", "title": "SQL injection"},
        {"engine": "shannon", "id": "INJ-VULN-2", "title": "SQL injection"},
        {"engine": "shannon", "id": "INJ-VULN-2", "title": "SQL injection"},
    ]
    merged = merge_findings(findings)
    ids = [f["id"] for f in merged]
    assert len(set(ids)) == len(findings)
    assert ids == [f["id"] for f in merge_findings(findings)]
    assert merged[0]["engines"] == ["shannon"]
    assert merged[0]["provenance"][0]["id"] == "INJ-VULN-1"


def test_requested_ai_failure_keeps_gate_incomplete(tmp_path, monkeypatch):
    from orchestrator import ai_triage
    monkeypatch.setattr(EngineRunner, "run_aegis", lambda *_args, **_kwargs:
                        EngineResult(engine="aegis", status="completed", metadata={"report_path": "report.json"}))
    monkeypatch.setattr(ai_triage, "run_ai_triage", lambda *_args, **_kwargs: {
        "enabled": True, "results": {"a": {"llm_failed": True}},
    })
    result = run_enterprise_scan(str(tmp_path), str(tmp_path / "out"), ["aegis"],
                                 EnterpriseOptions(ai_triage=True))
    assert result["gate"]["gate"] == "INCOMPLETE: ai_triage"


def test_agentgg_rejects_single_file_that_would_report_zero_scanned(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("print('hello')", encoding="utf-8")
    result = EngineRunner(tmp_path).run_agentgg(str(source), str(tmp_path / "out"))
    assert result.status == "error"
    assert "thư mục" in result.error


def test_unknown_or_empty_engine_selection_is_incomplete(tmp_path):
    for engines in (["does-not-exist"], []):
        result = run_enterprise_scan(
            str(tmp_path), str(tmp_path / "out"), engines=engines,
        )
        assert result["gate"]["gate"].startswith("INCOMPLETE")
        assert result["gate"]["exit_code"] != 0


def test_git_version_records_commit_and_dirty_state(tmp_path):
    import subprocess
    from orchestrator.pipeline import _git_version

    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True,
                       capture_output=True)
    git("init")
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    git("add", "app.py")
    git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "test")
    clean = _git_version(tmp_path)
    assert clean["status"] == "available"
    assert len(clean["commit_sha"]) in (40, 64)
    assert clean["dirty"] is False
    (tmp_path / "app.py").write_text("print(2)\n", encoding="utf-8")
    dirty = _git_version(tmp_path)
    assert dirty["commit_sha"] == clean["commit_sha"]
    assert dirty["dirty"] is True
    assert dirty["snapshot_immutable"] is False


def test_semgrep_invalid_encoding_is_reported_as_error(tmp_path, monkeypatch):
    from types import SimpleNamespace

    def fake_run(cmd, **kwargs):
        assert kwargs["errors"] == "replace"
        (tmp_path / "semgrep.json").write_bytes(b'\xff')
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("orchestrator.engines.subprocess.run", fake_run)
    result = EngineRunner(tmp_path).run_semgrep(str(tmp_path), str(tmp_path))
    assert result.status == "error"
    assert not result.findings


def test_shannon_uses_application_url_and_source_repo(tmp_path, monkeypatch):
    from types import SimpleNamespace
    seen = {}
    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["env"] = kwargs["env"]
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr("orchestrator.engines.subprocess.run", fake_run)
    runner = EngineRunner(tmp_path)
    result = runner.run_shannon("http://127.0.0.1:8000", str(tmp_path / "out"),
                                api_key="secret", repo_path=str(tmp_path))
    cmd = seen["cmd"]
    assert cmd[cmd.index("-u") + 1] == "http://127.0.0.1:8000"
    assert cmd[cmd.index("-r") + 1] == str(tmp_path)
    assert "--format" not in cmd and "secret" not in cmd
    assert result.status == "partial"


def test_shannon_wsl_uses_config_and_does_not_put_key_in_command(tmp_path, monkeypatch):
    import os
    from types import SimpleNamespace

    if os.name != "nt":
        pytest.skip("Kiểm thử chuyển đường dẫn Windows sang WSL")
    config = tmp_path / "models.json"
    config.write_text('{}', encoding="utf-8")
    monkeypatch.setenv("AEGIS_SHANNON_WSL_DISTRO", "Ubuntu-24.04")
    monkeypatch.setenv("AEGIS_SHANNON_MODELS_CONFIG", str(config))
    monkeypatch.setenv("AEGIS_SHANNON_MODEL", "aegis:model")
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(cmd=cmd, env=kwargs["env"])
        return SimpleNamespace(returncode=1, stdout="", stderr="secret")

    monkeypatch.setattr("orchestrator.engines.subprocess.run", fake_run)
    result = EngineRunner(tmp_path).run_shannon(
        "http://target:3000", str(tmp_path / "out"), base_url="http://localhost:8001/v1",
        api_key="secret", model="model", repo_path=str(tmp_path))
    assert seen["cmd"][:3] == ["wsl", "-d", "Ubuntu-24.04"]
    assert seen["cmd"][seen["cmd"].index("-r") + 1].startswith("/mnt/")
    assert "--models-config" in seen["cmd"] and "secret" not in seen["cmd"]
    assert seen["env"]["SHANNON_AI_MODEL"] == "aegis:model"
    assert "host.docker.internal" in seen["env"]["SHANNON_AI_BASE_URL"]
    assert "SHANNON_AI_API_KEY" in seen["env"]["WSLENV"]
    assert result.error == "[REDACTED]"


def test_enterprise_passes_git_revision_to_ai_and_retains_version(tmp_path, monkeypatch):
    from orchestrator import ai_triage, pipeline
    captured = {}
    monkeypatch.setattr(pipeline, "_git_version", lambda _target: {
        "status": "available", "commit_sha": "revision", "dirty": True,
        "snapshot_immutable": False,
    })
    monkeypatch.setattr(EngineRunner, "run_aegis", lambda *_args, **_kwargs:
                        EngineResult(engine="aegis", status="completed", metadata={"report_path": "report.json"}))
    def fake_triage(_report, **kwargs):
        captured.update(kwargs)
        return {"skipped": False, "results": {}}
    monkeypatch.setattr(ai_triage, "run_ai_triage", fake_triage)
    result = run_enterprise_scan(str(tmp_path), str(tmp_path / "out"), engines=["aegis"],
                                 options=EnterpriseOptions(ai_triage=True))
    assert captured["commit_sha"] == "revision"
    assert result["source_version"]["before"]["dirty"] is True


def test_invalid_ai_selection_never_reports_complete(tmp_path, monkeypatch):
    from orchestrator import ai_triage
    monkeypatch.setattr(EngineRunner, "run_aegis", lambda *_args, **_kwargs:
                        EngineResult(engine="aegis", status="completed", metadata={"report_path": "report.json"}))
    monkeypatch.setattr(ai_triage, "run_ai_triage", lambda *_args, **_kwargs: {
        "skipped": False, "results": {},
        "selection": {"decisions": [{"finding_id": "bad", "reason": "invalid_finding"}]},
    })
    result = run_enterprise_scan(str(tmp_path), str(tmp_path / "out"), engines=["aegis"],
                                 options=EnterpriseOptions(ai_triage=True))
    assert result["gate"]["gate"].startswith("INCOMPLETE")


# ---------------------------------------------------------------------------
# Family mapping
# ---------------------------------------------------------------------------

def test_map_family_from_rule_ids():
    assert merge.map_family(rule_id="python.lang.security.sql-injection") \
        == "SQL_INJECTION"
    assert merge.map_family(
        rule_id="python.lang.security.command-injection") \
        == "COMMAND_INJECTION"
    assert merge.map_family(
        rule_id="python.lang.security.path-traversal") \
        == "PATH_TRAVERSAL"
    assert merge.map_family(
        rule_id="python.lang.security.insecure-deserialization") \
        == "INSECURE_DESERIALIZATION"
    assert merge.map_family(rule_id="python.lang.security.ssrf") == "SSRF"
    assert merge.map_family(rule_id="js.security.audit.xss") == "XSS"
    assert merge.map_family(rule_id="some.unknown.rule") == "OTHER"


def test_map_family_from_cwe_wins_over_text():
    assert merge.map_family(rule_id="weird-name", cwe="CWE-89") \
        == "SQL_INJECTION"
    assert merge.map_family(rule_id="weird-name", cwe="CWE-78") \
        == "COMMAND_INJECTION"
    assert merge.map_family(rule_id="weird-name", cwe="CWE-918") == "SSRF"


def test_map_new_families_without_collapsing_into_weak_crypto():
    assert merge.map_family(cwe="CWE-614") == "INSECURE_COOKIE"
    assert merge.map_family(cwe="CWE-338") == "WEAK_RANDOMNESS"
    assert merge.map_family(vuln_type="WEAK_HASH", title="weak crypto") == "WEAK_HASH"


def test_map_family_from_vuln_type_fallback():
    assert merge.map_family(vuln_type="SQL_INJECTION") == "SQL_INJECTION"
    assert merge.map_family(vuln_type="PATH_TRAVERSAL") == "PATH_TRAVERSAL"


# ---------------------------------------------------------------------------
# Consensus + merge
# ---------------------------------------------------------------------------

def test_consensus_confidence_curve():
    assert merge.consensus_confidence(1) == 0.5
    assert merge.consensus_confidence(2) == 0.7
    assert merge.consensus_confidence(3) == 0.85
    assert merge.consensus_confidence(5) == 0.85


def test_normalize_file_relative_and_slashes(tmp_path):
    inner = tmp_path / "sub" / "app.py"
    assert merge.normalize_file(str(inner), tmp_path) == "sub/app.py"
    assert merge.normalize_file("a\\b\\c.py") == "a/b/c.py"
    assert merge.normalize_file("") == ""


def test_merge_dedups_same_location_family():
    findings = [
        {"engine": "aegis", "id": "VULN-1", "title": "SQLi via user input",
         "severity": "high", "file": "app.py", "line": 10,
         "rule_id": "aegis-python-sqli", "triage_status": "likely",
         "confidence": 0.8},
        {"engine": "semgrep", "id": "semgrep-1",
         "title": "sql-injection (python.lang.security.sql-injection)",
         "severity": "MEDIUM", "file": "app.py", "line": 11,
         "rule_id": "python.lang.security.sql-injection"},
    ]
    merged = merge.merge_findings(findings)
    assert len(merged) == 1
    row = merged[0]
    assert row["engines"] == ["aegis", "semgrep"]
    assert row["agreement"] == 2
    assert row["family"] == "SQL_INJECTION"
    assert row["severity"] == "high"  # max severity wins
    assert row["confidence"] == 0.8  # max(raw, consensus 0.7)
    assert row["triage_status"] == "likely"  # core status preserved
    assert row["core_engines"] == ["aegis"]


def test_merge_keeps_distinct_families():
    findings = [
        {"engine": "aegis", "id": "A", "title": "sqli", "severity": "high",
         "file": "app.py", "line": 10, "rule_id": "sql-rule"},
        {"engine": "semgrep", "id": "S", "title": "command injection",
         "severity": "high", "file": "app.py", "line": 10,
         "rule_id": "python.lang.security.command-injection"},
    ]
    merged = merge.merge_findings(findings)
    assert len(merged) == 2
    assert {r["family"] for r in merged} == {
        "SQL_INJECTION", "COMMAND_INJECTION"}


def test_merge_line_tolerance():
    within = merge.merge_findings([
        {"engine": "a", "id": "1", "title": "sql x", "severity": "low",
         "file": "app.py", "line": 10},
        {"engine": "b", "id": "2", "title": "sql y", "severity": "low",
         "file": "app.py", "line": 12},
    ])
    assert len(within) == 1

    outside = merge.merge_findings([
        {"engine": "a", "id": "1", "title": "sql x", "severity": "low",
         "file": "app.py", "line": 10},
        {"engine": "b", "id": "2", "title": "sql y", "severity": "low",
         "file": "app.py", "line": 14},
    ])
    assert len(outside) == 2


def test_agreement_stats():
    rows = [
        {"agreement": 1}, {"agreement": 2},
        {"agreement": 3}, {"agreement": 4},
    ]
    stats = merge.agreement_stats(rows)
    assert stats == {"single_engine": 1, "two_engines": 1,
                     "three_plus_engines": 2}


def test_parse_aegis_report_shape():
    data = {
        "findings": [
            {
                "id": "VULN-001", "type": "SQL_INJECTION",
                "rule_id": "core-sqli", "severity": "high",
                "file": "app.py", "line": 5, "message": "bad query",
                "explanation": "taint flows to cursor.execute",
                "triage_status": "likely", "confidence": 0.9,
            }
        ]
    }
    parsed = EngineRunner._parse_aegis(data)
    assert parsed[0]["id"] == "VULN-001"
    assert parsed[0]["type"] == "SQL_INJECTION"
    assert parsed[0]["triage_status"] == "likely"
    assert parsed[0]["line"] == 5


# ---------------------------------------------------------------------------
# Pipeline wiring (aegis engine stubbed, no external tools)
# ---------------------------------------------------------------------------

def _stub_aegis(monkeypatch, findings):
    def fake_run_aegis(self, target, output_dir, max_depth=5, **kwargs):
        result = EngineResult(engine="aegis", status="completed",
                              findings=findings)
        return result
    monkeypatch.setattr(EngineRunner, "run_aegis", fake_run_aegis)


def test_run_enterprise_scan_merges_and_gates(tmp_path, monkeypatch):
    target = tmp_path / "proj"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")

    _stub_aegis(monkeypatch, [
        {"id": "VULN-1", "title": "SQLi", "severity": "critical",
         "file": str(target / "app.py"), "line": 1,
         "rule_id": "core-sqli", "triage_status": "likely",
         "confidence": 0.8},
    ])

    result = run_enterprise_scan(
        target=str(target),
        output_dir=str(tmp_path / "out"),
        engines=["aegis"],
        options=EnterpriseOptions(fail_on="critical"),
    )

    assert result["summary"]["total"] == 1
    row = result["findings"][0]
    assert row["file"] == "app.py"  # normalized relative to target
    assert row["family"] == "SQL_INJECTION"
    assert row["engines"] == ["aegis"]
    assert result["gate"] == {
        "gate": "FAIL: 1 critical", "exit_code": 2, "fail_on": "critical"}
    assert result["summary"]["agreement"] == {
        "single_engine": 1, "two_engines": 0, "three_plus_engines": 0}


def test_run_enterprise_scan_empty(tmp_path, monkeypatch):
    target = tmp_path / "empty"
    target.mkdir()
    _stub_aegis(monkeypatch, [])
    result = run_enterprise_scan(
        target=str(target), output_dir=str(tmp_path / "out2"),
        engines=["aegis"])
    assert result["summary"]["total"] == 0
    assert result["gate"]["gate"] == "PASS"
    assert result["gate"]["exit_code"] == 0


def test_apply_triage_attaches_verdicts():
    merged = [{
        "family": "SQL_INJECTION", "severity": "high", "file": "app.py",
        "line": 1, "triage_status": "likely",
        "provenance": [{"engine": "aegis", "id": "VULN-1"},
                       {"engine": "semgrep", "id": "S-1"}],
    }]
    triage_summary = {
        "skipped": False,
        "results": {
            "VULN-1": {
                "ai_triage_state": "suppressed",
                "verdict_status": "false_positive",
                "applies_to_output": True,
                "ai_mode": "active",
                "confidence": 0.95,
                "safe_suppression": True,
                "prompt_version": "p1", "graph_version": "g1",
                "policy_version": "v1",
                "evidence_assessments": [{"status": "unknown"}],
                "evidence": [{"artifact_id": "ev_001"}],
            }
        },
    }
    _apply_triage(merged, triage_summary)
    assert merged[0]["triage"]["ai_triage_state"] == "suppressed"
    assert merged[0]["triage"]["safe_suppression"] is True
    assert merged[0]["triage"]["evidence_assessments"][0]["status"] == "unknown"
    assert merged[0]["triage"]["evidence"][0]["artifact_id"] == "ev_001"
    assert merged[0]["triage"]["applies_to_output"] is False
    assert merged[0]["triage"]["output_hold_reason"] == "other_engine_finding_not_reviewed"
    assert _final_status(merged[0]) == "likely"


def test_apply_triage_can_apply_to_core_only_finding():
    merged = [{"triage_status": "likely", "provenance": [{"engine": "aegis", "id": "v"}]}]
    _apply_triage(merged, {"results": {"v": {"ai_triage_state": "suppressed", "applies_to_output": True}}})
    assert _final_status(merged[0]) == "suppressed"


def test_final_status_respects_ai_suppression():
    merged = [{
        "family": "SQL_INJECTION", "severity": "critical", "file": "a.py",
        "line": 1, "triage_status": "likely",
        "triage": {"ai_triage_state": "suppressed",
                   "applies_to_output": True},
    }]
    assert _final_status(merged[0]) == "suppressed"


def test_apply_triage_ignored_when_skipped():
    merged = [{
        "family": "SQL_INJECTION", "severity": "high", "file": "app.py",
        "line": 1, "triage_status": "likely",
        "provenance": [{"engine": "aegis", "id": "VULN-1"}],
    }]
    _apply_triage(merged, {"skipped": True, "results": {}})
    assert "triage" not in merged[0]


def test_apply_triage_keeps_usage_on_finding():
    merged = [{"provenance": [{"engine": "aegis", "id": "VULN-1"}]}]
    usage = {"input_tokens": 42, "usage_status": "partial", "unreported_responses": 1}
    _apply_triage(merged, {"results": {"VULN-1": {"usage": usage}}})
    assert merged[0]["triage"]["usage"] == usage


# ---------------------------------------------------------------------------
# API hardening: scan target confined to allowed roots
# ---------------------------------------------------------------------------

def test_validate_target_inside_root_passes(tmp_path):
    from orchestrator.pipeline import _validate_target
    root = tmp_path / "allowed"
    root.mkdir()
    _validate_target(root / "proj" / "app.py", [str(root)])
    _validate_target(root, [str(root)])


def test_validate_target_outside_root_blocked(tmp_path):
    import pytest
    from orchestrator.pipeline import _validate_target
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    with pytest.raises(PermissionError):
        _validate_target(outside / "x", [str(allowed)])


def test_validate_target_unrestricted_without_roots(tmp_path):
    from orchestrator.pipeline import _validate_target
    _validate_target(tmp_path / "anything", [])
    _validate_target(tmp_path / "anything", ["", "  "])


def test_pipeline_blocks_out_of_root_target(tmp_path, monkeypatch):
    import pytest
    _stub_aegis(monkeypatch, [])
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    with pytest.raises(PermissionError):
        run_enterprise_scan(
            target=str(tmp_path / "outside"),
            output_dir=str(tmp_path / "out3"),
            engines=["aegis"],
            allowed_roots=[str(allowed)],
        )


def test_parse_agentgg_full_markdown(tmp_path):
    runner = EngineRunner(tmp_path)
    fdir = tmp_path / "findings"
    fdir.mkdir(parents=True)
    md_content = """# Path Traversal in File Serve
**Agent:** `path-traversal`
**Vuln class:** `arbitrary-file-read`
**File:** `app/views.py`
**Lines:** 42
**Confidence:** 85%
**Severity:** HIGH
**CVSS:** 7.5
**Validation:** confirmed

### Summary
User parameter reaches open() without sanitization.
"""
    (fdir / "001-path-traversal.md").write_text(md_content, encoding="utf-8")
    findings = runner._parse_agentgg(str(tmp_path))
    assert len(findings) == 1
    f = findings[0]
    assert f["id"] == "001-path-traversal"
    assert f["file"] == "app/views.py"
    assert f["line"] == 42
    assert f["severity"] == "high"
    assert f["confidence"] == 0.85
    assert f["rule_id"] == "path-traversal"
    assert f["triage_status"] == "confirmed"
