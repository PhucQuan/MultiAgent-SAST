"""Tests for the enterprise multi-engine pipeline (backend/orchestrator).

Hermetic by design: no external engine (semgrep/npx/skillspector) and no LLM
are invoked. The Aegis core engine is stubbed at the runner level so the
pipeline wiring (merge, gate, triage attach) is covered end to end.
"""
from __future__ import annotations

import sys
from pathlib import Path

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
            }
        },
    }
    _apply_triage(merged, triage_summary)
    assert merged[0]["triage"]["ai_triage_state"] == "suppressed"
    assert merged[0]["triage"]["safe_suppression"] is True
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
