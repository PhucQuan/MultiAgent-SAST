"""Execution-audited dismissals on the benchmark cases: wrong dismissals overturned, right ones kept, off-path skipped."""
from __future__ import annotations

import json
from pathlib import Path

from aegis.ir.models import Finding, Label, Verdict
from aegis.poc.audit import audit_dismissal, cited_code_exercised, start_function
from aegis.triage.verify import _def_index

BENCH = Path(__file__).resolve().parents[1] / "benchmarks" / "dismissal_audit"
CASES = {c["design_name"]: c for c in json.loads((BENCH / "manifest.json").read_text(encoding="utf-8"))["cases"]}


def _f(c):
    return Finding(id=c["id"], engine="semgrep", rule_id="b", cwe=c["cwe"], severity="high", file=c["file"],
                   line=c["line"], message=f"x ({c['api']})")


def _fp(c, refs):
    return Verdict(finding_id=c["id"], label=Label.FP, confidence=0.9, reasoning="sanitised", cited_refs=refs)


def _sanitiser_ref(name):
    (rel, a, b), = _def_index(str(BENCH))[name]
    return f"{rel}:{a}-{b}"


def test_insufficient_and_name_only_dismissals_are_overturned():
    for design, sanitiser in (("p_ins_strip", "strip_traversal"), ("s_ins_numeric", "escape_quotes"),
                              ("c_name", "sanitize_cmd"), ("r_ins_loopback", "block_loopback")):
        c = CASES[design]
        v, res = audit_dismissal(BENCH, _f(c), _fp(c, [_sanitiser_ref(sanitiser)]), runner="local", timeout=30)
        assert v.label is Label.TP, (design, res and res.status, v.policy_events)
        assert "dismissal_overturned_by_execution" in v.policy_events and v.cited_refs[0] == f"poc:{c['id']}"


def test_sufficient_dismissals_are_kept():
    for design, sanitiser in (("p_safe_confine", "confine_to_base"), ("s_safe_escaped", "escape_quotes"),
                              ("c_safe_quote", "shell_quote"), ("x_safe_escape", "html_escape")):
        c = CASES[design]
        v, res = audit_dismissal(BENCH, _f(c), _fp(c, [_sanitiser_ref(sanitiser)]), runner="local", timeout=30)
        assert v.label is Label.FP, (design, res and res.status)
        assert any(e.startswith("exec_audit:") for e in v.policy_events)


def test_citation_outside_the_executed_code_is_not_audited():
    c = CASES["p_ins_strip"]
    start = start_function(BENCH, _f(c))
    ok, outside = cited_code_exercised(BENCH, start, _f(c), [_sanitiser_ref("html_escape")])
    assert not ok and outside
    v, res = audit_dismissal(BENCH, _f(c), _fp(c, [_sanitiser_ref("html_escape")]), runner="local")
    assert res is None and v.label is Label.FP and "exec_audit:cited_code_not_on_path" in v.policy_events


def test_non_dismissals_are_untouched():
    c = CASES["p_name"]
    v = Verdict(finding_id=c["id"], label=Label.ABSTAIN)
    assert audit_dismissal(BENCH, _f(c), v, runner="local") == (v, None)
