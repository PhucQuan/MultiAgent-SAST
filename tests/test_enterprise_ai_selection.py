from ai.config import Settings
from backend.orchestrator.ai_triage import select_triage_candidates, summarize_model_usage


def settings():
    return Settings(
        _env_file=None,
        OPENAI_COMPATIBLE_API_KEY="test",
        AEGIS_MODEL_HYPOTHESIS="test",
        AEGIS_MODEL_AUDITOR="test",
        AEGIS_MODEL_SKEPTIC="test",
        AEGIS_MODEL_JUDGE="test",
        AEGIS_MODEL_FALLBACK="test",
        AEGIS_AI_MODE="active",
        AEGIS_MAX_LLM_FINDINGS_PER_SCAN=2,
        AEGIS_MAX_LLM_FINDINGS_PER_FILE=2,
        AEGIS_MIN_EVIDENCE_QUALITY_FOR_LLM=0.0,
    )


def finding(fid, severity, file):
    return {
        "id": fid, "type": "SQL_INJECTION", "severity": severity,
        "confidence": 0.8, "file": file, "language": "python",
        "evidence": {"source": {"file": file, "line": 1},
                     "sink": {"file": file, "line": 3}},
    }


def test_selects_eligible_high_priority_instead_of_first_in_report():
    records = [finding("low", "LOW", "a.py"), finding("medium", "MEDIUM", "b.py"),
               finding("critical", "CRITICAL", "c.py")]
    selected, selection = select_triage_candidates(records, settings(), limit=1)
    assert [item["id"] for item in selected] == ["critical"]
    reasons = {d["finding_id"]: d["reason"] for d in selection["decisions"]}
    assert reasons["low"] == "severity_below_medium"
    assert reasons["medium"] == "scan_llm_budget_exhausted"
    assert selection["available"] == 3 and selection["budget"] == 1


def test_limit_never_exceeds_global_budget_and_invalid_rows_are_recorded():
    records = [finding("a", "HIGH", "a.py"), finding("b", "HIGH", "b.py"),
               finding("c", "HIGH", "c.py"), {"id": "bad", "language": "unknown"}]
    selected, selection = select_triage_candidates(records, settings(), limit=100)
    assert len(selected) == 2
    assert selection["budget"] == 2
    assert any(d["finding_id"] == "bad" and d["reason"] == "invalid_finding"
               for d in selection["decisions"])


def test_usage_summary_marks_missing_data_as_incomplete():
    summary = summarize_model_usage({
        "a": {"usage": {"usage_status": "complete", "input_tokens": 100, "output_tokens": 20, "api_calls": 2}},
        "b": {"usage": {"usage_status": "partial", "input_tokens": 50, "failed_calls": 1}},
        "c": {},
    })
    assert summary["input_tokens"] == 150 and summary["output_tokens"] == 20
    assert summary["failed_calls"] == 1 and summary["api_calls"] == 2
    assert summary["findings_with_incomplete_usage"] == 2
    assert summary["usage_status"] == "partial"
