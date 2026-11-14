import json

from scripts.run_ai_multiagent_benchmark import load_resume_results


def test_retry_only_latest_failed_result(tmp_path):
    checkpoint = tmp_path / "checkpoint.jsonl"
    rows = [
        {"finding_id": "a", "llm_failed": True},
        {"finding_id": "b", "llm_failed": False},
        {"finding_id": "a", "llm_failed": False},
        {"finding_id": "c", "llm_failed": False},
        {"finding_id": "c", "llm_failed": True},
    ]
    checkpoint.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")

    assert set(load_resume_results(checkpoint)) == {"a", "b", "c"}
    assert set(load_resume_results(checkpoint, retry_failed=True)) == {"a", "b"}
