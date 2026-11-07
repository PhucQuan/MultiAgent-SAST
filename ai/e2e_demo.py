"""Chạy thử end-to-end với endpoint OpenAI-compatible thật.

    python -m ai.e2e_demo

Cần `OPENAI_COMPATIBLE_API_KEY` trong `.env.local`. Script này GỌI API THẬT —
test tự động trong `ai/tests/` đều dùng LLM giả, không chạm mạng.
"""

import sys

from ai.graph.build import run_triage
from ai.llm.openai_compatible_client import llm_client
from ai.schemas.finding import (
    DataFlowStep,
    EvidenceBundle,
    Language,
    Location,
    NormalizedFinding,
)

finding = NormalizedFinding(
    finding_id="test-001",
    vuln_type="SQL_INJECTION",
    cwe="CWE-89",
    language=Language.PHP,
    severity="high",
    confidence=0.7,
    evidence=EvidenceBundle(
        source=Location(
            file="app.php", line=10, code_slice="$name = $_POST['name']; //potential"
        ),
        sink=Location(
            file="app.php",
            line=20,
            code_slice='mysqli_query($conn, "SELECT * FROM users WHERE name = \'$name\'"); //potential',
        ),
        data_flow_path=[
            DataFlowStep(file="app.php", line=10, kind="source", code="$_POST['name']"),
            DataFlowStep(file="app.php", line=20, kind="sink", code="mysqli_query(...)"),
        ],
        evidence_quality=0.8,
    ),
)


def main() -> None:
    # Console Windows có thể mặc định là cp1252 và lỗi khi model trả tiếng Việt.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    final = run_triage(finding)

    print(f"Triage: {final.triage_state}")
    print(f"Debate rounds: {final.debate_round}")
    print(f"LLM failed: {final.llm_failed}")
    print(f"Skeptic mode: {final.skeptic_mode}")
    print(f"Tool calls: {len(final.tool_calls_made)}")
    if final.judge_decision:
        print(f"Reasoning: {final.judge_decision.reasoning}")
        print(f"Policy: {final.judge_decision.policy_applied}")
    print(f"Usage: {llm_client.get_usage_summary()}")


if __name__ == "__main__":
    main()
