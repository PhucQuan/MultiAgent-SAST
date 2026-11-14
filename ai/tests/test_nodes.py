"""Test Task 7 — từng node chạy riêng với LLM giả."""

from ai.nodes.auditor import auditor_node
from ai.nodes.evidence_inventory import evidence_inventory_node
from ai.nodes.hypothesis_builder import hypothesis_builder_node
from ai.nodes.judge import judge_node
from ai.nodes.knowledge_loader import knowledge_loader_node
from ai.nodes.planner import planner_node
from ai.nodes.skeptic import skeptic_node
from ai.schemas.finding import Language
from ai.schemas.state import GraphState, ValidatorAssessment
from ai.schemas.verdict import TriageState
from conftest import (
    FakeMessage,
    FakeResponse,
    FakeToolCall,
    FakeUsage,
    judge_decision,
    make_finding,
    verdict,
)


def test_evidence_inventory_adds_threat_model_as_untrusted_config():
    state = GraphState(
        finding=make_finding(),
        repo_profile={
            "metadata": {
                "threat_model": {
                    "path": ".oss-scanner/threat_model.md",
                    "sha256": "abc",
                    "content": "HTTP body là dữ liệu không tin cậy.",
                }
            }
        },
    )

    out = evidence_inventory_node(state)

    configs = out.evidence.by_type("config")
    assert len(configs) == 1
    assert configs[0].payload["kind"] == "threat_model"
    assert configs[0].payload["trust"] == "untrusted-repository-context"


# --- Planner --------------------------------------------------------------
def test_planner_short_circuits_on_weak_evidence():
    state = GraphState(finding=make_finding(evidence_quality=0.2))
    assert planner_node(state).triage_state == TriageState.NEEDS_REVIEW


def test_planner_passes_through_on_good_evidence():
    state = GraphState(finding=make_finding(evidence_quality=0.8))
    assert planner_node(state).triage_state is None


def test_planner_does_not_mutate_input_state():
    state = GraphState(finding=make_finding(evidence_quality=0.1))
    planner_node(state)
    assert state.triage_state is None


# --- Hypothesis Builder ---------------------------------------------------
def test_hypothesis_builder_sets_hypothesis(fake_structured, hypothesis):
    fake = fake_structured({"StructuredHypothesis": hypothesis})
    out = hypothesis_builder_node(GraphState(finding=make_finding()))
    assert out.hypothesis == hypothesis
    assert out.llm_failed is False
    assert fake.calls[0]["schema"] == "StructuredHypothesis"


def test_hypothesis_builder_does_not_trust_model_verification(fake_structured):
    from ai.schemas.hypothesis import Assumption, StructuredHypothesis
    proposed = StructuredHypothesis(assumptions=[Assumption(
        id="h", text="khẳng định", verification_status="supported", verified_evidence_ids=["fake"]
    )], trigger_path=[])
    fake_structured({"StructuredHypothesis": proposed})
    assumption = hypothesis_builder_node(GraphState(finding=make_finding())).hypothesis.assumptions[0]
    assert assumption.verification_status == "unknown"
    assert not assumption.verified_evidence_ids


def test_hypothesis_builder_marks_llm_failed(fake_structured):
    fake_structured({"StructuredHypothesis": None})
    out = hypothesis_builder_node(GraphState(finding=make_finding()))
    assert out.hypothesis is None
    assert out.llm_failed is True


def test_hypothesis_builder_skipped_when_already_decided(fake_structured, hypothesis):
    fake = fake_structured({"StructuredHypothesis": hypothesis})
    state = GraphState(finding=make_finding(), triage_state=TriageState.NEEDS_REVIEW)
    out = hypothesis_builder_node(state)
    assert out.hypothesis is None
    assert fake.calls == []


# --- Knowledge Loader -----------------------------------------------------
def test_knowledge_loader_loads_two_cards():
    out = knowledge_loader_node(GraphState(finding=make_finding()))
    assert len(out.knowledge_cards) == 2
    assert out.knowledge_cards[0]["language"] == "php"
    assert out.knowledge_cards[0]["cwe"] == "CWE-89"


def test_knowledge_loader_matches_language():
    finding = make_finding(language=Language.JAVA, cwe="CWE-78")
    out = knowledge_loader_node(GraphState(finding=finding))
    assert out.knowledge_cards[0]["language"] == "java"


# --- Auditor --------------------------------------------------------------
def test_auditor_without_hypothesis_fails_open(fake_structured):
    fake_structured({"AgentVerdict": verdict()})
    out = auditor_node(GraphState(finding=make_finding()))
    assert out.auditor_verdict is None
    assert out.llm_failed is True


def test_auditor_returns_verdict(fake_structured, hypothesis):
    fake_structured({"AgentVerdict": verdict(confidence=0.85)})
    state = GraphState(finding=make_finding(), hypothesis=hypothesis)
    out = auditor_node(state)
    assert out.auditor_verdict.confidence == 0.85
    assert out.llm_failed is False


def test_auditor_executes_tool_calls(
    fake_structured, fake_openai, hypothesis, mock_code_tools
):
    mock_code_tools()
    fake_structured({"AgentVerdict": verdict()})
    tool_call = FakeToolCall("call_1", "get_function_body", '{"function_name": "run"}')
    fake_openai(
        [
            FakeResponse(FakeMessage(content=None, tool_calls=[tool_call]), FakeUsage()),
            FakeResponse(FakeMessage(content="xong"), FakeUsage()),
        ]
    )
    state = GraphState(finding=make_finding(), hypothesis=hypothesis)
    out = auditor_node(state)

    assert len(out.tool_calls_made) == 1
    assert out.tool_calls_made[0]["name"] == "get_function_body"
    assert "mock: run" in out.tool_calls_made[0]["result"]


def test_auditor_retries_without_tool_protocol_and_preserves_budget(monkeypatch, fake_openai, hypothesis):
    from ai.nodes import auditor
    tool_call = FakeToolCall("call_1", "get_function_body", '{"function_name": "run"}')
    fake_openai([
        FakeResponse(FakeMessage(content=None, tool_calls=[tool_call]), FakeUsage()),
        FakeResponse(FakeMessage(content="done"), FakeUsage()),
    ])
    monkeypatch.setattr(auditor, "dispatch_tool_call", lambda *_args: "tool evidence")
    prompts = []
    def structured(**kwargs):
        prompts.append(kwargs["messages"])
        return None if len(prompts) == 1 else verdict()
    monkeypatch.setattr(auditor.llm_client, "call_structured", structured)
    out = auditor_node(GraphState(finding=make_finding(), hypothesis=hypothesis))
    assert out.auditor_verdict is not None and not out.llm_failed
    assert len(out.tool_calls_made) == 1
    assert any(message["role"] == "tool" for message in prompts[0])
    assert all(message["role"] != "system" for message in prompts[0][1:])
    assert all(message["role"] != "tool" for message in prompts[1])
    assert "tool evidence" in prompts[1][-1]["content"]


def test_auditor_tool_loop_capped_at_five(fake_structured, fake_openai, hypothesis):
    fake_structured({"AgentVerdict": verdict()})
    always_tool = [
        FakeResponse(
            FakeMessage(
                content=None,
                tool_calls=[FakeToolCall(f"c{i}", "get_callers", '{"function_name": "f"}')],
            ),
            FakeUsage(),
        )
        for i in range(10)
    ]
    fake = fake_openai(always_tool)
    out = auditor_node(GraphState(finding=make_finding(), hypothesis=hypothesis))

    assert len(fake.calls) == 5  # MAX_TOOL_CALLS
    assert len(out.tool_calls_made) == 5


def test_auditor_limits_multiple_tools_requested_in_one_response(
    fake_structured, fake_openai, hypothesis, monkeypatch
):
    import ai.nodes.auditor as auditor

    fake_structured({"AgentVerdict": verdict()})
    calls = [FakeToolCall(f"call_{i}", "get_callers", '{"function_name": "f"}') for i in range(8)]
    fake_openai([FakeResponse(FakeMessage(content=None, tool_calls=calls), FakeUsage())])
    executed = []
    monkeypatch.setattr(auditor, "dispatch_tool_call", lambda name, args: executed.append((name, args)) or "{}")
    out = auditor.auditor_node(GraphState(finding=make_finding(), hypothesis=hypothesis))

    assert len(executed) == 5
    assert len(out.tool_calls_made) == 5
    assert "auditor_tool_budget_exhausted" in out.policy_events


def test_auditor_fails_open_only_when_final_verdict_call_fails(
    fake_structured, fake_openai, hypothesis
):
    """Fail-open chỉ khi bước CHỐT verdict hỏng, không phải khi vòng tool hỏng."""
    fake_structured({"AgentVerdict": None})
    fake_openai([RuntimeError("provider 500")])
    out = auditor_node(GraphState(finding=make_finding(), hypothesis=hypothesis))
    assert out.llm_failed is True
    assert out.auditor_verdict is None


def test_auditor_reround_prompt_includes_skeptic_feedback(
    fake_structured, hypothesis
):
    fake = fake_structured({"AgentVerdict": verdict()})
    state = GraphState(
        finding=make_finding(),
        hypothesis=hypothesis,
        auditor_verdict=verdict(),
        skeptic_verdict=verdict(exploitable=False, confidence=0.6),
        debate_round=1,
    )
    auditor_node(state)
    prompt = fake.calls[0]["messages"][1]["content"]
    assert "Phản biện từ Skeptic" in prompt


# --- Skeptic --------------------------------------------------------------
def test_skeptic_uses_neutral_mode_when_auditor_confident(fake_structured, hypothesis):
    fake_structured({"AgentVerdict": verdict(confidence=0.7)})
    state = GraphState(
        finding=make_finding(),
        hypothesis=hypothesis,
        auditor_verdict=verdict(confidence=0.7),
    )
    out = skeptic_node(state)
    assert out.skeptic_mode == "neutral"


def test_skeptic_switches_to_adversarial_on_low_confidence(
    fake_structured, hypothesis
):
    fake = fake_structured({"AgentVerdict": verdict(confidence=0.4)})
    state = GraphState(
        finding=make_finding(),
        hypothesis=hypothesis,
        auditor_verdict=verdict(confidence=0.4),
    )
    out = skeptic_node(state)
    assert out.skeptic_mode == "adversarial"
    assert "false-positive hunter" in fake.calls[0]["messages"][0]["content"]


def test_skeptic_skipped_without_auditor_verdict(fake_structured):
    fake = fake_structured({"AgentVerdict": verdict()})
    out = skeptic_node(GraphState(finding=make_finding()))
    assert out.skeptic_verdict is None
    assert fake.calls == []


def test_skeptic_llm_failure_marks_state(fake_structured, hypothesis):
    fake_structured({"AgentVerdict": None})
    state = GraphState(
        finding=make_finding(), hypothesis=hypothesis, auditor_verdict=verdict()
    )
    out = skeptic_node(state)
    assert out.llm_failed is True


# --- Judge ----------------------------------------------------------------
def test_judge_returns_llm_decision(fake_structured):
    fake_structured({"JudgeDecision": judge_decision(TriageState.CONFIRMED)})
    state = GraphState(finding=make_finding(), auditor_verdict=verdict())
    out = judge_node(state)
    assert out.triage_state == TriageState.CONFIRMED


def test_judge_fail_open_when_llm_dead(fake_structured):
    fake_structured({"JudgeDecision": None})
    state = GraphState(finding=make_finding(), auditor_verdict=verdict())
    out = judge_node(state)
    assert out.triage_state == TriageState.NEEDS_REVIEW
    assert out.judge_decision.policy_applied == ["fail_open"]
    assert out.llm_failed is True


def test_judge_never_suppresses_sensitive_cwe(fake_structured):
    """Anti-over-suppression phải chặn ngay cả khi LLM trả suppressed."""
    fake_structured({"JudgeDecision": judge_decision(TriageState.SUPPRESSED)})
    state = GraphState(
        finding=make_finding(cwe="CWE-327"), auditor_verdict=verdict(exploitable=False)
    )
    out = judge_node(state)
    assert out.triage_state == TriageState.NEEDS_REVIEW
    assert "anti_over_suppression_enforced" in out.judge_decision.policy_applied


def test_judge_never_suppresses_when_llm_failed(fake_structured):
    fake_structured({"JudgeDecision": judge_decision(TriageState.SUPPRESSED)})
    state = GraphState(
        finding=make_finding(), auditor_verdict=verdict(), llm_failed=True
    )
    out = judge_node(state)
    assert out.triage_state == TriageState.NEEDS_REVIEW
    assert "fail_open_enforced" in out.judge_decision.policy_applied


def test_judge_suppresses_only_with_validator_proof(fake_structured):
    """Suppress hợp lệ: severity thấp + validator chứng minh + citation có thật."""
    fake_structured({"JudgeDecision": judge_decision(TriageState.SUPPRESSED)})
    state = GraphState(
        finding=make_finding(cwe="CWE-89", severity="medium"),
        auditor_verdict=verdict(exploitable=False),
        validator_assessment=ValidatorAssessment(
            dataflow_confirmed=True,
            constant_bound=True,
            proved_safe_pattern=True,
            evidence_ids=["ev_001"],
        ),
    )
    out = judge_node(state)
    assert out.triage_state == TriageState.SUPPRESSED
    assert "suppression_allowed_with_evidence" in out.policy_events


def test_judge_refuses_suppress_without_validator(fake_structured):
    """Không có validator thì lời LLM một mình không đủ để giấu cảnh báo."""
    fake_structured({"JudgeDecision": judge_decision(TriageState.SUPPRESSED)})
    state = GraphState(
        finding=make_finding(cwe="CWE-89", severity="medium"),
        auditor_verdict=verdict(exploitable=False),
    )
    out = judge_node(state)
    assert out.triage_state == TriageState.NEEDS_REVIEW
    assert "suppression_without_validator" in out.policy_events


def test_judge_never_suppresses_high_severity(fake_structured):
    """High/Critical không bao giờ bị auto-suppress, kể cả khi validator OK.

    Đây là luật đắt nhất của tầng AI: một lỗ hổng High bị giấu đi tốn hơn
    nhiều so với một cảnh báo thừa mà người review loại trong vài phút.
    """
    fake_structured({"JudgeDecision": judge_decision(TriageState.SUPPRESSED)})
    state = GraphState(
        finding=make_finding(cwe="CWE-89", severity="high"),
        auditor_verdict=verdict(exploitable=False),
        validator_assessment=ValidatorAssessment(
            constant_bound=False,
            proved_safe_pattern=False,
            evidence_ids=["ev_001"],
        ),
    )
    out = judge_node(state)
    assert out.triage_state == TriageState.NEEDS_REVIEW
    assert "high_critical_no_auto_suppress" in out.policy_events


def test_judge_refuses_suppress_with_fabricated_citation(fake_structured):
    """Citation trỏ tới file:line không có trong evidence là dấu hiệu bịa."""
    fake_structured({"JudgeDecision": judge_decision(TriageState.SUPPRESSED)})
    fabricated = verdict(exploitable=False)
    fabricated.grounded_citations = ["khong_ton_tai.php:999"]
    state = GraphState(
        finding=make_finding(cwe="CWE-89", severity="medium"),
        auditor_verdict=fabricated,
        validator_assessment=ValidatorAssessment(
            proved_safe_pattern=True, evidence_ids=["ev_001"]
        ),
    )
    out = judge_node(state)
    assert out.triage_state == TriageState.NEEDS_REVIEW
    assert "suppression_without_grounded_evidence" in out.policy_events


def test_judge_refuses_suppress_on_disagreement(fake_structured):
    """Auditor và Skeptic bất đồng thì phải đưa người xem, không tự chốt."""
    fake_structured({"JudgeDecision": judge_decision(TriageState.SUPPRESSED)})
    state = GraphState(
        finding=make_finding(cwe="CWE-89", severity="medium"),
        auditor_verdict=verdict(exploitable=True),
        skeptic_verdict=verdict(exploitable=False),
        validator_assessment=ValidatorAssessment(
            proved_safe_pattern=True, evidence_ids=["ev_001"]
        ),
    )
    out = judge_node(state)
    assert out.triage_state == TriageState.NEEDS_REVIEW
    assert "unresolved_disagreement" in out.policy_events


def test_judge_respects_planner_decision(fake_structured):
    fake = fake_structured({"JudgeDecision": judge_decision()})
    state = GraphState(
        finding=make_finding(), triage_state=TriageState.NEEDS_REVIEW
    )
    out = judge_node(state)
    assert out.triage_state == TriageState.NEEDS_REVIEW
    assert fake.calls == []


def test_auditor_tool_loop_error_degrades_instead_of_failing(
    fake_structured, fake_openai, hypothesis
):
    """Lỗi ở vòng tool-use phải bỏ tool rồi vẫn chốt verdict, không fail-open.

    Đo 2026-09-10: khi vòng tool-use fail-open ngay, 4/12 và 6/12 finding của hai
    lần chạy độc lập rơi vào needs-review mà chưa hề được Auditor đánh giá.
    """
    fake_structured({"AgentVerdict": verdict(confidence=0.7)})
    fake_openai([RuntimeError("503 Service temporarily overloaded")])
    out = auditor_node(GraphState(finding=make_finding(), hypothesis=hypothesis))

    assert out.llm_failed is False
    assert out.auditor_verdict is not None
    assert out.auditor_verdict.confidence == 0.7
    assert out.tool_calls_made == []


def test_auditor_tool_budget_is_per_finding_not_per_round(
    fake_structured, fake_openai, hypothesis
):
    """Trần 5 tool call tính cho cả finding, kể cả khi debate lại nhiều vòng.

    auditor_reround gọi lại node này; nếu trần tính theo vòng thì tổng sẽ nhân
    lên — đo 2026-09-06 có finding dùng tới 20 tool call.
    """
    fake_structured({"AgentVerdict": verdict(confidence=0.7)})
    always_tool = [
        FakeResponse(
            FakeMessage(
                content=None,
                tool_calls=[FakeToolCall(f"c{i}", "get_callers", '{"function_name": "f"}')],
            ),
            FakeUsage(),
        )
        for i in range(10)
    ]
    fake = fake_openai(always_tool)
    state = GraphState(
        finding=make_finding(),
        hypothesis=hypothesis,
        tool_calls_made=[{"name": "get_callers", "args": {}, "result": "{}"}] * 3,
    )
    out = auditor_node(state)

    assert len(fake.calls) == 2          # chỉ còn 5 - 3 = 2 lượt
    assert len(out.tool_calls_made) == 5  # tổng cộng vẫn đúng trần
