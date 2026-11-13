"""Hypothesis Builder — dựng StructuredHypothesis từ EvidenceBundle."""

from ..config import settings
from ..llm.openai_compatible_client import llm_client
from ..prompts.hypothesis_builder import build_hypothesis_prompt
from ..schemas.hypothesis import StructuredHypothesis
from ..schemas.state import GraphState


def hypothesis_builder_node(state: GraphState) -> GraphState:
    new_state = state.model_copy(deep=True)
    if new_state.triage_state:
        return new_state

    import json

    messages = build_hypothesis_prompt(
        state.finding.model_dump_json(indent=2),
        json.dumps(state.repo_profile, ensure_ascii=False, indent=2),
    )
    hypothesis = llm_client.call_structured(
        model=settings.model_hypothesis,
        messages=messages,
        schema=StructuredHypothesis,
        temperature=settings.temp_hypothesis,
    )

    if hypothesis is None:
        new_state.llm_failed = True
        new_state.errors.append({"node": "hypothesis_builder", "error": "structured_output_failed"})
    else:
        # Mô hình không được tự xác nhận giả thuyết hoặc tự gắn ID bằng chứng.
        for assumption in hypothesis.assumptions:
            assumption.verification_status = "unknown"
            assumption.verified_evidence_ids = []
        new_state.hypothesis = hypothesis
    return new_state
