"""Adapter giữa schema finding của Core và contract multi-agent.

Module này không gọi LLM. Nó chỉ chuyển đổi dữ liệu và áp verdict theo policy,
để pipeline chính không cần biết schema nội bộ của graph trong ``ai/``.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from aegis_sast.ai.contracts import TriageRequest, TriageStatus as AITriageStatus
from aegis_sast.core.models import NormalizedFinding, TriageStatus
from aegis_sast.triage.schema import TriageDecision, TriageRecord


_LANGUAGE_MAP = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "javascript",
    "java": "java",
    "php": "php",
}

_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "low",
    "unknown": "low",
}


def _location(location: Any) -> dict[str, Any]:
    return {
        "file": str(location.file_path),
        "line": int(location.line_number),
        "column": int(location.column_number) if location.column_number else None,
        "code_slice": str(location.code_snippet or ""),
    }


def _cwe(finding: NormalizedFinding) -> str:
    values = finding.metadata.get("cwe", [])
    if isinstance(values, str):
        values = [values]
    for value in values if isinstance(values, list) else []:
        text = str(value)
        marker = text.upper().find("CWE-")
        if marker >= 0:
            suffix = text[marker:].split()[0].rstrip(",:;)]")
            return suffix
    return "CWE-000"


def _evidence_quality(finding: NormalizedFinding) -> float:
    trace_ok = bool(finding.metadata.get("dfg_trace_success"))
    base = max(0.0, min(1.0, float(finding.confidence)))
    if trace_ok:
        return max(base, 0.65)
    # Semgrep vẫn là bằng chứng phát hiện, nhưng thiếu trace thì không được giả
    # vờ chất lượng cao; eligibility gate có thể yêu cầu review thủ công.
    return min(base, 0.45)


def to_multi_agent_finding(finding: NormalizedFinding) -> dict[str, Any]:
    """Chuyển finding Core sang payload mà ``AITriageService`` xác thực."""
    language = _LANGUAGE_MAP.get(str(finding.language or "").lower())
    if language is None:
        # Để schema từ chối rõ ràng và service trả insufficient-evidence thay
        # vì âm thầm gán sai parser/ngôn ngữ.
        language = str(finding.language or "unknown").lower()

    source = _location(finding.evidence.source)
    sink = _location(finding.evidence.sink)
    path = [{**source, "kind": "source", "code": source["code_slice"]}]
    for step in finding.evidence.intermediate_steps:
        item = _location(step)
        path.append({**item, "kind": "propagate", "code": item["code_slice"]})

    sanitizers: list[str] = []
    for sanitizer in finding.evidence.sanitizers:
        item = _location(sanitizer.location)
        label = sanitizer.function_name or sanitizer.sanitizer_type or "sanitizer"
        sanitizers.append(str(label))
        path.append({**item, "kind": "sanitizer", "code": item["code_slice"]})
    path.append({**sink, "kind": "sink", "code": sink["code_slice"]})

    # Location không nhận trường ``kind``/``code``; data-flow step không nhận
    # ``code_slice``. Tạo đúng shape sau khi đã tái sử dụng dữ liệu vị trí.
    flow = [
        {
            "file": item["file"],
            "line": item["line"],
            "kind": item["kind"],
            "code": item["code"],
        }
        for item in path
    ]
    return {
        "finding_id": finding.id,
        "vuln_type": finding.vulnerability_type,
        "cwe": _cwe(finding),
        "language": language,
        "severity": _SEVERITY_MAP.get(finding.severity.value.lower(), "low"),
        "confidence": max(0.0, min(1.0, float(finding.confidence))),
        "evidence": {
            "source": source,
            "sink": sink,
            "data_flow_path": flow,
            "sanitizers_seen": sanitizers,
            "evidence_quality": _evidence_quality(finding),
        },
        "metadata": {
            "core_triage_status": finding.triage_status.value,
            "core_tool": finding.tool,
            "core_rule_id": finding.rule_id,
            "dfg_trace_success": bool(finding.metadata.get("dfg_trace_success")),
            "untrusted_source_status": finding.metadata.get(
                "untrusted_source_status", "unknown"
            ),
        },
    }


def build_triage_request(
    record: TriageRecord,
    *,
    repository_id: str = "",
    commit_sha: str = "",
    repo_profile: dict[str, Any] | None = None,
) -> TriageRequest:
    """Tạo request ổn định cho một finding của pipeline chính."""
    payload = to_multi_agent_finding(record.finding)
    return TriageRequest(
        finding_id=record.finding.id,
        repository_id=repository_id,
        commit_sha=commit_sha,
        normalized_finding=payload,
        evidence_bundle=payload["evidence"],
        repo_profile=repo_profile or {},
    )


def apply_verdict(record: TriageRecord, verdict: Any) -> TriageRecord:
    """Ghi provenance và chỉ áp verdict khi contract/policy cho phép."""
    reviewed = deepcopy(record)
    verdict_payload = verdict.to_dict()
    triage_meta = reviewed.finding.metadata.setdefault("triage", {})
    triage_meta["multi_agent_review"] = verdict_payload
    triage_meta["multi_agent_applied"] = bool(verdict.applies_to_output)

    decision_meta = dict(reviewed.decision.metadata)
    decision_meta["multi_agent_review"] = verdict_payload

    if not verdict.applies_to_output:
        reviewed.decision.metadata = decision_meta
        return reviewed

    if verdict.status is AITriageStatus.TRUE_POSITIVE:
        final_status = TriageStatus.CONFIRMED
    elif (
        verdict.status is AITriageStatus.FALSE_POSITIVE
        and verdict.safe_suppression
    ):
        final_status = TriageStatus.SUPPRESSED
    else:
        # Không đủ bằng chứng, bất đồng, hoặc FP chưa được validator chứng minh
        # đều phải hiện cho con người xem; không được giữ trạng thái suppressed.
        final_status = TriageStatus.NEEDS_REVIEW

    reviewed.finding.triage_status = final_status
    reviewed.finding.confidence = float(verdict.confidence)
    reviewed.decision = TriageDecision(
        status=final_status,
        confidence=float(verdict.confidence),
        explanation=verdict.rationale or reviewed.decision.explanation,
        recommendation=verdict.recommended_action.value,
        reviewer="multi-agent-v1",
        reason_codes=[
            f"multi_agent:{verdict.status.value}",
            *[f"policy:{event}" for event in verdict.policy_events],
        ],
        evidence_summary=dict(reviewed.decision.evidence_summary),
        manual_review_required=final_status is TriageStatus.NEEDS_REVIEW,
        evidence_notes=list(verdict.evidence_ids),
        metadata=decision_meta,
    )
    triage_meta["final_status"] = final_status.value
    triage_meta["reviewer"] = "multi-agent-v1"
    return reviewed
