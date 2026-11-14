"""AITriageService — API công khai duy nhất để Core gọi tầng AI.

Trước khi có lớp này, `orchestration` biết về client Gemini còn script
benchmark biết trực tiếp về graph. Mỗi thay đổi ở tầng AI lan ra cả hai nơi, và
không chỗ nào áp được policy một cách nhất quán.

Giờ mọi đường đều đi qua `triage()`. Ba việc luôn xảy ra ở đây, không bỏ qua
được bằng cách gọi vòng khác:

* eligibility gate chạy trước, nên finding không đủ điều kiện không tốn token;
* policy suppression chạy sau, nên verdict của mô hình không tự đổi được output;
* verdict luôn mang theo provenance và chi phí, nên báo cáo truy ngược được.

Ở mode `shadow` và `review-only`, service vẫn chạy và vẫn trả verdict, nhưng
`applies_to_output=False`. Phía gọi phải tôn trọng cờ này — đó là cách thu
thập dữ liệu về chất lượng tầng AI mà không để nó ảnh hưởng kết quả thật.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from pathlib import Path
from threading import Lock
from typing import Any, Optional

from aegis_sast.ai.contracts import (
    EvidenceReference,
    ModelUsage,
    RecommendedAction,
    TriageRequest,
    TriageStatus,
    TriageVerdict,
)


def _lazy_ai_imports():
    """Nạp lớp multi-agent muộn.

    `ai/` kéo theo LangGraph và pydantic-settings, và `Settings` yêu cầu
    cấu hình API. Import ở đầu module sẽ làm `aegis_sast` không import được
    trên máy chỉ chạy static SAST — tức là biến một tính năng tuỳ chọn thành
    phụ thuộc bắt buộc.
    """
    from ai.config import get_settings
    from ai.graph.build import run_triage
    from ai.policies.eligibility import check_eligibility
    from ai.schemas.finding import NormalizedFinding
    from ai.schemas.verdict import TriageState

    return get_settings, run_triage, check_eligibility, NormalizedFinding, TriageState


# Ánh xạ trạng thái nội bộ của graph sang contract công khai.
_STATE_TO_STATUS = {
    "confirmed": TriageStatus.TRUE_POSITIVE,
    "likely": TriageStatus.TRUE_POSITIVE,
    "suppressed": TriageStatus.FALSE_POSITIVE,
    "needs-review": TriageStatus.NEEDS_HUMAN_REVIEW,
}

_STATUS_TO_ACTION = {
    TriageStatus.TRUE_POSITIVE: RecommendedAction.REPORT,
    TriageStatus.FALSE_POSITIVE: RecommendedAction.SUPPRESS_WITH_EXPIRY,
    TriageStatus.UNCERTAIN: RecommendedAction.HUMAN_REVIEW,
    TriageStatus.NEEDS_HUMAN_REVIEW: RecommendedAction.HUMAN_REVIEW,
    TriageStatus.INSUFFICIENT_EVIDENCE: RecommendedAction.REQUEST_STATIC_ANALYSIS,
}


class AITriageService:
    """Façade cho toàn bộ tầng AI."""

    def __init__(
        self,
        graph: Any = None,
        trajectory_path: Optional[Path] = None,
        run_id: str = "",
        code_tools: Any = None,
    ):
        self._graph = graph
        self.trajectory_path = Path(trajectory_path) if trajectory_path else None
        self.run_id = run_id
        # Mỗi instance đại diện cho một lượt triage, kể cả caller truyền mã
        # chung như "enterprise". Không dùng lại cache giữa hai lượt quét.
        self._cache_run_id = f"{run_id}:{uuid.uuid4().hex}"
        self._code_tools = code_tools
        # Đếm ngân sách ở phạm vi cả lần quét, không phải từng finding.
        self._scan_llm_used = 0
        self._per_file_used: dict[str, int] = {}
        # Benchmark chạy nhiều worker song song trên cùng một service. Không có
        # khoá thì hai luồng cùng đọc `_scan_llm_used` rồi cùng tăng, và trần
        # `max_llm_findings_per_scan` bị vượt đúng bằng số worker — tức là
        # ngân sách quota trở thành con số gợi ý chứ không phải trần thật.
        self._lock = Lock()

    # ------------------------------------------------------------------
    def triage(self, request: TriageRequest) -> TriageVerdict:
        """Triage một finding. Luôn trả verdict, không bao giờ raise ra ngoài."""
        verdict, _state = self.triage_detailed(request)
        return verdict

    def triage_detailed(
        self, request: TriageRequest
    ) -> tuple[TriageVerdict, Any | None]:
        """Như `triage()`, nhưng trả kèm GraphState thô.

        Benchmark cần đọc phần bên trong — verdict của Auditor, của Skeptic,
        số vòng tranh luận, tool đã gọi — mà `TriageVerdict` cố tình không
        mang theo: đó là contract cho báo cáo, không phải chỗ đổ trạng thái
        nội bộ. Trả state qua một hàm riêng giữ được cả hai: contract vẫn gọn,
        còn benchmark không phải đi vòng qua `run_triage` và bỏ qua gate.

        State là `None` khi finding bị gate loại hoặc khi graph lỗi — hai ca
        đó không có state để đọc.
        """
        (
            get_settings,
            run_triage,
            check_eligibility,
            NormalizedFinding,
            _TriageState,
        ) = _lazy_ai_imports()

        settings = get_settings()
        started = time.perf_counter()

        try:
            finding = NormalizedFinding.model_validate(request.normalized_finding)
        except Exception as exc:
            # Finding không hợp contract là lỗi tích hợp, nhưng nó không được
            # phép làm hỏng cả lần quét — trả verdict "chưa đủ dữ liệu".
            return (
                self._insufficient(
                    request, settings, f"finding không hợp schema: {exc}"
                ),
                None,
            )

        from collections import Counter

        # Kiểm tra ngân sách và tiêu ngân sách phải nằm trong cùng một vùng
        # khoá: tách ra là mở đúng khe cho hai worker cùng lọt qua trần.
        with self._lock:
            decision = check_eligibility(
                finding,
                settings,
                per_file_counter=Counter(self._per_file_used),
                scan_budget_used=self._scan_llm_used,
            )
            if decision.eligible:
                self._scan_llm_used += 1
                sink_file = finding.evidence.sink.file
                self._per_file_used[sink_file] = (
                    self._per_file_used.get(sink_file, 0) + 1
                )

        if not decision.eligible:
            return self._skipped(request, settings, decision), None

        from contextlib import nullcontext
        from ai.llm.openai_compatible_client import (
            collect_finding_usage, llm_client, snapshot_finding_usage,
        )
        from ai.tools.code_tools import use_code_tools

        usage_stats = None
        try:
            scope = use_code_tools(self._code_tools) if self._code_tools is not None else nullcontext()
            # Bao gồm toàn bộ finding và repo trong định danh bằng chứng; run_id
            # ngăn dùng cache của lần quét khác khi cây mã chưa được commit.
            evidence_payload = json.dumps(
                {"repository_id": request.repository_id, "finding": finding.model_dump(mode="json")},
                sort_keys=True, ensure_ascii=False, separators=(",", ":"),
            ).encode("utf-8")
            evidence_hash = hashlib.sha256(evidence_payload).hexdigest()
            with collect_finding_usage() as usage_stats, scope, llm_client.cache_scope(
                request.commit_sha, evidence_hash, self._cache_run_id
            ):
                state = run_triage(
                    finding,
                    graph=self._graph,
                    run_id=self.run_id,
                    commit_sha=request.commit_sha,
                    repo_id=request.repository_id,
                    repo_profile=request.repo_profile,
                )
        except Exception as exc:
            verdict = self._insufficient(request, settings, f"graph lỗi: {exc}")
            if usage_stats is not None:
                verdict.usage = ModelUsage(provider="openai_compatible", **snapshot_finding_usage(usage_stats))
            verdict.usage.latency_ms = int((time.perf_counter() - started) * 1000)
            return verdict, None

        verdict = self._to_verdict(request, state, settings, snapshot_finding_usage(usage_stats))
        verdict.usage.latency_ms = int((time.perf_counter() - started) * 1000)
        self._record_trajectory(state)
        return verdict, state

    # ------------------------------------------------------------------
    def _to_verdict(self, request, state, settings, usage_stats: dict) -> TriageVerdict:
        """Dịch GraphState sang contract công khai."""
        triage_state = state.triage_state.value if state.triage_state else "needs-review"
        status = _STATE_TO_STATUS.get(triage_state, TriageStatus.NEEDS_HUMAN_REVIEW)

        validator = state.validator_assessment
        if validator is not None and validator.insufficient_evidence:
            status = TriageStatus.INSUFFICIENT_EVIDENCE

        evidence = [
            EvidenceReference(**ref.model_dump(exclude={"payload"}))
            for ref in state.evidence.artifacts.values()
        ]

        # Kết luận FP mà không có bằng chứng nào là mâu thuẫn nội tại: hạ về
        # "chưa đủ dữ liệu" thay vì báo cáo một false positive không kiểm chứng.
        if status is TriageStatus.FALSE_POSITIVE and not evidence:
            status = TriageStatus.INSUFFICIENT_EVIDENCE

        decision = state.judge_decision
        # Một bước LLM lỗi làm kết luận AI không đáng tin cậy, kể cả khi một
        # bước khác đã trả verdict. Giữ nguyên cảnh báo gốc để người xem xét.
        if state.llm_failed:
            status = TriageStatus.NEEDS_HUMAN_REVIEW
        usage = ModelUsage(
            provider="openai_compatible",
            tool_calls=state.tool_calls_used,
            **usage_stats,
        )

        return TriageVerdict(
            finding_id=request.finding_id,
            status=status,
            confidence=decision.confidence if decision and not state.llm_failed else 0.0,
            cwe_ids=[state.finding.cwe],
            rationale=("Một bước AI bị lỗi; giữ cảnh báo gốc để kiểm tra."
                       if state.llm_failed else decision.reasoning if decision else ""),
            evidence_ids=state.evidence.ids(),
            evidence=evidence,
            evidence_assessments=[a.model_dump() for a in state.evidence.assessments],
            hypotheses=([a.model_dump() for a in state.hypothesis.assumptions]
                        if state.hypothesis else []),
            unresolved_questions=[e.get("error", "") for e in state.errors if e],
            recommended_action=_STATUS_TO_ACTION[status],
            safe_suppression=(
                status is TriageStatus.FALSE_POSITIVE
                and bool(validator and validator.proved_safe_pattern)
            ),
            provider="openai_compatible",
            prompt_version=settings.prompt_version,
            graph_version=settings.graph_version,
            knowledge_version=settings.knowledge_version,
            policy_version=settings.policy_version,
            policy_events=list(state.policy_events),
            usage=usage,
            applies_to_output=settings.verdict_applies_to_output and not state.llm_failed,
            ai_mode=settings.ai_mode,
        )

    def _skipped(self, request, settings, decision) -> TriageVerdict:
        """Finding bị gate loại — ghi rõ lý do, không giả vờ đã xem xét."""
        return TriageVerdict(
            finding_id=request.finding_id,
            status=TriageStatus.NEEDS_HUMAN_REVIEW,
            confidence=0.0,
            rationale=f"AI bỏ qua finding này: {decision.reason}",
            recommended_action=RecommendedAction.HUMAN_REVIEW,
            policy_events=[f"eligibility:{decision.reason}"],
            prompt_version=settings.prompt_version,
            policy_version=settings.policy_version,
            # Quyết định bỏ qua KHÔNG được đổi output: finding giữ nguyên
            # trạng thái mà Core SAST đã gán cho nó.
            applies_to_output=False,
            ai_mode=settings.ai_mode,
        )

    def _insufficient(self, request, settings, reason: str) -> TriageVerdict:
        return TriageVerdict(
            finding_id=request.finding_id,
            status=TriageStatus.INSUFFICIENT_EVIDENCE,
            confidence=0.0,
            rationale=reason,
            recommended_action=RecommendedAction.REQUEST_STATIC_ANALYSIS,
            policy_events=["service_error"],
            prompt_version=settings.prompt_version,
            policy_version=settings.policy_version,
            applies_to_output=False,
            ai_mode=settings.ai_mode,
        )

    def _record_trajectory(self, state) -> None:
        """Ghi quỹ đạo nếu được cấu hình; lỗi ghi log không làm hỏng triage."""
        if self.trajectory_path is None:
            return
        try:
            from ai.observability.trajectory import build_trajectory, write_trajectory

            write_trajectory(build_trajectory(state), self.trajectory_path)
        except Exception:
            pass

    # ------------------------------------------------------------------
    @property
    def scan_budget_used(self) -> int:
        return self._scan_llm_used

    def reset_budget(self) -> None:
        """Bắt đầu một lần quét mới."""
        with self._lock:
            self._scan_llm_used = 0
            self._per_file_used = {}
