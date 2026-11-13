"""Deterministic validator — kiểm chứng bằng tool static, không hỏi LLM.

Đây là mắt xích khiến kết luận của tầng AI có thể phản biện được. Auditor và
Skeptic đều là mô hình ngôn ngữ: chúng nêu giả thuyết, nhưng không được phép
tự xác nhận giả thuyết của chính mình. Node này chạy các tool static trên
sink đang xét và thu thập dấu hiệu về bốn câu hỏi:

1. Đường dataflow từ source tới sink có thật không?
2. Sink có đạt tới được không, hay nằm sau một guard?
3. Có sanitizer tác động đúng lên biến mà sink đọc không?
4. Giá trị tại sink có bị ràng buộc về một tập hằng số hữu hạn không?

Các tool hiện dùng heuristic và chưa chứng minh được ngữ nghĩa an toàn. Vì vậy
validator không tự công nhận các dấu hiệu đó là bằng chứng để ẩn cảnh báo.

Node không gọi LLM nên không tốn token, và chạy được cả ở mode `heuristic`.
"""

from __future__ import annotations

from typing import Any

from ..schemas.state import GraphState, ValidatorAssessment
from ..schemas.evidence import EvidenceAssessment
from ..tools.code_tools import code_tools, current_code_tools


def _payload(result: Any) -> dict:
    """Lấy phần dict trong ToolResult, trả {} nếu tool thất bại."""
    if result is None or not result.success:
        return {}
    return result.data if isinstance(result.data, dict) else {}


def validator_node(state: GraphState) -> GraphState:
    """Chạy tool static trên sink của finding và ghi kết luận vào state."""
    new_state = state.model_copy(deep=True)
    finding = state.finding
    sink = finding.evidence.sink
    file, line = sink.file, sink.line

    notes: list[str] = []
    evidence_ids: list[str] = []
    tools_unavailable: list[str] = []

    def run(tool_name: str, **kwargs) -> dict:
        tools = current_code_tools(code_tools)
        if not tools.is_bound(tool_name):
            tools_unavailable.append(tool_name)
            return {}
        result = tools.call(tool_name, **kwargs)
        if not result.success:
            notes.append(f"{tool_name}: {result.error}")
            return {}
        data = _payload(result)
        ref = new_state.evidence.add(
            artifact_type=result.artifact_type,
            producer=f"validator/{tool_name}",
            payload=data,
            file_path=result.file_path or file,
            line_start=result.line_start or line,
        )
        evidence_ids.append(ref.artifact_id)
        return data

    dataflow = run("get_dataflow_path", file=file, line=line)
    sanitizer = run("get_sanitizer_trace", file=file, line=line)
    constants = run("get_constant_propagation", file=file, line=line)
    control_flow = run("get_control_flow_context", file=file, line=line)
    if finding.cwe.upper() == "CWE-89" or "SQL_INJECTION" in finding.vuln_type.upper():
        before_sql = len(evidence_ids)
        sql = run("get_sql_query_analysis", file=file, line=line)
        if sql and len(evidence_ids) > before_sql and sql.get("status") in {"supported", "refuted", "unknown"}:
            new_state.evidence.assess(EvidenceAssessment(
                claim="sql_literal_or_local_literal_with_separate_argument", status=sql["status"],
                artifact_id=evidence_ids[-1], file_path=sql.get("file", file), line=line,
                source_hash=sql.get("source_hash"), commit_sha=state.commit_sha or None,
                reason=sql.get("reason", ""),
            ))
        else:
            reason = "Không chạy được hoặc không nhận được kết quả hợp lệ từ công cụ SQL."
            ref = new_state.evidence.add(artifact_type="tool_result", producer="validator/get_sql_query_analysis",
                                         payload={"status": "unknown", "reason": reason},
                                         file_path=file, line_start=line)
            new_state.evidence.assess(EvidenceAssessment(
                claim="sql_literal_or_local_literal_with_separate_argument", status="unknown",
                artifact_id=ref.artifact_id, file_path=file, line=line,
                commit_sha=state.commit_sha or None, reason=reason,
            ))

    # Liên kết theo mã nhận định chuẩn, không suy đoán từ văn bản tự do.
    if new_state.hypothesis:
        for assumption in new_state.hypothesis.assumptions:
            assumption.verification_status = "unknown"
            assumption.verified_evidence_ids = []
            if not assumption.claim_key:
                continue
            matching = [a for a in new_state.evidence.assessments if a.claim == assumption.claim_key]
            if matching:
                latest = matching[-1]
                assumption.verification_status = latest.status
                assumption.verified_evidence_ids = [latest.artifact_id]

    # ---- 1. Đường dataflow ------------------------------------------------
    # Không coi hai vị trí source/sink là xác nhận chúng nối được với nhau.
    if dataflow:
        source = finding.evidence.source
        same_file = (source.file.replace("\\", "/").lower() == file.replace("\\", "/").lower()
                     and source.file.lower() != "unknown")
        source_matched = (same_file and source.line > 0 and source.line != line and
                          any(step.get("line") == source.line for step in dataflow.get("path", [])
                              if isinstance(step, dict)))
        dataflow_confirmed = bool(dataflow.get("reaches_sink") and source_matched)
        if dataflow.get("reaches_sink") and not source_matched:
            notes.append("DFG có bước trước sink nhưng chưa nối được source đã khai báo")
    else:
        dataflow_confirmed = False
        if finding.evidence.data_flow_path:
            notes.append("Core có đường dữ liệu ứng viên; validator chưa xác nhận độc lập")

    # ---- 2. Sanitizer -----------------------------------------------------
    # Backend hiện chỉ tìm tên hàm và biến liên quan; nó không chứng minh
    # phép biến đổi thực sự áp dụng, phù hợp với loại lỗ hổng, hoặc chi phối
    # mọi đường đi tới sink. Giữ kết quả trong ledger như một gợi ý.
    sanitizer_candidate = bool(sanitizer.get("any_guards_sink_variable"))
    sanitizer_confirmed = False
    if not sanitizer and finding.evidence.sanitizers_seen:
        # Không có tool: hạ xuống mức "ghi nhận", không phải xác nhận.
        notes.append(
            "sanitizers_seen từ Core SAST không được validator kiểm chứng độc lập"
        )

    # ---- 3. Hằng số ràng buộc --------------------------------------------
    constant_candidate = bool(constants.get("constant_bound"))
    # Phép quét phép gán hiện chưa chứng minh mọi đường đi đều khởi tạo biến.
    constant_bound = False

    # ---- 4. Guard ---------------------------------------------------------
    guards = control_flow.get("guards") or []
    guarded = bool(guards)
    # Guard cùng biến chỉ là dấu hiệu có điều kiện thoát sớm; điều kiện đó
    # có thể chỉ loại chuỗi rỗng hoặc một giá trị không liên quan tới lỗi.
    early_return_guarded = bool(control_flow.get("guarded_by_early_return"))

    # ---- Tổng hợp ---------------------------------------------------------
    # Chưa có backend nào chứng minh được ngữ nghĩa guard/sanitizer hoặc mọi
    # đường đi. Không nâng các heuristic thành chứng cứ để tự động ẩn lỗi.
    proved_safe = False
    if sanitizer_candidate or constant_candidate or early_return_guarded:
        notes.append(
            "Có dấu hiệu phòng vệ hoặc hằng số, nhưng chưa chứng minh được "
            "điều kiện an toàn; cần người kiểm duyệt."
        )

    # Evidence coi là đủ khi trả lời được câu hỏi dataflow bằng tool thật.
    insufficient_evidence = not evidence_ids and not finding.evidence.data_flow_path

    if tools_unavailable:
        notes.append(
            "tool chưa gắn backend: " + ", ".join(sorted(set(tools_unavailable)))
        )

    new_state.validator_assessment = ValidatorAssessment(
        dataflow_confirmed=dataflow_confirmed,
        sink_reachable=dataflow_confirmed and not constant_bound,
        sanitizer_confirmed=sanitizer_confirmed,
        constant_bound=constant_bound,
        guarded_by_control_flow=guarded,
        guarded_by_early_return=early_return_guarded,
        proved_safe_pattern=proved_safe,
        insufficient_evidence=insufficient_evidence,
        evidence_ids=evidence_ids,
        notes=notes,
        tools_unavailable=sorted(set(tools_unavailable)),
    )
    return new_state
