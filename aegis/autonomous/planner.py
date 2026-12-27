"""Tác tử lập kế hoạch: chọn việc tiếp theo dựa trên trạng thái đồ thị tri thức và sổ độ phủ.

Có hai chế độ. Khi có LLM, mô hình đọc bản tóm tắt trạng thái và chọn một hành động trong danh sách được phép. Khi không có LLM,
hoặc LLM trả lời sai định dạng, hoặc chọn hành động không được phép, hệ thống rơi về thứ tự theo luật (fail-open, quét vẫn tiếp tục).
Danh sách "được phép" do code tính từ trạng thái, nên mô hình không thể bỏ qua điều kiện tiên quyết hay vượt ngân sách.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ..llm.client import LLM
from ..triage.base import ask_json

# thứ tự ưu tiên khi quyết định theo luật
RULE_ORDER = ("recon", "build_graph", "trust_boundary", "static_scan", "pattern_hunt", "explore", "sca_scan", "investigate", "remediate", "finish")

DESCRIPTIONS = {
    "recon": "Đếm tệp, nhận diện ngôn ngữ và điểm vào web.",
    "build_graph": "Dựng đồ thị tri thức (hàm, lời gọi, điểm nguy hiểm, đường đi từ điểm vào) bằng AST.",
    "trust_boundary": "Vẽ ranh giới tin cậy: dữ liệu từ điểm vào (route web, hoặc API công khai nếu là thư viện) đi tới API bên ngoài; LLM gán nhãn API chưa có mô hình.",
    "static_scan": "Chạy pipeline lai: Semgrep, tuyến taint, lọc bằng AI có bằng chứng.",
    "pattern_hunt": "Săn mẫu bổ sung bằng regex, chỉ sinh ứng viên chưa kết luận.",
    "sca_scan": "Đọc tệp khai báo thư viện, ghi chú rủi ro chuỗi cung ứng.",
    "explore": "Tác tử khám phá đọc mã theo chỉ dẫn mới của người vận hành để đề xuất thêm ứng viên có căn cứ.",
    "investigate": "Tác tử điều tra dùng công cụ và đồ thị để xét các cảnh báo còn dở, ưu tiên cái dễ bị tấn công nhất.",
    "remediate": "Sinh và kiểm chứng bản vá cho cảnh báo mức cao.",
    "finish": "Kết thúc và lập báo cáo.",
}

# Shown to the operator when the planner falls back to the fixed order (the Vietnamese texts above stay in the prompt).
LABELS = {
    "recon": "Count files and identify languages and web entry points.",
    "build_graph": "Build the knowledge graph (functions, calls, dangerous calls, entry-point routes) from the AST.",
    "trust_boundary": "Map trust boundaries: entry data (web routes, or the public API of a library) reaching external APIs; label unmodelled APIs.",
    "static_scan": "Run the hybrid pipeline: Semgrep, taint routes and evidence-grounded AI triage.",
    "pattern_hunt": "Hunt extra patterns with regex; produces unverified candidates only.",
    "sca_scan": "Read dependency manifests and note supply-chain risk.",
    "explore": "Explorer agent reads code for the objective (or the operator's latest directive) and proposes grounded candidates.",
    "investigate": "Investigator agents use tools and the graph on open findings, most exposed first.",
    "remediate": "Generate and verify patches for high-severity findings.",
    "finish": "Finish and write the report.",
}

SYSTEM = (
    "Bạn là tác tử lập kế hoạch của một hệ thống kiểm toán mã nguồn. Mỗi lượt bạn nhận trạng thái hiện tại và danh sách hành động "
    "được phép, rồi chọn MỘT hành động tiếp theo. Chỉ trả JSON: "
    '{"thought":"1-2 câu giải thích","action":"<một trong danh sách được phép>","todo":[{"text":"...","status":"pending|done"}]}. '
    "Nếu trạng thái có chỉ dẫn mới của người vận hành (directive), ưu tiên việc phục vụ chỉ dẫn đó trước. Ưu tiên: hiểu bề mặt trước, quét tĩnh, rồi dùng ngân sách điều tra cho cảnh báo chưa kết luận có độ phơi bày cao. "
    "Mỗi lượt bạn là một phiên mới; hãy dựa vào todolist đã lưu (trường todo trong trạng thái) để nối tiếp kế hoạch nhiều vòng thay vì lập lại từ đầu: "
    "ghi kế hoạch tối đa 6 mục ở lượt đầu, các lượt sau chỉ cập nhật trạng thái (done khi trạng thái hiện tại cho thấy đã xong). "
    "Chỉ chọn finish khi không còn việc có giá trị. Không bịa kết quả; bạn chỉ chọn hành động."
)


@dataclass
class Decision:
    kind: str
    rationale: str
    decided_by: str  # rules | llm


class Planner:
    def __init__(self, llm: LLM | None):
        self.llm = llm
        self.llm_errors = 0
        self.todo: list[dict[str, str]] = []  # kế hoạch nhiều vòng, giữ qua các lần được đánh thức

    def decide(self, allowed: list[str], state: dict[str, Any], objective: str) -> Decision:
        rule = next((k for k in RULE_ORDER if k in allowed), "finish")
        if self.llm is None or len(allowed) <= 1:
            return Decision(rule, "Default order: " + LABELS.get(rule, rule), "rules")
        menu = "\n".join(f"- {k}: {DESCRIPTIONS[k]}" for k in allowed)
        state = {**state, "todo": self.todo}
        user = f"Mục tiêu của người dùng: {objective}\n\nTrạng thái:\n{json.dumps(state, ensure_ascii=False)}\n\nHành động được phép:\n{menu}"
        try:
            data = ask_json(self.llm, SYSTEM, user) or {}
        except Exception:  # noqa: BLE001 - lỗi mạng hay hết hạn: rơi về luật, không dừng cả lượt quét
            self.llm_errors += 1
            return Decision(rule, "LLM call failed; using the default order.", "rules")
        action = str(data.get("action", "")).strip()
        if action not in allowed:
            self.llm_errors += 1
            return Decision(rule, f"LLM chose an invalid action ({action or 'empty'}); using the default order.", "rules")
        self._merge_todo(data.get("todo"))
        return Decision(action, str(data.get("thought", "")).strip()[:300] or LABELS[action], "llm")

    def _merge_todo(self, raw: Any) -> None:
        """Nhận todolist do mô hình cập nhật; chỉ giữ mục hợp lệ, tối đa 6 mục, nội dung ngắn."""
        if not isinstance(raw, list):
            return
        items: list[dict[str, str]] = []
        for it in raw[:6]:
            text = str(it.get("text", "")).strip()[:120] if isinstance(it, dict) else str(it).strip()[:120]
            if text:
                done = isinstance(it, dict) and str(it.get("status", "")).lower() == "done"
                items.append({"text": text, "status": "done" if done else "pending"})
        if items:
            self.todo = items
