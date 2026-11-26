"""S1 + cổng kiểm tra đường đi.

Sau khi bộ lọc một lượt kết luận "có lỗ hổng", mô hình phải nộp đường đi cụ thể (danh sách chặng tệp, dòng). Đường đi được kiểm
bằng mã (aegis.trace.verify), không dùng LLM. Nếu không hợp lệ, mô hình được xem lại đúng một lần với danh sách lỗi.
Cổng không đổi nhãn; kết quả ghi vào sự kiện chính sách để nơi gọi chọn cách dùng (giữ, hạ mức, hoặc loại).
"""
from __future__ import annotations

from collections.abc import Callable

from ...ir.models import EvidencePack, Finding, Label, Verdict
from ...llm.client import LLM
from ...trace.surface import Surface
from ...trace.verify import Hop, PathClaim, verify_path
from ..base import Strategy, ask_json
from .simple import SingleLLM

PATH_SYSTEM = ('Bạn đã kết luận finding là lỗ hổng thật. Hãy chỉ ra đường đi của dữ liệu: chặng đầu là dòng đọc dữ liệu người dùng '
               '(hoặc dòng khai báo tham số của hàm điểm vào), các chặng giữa là dòng gán hoặc lời gọi hàm mang dữ liệu đi, chặng cuối '
               'là dòng chứa điểm nguy hiểm. Chỉ dùng số dòng có trong bằng chứng. '
               'Trả JSON {"hops":[{"file":"...","line":N,"note":"..."}]}. Nếu thật ra dữ liệu bị chặn hoặc không tới được điểm nguy hiểm, '
               'trả {"hops":[],"safe":true,"sanitizer":{"file":"...","line":N}}.')


class PathGate:
    name = "S1_pathgate"

    def __init__(self, llm: LLM, surface: Surface, file_map: Callable[[str], str] = lambda f: f,
                 base_strategy: Strategy | None = None):
        self.llm, self.surface, self.file_map = llm, surface, file_map
        self.base = base_strategy or SingleLLM(llm)
        self.name = f"verified({self.base.name})"

    def _claim(self, finding: Finding, data: dict | None) -> PathClaim | None:
        if not isinstance(data, dict):
            return None
        try:
            hops = [Hop(self.file_map(str(h.get("file") or finding.file)), int(h["line"]), str(h.get("note", "")))
                    for h in data.get("hops", []) if isinstance(h, dict)]
            san = data.get("sanitizer")
            sanitizer = Hop(self.file_map(str(san.get("file") or finding.file)), int(san["line"])) if isinstance(san, dict) else None
        except (KeyError, TypeError, ValueError):
            return None
        return PathClaim(finding.cwe or "", hops, "safe" if data.get("safe") else "vulnerable", sanitizer)

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict:
        v = self.base.triage(finding, pack)
        v.strategy = self.name
        if v.label is Label.FP:
            return v
        sink_path = self.file_map(finding.file)
        matched_sinks = [sink for func in self.surface.funcs.values() for sink in func.sinks
                         if sink.file == sink_path and sink.line == finding.line and sink.cwe == finding.cwe]
        if not matched_sinks:
            v.policy_events.append("path_not_applicable_no_catalog_sink")
            return v
        if matched_sinks and not any(sink.flow for sink in matched_sinks):
            v.policy_events.append("path_not_required_nonflow")
            return v
        head = f"Finding {finding.id}: {finding.cwe} tại {finding.file}:{finding.line}\n\n{pack.render()}"
        errors: list[str] = []
        for attempt in range(2):
            extra = "" if not errors else "\n\nĐường đi lần trước bị bác vì:\n- " + "\n- ".join(errors) + "\nHãy sửa lại."
            data = ask_json(self.llm, PATH_SYSTEM, head + extra)
            claim = self._claim(finding, data)
            v.llm_calls += 1
            if claim is None:
                errors = ["không đọc được đường đi, cần JSON đúng khuôn dạng"]
                continue
            res = verify_path(self.surface, claim)
            if res.ok:
                if claim.verdict == "safe":
                    v.label = Label.ABSTAIN
                    v.confidence = 0.0
                    v.policy_events.append("path_safe_claim_requires_review")
                    v.reasoning = (v.reasoning + "\n\nMô hình khai có chặng làm sạch; bộ kiểm tra chỉ xác nhận vị trí, chưa chứng minh hiệu lực làm sạch. Giữ cảnh báo để người xem xét.").strip()
                    return v
                v.policy_events.append("path_ok" if attempt == 0 else "path_ok_after_retry")
                return v
            errors = res.errors
        v.policy_events.append("path_invalid: " + errors[0])
        v.label = Label.ABSTAIN
        v.confidence = 0.0
        v.reasoning = (v.reasoning + "\n\nKhông xác minh được hồ sơ đường đi sau một lượt sửa; giữ cảnh báo ở trạng thái cần người xem lại.").strip()
        return v
