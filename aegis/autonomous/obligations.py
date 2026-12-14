"""Theo dõi câu hỏi bằng chứng; trích dẫn hợp lệ không đồng nghĩa chứng minh ngữ nghĩa."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..ir.models import EvidencePack
from ..triage.policy import ref_grounded

QUESTIONS = {
    "source": ("Đầu vào nào do bên không tin cậy kiểm soát?", ["read_file", "callers"]),
    "reachability": ("Đường gọi nào đưa đầu vào tới vị trí nghi vấn?", ["callers", "kg_neighbors"]),
    "sink": ("Thao tác nguy hiểm và đối số cụ thể là gì?", ["function", "read_file"]),
    "mitigation": ("Guard hoặc sanitizer nào thực sự chặn đường này?", ["function", "grep"]),
    "impact": ("Điều kiện nào cho phép tác động bảo mật xảy ra?", ["read_file", "kg_neighbors"]),
}


@dataclass
class ObligationLedger:
    """Chỉ chấp nhận cập nhật có giải thích và ref trong mã đã thu thập.

    Trạng thái cited là nhận định của mô hình có trích dẫn, không phải chứng minh tự động.
    Mỗi lần cập nhật lưu lịch sử để phát hiện đổi giả thuyết hoặc bằng chứng mâu thuẫn.
    """

    claims: dict = field(default_factory=dict)
    history: list = field(default_factory=list)
    attempts: dict = field(default_factory=dict)

    def update(self, rows, pack: EvidencePack) -> int:
        accepted = 0
        if not isinstance(rows, list):
            return accepted
        for row in rows[:len(QUESTIONS)]:
            if not isinstance(row, dict) or row.get("id") not in QUESTIONS:
                continue
            key = row["id"]
            refs = row.get("refs")
            reason = row.get("reason")
            if (not isinstance(refs, list) or not refs or not isinstance(reason, str) or not reason.strip()
                    or not all(isinstance(r, str) and ref_grounded(r, pack.refs()) for r in refs)):
                self.history.append({"id": key, "event": "rejected_ungrounded"})
                continue
            claim = {"state": "cited", "reason": reason[:800], "refs": refs[:8]}
            if self.claims.get(key) != claim:
                self.claims[key] = claim
                self.history.append({"id": key, "event": "updated", **claim})
                accepted += 1
        return accepted

    def pending(self) -> list[str]:
        return [key for key in QUESTIONS if key not in self.claims]

    def next_focus(self) -> str | None:
        pending = self.pending()
        return min(pending, key=lambda key: self.attempts.get(key, 0)) if pending else None

    def record_attempt(self, focus: str | None) -> None:
        if focus in QUESTIONS:
            self.attempts[focus] = self.attempts.get(focus, 0) + 1

    def render(self) -> str:
        focus = self.next_focus()
        rows = [{"id": key, "question": value[0], "claim": self.claims.get(key, {"state": "open"})}
                for key, value in QUESTIONS.items()]
        return json.dumps({"obligations": rows, "next_focus": focus,
                           "suggested_tools": QUESTIONS[focus][1] if focus else [],
                           "note": "cited chỉ là nhận định có trích dẫn; phải tìm phản chứng trước kết luận."},
                          ensure_ascii=False)

    def export(self) -> dict:
        return {"claims": self.claims, "pending": self.pending(), "history": self.history,
                "attempts": self.attempts, "validation": "citation_only_not_semantic_proof"}
