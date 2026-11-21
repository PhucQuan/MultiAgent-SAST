"""S5: chạy S1 trước, chỉ chuyển sang hội đồng (S3) những ca S1 chưa chắc.

Chưa chắc = S1 không đưa ra kết luận đọc được, hoặc độ tin cậy dưới ngưỡng theta.
Ý tưởng: phần lớn cảnh báo dễ, một LLM là đủ; hội đồng đắt gấp ~7 lần nên chỉ dùng cho ca khó.
"""
from __future__ import annotations

from ...ir.models import EvidencePack, Finding, Label, Verdict
from ..base import Strategy


class Cascade:
    def __init__(self, first: Strategy, second: Strategy, theta: float = 0.9, name: str | None = None):
        self.first, self.second, self.theta = first, second, theta
        self.name = name or f"S5_cascade(theta={theta})"

    def uncertain(self, v: Verdict) -> bool:
        return v.label is Label.ABSTAIN or v.confidence < self.theta

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict:
        a = self.first.triage(finding, pack)
        if not self.uncertain(a):
            a.strategy = self.name
            a.policy_events.append("cascade:first_only")
            return a
        b = self.second.triage(finding, pack)
        b.strategy = self.name
        b.policy_events.append("cascade:escalated")
        b.prompt_tokens += a.prompt_tokens        # chi phí tính cả lượt S1 đã tốn
        b.completion_tokens += a.completion_tokens
        b.llm_calls += a.llm_calls
        b.transcript = [{"role": "first_pass", "label": a.label.value, "confidence": a.confidence}, *b.transcript]
        return b
