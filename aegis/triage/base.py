"""Interface chung của mọi chiến lược triage: triage(finding, pack) -> Verdict.

Mọi strategy dùng cùng EvidencePack nên bảng so sánh S0..S4 chỉ đổi đúng một biến.
"""
from __future__ import annotations

import re
from typing import Protocol

from ..ir.models import EvidencePack, Finding, Label, Verdict
from ..llm.client import LLM, begin_scope, extract_json


class Strategy(Protocol):
    name: str

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict: ...


def finding_header(f: Finding) -> str:
    from ..knowledge.cwe import describe
    head = (f"Finding {f.id}: rule={f.rule_id} cwe={f.cwe or '?'} severity={f.severity}\n"
            f"Vị trí: {f.file}:{f.line}\nThông điệp: {f.message}")
    d = describe(f.cwe)
    return head + (f"\nLoại lỗi cần xét: {d}" if d else "")


def parse_label(data: dict | None) -> tuple[Label, float, str, list[str]]:
    """Parse đầu ra LLM; sai định dạng => ABSTAIN (fail-open, không bao giờ suppress)."""
    if not isinstance(data, dict):
        return Label.ABSTAIN, 0.0, "LLM response could not be parsed", []
    raw = str(data.get("label", "")).lower()
    label = {"tp": Label.TP, "true_positive": Label.TP, "fp": Label.FP, "false_positive": Label.FP}.get(raw, Label.ABSTAIN)
    try:
        conf = max(0.0, min(1.0, float(data.get("confidence", 0.5))))
    except (TypeError, ValueError):
        conf = 0.5
    refs = [str(r) for r in data.get("cited_refs", []) if isinstance(r, (str, int))]
    return label, conf, str(data.get("reasoning", "")), refs


class Tracked:
    """Đo token/số call của riêng một lần triage từ usage tích lũy của LLM."""

    def __init__(self, llm: LLM):
        self.llm = llm
        self.scope = begin_scope(nested=True)  # theo luồng; vẫn cộng lên phép đo bên ngoài nếu có

    def fill(self, v: Verdict) -> Verdict:
        s = self.scope
        v.prompt_tokens, v.completion_tokens, v.llm_calls = s.prompt_tokens, s.completion_tokens, s.calls
        return v


def salvage(raw: str) -> dict | None:
    """Lấy nhãn từ câu trả lời bị cắt cụt giữa chừng. Không lấy từ phần LLM đang 'suy nghĩ'."""
    text = re.sub(r"<think>.*?</think>", "", raw or "", flags=re.S)
    if "<think>" in text:
        return None
    m = re.search(r'"label"\s*:\s*"(true_positive|false_positive)"', text)
    if not m:
        return None
    c = re.search(r'"confidence"\s*:\s*([0-9.]+)', text)
    refs = re.findall(r'"([^"\s]+:\d+(?:-\d+)?)"', text[text.find('cited_refs'):]) if 'cited_refs' in text else []
    return {"label": m.group(1), "confidence": float(c.group(1)) if c else 0.5, "cited_refs": refs,
            "reasoning": "(verdict recovered from a truncated response)"}


def ask_json(llm: LLM, system: str, user: str) -> dict | None:
    """Gọi LLM, luôn trả dict hoặc None (LLM đôi khi bọc kết quả trong list)."""
    chat_json = getattr(llm, "chat_json", None)
    raw = chat_json(system, user) if callable(chat_json) else llm.chat(system, user)
    data = extract_json(raw)
    if isinstance(data, list):
        data = next((d for d in data if isinstance(d, dict)), None)
    if not isinstance(data, dict):
        data = salvage(raw)
    return data if isinstance(data, dict) else None
