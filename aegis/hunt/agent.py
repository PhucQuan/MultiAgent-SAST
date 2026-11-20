"""Hướng 4: agent giả thuyết -> viết query -> vòng compile-fix -> chạy -> candidate mới."""
from __future__ import annotations

from dataclasses import dataclass, field

from ..detect.codeql import QueryBackend
from ..ir.models import Finding
from ..llm.client import LLM, extract_json

HYP_SYSTEM = ('Bạn là nhà nghiên cứu bảo mật. Từ tóm tắt code, nêu tối đa N giả thuyết lỗ hổng. '
              'Trả JSON [{"cwe":"CWE-89","hypothesis":"...","source":"...","sink":"..."}].')
QUERY_SYSTEM = ("Viết MỘT query CodeQL (@kind problem) kiểm chứng giả thuyết. Chỉ trả code .ql trong khối ```ql.")
FIX_SYSTEM = "Query CodeQL sau không biên dịch. Sửa lỗi, chỉ trả code .ql đã sửa trong khối ```ql."


@dataclass
class HuntStats:
    hypotheses: int = 0
    compiled: int = 0
    failed_compile: int = 0
    rejected_too_broad: int = 0
    empty: int = 0
    fix_rounds: int = 0
    findings: int = 0
    notes: list[str] = field(default_factory=list)


def _extract_ql(text: str) -> str:
    import re
    m = re.search(r"```(?:ql)?\s*(.*?)```", text, re.S)
    return (m.group(1) if m else text).strip()


class HuntAgent:
    def __init__(self, llm: LLM, backend: QueryBackend, language: str = "java",
                 max_fix: int = 3, max_results: int = 200, max_hypotheses: int = 5):
        self.llm, self.backend, self.language = llm, backend, language
        self.max_fix, self.max_results, self.max_hypotheses = max_fix, max_results, max_hypotheses
        self.stats = HuntStats()

    def hypotheses(self, code_summary: str) -> list[dict]:
        raw = self.llm.chat(HYP_SYSTEM, f"N={self.max_hypotheses}\n{code_summary}")
        data = extract_json(raw)
        return data[: self.max_hypotheses] if isinstance(data, list) else []

    def compile_loop(self, hyp: dict) -> str | None:
        q = _extract_ql(self.llm.chat(QUERY_SYSTEM, f"Ngôn ngữ: {self.language}\nGiả thuyết: {hyp}"))
        for attempt in range(self.max_fix + 1):
            ok, err = self.backend.compile(q, self.language)
            if ok:
                self.stats.compiled += 1
                return q
            if attempt == self.max_fix:
                break
            self.stats.fix_rounds += 1
            q = _extract_ql(self.llm.chat(FIX_SYSTEM, f"Lỗi:\n{err}\n\nQuery:\n{q}"))
        self.stats.failed_compile += 1
        return None

    def hunt(self, code_summary: str, target: str) -> list[Finding]:
        out: list[Finding] = []
        for hyp in self.hypotheses(code_summary):
            self.stats.hypotheses += 1
            q = self.compile_loop(hyp)
            if q is None:
                continue
            res = self.backend.run(q, self.language, target)
            if not res:
                self.stats.empty += 1
                continue
            if len(res) > self.max_results:  # query quá rộng ~ gần như chắc chắn nhiễu
                self.stats.rejected_too_broad += 1
                continue
            for f in res:
                f.origin, f.engine = "hunt", "hunt"
                f.cwe = f.cwe or str(hyp.get("cwe", ""))
                out.append(f)
        self.stats.findings = len(out)
        return out
