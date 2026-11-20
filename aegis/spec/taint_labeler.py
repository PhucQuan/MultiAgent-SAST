"""Hướng 3 / bước 2: LLM gán source/sink/sanitizer theo CWE cho các API ứng viên.

Grounding: chỉ nhận symbol xuất hiện trong tập API thật của project/thư viện.
"""
from __future__ import annotations

import ast
from pathlib import Path

from ..ir.models import TaintSpec
from ..llm.client import LLM, extract_json

SYSTEM = (
    "Bạn là chuyên gia taint analysis. Với CWE cho trước, phân loại các API ứng viên thành "
    "sources (nhận dữ liệu không tin cậy), sinks (thực thi nguy hiểm), sanitizers. "
    'Chỉ dùng đúng tên trong danh sách. Trả JSON {"sources":[],"sinks":[],"sanitizers":[]}.'
)


def collect_api_symbols(root: Path, max_symbols: int = 300) -> list[str]:
    """Các lời gọi dạng a.b.c(...) / f(...) xuất hiện trong project."""
    seen: dict[str, int] = {}
    for p in root.rglob("*.py"):
        if {".venv", "node_modules", "__pycache__", ".git"} & set(p.parts):
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                s = ast.unparse(n.func)
                if len(s) < 80:
                    seen[s] = seen.get(s, 0) + 1
    return [s for s, _ in sorted(seen.items(), key=lambda kv: -kv[1])][:max_symbols]


def label(llm: LLM, cwe: str, symbols: list[str], language: str = "python") -> TaintSpec:
    raw = llm.chat(SYSTEM, f"CWE: {cwe}\nNgôn ngữ: {language}\nỨng viên: {symbols}")
    data = extract_json(raw) or {}
    allowed = set(symbols)
    pick = lambda k: [s for s in data.get(k, []) if s in allowed]  # noqa: E731
    return TaintSpec(cwe=cwe, language=language, sources=pick("sources"),
                     sinks=pick("sinks"), sanitizers=pick("sanitizers"))
