"""Hướng 3 / bước 1: static trước, LLM chỉ resolve các call edge mơ hồ.

Chống ảo giác: kết quả LLM bị giao với tập hàm có thật trong project.
"""
from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

from ..ir.models import CallEdge
from ..llm.client import LLM, extract_json

_SKIP = {".venv", "node_modules", "__pycache__", ".git"}


def project_defs(root: Path) -> dict[str, list[str]]:
    """tên hàm -> danh sách 'file::qualname'."""
    defs: dict[str, list[str]] = defaultdict(list)
    for p in root.rglob("*.py"):
        if _SKIP & set(p.parts):
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        rel = str(p.relative_to(root))
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs[n.name].append(f"{rel}::{n.name}")
    return defs


def ambiguous_edges(root: Path) -> list[CallEdge]:
    """Attribute call `obj.m()` mà m có 0 hoặc >1 định nghĩa => static không chốt được."""
    defs = project_defs(root)
    out: list[CallEdge] = []
    for p in root.rglob("*.py"):
        if _SKIP & set(p.parts):
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        rel = str(p.relative_to(root))
        for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            for c in ast.walk(fn):
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute):
                    cands = defs.get(c.func.attr, [])
                    if len(cands) == 1:
                        out.append(CallEdge(caller=f"{rel}::{fn.name}", callee_expr=ast.unparse(c.func),
                                            resolved=cands, source="static"))
                    elif len(cands) > 1:
                        out.append(CallEdge(caller=f"{rel}::{fn.name}", callee_expr=ast.unparse(c.func),
                                            resolved=[], source="llm"))
    return out


SYSTEM = ("Bạn phân giải call edge động trong Python. Chỉ chọn trong danh sách ứng viên đã cho. "
          'Trả JSON: {"resolved": ["file::func", ...]}. Không chắc thì trả danh sách rỗng.')


def resolve_with_llm(llm: LLM, root: Path, edges: list[CallEdge], max_edges: int = 50) -> list[CallEdge]:
    defs = project_defs(root)
    out: list[CallEdge] = []
    for e in edges:
        if e.source == "static" or e.resolved:
            out.append(e)
            continue
        if sum(1 for x in out if x.source == "llm") >= max_edges:
            out.append(e)
            continue
        name = e.callee_expr.rsplit(".", 1)[-1]
        cands = defs.get(name, [])
        raw = llm.chat(SYSTEM, f"Caller: {e.caller}\nBiểu thức: {e.callee_expr}\nỨng viên: {cands}")
        data = extract_json(raw) or {}
        picked = [r for r in data.get("resolved", []) if r in cands]  # grounding
        out.append(CallEdge(caller=e.caller, callee_expr=e.callee_expr, resolved=picked, source="llm"))
    return out
