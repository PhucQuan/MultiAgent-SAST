"""Cắt lùi theo luồng dữ liệu (backward slice) bằng AST cho Python.

Từ dòng nghi ngờ, lần ngược các biến được dùng ở đó tới nơi chúng được gán, cộng thêm các điều kiện `if/while`
đang bao quanh (nơi hay có bước kiểm tra, làm sạch). Kết quả là một đoạn code ngắn, đúng trọng tâm, đưa vào hồ sơ bằng chứng.
Không thực thi code, không dùng LLM.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from ..ir.models import Evidence

SOURCE_HINT = re.compile(r"(request\.|flask\.request|\binput\(|sys\.argv|os\.environ|getenv|\.form\b|\.args\b|\.cookies\b|"
                         r"\.headers\b|\.get_json|\.files\b|getParameter|\.GET\b|\.POST\b)")


@dataclass
class SliceResult:
    lines: dict[int, str] = field(default_factory=dict)
    notes: dict[int, str] = field(default_factory=dict)
    params: list[str] = field(default_factory=list)

    @property
    def span(self) -> tuple[int, int]:
        return (min(self.lines), max(self.lines)) if self.lines else (0, 0)


def _names_used(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}


def _targets(stmt: ast.stmt) -> set[str]:
    out: set[str] = set()
    tg = []
    if isinstance(stmt, ast.Assign):
        tg = stmt.targets
    elif isinstance(stmt, (ast.AugAssign, ast.AnnAssign)):
        tg = [stmt.target]
    elif isinstance(stmt, (ast.For, ast.AsyncFor)):
        tg = [stmt.target]
    elif isinstance(stmt, (ast.With, ast.AsyncWith)):
        tg = [i.optional_vars for i in stmt.items if i.optional_vars is not None]
    for t in tg:
        for n in ast.walk(t):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                out.add(n.id)
    return out


def _innermost_stmt(fn: ast.AST, line: int) -> ast.stmt | None:
    best = None
    for n in ast.walk(fn):
        if isinstance(n, ast.stmt) and n.lineno <= line <= (n.end_lineno or n.lineno):
            if best is None or (n.end_lineno or n.lineno) - n.lineno <= (best.end_lineno or best.lineno) - best.lineno:
                best = n
    return best


def _enclosing_function(tree: ast.AST, line: int):
    best = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= (n.end_lineno or n.lineno):
            if best is None or n.lineno >= best.lineno:
                best = n
    return best


def backward_slice(source: str, line: int, max_lines: int = 40) -> SliceResult | None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    fn = _enclosing_function(tree, line) or tree
    sink = _innermost_stmt(fn, line)
    if sink is None:
        return None
    src_lines = source.splitlines()
    res = SliceResult()
    if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        res.params = [a.arg for a in fn.args.args]

    def add(stmt: ast.stmt, note: str = "") -> None:
        for ln in range(stmt.lineno, min((stmt.end_lineno or stmt.lineno), stmt.lineno + 6) + 1):
            if 1 <= ln <= len(src_lines):
                res.lines[ln] = src_lines[ln - 1]
        if note:
            res.notes[stmt.lineno] = note

    add(sink, "dòng nghi ngờ")
    # điều kiện bao quanh (if/while/try) của dòng nghi ngờ
    for n in ast.walk(fn):
        if isinstance(n, (ast.If, ast.While)) and n.lineno < sink.lineno <= (n.end_lineno or n.lineno) and n is not sink:
            res.lines[n.lineno] = src_lines[n.lineno - 1]
            res.notes[n.lineno] = "điều kiện bao quanh"
    pending = list(_names_used(sink))
    seen: set[str] = set()
    stmts = [n for n in ast.walk(fn) if isinstance(n, ast.stmt) and n.lineno < sink.lineno]
    stmts.sort(key=lambda s: s.lineno, reverse=True)
    while pending and len(res.lines) < max_lines:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        for st in stmts:
            if name in _targets(st) and not isinstance(st, (ast.FunctionDef, ast.ClassDef, ast.If, ast.While, ast.Try)):
                add(st, "gán giá trị")
                code = src_lines[st.lineno - 1]
                if SOURCE_HINT.search(code):
                    res.notes[st.lineno] = "gán giá trị, có vẻ là dữ liệu từ người dùng"
                pending.extend(_names_used(st))
                break
        else:
            if name in res.params:
                res.notes.setdefault(fn.lineno, f"tham số {name}")
                res.lines.setdefault(fn.lineno, src_lines[fn.lineno - 1])
    # các phép kiểm tra (if/assert) đụng tới biến đang theo dõi, kể cả kiểu "kiểm tra rồi thoát sớm"
    for st in stmts:
        if len(res.lines) >= max_lines:
            break
        test = getattr(st, "test", None)
        if isinstance(st, (ast.If, ast.While, ast.Assert)) and test is not None and (_names_used(test) & seen):
            res.lines[st.lineno] = src_lines[st.lineno - 1]
            res.notes.setdefault(st.lineno, "kiểm tra biến")
            body = getattr(st, "body", [])
            for b in body[:2]:
                res.lines[b.lineno] = src_lines[b.lineno - 1]
    return res if res.lines else None


def slice_evidence(file: str, source: str, line: int) -> Evidence | None:
    r = backward_slice(source, line)
    if not r:
        return None
    a, b = r.span
    body = "\n".join(f"{n:>4}| {r.lines[n]}" + (f"   <- {r.notes[n]}" if n in r.notes else "") for n in sorted(r.lines))
    return Evidence(kind="dataflow", ref=f"{file}:{a}-{b}", content="Các dòng ảnh hưởng tới giá trị tại dòng nghi ngờ:\n" + body)
