"""Bước 4: kiểm tra hồ sơ đường đi do agent đề xuất bằng mã (không dùng LLM).

Hồ sơ gồm danh sách chặng (tệp, dòng) đi từ điểm vào đến điểm nguy hiểm. Bộ kiểm tra không phán đoán lỗ hổng có thật hay không,
chỉ chặn việc bịa: vị trí không tồn tại, chặng đầu không phải nguồn dữ liệu người dùng, chặng cuối không phải điểm nguy hiểm đúng loại,
hai chặng liền nhau không có quan hệ thật (gọi hàm hoặc dữ liệu chảy qua biến).
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field

from .routes import _Taint
from .surface import Func, Surface, _own_nodes


@dataclass
class Hop:
    file: str
    line: int
    note: str = ""


@dataclass
class PathClaim:
    cwe: str
    hops: list[Hop]
    verdict: str = "vulnerable"            # vulnerable | safe
    sanitizer: Hop | None = None           # bắt buộc khi verdict == "safe"


@dataclass
class VerifyResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _func_at(surface: Surface, file: str, line: int) -> Func | None:
    best = None
    for f in surface.funcs.values():
        if f.file == file and f.name != "<module>" and f.line <= line <= f.end:
            if best is None or (f.end - f.line) < (best.end - best.line):
                best = f
    return best or surface.funcs.get(f"{file}::<module>")


def _names_on_line(f: Func, line: int) -> tuple[set[str], set[str]]:
    stored: set[str] = set()
    loaded: set[str] = set()
    for n in _own_nodes(f.node):
        for x in ast.walk(n) if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else []:
            if isinstance(x, ast.Name) and getattr(x, "lineno", -1) == line:
                (stored if isinstance(x.ctx, ast.Store) else loaded).add(x.id)
    return stored, loaded


def _reach(taint: _Taint, f: Func, start: set[str]) -> set[str]:
    """Các tên mà dữ liệu từ `start` có thể chảy tới trong hàm (qua phép gán, không xét thứ tự)."""
    seen = set(start)
    changed = True
    pairs = taint.pairs(f)
    while changed:
        changed = False
        for targets, value in pairs:
            used = {x.id for x in ast.walk(value) if isinstance(x, ast.Name)}
            if used & seen and not targets <= seen:
                seen |= targets
                changed = True
    return seen


def verify_path(surface: Surface, claim: PathClaim) -> VerifyResult:
    res = VerifyResult(ok=True)
    taint = _Taint(surface)

    def fail(msg: str) -> None:
        res.ok = False
        res.errors.append(msg)

    if len(claim.hops) < 1:
        fail("hồ sơ không có chặng nào")
        return res
    funcs: list[Func | None] = []
    for i, h in enumerate(claim.hops):
        p = surface.root / h.file
        if not p.is_file():
            fail(f"chặng {i + 1}: tệp {h.file} không tồn tại")
            funcs.append(None)
            continue
        n_lines = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
        if not 1 <= h.line <= n_lines:
            fail(f"chặng {i + 1}: dòng {h.line} nằm ngoài tệp {h.file} ({n_lines} dòng)")
            funcs.append(None)
            continue
        funcs.append(_func_at(surface, h.file, h.line))

    if not res.ok:
        return res
    # chặng đầu phải là nguồn dữ liệu người dùng
    first, f0 = claim.hops[0], funcs[0]
    is_param_line = f0 is not None and f0.entry_kind and f0.line == first.line
    if f0 is None or not (first.line in f0.source_lines or is_param_line):
        fail(f"chặng 1 ({first.file}:{first.line}) không phải chỗ đọc dữ liệu người dùng hay khai báo tham số của hàm điểm vào")
    # chặng cuối phải là điểm nguy hiểm đúng loại lỗi
    last, fl = claim.hops[-1], funcs[-1]
    if claim.verdict == "vulnerable":
        if fl is None or not any(s.line == last.line and s.cwe == claim.cwe for s in fl.sinks):
            fail(f"chặng cuối ({last.file}:{last.line}) không phải điểm nguy hiểm {claim.cwe} trong danh mục")
    # quan hệ giữa hai chặng liền nhau
    for i in range(len(claim.hops) - 1):
        a, b, fa, fb = claim.hops[i], claim.hops[i + 1], funcs[i], funcs[i + 1]
        if fa is None or fb is None:
            continue
        if fa.id == fb.id:
            if b.line < a.line:
                fail(f"chặng {i + 1} -> {i + 2}: đi ngược thứ tự dòng trong cùng một hàm")
            elif b.line > a.line:
                stored, loaded_a = _names_on_line(fa, a.line)
                _, loaded_b = _names_on_line(fb, b.line)
                src = stored | (loaded_a if i == 0 else set())
                if not (_reach(taint, fa, src) & loaded_b):
                    fail(f"chặng {i + 1} -> {i + 2}: không thấy dữ liệu chảy từ dòng {a.line} sang dòng {b.line} qua biến nào")
        else:
            if not any(cs.line == a.line and fb.id in cs.callees for cs in fa.calls):
                fail(f"chặng {i + 1} -> {i + 2}: dòng {a.line} không có lời gọi tới hàm {fb.qual}")
    if claim.verdict == "safe":
        if claim.sanitizer is None:
            fail("kết luận 'an toàn' nhưng không chỉ ra chặng làm sạch hay điều kiện chặn")
        else:
            s = claim.sanitizer
            p = surface.root / s.file
            if not p.is_file():
                fail(f"chặng làm sạch: tệp {s.file} không tồn tại")
            else:
                n_lines = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
                if not 1 <= s.line <= n_lines:
                    fail(f"chặng làm sạch: dòng {s.line} nằm ngoài tệp {s.file}")
                elif not any(h.file == s.file for h in claim.hops):
                    res.warnings.append("chặng làm sạch nằm ở tệp không thuộc đường đi")
    return res
