"""Bước 2: chọn các tuyến (điểm vào -> điểm nguy hiểm) cần agent lần theo (không dùng LLM).

Mỗi tuyến đi qua đồ thị lời gọi trong giới hạn số bước nhảy. Trên đường đi, dữ liệu người dùng được theo dõi thô:
một biến coi là "có thể nhiễm" nếu được gán từ biểu thức chứa nguồn hoặc biến nhiễm (không xét thứ tự câu lệnh,
nên thừa chứ không thiếu). Gợi ý này chỉ dùng để xếp hạng, quyết định cuối cùng thuộc về agent và bộ kiểm tra.
"""
from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field

from .catalog import NON_TAINT_PARAMS
from .surface import CallSite, Func, Sink, Surface, _own_nodes

DEFAULT_MAX_HOPS = 4


@dataclass
class Route:
    cwe: str
    label: str
    file: str
    line: int
    api: str
    weak: bool
    flow: bool
    entry: str | None            # id hàm điểm vào, None với lỗi dùng API hoặc điểm nguy hiểm không có đường tới
    entry_kind: str | None
    path: list[str] = field(default_factory=list)
    hops: int = 0
    tainted: bool = False
    source_lines: list[int] = field(default_factory=list)
    score: float = 0.0

    def as_dict(self) -> dict:
        return asdict(self)


def _names_stored(target: ast.AST) -> set[str]:
    out: set[str] = set()
    for x in ast.walk(target):
        if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store):
            out.add(x.id)
    base = target
    while isinstance(base, (ast.Subscript, ast.Attribute)):
        base = base.value
    if isinstance(base, ast.Name):
        out.add(base.id)
    return out


class _Taint:
    def __init__(self, surface: Surface):
        self.s = surface
        self._pairs: dict[str, list[tuple[set[str], ast.AST]]] = {}
        self._cache: dict[tuple[str, frozenset], set[str]] = {}

    def pairs(self, f: Func):
        if f.id not in self._pairs:
            out = []
            for n in _own_nodes(f.node):
                if isinstance(n, ast.Assign):
                    out.append((set().union(*[_names_stored(t) for t in n.targets]), n.value))
                elif isinstance(n, (ast.AugAssign, ast.AnnAssign)) and getattr(n, "value", None) is not None:
                    out.append((_names_stored(n.target), n.value))
                elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                    out.append((_names_stored(n.target), n.iter))
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                    # đối tượng.phương_thức(dữ_liệu_nhiễm) (append, set, update...) làm đối tượng nhiễm theo
                    base = n.func.value
                    while isinstance(base, (ast.Attribute, ast.Subscript, ast.Call)):
                        base = base.func if isinstance(base, ast.Call) else base.value
                    if isinstance(base, ast.Name):
                        out.append(({base.id}, ast.Tuple(elts=list(n.args) + [k.value for k in n.keywords], ctx=ast.Load())))
                elif isinstance(n, ast.NamedExpr):
                    out.append((_names_stored(n.target), n.value))
                elif isinstance(n, ast.With):
                    for it in n.items:
                        if it.optional_vars is not None:
                            out.append((_names_stored(it.optional_vars), it.context_expr))
            self._pairs[f.id] = out
        return self._pairs[f.id]

    def expr(self, f: Func, e: ast.AST | None, tainted: set[str]) -> bool:
        if e is None:
            return False
        for x in ast.walk(e):
            if isinstance(x, ast.Name) and x.id in tainted:
                return True
            if self.s.is_source(f.file, x):
                return True
        return False

    def names(self, f: Func, tparams: frozenset[str]) -> set[str]:
        key = (f.id, tparams)
        if key in self._cache:
            return self._cache[key]
        tainted = set(tparams)
        pairs = self.pairs(f)
        changed = True
        while changed:
            changed = False
            for targets, value in pairs:
                if not targets <= tainted and self.expr(f, value, tainted):
                    tainted |= targets
                    changed = True
        self._cache[key] = tainted
        return tainted

    def sink_tainted(self, f: Func, sk: Sink, tainted: set[str]) -> bool:
        n = sk.node
        if isinstance(n, ast.Call):
            if sk.payload is not None:  # luật đã chỉ rõ đối số nào mang dữ liệu nguy hiểm
                return any(self.expr(f, a, tainted) for a in sk.payload)
            parts = list(n.args) + [k.value for k in n.keywords]
            if sk.weak and isinstance(n.func, ast.Attribute):  # sink theo tên phương thức: đối tượng nhận lệnh gọi cũng có thể mang dữ liệu nhiễm
                parts.append(n.func.value)
            return any(self.expr(f, a, tainted) for a in parts)
        if isinstance(n, ast.Return):
            return self.expr(f, n.value, tainted)
        if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            keys = [t.slice for t in targets if isinstance(t, ast.Subscript)]  # khóa phiên cũng do người dùng điều khiển được
            return any(self.expr(f, e, tainted) for e in [getattr(n, "value", None)] + keys)
        return False


def _callee_tparams(taint: _Taint, caller: Func, callee: Func, cs: CallSite, tainted: set[str]) -> frozenset[str]:
    call = cs.node
    params = list(callee.params)
    if params and params[0] in {"self", "cls"} and isinstance(call.func, ast.Attribute):
        params = params[1:]
    out: set[str] = set()
    for i, a in enumerate(call.args):
        if isinstance(a, ast.Starred):
            return frozenset(p for p in callee.params if p not in {"self", "cls"})
        if i < len(params) and taint.expr(caller, a, tainted):
            out.add(params[i])
    for k in call.keywords:
        if k.arg is None:
            return frozenset(p for p in callee.params if p not in {"self", "cls"})
        if k.arg in callee.params and taint.expr(caller, k.value, tainted):
            out.add(k.arg)
    return frozenset(out)


def _score(r: Route) -> float:
    base = 3.0 if r.tainted else (2.0 if not r.flow else 0.0)
    base += 1.0 if r.entry_kind in {"route", "view"} else (0.5 if r.entry else 0.0)
    return base - 0.5 * r.hops - (1.0 if r.weak else 0.0)


def generate_routes(surface: Surface, max_hops: int = DEFAULT_MAX_HOPS, per_sink: int = 3, public_api: bool = False,
                    include_unreachable: bool = True) -> list[Route]:
    taint = _Taint(surface)
    best: dict[tuple, list[Route]] = {}

    def add(r: Route) -> None:
        r.score = _score(r)
        lst = best.setdefault((r.file, r.line, r.cwe, r.api), [])
        lst.append(r)
        lst.sort(key=lambda x: -x.score)
        del lst[per_sink:]

    reached: set[tuple] = set()
    for e in surface.entries(public_api):
        init = frozenset(p for p in e.params if p not in NON_TAINT_PARAMS) if (e.entry_kind or public_api) else frozenset()
        seen: set[tuple[str, frozenset]] = set()
        stack: list[tuple[Func, frozenset, list[str]]] = [(e, init, [e.id])]
        while stack:
            f, tparams, path = stack.pop()
            if (f.id, tparams) in seen:
                continue
            seen.add((f.id, tparams))
            names = taint.names(f, tparams)
            for sk in f.sinks:
                if not sk.flow:
                    continue
                t = taint.sink_tainted(f, sk, names)
                if sk.taint_only and not t:
                    continue
                reached.add((sk.file, sk.line, sk.cwe, sk.api))
                add(Route(sk.cwe, sk.label, sk.file, sk.line, sk.api, sk.weak, True, e.id, e.entry_kind, list(path), len(path) - 1, t,
                          list(e.source_lines)))
            if len(path) - 1 >= max_hops:
                continue
            for cs in f.calls:
                for cid in cs.callees:
                    callee = surface.funcs.get(cid)
                    if callee is None or callee.id in path:
                        continue
                    stack.append((callee, _callee_tparams(taint, f, callee, cs, names), path + [callee.id]))
    for f in surface.funcs.values():
        for sk in f.sinks:
            key = (sk.file, sk.line, sk.cwe, sk.api)
            if not sk.flow:
                add(Route(sk.cwe, sk.label, sk.file, sk.line, sk.api, sk.weak, False, None, None, [f.id], 0, False, []))
            elif include_unreachable and key not in reached and not sk.taint_only:
                add(Route(sk.cwe, sk.label, sk.file, sk.line, sk.api, sk.weak, True, None, None, [f.id], 0, False, []))
    out = [r for lst in best.values() for r in lst]
    out.sort(key=lambda r: (-r.score, r.file, r.line))
    return out
