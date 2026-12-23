"""Verification layer between detection and AI triage.

Three deterministic pieces, no model calls:

* ``tier_of``: a candidate is only a *vulnerability* when a source-to-sink route was traced, when the rule is a
  taint rule, or when the weakness does not need attacker input (weak crypto, secrets, IaC). An injection-class
  match with no traced source is a *hotspot*: shown for review, never counted as a vulnerability.
* ``constant_sink_verdict``: an injection sink whose interpolated values all resolve to literal constants in the
  same module cannot carry attacker data. It is dismissed with the definition lines as citations.
* ``context_evidence``: the definitions of names used at the sink and the bodies of functions on the traced route
  and of functions the sink line calls, so the model (and a reviewer) sees the guard instead of guessing.
"""
from __future__ import annotations

import ast
import re
from functools import lru_cache
from pathlib import Path

from ..ir.models import Evidence, Finding, Label, Verdict

# Weaknesses that are only exploitable when attacker-controlled data reaches the sink.
INJECTION_CWES = {
    "CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-77", "CWE-78", "CWE-79", "CWE-80", "CWE-89", "CWE-90", "CWE-91",
    "CWE-94", "CWE-95", "CWE-113", "CWE-117", "CWE-470", "CWE-502", "CWE-601", "CWE-611", "CWE-643", "CWE-706",
    "CWE-918", "CWE-943", "CWE-1336",
}

VULNERABILITY, HOTSPOT = "vulnerability", "hotspot"


def needs_source(f: Finding) -> bool:
    return (f.cwe or "").upper() in INJECTION_CWES


def route_proven(route) -> bool:
    # ``tainted`` is the taint analysis result; source lines are only how the evidence is displayed
    return bool(route is not None and getattr(route, "flow", True) and route.tainted)


def tier_of(f: Finding, route=None, verdict: Verdict | None = None) -> str:
    """vulnerability | hotspot. An AI true-positive with citations also promotes a hotspot."""
    if verdict is not None and verdict.label is Label.TP and verdict.cited_refs:
        return VULNERABILITY
    if f.engine == "trace" and route is not None:
        if not getattr(route, "flow", True):
            return VULNERABILITY            # API misuse (weak hash, insecure cookie): no attacker input needed
        return VULNERABILITY if route_proven(route) else HOTSPOT
    if not needs_source(f):
        return VULNERABILITY
    return VULNERABILITY if "taint" in (f.rule_id or "").lower() else HOTSPOT


def priority(f: Finding, route=None) -> int:
    """0 = traced route, 1 = other vulnerability, 2 = hotspot. Used to spend the AI budget on real routes first."""
    if route_proven(route):
        return 0
    return 1 if tier_of(f, route) == VULNERABILITY else 2


# ---------------------------------------------------------------- source parsing helpers
@lru_cache(maxsize=2048)
def _parse(path: str, mtime_ns: int) -> tuple[ast.Module | None, tuple[str, ...]]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    try:
        return ast.parse(text), tuple(text.splitlines())
    except (SyntaxError, ValueError):
        return None, tuple(text.splitlines())


def _load(root: Path, rel: str) -> tuple[ast.Module | None, tuple[str, ...]]:
    p = (root / rel).resolve()
    try:
        if root.resolve() not in p.parents or not p.is_file():
            return None, ()
        return _parse(str(p), p.stat().st_mtime_ns)
    except OSError:
        return None, ()


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _sink_call(tree: ast.Module, line: int, api: str | None) -> ast.Call | None:
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno <= line <= (n.end_lineno or n.lineno)
             and (n.args or n.keywords or isinstance(n.func, ast.Attribute))]
    if not calls:
        return None
    if api:
        tail = api.split(".")[-1]
        named = [c for c in calls if _dotted(c.func).split(".")[-1] == tail]
        if named:
            calls = named
    return min(calls, key=lambda c: ((c.end_lineno or c.lineno) - c.lineno, -c.col_offset))


def _enclosing(tree: ast.Module, line: int) -> tuple[ast.AST | None, ast.ClassDef | None]:
    fn, cls = None, None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= (n.end_lineno or n.lineno):
            if fn is None or n.lineno >= fn.lineno:
                fn = n
        if isinstance(n, ast.ClassDef) and n.lineno <= line <= (n.end_lineno or n.lineno):
            if cls is None or n.lineno >= cls.lineno:
                cls = n
    return fn, cls


def _stores(scope: ast.AST) -> dict[str, int]:
    out: dict[str, int] = {}
    for n in ast.walk(scope):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            out[n.id] = out.get(n.id, 0) + 1
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            for name in n.names:
                out[name] = out.get(name, 0) + 99     # rebinding from a function: not a constant
    return out


def _const_table(body: list[ast.stmt], stores: dict[str, int]) -> dict[str, int]:
    """name -> definition line, for names bound once to a constant expression (evaluated in order)."""
    table: dict[str, int] = {}
    for st in body:
        target, value = None, None
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            target, value = st.targets[0].id, st.value
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
            target, value = st.target.id, st.value
        if target and stores.get(target, 0) == 1 and _is_const(value, table, {}, set(), [])[0]:
            table[target] = st.lineno
    return table


# Calls whose result is fully determined by their arguments (no I/O, no environment).
_PURE_CALLS = {"Path", "PurePath", "PurePosixPath", "pathlib.Path", "str", "os.path.join", "posixpath.join",
               "os.path.normpath", "text", "sa.text", "sqlalchemy.text"}


def _is_const(e: ast.AST | None, module: dict[str, int], klass: dict[str, int], local: set[str],
              defs: list[tuple[str, int]]) -> tuple[bool, list[tuple[str, int]]]:
    if e is None:
        return False, defs
    if isinstance(e, ast.Constant):
        return True, defs
    if isinstance(e, ast.JoinedStr):
        return all(_is_const(v, module, klass, local, defs)[0] for v in e.values), defs
    if isinstance(e, ast.FormattedValue):
        return _is_const(e.value, module, klass, local, defs)
    if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.Mod, ast.Mult)):
        return (_is_const(e.left, module, klass, local, defs)[0]
                and _is_const(e.right, module, klass, local, defs)[0]), defs
    if isinstance(e, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_const(x, module, klass, local, defs)[0] for x in e.elts), defs
    if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr in {"format", "join", "upper", "lower", "strip"}:
        parts = [e.func.value, *e.args, *(k.value for k in e.keywords)]
        return all(_is_const(x, module, klass, local, defs)[0] for x in parts), defs
    if isinstance(e, ast.Call) and _dotted(e.func) in _PURE_CALLS:
        parts = [*e.args, *(k.value for k in e.keywords)]
        return all(_is_const(x, module, klass, local, defs)[0] for x in parts), defs
    if isinstance(e, ast.Name):
        if e.id in local:
            return False, defs
        if e.id in module:
            defs.append((e.id, module[e.id]))
            return True, defs
        return False, defs
    if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Name) and e.value.id in {"self", "cls"}:
        if e.attr in klass:
            defs.append((f"{e.value.id}.{e.attr}", klass[e.attr]))
            return True, defs
    return False, defs


def _class_consts(cls: ast.ClassDef | None, tree: ast.Module) -> dict[str, int]:
    if cls is None:
        return {}
    attr_stores = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store)}
    stores = _stores(cls)
    table = _const_table(cls.body, stores)
    return {k: v for k, v in table.items() if k not in attr_stores}


_QUERY_CWES = {"CWE-89", "CWE-90", "CWE-643", "CWE-943"}


def _imported_names(tree: ast.Module) -> set[str]:
    out: set[str] = set()
    for n in tree.body:
        if isinstance(n, ast.Import):
            out |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            out |= {a.asname or a.name for a in n.names}
    return out


def constant_sink_verdict(root: str | Path, f: Finding, api: str | None = None) -> tuple[Verdict, list[Evidence]] | None:
    """FP verdict with proof when every value reaching the sink is a literal constant of this module/class."""
    if not needs_source(f) or not f.file.endswith(".py"):
        return None
    root = Path(root)
    tree, lines = _load(root, f.file)
    if tree is None:
        return None
    call = _sink_call(tree, f.line, api)
    if call is None:
        return None
    fn, cls = _enclosing(tree, f.line)
    local: set[str] = set()
    if fn is not None:
        a = fn.args
        local = {x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs]} | {x.arg for x in (a.vararg, a.kwarg) if x}
        local |= set(_stores(fn))
    module = _const_table(tree.body, _stores(tree))
    klass = _class_consts(cls, tree)
    defs: list[tuple[str, int]] = []
    args = [*call.args, *(k.value for k in call.keywords)]
    if (f.cwe or "").upper() in _QUERY_CWES:
        # Only the query text matters: values in the second argument are bound parameters, never parsed as SQL.
        query_kw = [k.value for k in call.keywords if k.arg in {"sql", "statement", "query", "text", "clause"}]
        args = call.args[:1] or query_kw
    # For file, command and code sinks the receiver can carry the data (``user_path.unlink()``); for SQL the
    # receiver is the connection or cursor and the query text is the argument.
    if isinstance(call.func, ast.Attribute) and (f.cwe or "").upper() not in _QUERY_CWES:
        receiver = call.func.value
        if not (isinstance(receiver, ast.Name) and receiver.id in _imported_names(tree) and receiver.id not in local):
            args.append(receiver)
    if not args or not all(_is_const(x, module, klass, local, defs)[0] for x in args):
        return None
    a, b = call.lineno, call.end_lineno or call.lineno
    items = [Evidence(kind="code_slice", ref=f"{f.file}:{a}-{b}",
                      content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, b + 1) if i <= len(lines)))]
    seen = set()
    for _name, ln in defs:
        if ln in seen:
            continue
        seen.add(ln)
        items.append(Evidence(kind="definition", ref=f"{f.file}:{ln}-{ln}", content=f"{ln:>4}| {lines[ln - 1]}"))
    names = ", ".join(sorted({n for n, _ in defs})) or "string literals only"
    sink = _dotted(call.func) or "the sink"
    bound = (f.cwe or "").upper() in _QUERY_CWES and (len(call.args) > 1 or any(
        k.arg in {"parameters", "params", "args", "values"} for k in call.keywords))
    if bound:
        why = (f"The query text passed to {sink}() is a constant ({names}). Runtime values are passed separately as "
               f"bound parameters (placeholders such as ? or %s), so the driver never parses them as query syntax and "
               f"attacker-controlled data cannot change this {f.cwe} query.")
    elif (f.cwe or "").upper() in _QUERY_CWES:
        why = (f"The query text passed to {sink}() is a constant ({names}) and no runtime value is concatenated "
               f"into it, so attacker-controlled data cannot change this {f.cwe} query.")
    else:
        why = (f"Every value passed to {sink}() is a constant defined in this module "
               f"({names}); none is assigned from a parameter, request data or any other runtime value, so no "
               f"attacker-controlled data can reach this {f.cwe} sink.")
    v = Verdict(finding_id=f.id, label=Label.FP, confidence=0.97, reasoning=why,
                cited_refs=[e.ref for e in items], strategy="S0_constant_args",
                policy_events=["deterministic:constant_args"])
    return v, items


# ---------------------------------------------------------------- context evidence (C)
@lru_cache(maxsize=8)
def _def_index(root: str) -> dict[str, list[tuple[str, int, int]]]:
    """function name -> [(file, start, end)] across the project (Python)."""
    out: dict[str, list[tuple[str, int, int]]] = {}
    base = Path(root)
    for p in base.rglob("*.py"):
        if {".git", ".venv", "venv", "node_modules", "__pycache__"} & set(p.parts):
            continue
        try:
            tree, _ = _parse(str(p), p.stat().st_mtime_ns)
        except OSError:
            continue
        if tree is None:
            continue
        rel = p.relative_to(base).as_posix()
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.setdefault(n.name, []).append((rel, n.lineno, n.end_lineno or n.lineno))
    return out


def _body(root: Path, rel: str, a: int, b: int, max_lines: int = 40) -> Evidence | None:
    _, lines = _load(root, rel)
    if not lines:
        return None
    b = min(b, a + max_lines - 1, len(lines))
    return Evidence(kind="callee", ref=f"{rel}:{a}-{b}", content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, b + 1)))


def _called_names(node: ast.AST) -> list[str]:
    names = []
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            d = _dotted(n.func)
            if d:
                names.append(d.split(".")[-1])
    return names


def context_evidence(root: str | Path, f: Finding, route=None, surface=None, max_items: int = 6) -> list[Evidence]:
    """Definitions of names at the sink, the functions on the traced route, and the callees of the sink line and of
    the statements before it in the same function (2 levels)."""
    if not f.file.endswith(".py"):
        return []
    root = Path(root)
    tree, lines = _load(root, f.file)
    if tree is None:
        return []
    out: list[Evidence] = []
    refs: set[str] = set()

    def add(ev: Evidence | None) -> None:
        if ev is not None and ev.ref not in refs and len(out) < max_items:
            refs.add(ev.ref)
            out.append(ev)

    # 1. module/class definitions of names used on the sink line
    stmt_names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and getattr(n, "lineno", 0) == f.line}
    for st in tree.body:
        if isinstance(st, (ast.Assign, ast.AnnAssign)):
            targets = st.targets if isinstance(st, ast.Assign) else [st.target]
            if any(isinstance(t, ast.Name) and t.id in stmt_names for t in targets):
                a, b = st.lineno, st.end_lineno or st.lineno
                add(Evidence(kind="definition", ref=f"{f.file}:{a}-{b}",
                             content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, min(b, a + 8) + 1))))

    # 2. functions on the traced route (entry point -> ... -> sink)
    if route is not None and surface is not None:
        for fid in list(getattr(route, "path", []) or [])[:4]:
            fn = surface.funcs.get(fid)
            if fn is None:
                continue
            rel = Path(fn.file).as_posix()
            try:
                rel = Path(fn.file).resolve().relative_to(root.resolve()).as_posix()
            except (ValueError, OSError):
                pass
            end = getattr(fn, "end", None) or fn.line + 30
            add(_body(root, rel, fn.line, end))

    # 3. functions called on the sink line, then those called earlier in the same function (closest first: a
    #    sanitiser is usually applied a line or two above the sink), then the functions they call
    index = _def_index(str(root.resolve()))
    call = _sink_call(tree, f.line, None)
    frontier = _called_names(call) if call is not None else []
    fn, _ = _enclosing(tree, f.line)
    if fn is not None:
        before = [st for st in ast.walk(fn) if isinstance(st, ast.stmt) and st is not fn
                  and fn.lineno < st.lineno < f.line and not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for st in sorted(before, key=lambda n: -n.lineno):
            frontier += [n for n in _called_names(st) if n not in frontier]
    seen_names: set[str] = set()
    for depth in range(2):
        nxt: list[str] = []
        for name in frontier:
            if name in seen_names or name.startswith("__") or len(index.get(name, [])) != 1:
                continue                      # unknown or ambiguous name: do not guess which definition is meant
            seen_names.add(name)
            rel, a, b = index[name][0]
            ev = _body(root, rel, a, b)
            add(ev)
            if depth == 0:
                dtree, _ = _load(root, rel)
                if dtree is not None:
                    for n in ast.walk(dtree):
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name and n.lineno == a:
                            nxt += _called_names(n)
        frontier = nxt
    return out


_GUARD = re.compile(r"\.\.|relative_to|is_relative_to|resolve\(|realpath|startswith|fullmatch|re\.match|allow|"
                    r"escape|quote|bindparam|Depends\(|permission|authorize|HTTPException", re.I)


def has_guard_hint(items: list[Evidence]) -> bool:
    return any(_GUARD.search(e.content) for e in items)
