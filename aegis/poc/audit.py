"""Execution-audited dismissals.

When the model dismisses a finding (false positive) it cites the code it relied on, usually a guard or a sanitiser.
Before that dismissal is accepted, call a function whose execution passes through the cited code with adversarial
payload variants for the CWE. If a payload still reaches the sink with its dangerous part intact, the cited guard is
not sufficient for this sink and the dismissal is overturned, with the run as evidence. Any other outcome keeps the
dismissal: not reaching the sink in a partly mocked run is not proof of safety, but it is not counter-evidence either.

The start function is the route's entry when one was traced, otherwise the function that contains the sink. The
audit only runs when every cited reference lies inside that function or inside a function it calls (two levels), so
the code the model trusted is actually exercised.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from ..ir.models import Finding, Label, Verdict
from ..triage.verify import _called_names, _def_index, _dotted, _enclosing, _load, _sink_call
from . import PocResult, run_witness

SUPPORTED_CWES = {"CWE-22", "CWE-23", "CWE-73", "CWE-78", "CWE-77", "CWE-89", "CWE-94", "CWE-95", "CWE-79", "CWE-80",
                  "CWE-918", "CWE-1336"}
_REF = re.compile(r"^(?P<file>.+?):(?P<a>\d+)(?:-(?P<b>\d+))?$")


@dataclass
class Start:
    file: str
    qual: str
    line: int
    end: int
    node: ast.AST


def _qual_of(tree: ast.Module, fn: ast.AST) -> str | None:
    """Module-level function -> name; method of a module-level class -> Class.name; nested functions are skipped."""
    for top in tree.body:
        if top is fn:
            return fn.name
        if isinstance(top, ast.ClassDef):
            for m in top.body:
                if m is fn:
                    return f"{top.name}.{fn.name}"
    return None


def start_function(root: str | Path, f: Finding, route=None, surface=None) -> Start | None:
    root = Path(root)
    funcs = getattr(surface, "funcs", {}) if surface is not None else {}
    entry = funcs.get(getattr(route, "entry", None)) if route is not None else None
    if entry is not None and "<" not in entry.qual and entry.qual.count(".") <= 1:
        tree, _ = _load(root, entry.file)
        if tree is not None:
            node, _ = _enclosing(tree, entry.line + 1 if entry.end > entry.line else entry.line)
            if node is not None and _qual_of(tree, node):
                return Start(entry.file, _qual_of(tree, node), node.lineno, node.end_lineno or node.lineno, node)
    tree, _ = _load(root, f.file)
    if tree is None:
        return None
    node, _ = _enclosing(tree, f.line)
    qual = _qual_of(tree, node) if node is not None else None
    if not qual:
        return None
    return Start(f.file, qual, node.lineno, node.end_lineno or node.lineno, node)


def _reachable_spans(root: Path, start: Start, depth: int = 2) -> list[tuple[str, int, int]]:
    """Spans of the start function and of uniquely named functions it calls, up to ``depth`` levels."""
    index = _def_index(str(root))
    spans = [(start.file, start.line, start.end)]
    frontier, seen = [start.node], set()
    for _ in range(depth):
        nxt = []
        for node in frontier:
            for name in _called_names(node):
                defs = index.get(name, [])
                if name in seen or len(defs) != 1:
                    continue
                seen.add(name)
                rel, a, b = defs[0]
                spans.append((rel, a, b))
                tree, _ = _load(root, rel)
                fn, _ = _enclosing(tree, a + 1 if b > a else a) if tree is not None else (None, None)
                if fn is not None:
                    nxt.append(fn)
        frontier = nxt
    return spans


def cited_code_exercised(root: str | Path, start: Start, f: Finding, refs: list[str]) -> tuple[bool, list[str]]:
    """True when every cited line range is inside the start function or a function it calls."""
    root = Path(root)
    spans = _reachable_spans(root, start)
    outside = []
    for ref in refs:
        m = _REF.match(ref.strip())
        if not m:
            continue
        rel, a = m["file"].replace("\\", "/"), int(m["a"])
        b = int(m["b"] or a)
        if rel == f.file.replace("\\", "/") and a <= f.line <= b and b - a <= 2:
            continue      # citing the sink line itself
        if not any(rel == s[0].replace("\\", "/") and s[1] <= a and b <= s[2] for s in spans):
            outside.append(ref)
    return not outside, outside


def _cited_ranges(f: Finding, refs: list[str]) -> list[tuple[str, int, int]]:
    """Cited line ranges other than the sink line itself: the guard the dismissal relies on."""
    out = []
    for ref in refs:
        m = _REF.match(ref.strip())
        if not m:
            continue
        rel, a = m["file"].replace("\\", "/"), int(m["a"])
        b = int(m["b"] or a)
        if rel == f.file.replace("\\", "/") and a <= f.line <= b and b - a <= 2:
            continue
        out.append((rel, a, b))
    return out


def _sink_api(root: str | Path, f: Finding) -> str:
    """Name of the call on the finding's line (``db.execute``), or "" so that every recorded call counts."""
    tree, _ = _load(Path(root), f.file)
    call = _sink_call(tree, f.line, None) if tree is not None else None
    return _dotted(call.func) if call is not None else ""


def start_at(root: str | Path, file: str, qual: str) -> Start | None:
    """A caller chosen by the operator (e.g. a small driver that calls a library's public API)."""
    tree, _ = _load(Path(root), file)
    if tree is None:
        return None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _qual_of(tree, node) == qual:
            return Start(file, qual, node.lineno, node.end_lineno or node.lineno, node)
    return None


def audit_dismissal(root: str | Path, f: Finding, v: Verdict, route=None, surface=None, runner: str = "docker",
                    timeout: int = 60, start: Start | None = None,
                    extra_paths: list[str] | None = None) -> tuple[Verdict, PocResult | None]:
    if v.label is not Label.FP:
        return v, None
    if f.cwe not in SUPPORTED_CWES or not f.file.endswith(".py"):
        return v.model_copy(update={"policy_events": [*v.policy_events, "exec_audit:unsupported"]}), None
    if start is None and start_function(root, f, route, surface) is None:
        return v.model_copy(update={"policy_events": [*v.policy_events, "exec_audit:no_callable_start"]}), None
    explicit_start = start is not None
    start = start or start_function(root, f, route, surface)
    if not explicit_start:   # cheap static pre-check; the run below also measures it
        ok, _outside = cited_code_exercised(root, start, f, v.cited_refs)
        if not ok:
            return v.model_copy(update={"policy_events": [*v.policy_events, "exec_audit:cited_code_not_on_path"]}), None
    watch = _cited_ranges(f, v.cited_refs)
    api = getattr(route, "api", "") or _sink_api(root, f)
    res = run_witness(root, start.file, start.qual, f.cwe or "", api, runner=runner, timeout=timeout,
                      extra_paths=extra_paths, watch=watch)
    if res.confirmed and watch and not res.executed:
        # the payload got through, but not past the code the model relied on: that is a different path
        return v.model_copy(update={"policy_events": [*v.policy_events, "exec_audit:cited_code_not_executed"]}), res
    if res.confirmed:
        cited = ", ".join(v.cited_refs) or "no reference"
        why = (f"The model dismissed this finding citing {cited}. Executing {start.file}::{start.qual} with "
               f"{len(res.tried)} payload variant(s) shows the cited code does not stop the attack: "
               + res.evidence_text() + f"\n\nOriginal dismissal: {v.reasoning}")
        return Verdict(finding_id=f.id, label=Label.TP, confidence=0.95, reasoning=why,
                       cited_refs=[f"poc:{f.id}", *v.cited_refs], strategy=f"{v.strategy}+exec_audit",
                       policy_events=[*v.policy_events, "dismissal_overturned_by_execution"],
                       prompt_tokens=v.prompt_tokens, completion_tokens=v.completion_tokens, llm_calls=v.llm_calls), res
    return v.model_copy(update={"policy_events": [*v.policy_events, f"exec_audit:{res.status}"]}), res
