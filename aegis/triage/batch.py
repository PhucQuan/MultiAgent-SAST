"""Full-coverage triage: every candidate the per-finding budget cannot reach is still read by the model, in batches.

Per-finding triage (and the route verifier) spend one or more calls on each candidate, so a large repository leaves
thousands as "needs review". Here several candidates share one call. Each one gets its own evidence pack built from
the code itself, for every language: the enclosing function (Python) or a window around the line (other languages),
the sink line, and for Python the definitions and callees of the names on it. The model judges each candidate
against that context; the same citation policy then applies per candidate, so a false-positive verdict without a
valid reference into its own pack is downgraded to abstain. Nothing is dismissed by rule here.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..ir.models import Evidence, EvidencePack, Finding, Label, Verdict
from .base import Tracked, ask_json, parse_label
from .verify import _enclosing, _load, context_evidence

BATCH_SYSTEM = (
    "You review static-analysis candidates in bulk. For EACH candidate, read its evidence (real code with line "
    "numbers) and decide whether data an attacker controls (HTTP request fields, uploaded files, user-supplied "
    "configuration, messages from other users, LLM/tool output fed by users) can reach the flagged operation in a form "
    "that makes it dangerous.\n"
    "- true_positive: you can name the line where untrusted data enters (or show it is a parameter of a request "
    "handler) and the flagged line, and no check in between neutralises it.\n"
    "- false_positive: the code shows why it cannot be exploited, e.g. the value is fixed or comes only from the "
    "server, it is validated/escaped/bound as a parameter, the framework serialises it as data rather than code, or "
    "the flagged API is used in a safe way. You MUST cite the ref(s) of the evidence that shows this, copied exactly "
    "from the [kind @ ref] headers of that candidate.\n"
    "- abstain: the evidence is not enough to decide either way. Prefer abstain over guessing.\n"
    "Judge each candidate on its own evidence only. Reply with JSON only: "
    '{"verdicts":[{"id":"...","label":"true_positive|false_positive|abstain","confidence":0-1,'
    '"reasoning":"one or two sentences","cited_refs":["file:12-20"]}]}'
)


def _window(root: Path, rel: str, line: int, before: int = 25, after: int = 15) -> Evidence | None:
    _, lines = _load(root, rel)
    if not lines:
        return None
    a, b = max(1, line - before), min(len(lines), line + after)
    return Evidence(kind="code_slice", ref=f"{rel}:{a}-{b}",
                    content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, b + 1)))


def build_pack(root: str | Path, f: Finding, max_fn_lines: int = 70) -> EvidencePack:
    root = Path(root)
    items: list[Evidence] = []
    tree, lines = _load(root, f.file) if f.file.endswith(".py") else (None, ())
    if tree is not None and lines:
        fn, _ = _enclosing(tree, f.line)
        if fn is not None:
            a, b = fn.lineno, fn.end_lineno or fn.lineno
            if b - a + 1 > max_fn_lines:      # long function: keep its header and the part around the line
                head_end = min(b, a + 9)
                items.append(Evidence(kind="code_slice", ref=f"{f.file}:{a}-{head_end}",
                                      content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, head_end + 1))))
                lo, hi = max(head_end + 1, f.line - 35), min(b, f.line + 20)
                items.append(Evidence(kind="code_slice", ref=f"{f.file}:{lo}-{hi}",
                                      content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(lo, hi + 1))))
            else:
                items.append(Evidence(kind="code_slice", ref=f"{f.file}:{a}-{b}",
                                      content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, b + 1))))
        try:
            items += context_evidence(root, f, max_items=3)
        except Exception:  # noqa: BLE001 - context is a bonus, never a reason to drop the candidate
            pass
    if not items:
        w = _window(root, f.file, f.line)
        if w:
            items.append(w)
    if 0 < f.line <= len(lines or _load(root, f.file)[1]):
        src = (lines or _load(root, f.file)[1])[f.line - 1]
        items.append(Evidence(kind="sink", ref=f"{f.file}:{f.line}-{f.line}", content=f"{f.line:>4}| {src}"))
    return EvidencePack(finding_id=f.id, items=items)


def _batches(findings: list[Finding], packs: dict[str, EvidencePack], size: int, budget: int) -> list[list[Finding]]:
    ordered = sorted(findings, key=lambda f: (f.file, f.line))
    out: list[list[Finding]] = []
    cur: list[Finding] = []
    used = 0
    for f in ordered:
        n = len(packs[f.id].render(limit=budget))
        if cur and (len(cur) >= size or used + n > budget):
            out.append(cur)
            cur, used = [], 0
        cur.append(f)
        used += n
    if cur:
        out.append(cur)
    return out


class BatchTriage:
    name = "S1_batch"

    def __init__(self, llm, root: str | Path, size: int = 8, char_budget: int = 24000):
        self.llm, self.root, self.size, self.char_budget = llm, Path(root), size, char_budget

    def _ask(self, batch: list[Finding], packs: dict[str, EvidencePack]) -> list[Verdict]:
        t = Tracked(self.llm)
        parts = []
        for f in batch:
            parts.append(f"=== candidate id={f.id}\nrule={f.rule_id} cwe={f.cwe or '?'} severity={f.severity} "
                         f"location={f.file}:{f.line}\nmessage: {f.message[:300]}\n"
                         f"{packs[f.id].render(limit=self.char_budget // max(1, len(batch)))}")
        data = ask_json(self.llm, BATCH_SYSTEM, "\n\n".join(parts))
        rows = data.get("verdicts") if isinstance(data, dict) else None
        by_id = {str(r.get("id")): r for r in rows if isinstance(r, dict)} if isinstance(rows, list) else {}
        out = []
        for i, f in enumerate(batch):
            label, conf, why, refs = parse_label(by_id.get(f.id))
            v = Verdict(finding_id=f.id, label=label, confidence=conf, reasoning=why or "no verdict returned for this id",
                        cited_refs=refs, strategy=self.name, policy_events=[f"batch:{len(batch)}"])
            out.append(t.fill(v) if i == 0 else v)     # the call's tokens are booked once, on the first candidate
        return out

    def run(self, findings: list[Finding], policy: Callable[[Verdict, Finding, EvidencePack], Verdict],
            workers: int = 4, on_batch: Callable[[int, int, list[tuple[Finding, Verdict]]], None] | None = None,
            packs: dict[str, EvidencePack] | None = None) -> list[tuple[Finding, Verdict]]:
        packs = packs if packs is not None else {}
        for f in findings:
            if f.id not in packs:
                packs[f.id] = build_pack(self.root, f)
        batches = _batches(findings, packs, self.size, self.char_budget)
        done = [0]

        def one(batch: list[Finding]) -> list[tuple[Finding, Verdict]]:
            try:
                verdicts = self._ask(batch, packs)
            except Exception as e:  # noqa: BLE001 - fail open: the candidates stay visible
                verdicts = [Verdict(finding_id=f.id, label=Label.ABSTAIN, strategy=self.name,
                                    reasoning=f"error: {e}"[:300]) for f in batch]
            items = [(f, policy(v, f, packs[f.id])) for f, v in zip(batch, verdicts, strict=True)]
            done[0] += 1
            if on_batch:
                try:
                    on_batch(done[0], len(batches), items)
                except Exception:  # noqa: BLE001
                    pass
            return items

        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            results = list(ex.map(one, batches))
        by_id = {f.id: (f, v) for chunk in results for f, v in chunk}
        return [by_id[f.id] for f in findings]


def dump_prompt_example(root: str | Path, findings: list[Finding]) -> str:
    """For documentation: the exact user message one batch would send."""
    packs = {f.id: build_pack(root, f) for f in findings}
    return json.dumps({"system": BATCH_SYSTEM, "user": "\n\n".join(packs[f.id].render() for f in findings)},
                      ensure_ascii=False, indent=2)
