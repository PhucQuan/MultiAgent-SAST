"""Second opinion: a bounded multi-agent review of the candidates the first pass left open.

The first pass leaves a candidate as "needs review" for two very different reasons:

* it judged the candidate a false positive, but policy refused the dismissal (a citation outside the evidence, or a
  High/Critical severity that one model answer may not dismiss);
* it could not decide, usually because the flagged function was shown without its callers.

Reviewer 2 sees none of the first answer. It gets a richer pack built from the code (the callers found in the call
graph, two levels up) and is told to try to exploit the candidate first. Code, not the model, then combines the votes:

* first = FP, second = FP with grounded citations   -> dismissed by consensus, for any severity;
* first = abstain, second = grounded FP             -> dismissed, unless the severity is High/Critical;
* the two disagree (FP against TP)                  -> a third agent with code-reading tools decides, and only a
  grounded FP from it dismisses;
* anything else                                     -> the candidate stays open.

A failed call is an abstain. Nothing is ever dismissed on a single answer that policy had refused.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..ir.models import Evidence, EvidencePack, Finding, Label, Verdict
from .base import Tracked, ask_json, parse_label
from .policy import PROTECTED, ref_grounded
from .verify import _load, context_evidence

SYSTEM = (
    "You are an independent penetration tester giving a second opinion on static-analysis candidates. For EACH "
    "candidate, first try to build an attack: name who the attacker is, the line where their data enters, and how it "
    "reaches the flagged line in a dangerous form. The evidence includes the callers found in the repository call "
    "graph.\n"
    "An attacker is a remote user, a tenant, or anyone who supplies files, messages or web content to the running "
    "service. The developer or operator who runs the command line, edits the server configuration, or owns the "
    "migration scripts is NOT an attacker.\n"
    "- true_positive: the attack works. Cite the line where attacker data enters and the flagged line.\n"
    "- false_positive: the attack cannot work, and the code shown proves it: the value is fixed, typed (UUID, int), "
    "validated, bound or escaped; every caller shown passes a server-side value; or the flagged statement is not that "
    "kind of operation at all (for example a plain function return reported as HTML output). Cite the lines that "
    "prove it.\n"
    "- abstain: the code shown does not settle it. A missing caller is not proof of safety: abstain.\n"
    "Cite only line ranges that appear in that candidate's evidence, in the form file:start-end. Do not cite anything "
    "else. Judge each candidate on its own evidence. Reply with JSON only: "
    '{"verdicts":[{"id":"...","label":"true_positive|false_positive|abstain","confidence":0-1,'
    '"reasoning":"one to three sentences","cited_refs":["file:12-20"]}]}'
)

REFUSED = {"ungrounded_fp_downgraded", "protected_severity_not_suppressed"}


def refused_dismissal(v: Verdict) -> bool:
    """The first pass said false positive and policy kept the candidate open."""
    return v.label is Label.ABSTAIN and bool(REFUSED & set(v.policy_events))


def eligible(v: Verdict) -> bool:
    return v.label is Label.ABSTAIN and v.strategy not in {"S0_none", "budget_defer"}


class CallerIndex:
    """callee id -> [(caller, line of the call)], from the call graph already built for route analysis."""

    def __init__(self, surface):
        self.surface = surface
        self.callers: dict[str, list[tuple[object, int]]] = {}
        self._by_file: dict[str, list] = {}
        for fn in surface.funcs.values():
            self._by_file.setdefault(fn.file, []).append(fn)
            for cs in fn.calls:
                for cid in cs.callees:
                    self.callers.setdefault(cid, []).append((fn, cs.line))

    def function_at(self, rel: str, line: int):
        inside = [fn for fn in self._by_file.get(rel, []) if fn.name != "<module>" and fn.line <= line <= fn.end]
        return min(inside, key=lambda fn: fn.end - fn.line) if inside else None


def _lines(root: Path, rel: str, a: int, b: int, kind: str) -> Evidence | None:
    _, lines = _load(root, rel)
    if not lines:
        return None
    a, b = max(1, a), min(b, len(lines))
    return Evidence(kind=kind, ref=f"{rel}:{a}-{b}", content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, b + 1)))


def _start(fn) -> int:
    """First line including decorators: the route path and the auth dependency are there."""
    return min([fn.line, *(d.lineno for d in getattr(fn.node, "decorator_list", []))])


def _around(root: Path, fn, line: int, kind: str) -> list[Evidence]:
    a, b = _start(fn), fn.end
    if b - a <= 55:
        return [e for e in [_lines(root, fn.file, a, b, kind)] if e]
    lo = max(a + 12, line - 25)
    return [e for e in (_lines(root, fn.file, a, min(b, a + 11), kind), _lines(root, fn.file, lo, min(b, line + 12), kind)) if e]


def build_pack(root: str | Path, f: Finding, index: CallerIndex | None, base: EvidencePack | None,
               max_callers: int = 4) -> EvidencePack:
    root = Path(root)
    fn = index.function_at(f.file, f.line) if index is not None else None
    if fn is None:
        return base or EvidencePack(finding_id=f.id)
    items = _around(root, fn, f.line, "code_slice")
    direct = index.callers.get(fn.id, [])
    level, seen = [(fn, 0)], {fn.id}
    callers: list[Evidence] = []
    while level and len(callers) < max_callers:
        current, depth = level.pop(0)
        for caller, line in index.callers.get(current.id, []):
            if caller.id in seen or len(callers) >= max_callers:
                continue
            seen.add(caller.id)
            if caller.name == "<module>":
                ev = _lines(root, caller.file, line - 6, line + 3, "caller")
                callers += [ev] if ev else []
            else:
                callers += _around(root, caller, line, "caller")
                if depth == 0:
                    level.append((caller, 1))
    where = "; ".join(f"{c.qual} ({c.file}:{ln})" for c, ln in direct[:8]) or "none resolved (it may be called dynamically)"
    items.append(Evidence(kind="call_graph", ref=f"{fn.file}:{fn.line}-{fn.line}",
                          content=f"Callers of {fn.qual} in this repository: {where}"))
    items += callers
    try:
        items += context_evidence(root, f, max_items=3)
    except (SyntaxError, ValueError, OSError):
        pass
    # Never show less than the first reviewer saw.
    have = {e.ref for e in items}
    items += [e for e in (base.items if base else []) if e.ref not in have and e.kind in {"code_slice", "definition", "callee"}]
    ev = _lines(root, f.file, f.line, f.line, "sink")
    return EvidencePack(finding_id=f.id, items=[*items, *([ev] if ev else [])])


def _render(pack: EvidencePack, limit: int) -> tuple[str, set[str]]:
    """Text shown to the model and the refs it actually contains; evidence cut off by the limit cannot be cited."""
    parts, refs, used = [], set(), 0
    for e in pack.items:
        text = f"[{e.kind} @ {e.ref}]\n{e.content}"
        if parts and used + len(text) > limit:
            continue
        parts.append(text[:limit])
        refs.add(e.ref)
        used += len(text)
    return "\n\n".join(parts), refs


class SecondOpinion:
    name = "S6_second_opinion"

    def __init__(self, llm, root: str | Path, surface=None, size: int = 4, per_item: int = 9000, tiebreaker=None,
                 max_tiebreaks: int = 25):
        self.llm, self.root, self.size, self.per_item = llm, Path(root), size, per_item
        self.index = CallerIndex(surface) if surface is not None else None
        self.tiebreaker, self.max_tiebreaks = tiebreaker, max_tiebreaks

    def _ask(self, batch: list[Finding], texts: dict[str, str]) -> list[Verdict]:
        t = Tracked(self.llm)
        user = "\n\n".join(
            f"=== candidate id={f.id}\nrule={f.rule_id} cwe={f.cwe or '?'} location={f.file}:{f.line}\n"
            f"message: {f.message[:240]}\n{texts[f.id]}" for f in batch)
        data = ask_json(self.llm, SYSTEM, user)
        rows = data.get("verdicts") if isinstance(data, dict) else None
        by_id = {str(r.get("id")): r for r in rows if isinstance(r, dict)} if isinstance(rows, list) else {}
        out = []
        for i, f in enumerate(batch):
            label, conf, why, refs = parse_label(by_id.get(f.id))
            v = Verdict(finding_id=f.id, label=label, confidence=conf, reasoning=why, cited_refs=refs, strategy=self.name)
            out.append(t.fill(v) if i == 0 else v)
        return out

    def run(self, items: list[tuple[Finding, Verdict]], packs: dict[str, EvidencePack], workers: int = 4,
            limit: int = 400, on_batch: Callable[[int, int], None] | None = None) -> tuple[list[tuple[Finding, Verdict]], Counter]:
        # Dismissals the policy refused come first: they need one agreeing vote.
        todo = sorted((i for i, (_, v) in enumerate(items) if eligible(v)),
                      key=lambda i: not refused_dismissal(items[i][1]))[:limit]
        stats: Counter = Counter(reviewed=len(todo))
        if not todo:
            return items, stats
        texts, shown = {}, {}
        for i in todo:
            f = items[i][0]
            pack = build_pack(self.root, f, self.index, packs.get(f.id))
            texts[f.id], shown[f.id] = _render(pack, self.per_item)
        order = sorted(todo, key=lambda i: (items[i][0].file, items[i][0].line))
        batches = [order[k:k + self.size] for k in range(0, len(order), self.size)]
        done = [0]

        def one(batch: list[int]) -> list[tuple[int, Verdict]]:
            fs = [items[i][0] for i in batch]
            try:
                votes = self._ask(fs, texts)
            except Exception as e:  # noqa: BLE001 - a failed call is an abstain, never a dismissal
                votes = [Verdict(finding_id=f.id, label=Label.ABSTAIN, strategy=self.name, reasoning=f"error: {e}"[:300],
                                 policy_events=["second_opinion:error"]) for f in fs]
            done[0] += 1
            if on_batch:
                on_batch(done[0], len(batches))
            return list(zip(batch, votes, strict=True))

        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            votes = [pair for chunk in ex.map(one, batches) for pair in chunk]

        out, ties = list(items), []
        for i, second in votes:
            f, first = items[i]
            grounded = bool(second.cited_refs) and all(ref_grounded(r, shown[f.id]) for r in second.cited_refs)
            said_fp = refused_dismissal(first)
            if second.label is Label.FP and grounded and (said_fp or f.severity not in PROTECTED):
                event = "consensus:false_positive" if said_fp else "second_opinion:false_positive"
                out[i] = (f, self._merge(first, second, Label.FP, event))
                stats["dismissed"] += 1
            elif second.label is Label.TP and grounded and said_fp:
                ties.append((i, second))
            elif second.label is Label.TP and grounded:
                out[i] = (f, self._merge(first, second, Label.TP, "second_opinion:true_positive"))
                stats["likely"] += 1
            else:
                out[i] = (f, self._merge(first, second, Label.ABSTAIN, "second_opinion:undecided", keep_first=True))
                stats["still_open"] += 1

        stats["disagreements"] = len(ties)
        judged, rest = (ties[:self.max_tiebreaks], ties[self.max_tiebreaks:]) if self.tiebreaker else ([], ties)

        def judge(tie: tuple[int, Verdict]) -> tuple[int, Verdict, Verdict, bool]:
            i, second = tie
            f = items[i][0]
            pack = EvidencePack(finding_id=f.id, items=list((packs.get(f.id) or EvidencePack(finding_id=f.id)).items))
            try:
                third = self.tiebreaker.triage(f, pack)   # evidence its tools read is added to ``pack``
            except Exception as e:  # noqa: BLE001
                third = Verdict(finding_id=f.id, label=Label.ABSTAIN, reasoning=f"error: {e}"[:300])
            ok = bool(third.cited_refs) and all(ref_grounded(r, pack.refs()) for r in third.cited_refs)
            return i, second, third, ok

        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            decided = list(ex.map(judge, judged))
        for i, second, third, ok in decided:
            f, first = items[i]
            if third.label is Label.FP and ok:
                out[i] = (f, self._merge(first, third, Label.FP, "tiebreak:false_positive", extra=second))
                stats["dismissed"] += 1
            else:
                winner = third if third.label is Label.TP and ok else second
                out[i] = (f, self._merge(first, winner, Label.TP, "tiebreak:true_positive" if winner is third
                                         else "tiebreak:undecided", extra=second if winner is third else third))
                stats["likely"] += 1
        for i, second in rest:
            f, first = items[i]
            out[i] = (f, self._merge(first, second, Label.TP, "disagreement:kept"))
            stats["likely"] += 1
        return out, stats

    @staticmethod
    def _merge(first: Verdict, vote: Verdict, label: Label, event: str, keep_first: bool = False,
               extra: Verdict | None = None) -> Verdict:
        """One verdict that keeps the audit trail of every vote and all tokens spent."""
        votes = [v for v in (first, vote, extra) if v is not None]
        main = first if keep_first else vote
        reasoning = main.reasoning
        if keep_first and vote.reasoning:
            reasoning = f"{first.reasoning}\n\nSecond opinion (undecided): {vote.reasoning}"
        elif not keep_first and first.reasoning:
            reasoning = f"{vote.reasoning}\n\nFirst review: {first.reasoning}"
        return first.model_copy(update={
            "label": label, "confidence": main.confidence, "reasoning": reasoning, "cited_refs": main.cited_refs,
            "policy_events": [*first.policy_events, event],
            "prompt_tokens": sum(v.prompt_tokens for v in votes),
            "completion_tokens": sum(v.completion_tokens for v in votes),
            "llm_calls": sum(v.llm_calls for v in votes)})
