"""Agentic payload exploration: when the fixed payload list does not reach a sink in a dangerous form, let a model
read what actually arrived at the sink and propose the next payloads, round by round, until one is confirmed or the
budget runs out.

Soundness is kept out of the model's hands. The model only proposes a *payload* (how to defeat this sanitiser) and
picks a *probe* from a fixed, auditable vocabulary (what counts as "still dangerous at the sink"). The sandbox decides
confirmation with that probe exactly as for the built-in payloads, so the model can never talk a safe sink into a
false confirmation; its freedom is in the attack string, which is the part that needs judgement.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from aegis.llm.client import extract_json

# The probe vocabulary the model may choose from. Kept in sync with harness._probe_ok.
PROBES_DOC = (
    'probes (pick those that make it dangerous): "<text>"=literal substring at the call; '
    '"@unquoted:<ch>"=marker outside any quote, <ch> breaks out; "@startswith:<p>"=call value starts with <p>; '
    '"@dotdot"=real ".." path segment; "@rootchild"=normalised path whose first segment is the marker; '
    '"@intag"=marker inside an HTML tag; "@program"=marker becomes the program name of a new process.'
)

# Kept short on purpose: a longer system prompt pushes this reasoning model past its think budget and it returns an
# empty completion (finish_reason=length) for these prompts.
_SYS = "You are a security test helper. Reply with only a JSON object, no prose."


@dataclass
class ExploreResult:
    result: object           # the confirming PocResult, or the best non-confirmed one
    rounds: int              # how many model rounds were spent
    proposed: list[str]      # every payload the model proposed, in order
    prompt_tokens: int = 0
    completion_tokens: int = 0


def _carriers(res) -> list[str]:
    """The strings that actually reached the sink carrying the canary, as the harness recorded them."""
    out = []
    for h in getattr(res, "hits", []) or []:
        a = h.get("args")
        if a:
            out.append(str(a)[:300])
    return out


def _observation(payload: str, res) -> dict:
    seen = _carriers(res)
    return {"payload": payload, "status": res.status,
            "reached_sink": bool(seen) or res.status in ("reached_sanitized", "reached_other", "confirmed"),
            "value_at_sink": seen[0] if seen else None,
            "note": res.detail[:200] if res.detail else ""}


def explore(run_one: Callable[[str, list[str]], object], *, cwe: str, api: str, canary: str,
            history: list[tuple[str, object]], llm, rounds: int = 3, per_round: int = 3) -> ExploreResult:
    """run_one(payload, probes) -> PocResult. history is the (payload, result) pairs already tried statically."""
    from aegis.llm.client import begin_scope
    scope = begin_scope(nested=True)
    proposed: list[str] = []
    obs = [_observation(p, r) for p, r in history]
    best = history[-1][1] if history else None
    for rnd in range(rounds):
        # keep the prompt short: a long context sends this reasoning model into an unbounded think and it returns
        # nothing (finish_reason=length, empty content). Only the recent, most informative attempts are shown.
        # one observation only: this reasoning model overflows its think budget (and returns empty) on two or more
        # argv-style sink dumps. The most recent informative attempt carries what the sanitiser did.
        recent = ([o for o in obs if o["value_at_sink"]][-1:] or obs[-1:])
        lines = [f"- payload {o['payload']!r}: {o['status']}; value at the call: {str(o['value_at_sink'])[:140]}"
                 for o in recent]
        user = (f"Code builds a {api or 'sensitive'} call ({cwe}) from data. I need an input where the marker "
                f"'{canary}' reaches that call still able to act (put '{canary}' verbatim in each payload).\n"
                "Attempts so far (value at the call is what the validation produced):\n" + "\n".join(lines) +
                "\nStudy how each was changed and propose different payloads that survive. "
                f'Reply with only JSON: {{"payloads":[{{"payload":"...","probes":["..."],"why":"..."}}]}} '
                f"(at most {per_round}). " + PROBES_DOC)
        raw = llm.chat(_SYS, user)   # plain chat: this model's json_object mode returns empty here
        data = extract_json(raw)
        if isinstance(data, list):
            data = {"payloads": data}
        data = data if isinstance(data, dict) else {}
        cand = data.get("payloads") if isinstance(data.get("payloads"), list) else []
        if not cand:
            break
        for c in cand[:per_round]:
            if not isinstance(c, dict):
                continue
            payload = str(c.get("payload") or "")
            probes = [str(p) for p in (c.get("probes") or []) if p]
            if not payload or canary not in payload:
                continue
            proposed.append(payload)
            res = run_one(payload, probes)
            obs.append(_observation(payload, res))
            if best is None or _rank(res.status) < _rank(best.status):
                best = res
            if res.status == "confirmed":
                return ExploreResult(res, rnd + 1, proposed, scope.prompt_tokens, scope.completion_tokens)
    return ExploreResult(best, rounds, proposed, scope.prompt_tokens, scope.completion_tokens)


_RANK = {"confirmed": 0, "reached_sanitized": 1, "reached_other": 2, "not_reached": 3, "raised": 4,
         "inconclusive": 5, "skipped": 6}


def _rank(status: str) -> int:
    return _RANK.get(status, 9)
