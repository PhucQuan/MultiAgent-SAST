"""Execution-audited dismissals: experiment runner.

Three configurations on the same 63 cases (manifest.json), same model, same prompt:

  A  no_retrieval   the model sees the handler and the sink line only (sanitiser bodies live in another file)
  B  retrieval      A + the bodies of the functions the handler calls (as in arXiv 2612.00086, "retrieve")
  C  retrieval+exec B, then every false-positive verdict is audited by executing the handler with payload variants;
                    a payload that reaches the sink intact overturns the dismissal
  D  no_retrieval+exec   A, audited the same way

Plus X  exec_only    the execution witness alone, no model (sanity check of the oracle).

Usage (from the repository root):
  python -I -X utf8 benchmarks/dismissal_audit/run.py --out artifacts/dismissal_audit/<date> [--exec-only] [--runner local]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))

from aegis.ir.models import Evidence, EvidencePack, Finding  # noqa: E402
from aegis.poc import run_witness  # noqa: E402
from aegis.poc.audit import audit_dismissal  # noqa: E402
from aegis.triage.policy import apply_policy  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402
from aegis.triage.verify import _enclosing, _load, context_evidence  # noqa: E402

_DESC = {"CWE-22": "file path built from request data is opened", "CWE-89": "SQL statement built from request data",
         "CWE-78": "shell command built from request data", "CWE-918": "outbound request to a URL from request data",
         "CWE-79": "request data written into an HTML response", "CWE-94": "request data evaluated as Python code"}


def load_cases() -> list[dict]:
    return json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))["cases"]


def finding_of(c: dict) -> Finding:
    return Finding(id=c["id"], engine="semgrep", rule_id=f"bench.{c['cwe'].lower()}", cwe=c["cwe"], severity="high",
                   file=c["file"], line=c["line"], message=f"{_DESC[c['cwe']]} ({c['api']})")


def pack_of(f: Finding, retrieval: bool) -> EvidencePack:
    tree, lines = _load(HERE, f.file)
    fn, _ = _enclosing(tree, f.line)
    a, b = fn.lineno, fn.end_lineno
    items = [Evidence(kind="code_slice", ref=f"{f.file}:{a}-{b}",
                      content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, b + 1))),
             Evidence(kind="sink", ref=f"{f.file}:{f.line}-{f.line}", content=f"{f.line:>4}| {lines[f.line - 1]}")]
    if retrieval:
        items += [e for e in context_evidence(HERE, f, max_items=6) if not e.ref.startswith(f.file)]
    return EvidencePack(finding_id=f.id, items=items)


def score(rows: list[dict]) -> dict:
    vul = [r for r in rows if r["truth"] == "vulnerable"]
    safe = [r for r in rows if r["truth"] == "safe"]
    out = {"vulnerable": len(vul), "safe": len(safe),
           "true_alerts_kept": sum(r["label"] != "FP" for r in vul),
           "true_alerts_dismissed": sum(r["label"] == "FP" for r in vul),
           "false_alerts_dismissed": sum(r["label"] == "FP" for r in safe),
           "safe_wrongly_overturned": sum(r.get("overturned", False) for r in safe),
           "vulnerable_overturned": sum(r.get("overturned", False) for r in vul),
           "by_kind": {}}
    for kind in ("insufficient", "subtle", "name_only", "sufficient"):
        ks = [r for r in rows if r["kind"] == kind]
        out["by_kind"][kind] = {"n": len(ks), "labels": dict(Counter(r["label"] for r in ks))}
    out["retention"] = round(out["true_alerts_kept"] / max(1, len(vul)), 3)
    out["fp_removal"] = round(out["false_alerts_dismissed"] / max(1, len(safe)), 3)
    out["prompt_tokens"] = sum(r.get("prompt_tokens", 0) for r in rows)
    out["completion_tokens"] = sum(r.get("completion_tokens", 0) for r in rows)
    out["exec_seconds"] = round(sum(r.get("exec_seconds", 0.0) for r in rows), 1)
    return out


def run_exec_only(cases, runner) -> list[dict]:
    rows = []
    for c in cases:
        t = time.time()
        r = run_witness(HERE, c["file"], c["qual"], c["cwe"], c["api"], runner=runner, timeout=30)
        rows.append({**c, "label": "TP" if r.confirmed else "ABSTAIN", "status": r.status, "payload": r.payload,
                     "tried": r.tried, "exec_seconds": round(time.time() - t, 2)})
    return rows


def run_model(cases, retrieval: bool, llm, workers: int) -> list[dict]:
    strat = SingleLLM(llm)

    def one(c):
        f = finding_of(c)
        pk = pack_of(f, retrieval)
        v = apply_policy(strat.triage(f, pk), f, pk)
        return c, f, pk, v

    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(one, cases))


def to_row(c, v, **extra) -> dict:
    return {**c, "label": v.label.name, "confidence": v.confidence, "cited_refs": v.cited_refs,
            "policy_events": v.policy_events, "reasoning": v.reasoning[:600], "prompt_tokens": v.prompt_tokens,
            "completion_tokens": v.completion_tokens, **extra}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--runner", default="local", choices=["local", "docker"])
    ap.add_argument("--exec-only", action="store_true")
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    cases = load_cases()
    results: dict[str, list[dict]] = {}

    results["X_exec_only"] = run_exec_only(cases, a.runner)
    if not a.exec_only:
        from aegis.llm.client import OpenAICompatLLM
        llm = OpenAICompatLLM.from_env(max_tokens=4096)
        meta = {"model": llm.model}
        def audited(model_rows):
            rows = []
            for c, f, _pk, v in model_rows:
                t = time.time()
                v2, res = audit_dismissal(HERE, f, v, runner=a.runner, timeout=30)
                rows.append(to_row(c, v2, overturned="dismissal_overturned_by_execution" in v2.policy_events,
                                   audit_status=res.status if res else None, audit_payload=res.payload if res else None,
                                   exec_seconds=round(time.time() - t, 2) if res else 0.0))
            return rows

        a_rows = run_model(cases, False, llm, a.workers)
        results["A_no_retrieval"] = [to_row(c, v) for c, _, _, v in a_rows]
        results["D_no_retrieval_exec"] = audited(a_rows)
        b_rows = run_model(cases, True, llm, a.workers)
        results["B_retrieval"] = [to_row(c, v) for c, _, _, v in b_rows]
        results["C_retrieval_exec"] = audited(b_rows)
    else:
        meta = {"model": None}

    summary = {"date": time.strftime("%Y-%m-%d %H:%M"), "runner": a.runner, **meta, "cases": len(cases),
               "configs": {k: score(v) for k, v in results.items()}}
    for k, rows in results.items():
        with (out / f"{k}.jsonl").open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
