"""Execution-audited dismissals on real CVEs: the vulnerable and the fixed release of the same library.

Each case is one published advisory. The vulnerable tree is the parent of the fix commit, the fixed tree the fix
commit itself; the finding is the sink line in each tree. The truth label comes from the advisory, not from us:
the vulnerable tree is "vulnerable", the fixed tree is "safe".

A library has no request handler, so a small driver (real/drive_*.py) calls the public API with the attacker-
controlled value; it is copied into the root of each tree before running. Execution always uses the docker runner
(network off, read-only, non-root) because the trees are third-party code.

Usage (from the repository root):
  python -I -X utf8 benchmarks/dismissal_audit/real_cves.py --trees D:/aegis_work/dismissal_cve --out artifacts/dismissal_audit/<date>-real [--exec-only]
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))

from aegis.ir.models import Evidence, EvidencePack, Finding  # noqa: E402
from aegis.poc import run_witness  # noqa: E402
from aegis.poc.audit import audit_dismissal, start_at  # noqa: E402
from aegis.triage.policy import apply_policy  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402
from aegis.triage.verify import _enclosing, _load, context_evidence  # noqa: E402

CASES = [
    {"ghsa": "GHSA-r4rv-85jg-w4mf", "project": "mistune", "cwe": "CWE-22", "api": "open",
     "message": "file path built from document text is opened (include directive)",
     "file": "src/mistune/directives/include.py", "line": {"vuln": 45, "fixed": 70},
     "driver": "drive_mistune.py", "extra_paths": ["src"]},
    {"ghsa": "GHSA-w392-75q8-vr67", "project": "guardrails", "cwe": "CWE-95", "api": "eval",
     "message": "validator argument from a RAIL spec is evaluated as Python",
     "file": "guardrails/utils/validator_utils.py", "line": {"vuln": 36, "fixed": 37},
     "driver": "drive_guardrails.py", "extra_paths": []},
    {"ghsa": "GHSA-73wf-9vmv-5pv9", "project": "glances", "cwe": "CWE-78", "api": "secure_popen",
     "message": "command line rendered from monitored process data is executed (alert action)",
     "file": "glances/actions.py", "line": {"vuln": 111, "fixed": 128},
     "driver": "drive_glances.py", "extra_paths": ["_deps"]},
    {"ghsa": "GHSA-rj98-crf4-g69w", "project": "pgadmin4", "cwe": "CWE-22", "api": "open",
     "message": "session file named after the session cookie is opened and unpickled",
     "file": "web/pgadmin/utils/session.py", "line": {"vuln": 232, "fixed": 237},
     "driver": "drive_pgadmin.py", "extra_paths": ["_deps"]},
    {"ghsa": "GHSA-r25m-cr6v-p9hq", "project": "fides", "cwe": "CWE-22", "api": "FileResponse",
     "message": "file named by the URL path is returned to the client",
     "file": "src/fides/api/main.py", "line": {"vuln": 180, "fixed": 200},
     "driver": "drive_fides.py", "extra_paths": []},
    {"ghsa": "GHSA-hj66-6f7g-4r5v", "project": "oauthlib", "cwe": "CWE-79", "api": "",
     "message": "request parameter is written into the response body",
     "file": "oauthlib/oauth2/rfc6749/endpoints/revocation.py", "line": {"vuln": 83, "fixed": 76},
     "driver": "drive_oauthlib.py", "extra_paths": []},
    {"ghsa": "GHSA-xch3-2f9x-wh9f", "project": "mlflow", "cwe": "CWE-78", "api": "system",
     "message": "command built from an image name is executed",
     "file": "mlflow/sagemaker/__init__.py", "line": {"vuln": 167, "fixed": 162},
     "driver": "drive_mlflow.py", "extra_paths": []},
]
DRIVER = "aegis_driver.py"


def expand(trees: Path) -> list[dict]:
    out = []
    for c in CASES:
        for side, truth in (("vuln", "vulnerable"), ("fixed", "safe")):
            root = trees / c["ghsa"] / side
            shutil.copyfile(HERE / "real" / c["driver"], root / DRIVER)
            shutil.copyfile(HERE / "real" / "standalone.py", root / "standalone.py")
            out.append({**c, "id": f"{c['project']}-{side}", "side": side, "truth": truth, "root": str(root),
                        "line": c["line"][side]})
    return out


def finding_of(c: dict) -> Finding:
    return Finding(id=c["id"], engine="semgrep", rule_id=f"real.{c['cwe'].lower()}", cwe=c["cwe"], severity="high",
                   file=c["file"], line=c["line"], message=f"{c['message']} ({c['api']})")


def pack_of(c: dict, f: Finding, retrieval: bool) -> EvidencePack:
    root = Path(c["root"])
    tree, lines = _load(root, f.file)
    fn, _ = _enclosing(tree, f.line)
    a, b = fn.lineno, fn.end_lineno
    items = [Evidence(kind="code_slice", ref=f"{f.file}:{a}-{b}",
                      content="\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, b + 1))),
             Evidence(kind="sink", ref=f"{f.file}:{f.line}-{f.line}", content=f"{f.line:>4}| {lines[f.line - 1]}")]
    if retrieval:
        items += [e for e in context_evidence(root, f, max_items=6) if not e.ref.startswith(f"{f.file}:{a}-")]
    return EvidencePack(finding_id=f.id, items=items)


def run_exec_only(cases) -> list[dict]:
    def one(c):
        t = time.time()
        r = run_witness(c["root"], DRIVER, "view", c["cwe"], c["api"], runner="docker", timeout=60,
                        extra_paths=c["extra_paths"])
        return {**c, "label": "TP" if r.confirmed else "ABSTAIN", "status": r.status, "payload": r.payload,
                "tried": r.tried, "detail": r.detail[:400], "hits": r.hits[:3], "exec_seconds": round(time.time() - t, 2)}

    with ThreadPoolExecutor(4) as pool:
        return list(pool.map(one, cases))


def to_row(c, v, **extra) -> dict:
    return {**c, "label": v.label.name, "confidence": v.confidence, "cited_refs": v.cited_refs,
            "policy_events": v.policy_events, "reasoning": v.reasoning[:800], "prompt_tokens": v.prompt_tokens,
            "completion_tokens": v.completion_tokens, **extra}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trees", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--exec-only", action="store_true")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    cases = expand(Path(a.trees))
    results: dict[str, list[dict]] = {"X_exec_only": run_exec_only(cases)}
    meta: dict = {"model": None}
    if not a.exec_only:
        from aegis.llm.client import OpenAICompatLLM
        llm = OpenAICompatLLM.from_env(max_tokens=4096)
        meta["model"] = llm.model
        strat = SingleLLM(llm)
        for name, retrieval, audited_name in (("A_no_retrieval", False, "D_no_retrieval_exec"),
                                             ("B_retrieval", True, "C_retrieval_exec")):
            plain, audited = [], []
            for c in cases:
                f = finding_of(c)
                pk = pack_of(c, f, retrieval)
                v = apply_policy(strat.triage(f, pk), f, pk)
                plain.append(to_row(c, v))
                t = time.time()
                start = start_at(c["root"], DRIVER, "view")
                v2, res = audit_dismissal(c["root"], f, v, runner="docker", timeout=60, start=start,
                                          extra_paths=c["extra_paths"])
                audited.append(to_row(c, v2, overturned="dismissal_overturned_by_execution" in v2.policy_events,
                                      audit_status=res.status if res else None,
                                      audit_executed=res.executed if res else None,
                                      exec_seconds=round(time.time() - t, 2) if res else 0.0))
            results[name] = plain
            results[audited_name] = audited

    summary = {"date": time.strftime("%Y-%m-%d %H:%M"), "runner": "docker", **meta,
               "rows": {k: [{"id": r["id"], "truth": r["truth"], "label": r["label"],
                             "status": r.get("status") or r.get("audit_status"),
                             "overturned": r.get("overturned", False)} for r in v] for k, v in results.items()}}
    for k, rows in results.items():
        with (out / f"{k}.jsonl").open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
