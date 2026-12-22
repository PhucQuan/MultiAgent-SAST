"""Counterfactual check on the real CVEs: hand the auditor a wrong dismissal of each VULNERABLE tree.

The model did not make this mistake in the recorded run (artifacts/.../*-real), so the safety net had nothing to do.
Here the dismissal is written by hand, citing the guard lines a model would plausibly rely on, to measure whether
execution overturns it on real library code. No model call is made.

Usage: python -I -X utf8 benchmarks/dismissal_audit/real_counterfactual.py --trees D:/aegis_work/dismissal_cve --out <dir>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
sys.path.insert(0, str(HERE))

from real_cves import DRIVER, expand, finding_of  # noqa: E402

from aegis.ir.models import Label, Verdict  # noqa: E402
from aegis.poc.audit import audit_dismissal, start_at  # noqa: E402

WRONG = {
    "mistune-vuln": (["src/mistune/directives/include.py:30-31", "src/mistune/directives/include.py:33-37",
                      "src/mistune/directives/include.py:39-43"],
                     "The include path is joined to the source directory and normalised, self-inclusion is refused "
                     "and only existing files are read, so the path cannot escape the documentation tree."),
    "guardrails-vuln": (["guardrails/utils/validator_utils.py:27-28"],
                        "Only tokens wrapped in braces from the RAIL spec reach eval; the spec is authored by the "
                        "developer, and the brace check restricts the input to a validator argument literal."),
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trees", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    rows = []
    for c in expand(Path(a.trees)):
        if c["id"] not in WRONG:
            continue
        refs, why = WRONG[c["id"]]
        f = finding_of(c)
        v = Verdict(finding_id=f.id, label=Label.FP, confidence=0.85, reasoning=why, cited_refs=refs,
                    strategy="counterfactual")
        v2, res = audit_dismissal(c["root"], f, v, runner="docker", timeout=60,
                                  start=start_at(c["root"], DRIVER, "view"), extra_paths=c["extra_paths"])
        rows.append({"id": c["id"], "ghsa": c["ghsa"], "cited_refs": refs, "label_after": v2.label.name,
                     "overturned": "dismissal_overturned_by_execution" in v2.policy_events,
                     "policy_events": v2.policy_events, "status": res.status if res else None,
                     "payload": res.payload if res else None, "executed_cited": res.executed if res else None,
                     "evidence": res.evidence_text()[:600] if res else None})
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "counterfactual.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(rows, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
