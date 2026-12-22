"""Ablation: can the agentic loop rediscover an exploit the fixed payload list does NOT cover?

The glances CVE (CWE-78) only confirms because two hand-written "@program" payloads were added after the fact. Here
those are removed from the static list, so the fixed list reaches the sink but never in a dangerous form. The explorer
then reads what arrived at the sink and proposes its own payloads. Success = the loop confirms the vulnerable tree
without the hand-written payloads, and still does NOT confirm the fixed tree.

Usage: python -I -X utf8 benchmarks/dismissal_audit/real_agentic.py --trees D:/aegis_work/dismissal_cve --out <dir>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
sys.path.insert(0, str(HERE))

from real_cves import DRIVER, expand  # noqa: E402

import aegis.poc as poc  # noqa: E402

CWE = "CWE-78"
# the fixed list WITHOUT the "@program" variants: only the classic shell-operator payloads
SHELL_ONLY = [(tpl, pr) for tpl, pr in poc._PAYLOADS[CWE] if "@program" not in pr]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trees", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rounds", type=int, default=3)
    a = ap.parse_args()

    poc._PAYLOADS[CWE] = SHELL_ONLY            # ablate the hand-written exploit before any run
    from aegis.llm.client import OpenAICompatLLM
    llm = OpenAICompatLLM.from_env(max_tokens=6144)

    rows = []
    for c in expand(Path(a.trees)):
        if c["project"] != "glances":
            continue
        root = c["root"]
        static = poc.run_witness(root, DRIVER, "view", CWE, c["api"], runner="docker", timeout=60,
                                 extra_paths=c["extra_paths"])
        agentic = poc.run_witness(root, DRIVER, "view", CWE, c["api"], runner="docker", timeout=60,
                                  extra_paths=c["extra_paths"], llm=llm, explore_rounds=a.rounds)
        rows.append({"id": c["id"], "truth": c["truth"],
                     "static_only": {"status": static.status, "payload": static.payload},
                     "agentic": {"status": agentic.status, "payload": agentic.payload,
                                 "variants_tried": len(agentic.tried), "tried": agentic.tried}})
        print(f"{c['id']:16} static={static.status:16} agentic={agentic.status:16} via {agentic.payload!r}")

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "agentic.json").write_text(json.dumps({"model": llm.model, "payloads_ablated": "@program",
                                                  "rows": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
