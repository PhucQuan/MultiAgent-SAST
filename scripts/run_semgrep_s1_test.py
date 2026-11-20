"""Đo lại mốc Semgrep + S1 trên toàn tập thi (254 cảnh báo) với lời nhắc hiện tại (có định nghĩa CWE).

Dùng để so công bằng với tuyến đề cử + S1: cùng lời nhắc, cùng sổ tay, cùng 8192 token. Recall đầu-cuối tính trên TOÀN BỘ 322 lỗi thật.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import build_cases, load_expected  # noqa: E402
from aegis.eval.run import build_packs, triage_with  # noqa: E402
from aegis.knowledge.agentgg import AgentGGKnowledge  # noqa: E402
from aegis.llm.client import OpenAICompatLLM  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402

BENCH = Path("D:/BenchmarkPython")


def main():
    expected = load_expected(next(BENCH.glob("expectedresults*.csv")))
    findings, truth, _, _ = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", expected)
    _, test = split(sorted(expected))
    test = set(test)
    findings = [f for f in findings if f.id.split(":")[0] in test]
    r_total = sum(1 for n in test if expected[n]["real"])
    kb = AgentGGKnowledge()
    packs = build_packs(findings, BENCH / "testcode", lambda f, p: p.items.extend(kb.evidence(f, k=1, language="python")))
    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    v = triage_with(SingleLLM(llm), findings, packs, "research", 0.0, 8,
                    lambda d, n: print(f"  [Semgrep S1] {d}/{n}", file=sys.stderr, flush=True))
    out = ROOT / "artifacts/aegis_v3/semgrep_s1_cwe_test"
    out.mkdir(parents=True, exist_ok=True)
    (out / "S1.json").write_text(json.dumps([x.model_dump(mode="json") for x in v.values()], ensure_ascii=False, indent=1), encoding="utf-8")
    ids = [f.id for f in findings]
    kept = {i: v[i].label.value != "false_positive" for i in ids}
    tp = sum(1 for i in ids if truth[i] and kept[i])
    k = sum(kept.values())
    p, r = tp / k, tp / r_total
    res = {"n": len(ids), "kept": k, "tp": tp, "real_total": r_total, "precision": p, "recall": r, "f1": 2 * p * r / (p + r),
           "lost_real": sum(1 for i in ids if truth[i] and not kept[i])}
    (out / "summary.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(res)


if __name__ == "__main__":
    main()
