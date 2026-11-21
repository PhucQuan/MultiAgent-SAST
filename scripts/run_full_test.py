"""Chạy S1 và S3 cho phần còn lại của TẬP THI (các cảnh báo chưa nằm trong mẫu 121), ngân sách 8192 token.

Kết quả của mẫu 121 đã có (đã chạy lại các ca bị cắt cụt); script này chỉ chạy phần còn lại rồi eval_full_test.py ghép lại.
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
from aegis.triage.strategies.court import Court  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402

BENCH = Path("D:/BenchmarkPython")
SAMPLE = ROOT / "artifacts/aegis_v3/bench_test120/verdicts"
OUT = ROOT / "artifacts/aegis_v3/bench_test_rest"


def main():
    expected = load_expected(next(BENCH.glob("expectedresults*.csv")))
    findings, truth, _, _ = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", expected)
    _, test = split(sorted(expected))
    test = set(test)
    findings = [f for f in findings if f.id.split(":")[0] in test]
    done = {v["finding_id"] for v in json.loads((SAMPLE / "S1_single.rerun.json").read_text(encoding="utf-8"))}
    rest = [f for f in findings if f.id not in done]
    print(f"tập thi: {len(findings)} cảnh báo; đã có {len(done)}; cần chạy thêm {len(rest)}", flush=True)
    kb = AgentGGKnowledge()
    packs = build_packs(rest, BENCH / "testcode", lambda f, p: p.items.extend(kb.evidence(f, k=1, language="python")))
    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, strat in (("S1_single", SingleLLM(llm)), ("S3_court", Court(llm, rounds=1))):
        v = triage_with(strat, rest, packs, "research", 0.0, 8,
                        lambda d, n, s=name: print(f"  [{s}] {d}/{n}", file=sys.stderr, flush=True))
        (OUT / f"{name}.json").write_text(json.dumps([x.model_dump(mode="json") for x in v.values()], ensure_ascii=False, indent=1), encoding="utf-8")
        print(name, "xong", flush=True)


if __name__ == "__main__":
    main()
