"""Thử bỏ từng phần: S1 không có sổ tay AgentGG trong hồ sơ bằng chứng, cùng mẫu 121 cảnh báo, cùng ngân sách token."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.eval.metrics import score, split  # noqa: E402
from aegis.eval.owasp import build_cases, load_expected, stratified  # noqa: E402
from aegis.eval.run import build_packs, triage_with  # noqa: E402
from aegis.llm.client import OpenAICompatLLM  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402

BENCH = Path("D:/BenchmarkPython")
OUT = ROOT / "artifacts/aegis_v3/bench_test120"


def main():
    expected = load_expected(next(BENCH.glob("expectedresults*.csv")))
    findings, truth, _, cat_of = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", expected)
    _, test = split(sorted(expected))
    test = set(test)
    findings = [f for f in findings if f.id.split(":")[0] in test]
    findings = stratified(findings, cat_of, truth, 120)
    truth_sel = {f.id: truth[f.id] for f in findings}
    packs = build_packs(findings, BENCH / "testcode", enrich=None)  # không có sổ tay
    llm = OpenAICompatLLM.from_env(max_tokens=4096)
    verdicts = triage_with(SingleLLM(llm), findings, packs, "research", 0.0, 8,
                           lambda d, n: print(f"  [S1 không sổ tay] {d}/{n}", file=sys.stderr, flush=True))
    s = score(truth_sel, verdicts)
    (OUT / "ablation_s1_khong_so_tay.json").write_text(
        json.dumps({"scores": s.as_dict(), "verdicts": [v.model_dump(mode="json") for v in verdicts.values()]},
                   ensure_ascii=False, indent=1), encoding="utf-8")
    print(s.as_dict())


if __name__ == "__main__":
    main()
