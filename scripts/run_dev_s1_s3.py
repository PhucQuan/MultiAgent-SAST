"""Chạy S1 và S3 trên mẫu của TẬP LUYỆN để chọn ngưỡng theta cho S5 (không dùng tập thi để chỉnh)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import build_cases, load_expected, stratified  # noqa: E402
from aegis.eval.run import build_packs, triage_with  # noqa: E402
from aegis.knowledge.agentgg import AgentGGKnowledge  # noqa: E402
from aegis.llm.client import OpenAICompatLLM  # noqa: E402
from aegis.triage.strategies.court import Court  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402

BENCH = Path("D:/BenchmarkPython")
OUT = ROOT / "artifacts/aegis_v3/bench_dev60"


def main(limit: int = 60):
    expected = load_expected(next(BENCH.glob("expectedresults*.csv")))
    findings, truth, _, cat_of = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", expected)
    dev, _ = split(sorted(expected))
    dev = set(dev)
    findings = [f for f in findings if f.id.split(":")[0] in dev]
    print(f"tập luyện: {len(findings)} cảnh báo", flush=True)
    findings = stratified(findings, cat_of, truth, limit)
    kb = AgentGGKnowledge()
    packs = build_packs(findings, BENCH / "testcode", lambda f, p: p.items.extend(kb.evidence(f, k=1, language="python")))
    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "truth.json").write_text(json.dumps({f.id: truth[f.id] for f in findings}), encoding="utf-8")
    for name, strat in (("S1_single", SingleLLM(llm)), ("S3_court", Court(llm, rounds=1))):
        v = triage_with(strat, findings, packs, "research", 0.0, 8,
                        lambda d, n, s=name: print(f"  [{s}] {d}/{n}", file=sys.stderr, flush=True))
        (OUT / f"{name}.json").write_text(json.dumps([x.model_dump(mode="json") for x in v.values()], ensure_ascii=False, indent=1), encoding="utf-8")
        print(name, "xong", flush=True)


if __name__ == "__main__":
    main()
