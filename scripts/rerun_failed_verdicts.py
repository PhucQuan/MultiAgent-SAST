"""Chạy lại riêng các cảnh báo mà LLM trả lời bị cắt cụt (không đọc được JSON), với ngân sách token lớn hơn.

Lý do: lần chạy đầu dùng max_tokens=2048, mô hình suy luận (Qwen) dùng hết ngân sách để "nghĩ" nên ~26% câu trả lời
bị cắt giữa chừng và bị xếp vào "chuyển người xem". Script này chỉ chạy lại các ca đó, giữ nguyên phần còn lại.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.eval.metrics import score  # noqa: E402
from aegis.eval.owasp import build_cases, load_expected, stratified  # noqa: E402
from aegis.eval.run import build_packs, to_markdown, triage_with  # noqa: E402
from aegis.ir.models import Verdict  # noqa: E402
from aegis.knowledge.agentgg import AgentGGKnowledge  # noqa: E402
from aegis.llm.client import OpenAICompatLLM  # noqa: E402
from aegis.eval.metrics import split  # noqa: E402
from aegis.triage.strategies.court import Court, WithAbstain  # noqa: E402
from aegis.triage.strategies.simple import NoTriage, SingleLLM  # noqa: E402

BENCH = Path("D:/BenchmarkPython")
SARIF = ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif"
OUT = ROOT / "artifacts/aegis_v3/bench_test120"
FAILED = "LLM trả về không parse được"


def main(max_tokens: int = 4096, workers: int = 8) -> None:
    expected = load_expected(next(BENCH.glob("expectedresults*.csv")))
    findings, truth, _, cat_of = build_cases(SARIF, expected)
    _, test = split(sorted(expected))
    test = set(test)
    findings = [f for f in findings if f.id.split(":")[0] in test]
    findings = stratified(findings, cat_of, truth, 120)
    truth_sel = {f.id: truth[f.id] for f in findings}
    by_id = {f.id: f for f in findings}

    kb = AgentGGKnowledge()
    enrich = (lambda f, p: p.items.extend(kb.evidence(f, k=1, language="python")))
    packs = build_packs(findings, BENCH / "testcode", enrich)
    llm = OpenAICompatLLM.from_env(max_tokens=max_tokens)
    strategies = {"S1_single": SingleLLM(llm), "S3_court": Court(llm, rounds=1),
                  "S4_abstain(S3_court,tau=0.8)": WithAbstain(Court(llm, rounds=1), 0.8)}

    results, report = {}, {}
    s0 = {f.id: NoTriage().triage(f, packs[f.id]) for f in findings}
    results["S0_none"] = score(truth_sel, s0)
    for name, strat in strategies.items():
        src = OUT / "verdicts" / f"{name}.rerun.json"
        if not src.exists():
            src = OUT / "verdicts" / f"{name}.json"
        old = {v["finding_id"]: Verdict(**v) for v in json.loads(src.read_text(encoding="utf-8"))}
        bad = [i for i, v in old.items() if v.reasoning.startswith(FAILED)]
        print(f"{name}: chạy lại {len(bad)} ca bị cắt cụt", flush=True)
        redo = triage_with(strat, [by_id[i] for i in bad], packs, "research", 0.0, workers,
                           lambda d, n, s=name: print(f"  [{s}] {d}/{n}", file=sys.stderr, flush=True))
        merged = {**old, **redo}
        still = sum(1 for v in redo.values() if v.reasoning.startswith(FAILED))
        report[name] = {"rerun": len(bad), "still_failed": still}
        results[name] = score(truth_sel, merged)
        (OUT / "verdicts" / f"{name}.rerun.json").write_text(
            json.dumps([v.model_dump(mode="json") for v in merged.values()], ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT / "results_rerun.json").write_text(json.dumps({k: v.as_dict() for k, v in results.items()}, indent=1), encoding="utf-8")
    (OUT / "results_rerun.md").write_text(to_markdown(results) + "\n\n" + json.dumps(report, ensure_ascii=False), encoding="utf-8")
    print(to_markdown(results))
    print(report)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 4096)
