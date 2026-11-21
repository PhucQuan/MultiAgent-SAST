"""Đo tác dụng của bằng chứng AST (cắt lùi luồng dữ liệu) và của S2 (LLM có công cụ), so với S1 hiện có.

Ba nhánh thử, mọi thứ khác giữ nguyên (sổ tay bật, 8192 token, nhiệt độ 0):
  S1_ast   S1 với hồ sơ có thêm bằng chứng cắt lùi AST
  S2       LLM có công cụ (đọc file, grep, cắt lùi, nơi gọi, thân hàm), hồ sơ như S1 gốc
  S2_ast   S2 với hồ sơ có thêm bằng chứng AST

Cách dùng: python scripts/run_ast_s2.py dev   (chạy tập luyện 60 cảnh báo trước, để kiểm tra đường chạy)
           python scripts/run_ast_s2.py test  (toàn bộ tập thi, 254 cảnh báo)
"""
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
from aegis.triage.strategies.agent_tools import AgentWithTools, ToolBox  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402

BENCH = Path("D:/BenchmarkPython")


def main(which: str, arms: list[str]):
    expected = load_expected(next(BENCH.glob("expectedresults*.csv")))
    findings, truth, _, cat_of = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", expected)
    dev, test = split(sorted(expected))
    chosen = set(dev if which == "dev" else test)
    findings = [f for f in findings if f.id.split(":")[0] in chosen]
    if which == "dev":
        findings = stratified(findings, cat_of, truth, 60)  # cùng mẫu 60 đã dùng để chọn theta
    print(f"{which}: {len(findings)} cảnh báo, nhánh: {arms}", flush=True)
    kb = AgentGGKnowledge()
    enrich = lambda f, p: p.items.extend(kb.evidence(f, k=1, language="python"))  # noqa: E731
    root = BENCH / "testcode"
    packs_plain = build_packs(findings, root, enrich, dataflow=False)
    packs_ast = build_packs(findings, root, enrich, dataflow=True)
    n_with = sum(1 for f in findings if any(e.kind == "dataflow" for e in packs_ast[f.id].items))
    print(f"bằng chứng AST có ở {n_with}/{len(findings)} cảnh báo", flush=True)
    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    out = ROOT / f"artifacts/aegis_v3/ast_s2_{which}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "truth.json").write_text(json.dumps({f.id: truth[f.id] for f in findings}), encoding="utf-8")
    spec = {"S1_ast": (SingleLLM(llm), packs_ast),
            "S2": (AgentWithTools(llm, ToolBox(root)), packs_plain),
            "S2_ast": (AgentWithTools(llm, ToolBox(root)), packs_ast)}
    for name in arms:
        strat, packs = spec[name]
        v = triage_with(strat, findings, packs, "research", 0.0, 8,
                        lambda d, n, s=name: print(f"  [{s}] {d}/{n}", file=sys.stderr, flush=True))
        (out / f"{name}.json").write_text(json.dumps([x.model_dump(mode="json") for x in v.values()], ensure_ascii=False, indent=1), encoding="utf-8")
        print(name, "xong", flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or ["S1_ast", "S2", "S2_ast"])
