"""Đo ý kiến thứ hai trên OWASP BenchmarkPython: detector -> LLM triage theo lô -> ý kiến thứ hai.

Mỗi bước ghi precision, recall, F1 và số lỗ hổng thật bị mất, kèm khoảng tin cậy bootstrap ghép cặp và McNemar.

    python scripts/eval_second_opinion.py run --split dev --root D:/BenchmarkPython --out dev.json
    python scripts/eval_second_opinion.py report dev.json          # tính lại thống kê, không gọi LLM
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.eval.stats import paired_bootstrap, to_markdown  # noqa: E402

STAGES = ("detector", "batch triage", "second opinion")


def run(root: Path, which: str, sarif: Path, workers: int) -> dict:
    from aegis.detect.bandit import BanditDetector
    from aegis.eval.metrics import split
    from aegis.eval.owasp import build_cases, load_expected
    from aegis.llm.client import OpenAICompatLLM
    from aegis.trace import Surface
    from aegis.triage.batch import BatchTriage
    from aegis.triage.policy import apply_policy
    from aegis.triage.second_opinion import SecondOpinion
    from aegis.triage.strategies.agent_tools import RouteVerifier, ToolBox

    code = root / "testcode"
    expected = load_expected(next(root.glob("expectedresults*.csv")))
    dev, test = split(sorted(expected))
    chosen = set(dev if which == "dev" else test)
    findings, truth, _, _ = build_cases(sarif, expected, BanditDetector().run(str(code)))
    findings = [f for f in findings if f.id.split(":")[0] in chosen]
    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    started, packs = time.time(), {}
    first = BatchTriage(llm, code, size=8).run(
        findings, lambda v, f, pack: apply_policy(v, f, pack, "product"), workers=workers, packs=packs)
    second, stats = SecondOpinion(llm, code, Surface(code), tiebreaker=RouteVerifier(llm, ToolBox(code))).run(
        first, packs, workers=workers)
    return {
        "split": which, "model": llm.model, "seconds": round(time.time() - started),
        "real_cases": sum(expected[name]["real"] for name in chosen), "stats": dict(stats),
        "tokens": [llm.usage.prompt_tokens, llm.usage.completion_tokens, llm.usage.calls],
        "verdicts": [[f.id, truth[f.id], a.label.value, b.label.value, b.policy_events]
                     for (f, a), (_, b) in zip(first, second, strict=True)],
    }


def report(result: dict, n_boot: int) -> str:
    truth = {row[0]: row[1] for row in result["verdicts"]}
    kept = {
        STAGES[0]: dict.fromkeys(truth, True),
        STAGES[1]: {row[0]: row[2] != "false_positive" for row in result["verdicts"]},
        STAGES[2]: {row[0]: row[3] != "false_positive" for row in result["verdicts"]},
    }
    missed = result["real_cases"] - sum(truth.values())
    lost = [i for i in truth if truth[i] and not kept[STAGES[2]][i]]
    res = paired_bootstrap(truth, kept, missed, n_boot=n_boot,
                           pairs=[(STAGES[1], STAGES[0]), (STAGES[2], STAGES[1]), (STAGES[2], STAGES[0])])
    return to_markdown(res) + f"\n\nReal vulnerabilities dismissed: {len(lost)} ({', '.join(lost) or 'none'})"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--root", type=Path, required=True, help="OWASP BenchmarkPython checkout")
    r.add_argument("--split", choices=["dev", "test"], default="dev")
    r.add_argument("--sarif", type=Path, default=ROOT / "artifacts" / "aegis_v3" / "semgrep_owasp_py.sarif")
    r.add_argument("--workers", type=int, default=8)
    r.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("report")
    p.add_argument("result", type=Path)
    p.add_argument("--n-boot", type=int, default=10000)
    a = ap.parse_args()
    if a.cmd == "run":
        result = run(a.root, a.split, a.sarif, a.workers)
        a.out.write_text(json.dumps(result, indent=1), encoding="utf-8")
        print(report(result, 2000))
    else:
        print(report(json.loads(a.result.read_text(encoding="utf-8")), a.n_boot))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
