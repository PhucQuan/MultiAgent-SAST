"""Eval harness: chạy nhiều strategy trên cùng tập finding + evidence, xuất bảng so sánh."""
from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..evidence.builder import build_evidence
from ..ir.models import EvidencePack, Finding, Label, Verdict
from ..triage.base import Strategy
from ..triage.policy import apply_policy
from .metrics import Scores, score


def build_packs(findings: list[Finding], root: str | Path,
                enrich: Callable[[Finding, EvidencePack], None] | None = None, dataflow: bool = False) -> dict[str, EvidencePack]:
    packs = {f.id: build_evidence(f, root, dataflow=dataflow) for f in findings}  # 1 lần, dùng chung => so sánh công bằng
    if enrich:
        for f in findings:
            enrich(f, packs[f.id])
    return packs


def triage_with(strat: Strategy, findings: list[Finding], packs: dict[str, EvidencePack], mode: str,
                min_fp_confidence: float, workers: int, progress: Callable[[int, int], None] | None = None) -> dict[str, Verdict]:
    done = [0]

    def one(f: Finding) -> tuple[str, Verdict]:
        try:
            v = strat.triage(f, packs[f.id])
        except Exception as e:  # noqa: BLE001 - fail-open: lỗi => giữ finding
            v = Verdict(finding_id=f.id, label=Label.ABSTAIN, strategy=strat.name, reasoning=f"error: {e}")
        done[0] += 1
        if progress and done[0] % 10 == 0:
            progress(done[0], len(findings))
        return f.id, apply_policy(v, f, packs[f.id], mode=mode, min_fp_confidence=min_fp_confidence)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        return dict(ex.map(one, findings))


def run_strategies(findings: list[Finding], truth: dict[str, bool], root: str | Path,
                   strategies: Iterable[Strategy], mode: str = "research", baseline_missed: int = 0,
                   min_fp_confidence: float = 0.0, verdict_dir: str | Path | None = None, workers: int = 1,
                   enrich: Callable[[Finding, EvidencePack], None] | None = None,
                   progress: Callable[[str, int, int], None] | None = None, dataflow: bool = False) -> dict[str, Scores]:
    packs = build_packs(findings, root, enrich, dataflow)
    results: dict[str, Scores] = {}
    for strat in strategies:
        cb = (lambda d, n, s=strat.name: progress(s, d, n)) if progress else None
        verdicts = triage_with(strat, findings, packs, mode, min_fp_confidence, workers, cb)
        results[strat.name] = score(truth, verdicts, baseline_missed)
        if verdict_dir:
            out = Path(verdict_dir)
            out.mkdir(parents=True, exist_ok=True)
            (out / f"{strat.name}.json").write_text(
                json.dumps([v.model_dump(mode="json") for v in verdicts.values()], ensure_ascii=False, indent=1),
                encoding="utf-8")
    return results


def to_markdown(results: dict[str, Scores]) -> str:
    head = "| Strategy | P | R | F1 | FP-red | Recall-loss | Abstain | Tok/finding | Calls |\n|---|---|---|---|---|---|---|---|---|\n"
    rows = [f"| {n} | {s.precision:.3f} | {s.recall:.3f} | {s.f1:.3f} | {s.fp_reduction:.3f} | "
            f"{s.recall_loss:.3f} | {s.abstain_rate:.3f} | {s.tokens_per_finding:.0f} | {s.llm_calls} |" for n, s in results.items()]
    return head + "\n".join(rows)
