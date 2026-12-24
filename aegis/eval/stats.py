"""Khoảng tin cậy và kiểm định cặp cho bảng so sánh strategy (không gọi LLM, chỉ đọc verdict đã lưu).

Đơn vị lấy mẫu là một trường hợp của benchmark: mỗi finding của detector, cộng thêm mỗi lỗ hổng thật mà detector
không bắt được (luôn là FN, giữ đúng mẫu số của recall). Mọi strategy được tính trên CÙNG một mẫu bootstrap (paired),
nên khoảng tin cậy của hiệu số phản ánh đúng biến thiên khi so hai strategy trên cùng dữ liệu.

    python -m aegis.eval.stats artifacts/aegis_v3/owasp_multiengine_heldout_test \
        --expected D:/BenchmarkPython/expectedresults-0.1.csv --split test
"""
from __future__ import annotations

import argparse
import json
import math
import random
from pathlib import Path

from .metrics import split

_FP = "false_positive"


def _metrics(rows: list[tuple[bool, bool | None]]) -> dict[str, float]:
    """rows: (thật?, giữ lại?) với giữ lại = None cho lỗ hổng detector bỏ sót."""
    tp = fp = tn = missed = 0
    for real, kept in rows:
        if kept is None:
            missed += 1
        elif real:
            tp += kept
            missed += not kept
        elif kept:
            fp += 1
        else:
            tn += 1
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + missed) if tp + missed else 0.0
    return {"precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
            "fp_reduction": tn / (fp + tn) if fp + tn else 0.0}


def _percentile(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    k = (len(xs) - 1) * q
    lo, hi = math.floor(k), math.ceil(k)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def mcnemar_exact(b: int, c: int) -> float:
    """p hai phía của kiểm định McNemar chính xác (binomial) với b, c là số cặp bất đồng."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def paired_bootstrap(truth: dict[str, bool], kept: dict[str, dict[str, bool]], missed: int,
                     n_boot: int = 10000, seed: int = 0, alpha: float = 0.05,
                     pairs: list[tuple[str, str]] | None = None) -> dict:
    """truth[id] = lỗ hổng thật; kept[strategy][id] = finding còn sau triage; missed = lỗ hổng thật detector bỏ sót."""
    ids = sorted(truth)
    units = [(i, truth[i]) for i in ids] + [(None, True)] * missed
    names = list(kept)
    pairs = pairs or [(a, b) for k, a in enumerate(names) for b in names[k + 1:]]

    def rows(sample, s):
        return [(real, None if i is None else kept[s].get(i, True)) for i, real in sample]

    point = {s: _metrics(rows(units, s)) for s in names}
    rng = random.Random(seed)
    draws = {s: {m: [] for m in point[s]} for s in names}
    diffs = {f"{b}-{a}": {m: [] for m in point[a]} for a, b in pairs}
    n = len(units)
    for _ in range(n_boot):
        sample = [units[rng.randrange(n)] for _ in range(n)]
        cur = {s: _metrics(rows(sample, s)) for s in names}
        for s in names:
            for m, v in cur[s].items():
                draws[s][m].append(v)
        for a, b in pairs:
            for m in cur[a]:
                diffs[f"{b}-{a}"][m].append(cur[b][m] - cur[a][m])

    lo, hi = alpha / 2, 1 - alpha / 2
    out = {"n_units": n, "n_findings": len(ids), "missed": missed, "n_boot": n_boot, "seed": seed, "alpha": alpha,
           "strategies": {}, "differences": {}}
    for s in names:
        out["strategies"][s] = {m: {"point": point[s][m], "lo": _percentile(v, lo), "hi": _percentile(v, hi)}
                                for m, v in draws[s].items()}
    for a, b in pairs:
        key = f"{b}-{a}"
        correct_a = {i: kept[a].get(i, True) == truth[i] for i in ids}
        correct_b = {i: kept[b].get(i, True) == truth[i] for i in ids}
        only_a = sum(correct_a[i] and not correct_b[i] for i in ids)
        only_b = sum(correct_b[i] and not correct_a[i] for i in ids)
        out["differences"][key] = {
            **{m: {"point": point[b][m] - point[a][m], "lo": _percentile(v, lo), "hi": _percentile(v, hi)}
               for m, v in diffs[key].items()},
            "mcnemar": {"only_first_correct": only_a, "only_second_correct": only_b, "p": mcnemar_exact(only_a, only_b)},
        }
    return out


def load_run(run_dir: Path, expected_csv: Path, which: str = "test") -> tuple[dict[str, bool], dict[str, dict[str, bool]], int]:
    """Đọc verdicts/*.json của một lượt `aegis bench owasp-python` và dựng lại truth/kept/missed như khi chấm."""
    from .owasp import load_expected

    expected = load_expected(expected_csv)
    dev, test = split(sorted(expected))
    chosen = {"dev": set(dev), "test": set(test), "all": set(expected)}[which]
    kept: dict[str, dict[str, bool]] = {}
    truth: dict[str, bool] = {}
    for p in sorted((run_dir / "verdicts").glob("*.json")):
        verdicts = json.loads(p.read_text(encoding="utf-8"))
        kept[p.stem] = {v["finding_id"]: v["label"] != _FP for v in verdicts}
        for v in verdicts:
            name, cwe = v["finding_id"].split(":", 1)
            truth[v["finding_id"]] = expected[name]["real"] and expected[name]["cwe"] == cwe
    found_real = {i.split(":")[0] for i, r in truth.items() if r}
    missed = sum(1 for n in chosen if expected[n]["real"] and n not in found_real)
    return truth, kept, missed


def to_markdown(res: dict) -> str:
    f = lambda d: f"{d['point']:.3f} [{d['lo']:.3f}, {d['hi']:.3f}]"  # noqa: E731
    sf = lambda d: f"{d['point']:+.3f} [{d['lo']:+.3f}, {d['hi']:+.3f}]"  # noqa: E731
    pct = int(round((1 - res["alpha"]) * 100))
    lines = [f"Paired bootstrap, {res['n_boot']} resamples (seed {res['seed']}), {pct}% percentile intervals; "
             f"{res['n_findings']} findings + {res['missed']} missed real cases = {res['n_units']} units.", "",
             "| Strategy | Precision | Recall | F1 | FP removed |", "|---|---|---|---|---|"]
    for s, m in res["strategies"].items():
        lines.append(f"| {s} | {f(m['precision'])} | {f(m['recall'])} | {f(m['f1'])} | {f(m['fp_reduction'])} |")
    lines += ["", "| Difference | ΔPrecision | ΔF1 | ΔFP removed | McNemar (b, c, p) |", "|---|---|---|---|---|"]
    for k, d in res["differences"].items():
        mc = d["mcnemar"]
        lines.append(f"| {k} | {sf(d['precision'])} | {sf(d['f1'])} | {sf(d['fp_reduction'])} | "
                     f"{mc['only_first_correct']}, {mc['only_second_correct']}, p={mc['p']:.2g} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bootstrap CI + McNemar for a saved OWASP benchmark run")
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--expected", type=Path, required=True)
    ap.add_argument("--split", choices=["dev", "test", "all"], default="test")
    ap.add_argument("--n-boot", type=int, default=10000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--pairs", nargs="*", default=None, help="pairs as A:B (B-A is reported)")
    a = ap.parse_args(argv)
    truth, kept, missed = load_run(a.run_dir, a.expected, a.split)
    pairs = [tuple(p.split(":", 1)) for p in a.pairs] if a.pairs else None
    res = paired_bootstrap(truth, kept, missed, n_boot=a.n_boot, seed=a.seed, pairs=pairs)
    (a.run_dir / "ci.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    md = to_markdown(res)
    (a.run_dir / "ci.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
