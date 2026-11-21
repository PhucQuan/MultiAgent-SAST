"""Phân tích sâu kết quả benchmark: khoảng tin cậy, recall đầu-cuối, đường cong ngưỡng τ, từng loại lỗi.

Chạy sau scripts/rerun_failed_verdicts.py. Chỉ đọc kết quả đã có, không gọi LLM.
"""
from __future__ import annotations

import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import build_cases, load_expected  # noqa: E402

BENCH = Path("D:/BenchmarkPython")
OUT = ROOT / "artifacts/aegis_v3/bench_test120"
FAILED = "LLM trả về không parse được"


def load(name):
    f = OUT / "verdicts" / f"{name}.rerun.json"
    if not f.exists():
        f = OUT / "verdicts" / f"{name}.json"
    return {v["finding_id"]: v for v in json.loads(f.read_text(encoding="utf-8"))}


def metrics(ids, truth, lab):
    tp = sum(1 for i in ids if truth[i] and lab[i] != "false_positive")
    fp = sum(1 for i in ids if not truth[i] and lab[i] != "false_positive")
    fn = sum(1 for i in ids if truth[i] and lab[i] == "false_positive")
    tn = sum(1 for i in ids if not truth[i] and lab[i] == "false_positive")
    d = lambda a, b: a / b if b else 0.0  # noqa: E731
    return {"precision": d(tp, tp + fp), "fp_reduction": d(tn, tn + fp), "recall_loss": d(fn, tp + fn),
            "abstain": d(sum(1 for i in ids if lab[i] == "abstain"), len(ids))}


def boot(ids, truth, lab, n=2000, seed=11):
    rng = random.Random(seed)
    acc = defaultdict(list)
    for _ in range(n):
        s = [rng.choice(ids) for _ in ids]
        for k, v in metrics(s, truth, lab).items():
            acc[k].append(v)
    return {k: (sorted(v)[int(0.025 * n)], sorted(v)[int(0.975 * n)]) for k, v in acc.items()}


def main():
    expected = load_expected(next(BENCH.glob("expectedresults*.csv")))
    findings, truth, _, cat_of = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", expected)
    _, test = split(sorted(expected))
    test = set(test)

    # recall của riêng Semgrep trên toàn tập thi (mẫu số: mọi lỗ hổng thật của tập thi)
    real_test = {n for n in test if expected[n]["real"]}
    found = {i.split(":")[0] for i, r in truth.items() if r and i.split(":")[0] in test}
    semgrep_recall = len(found) / len(real_test)
    fake_all = sum(1 for i, r in truth.items() if not r and i.split(":")[0] in test)
    real_all = sum(1 for i, r in truth.items() if r and i.split(":")[0] in test)

    out = {"semgrep_test": {"real_tests": len(real_test), "found": len(found), "recall": semgrep_recall,
                            "findings_real": real_all, "findings_fake": fake_all,
                            "precision": real_all / (real_all + fake_all)}, "strategies": {}}
    names = [n for n in ("S1_single", "S3_court", "S4_abstain(S3_court,tau=0.8)") if (OUT / "verdicts" / f"{n}.json").exists()]
    for name in names:
        v = load(name)
        ids = sorted(v)
        lab = {i: v[i]["label"] for i in ids}
        m = metrics(ids, truth, lab)
        ci = boot(ids, truth, lab)
        calls = sum(x["llm_calls"] for x in v.values())
        out["strategies"][name] = {
            "n": len(ids), **m, "ci": ci,
            "unparsable": sum(1 for x in v.values() if x["reasoning"].startswith(FAILED)) / len(ids),
            "ungrounded_downgrades": sum(1 for x in v.values() if "ungrounded_fp_downgraded" in x["policy_events"]),
            "tokens_per_finding": sum(x["prompt_tokens"] + x["completion_tokens"] for x in v.values()) / len(ids),
            "calls": calls,
            "recall_end_to_end": semgrep_recall * (1 - m["recall_loss"]),
        }
        # đường cong ngưỡng
        curve = []
        for tau in (0.80, 0.85, 0.90, 0.95, 0.99):
            lab2 = {i: ("abstain" if lab[i] == "false_positive" and v[i]["confidence"] < tau else lab[i]) for i in ids}
            mm = metrics(ids, truth, lab2)
            curve.append({"tau": tau, **mm})
        out["strategies"][name]["tau_curve"] = curve
        # theo loại lỗi
        pc = defaultdict(lambda: Counter())
        for i in ids:
            c = cat_of[i]
            pc[c]["fake" if not truth[i] else "real"] += 1
            if not truth[i] and lab[i] == "false_positive":
                pc[c]["fake_removed"] += 1
            if truth[i] and lab[i] == "false_positive":
                pc[c]["real_lost"] += 1
        out["strategies"][name]["by_category"] = {c: dict(x) for c, x in sorted(pc.items())}
    # thử bỏ sổ tay: cùng ngân sách 4096 token, cùng 121 cảnh báo
    abl_file = OUT / "ablation_s1_khong_so_tay.json"
    with4096 = OUT / "verdicts" / "S1_single.4096.json"
    if abl_file.exists() and with4096.exists():
        a = {v["finding_id"]: v for v in json.loads(abl_file.read_text(encoding="utf-8"))["verdicts"]}
        b = {v["finding_id"]: v for v in json.loads(with4096.read_text(encoding="utf-8"))}
        ids = sorted(a)
        res = {}
        for tag, v in (("khong_so_tay", a), ("co_so_tay", b)):
            lab = {i: v[i]["label"] for i in ids}
            res[tag] = {**metrics(ids, truth, lab), "ci": boot(ids, truth, lab),
                        "unparsable": sum(1 for x in v.values() if x["reasoning"].startswith(FAILED)) / len(ids)}
        out["ablation_so_tay"] = res
    (OUT / "analysis.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "strategies"}, ensure_ascii=False))
    for n, s in out["strategies"].items():
        print(n, {k: (round(v, 3) if isinstance(v, float) else v) for k, v in s.items() if k not in ("ci", "tau_curve", "by_category")})
        print("  CI", {k: (round(a, 3), round(b, 3)) for k, (a, b) in s["ci"].items()})
        for c in s["tau_curve"]:
            print("  tau", c["tau"], round(c["fp_reduction"], 3), round(c["recall_loss"], 3), round(c["abstain"], 3))


if __name__ == "__main__":
    main()
