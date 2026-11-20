"""Đánh giá S1, S3, S5 trên TOÀN BỘ tập thi (254 cảnh báo) = mẫu 121 đã chạy + phần còn lại.

S5 tính từ kết luận S1/S3 đã có (không gọi thêm LLM). Ngưỡng theta = 0,8 đã chọn trên tập luyện, không chỉnh lại.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from analyze_bench import FAILED, boot, metrics  # noqa: E402
from cascade_eval import cascade, tk  # noqa: E402
from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import build_cases, load_expected  # noqa: E402

BENCH = Path("D:/BenchmarkPython")
SAMPLE = ROOT / "artifacts/aegis_v3/bench_test120/verdicts"
REST = ROOT / "artifacts/aegis_v3/bench_test_rest"
OUT = ROOT / "artifacts/aegis_v3/bench_test_full"
THETA = 0.8


def load_all(name):
    a = {v["finding_id"]: v for v in json.loads((SAMPLE / f"{name}.rerun.json").read_text(encoding="utf-8"))}
    b = {v["finding_id"]: v for v in json.loads((REST / f"{name}.json").read_text(encoding="utf-8"))}
    assert not (set(a) & set(b)), "mẫu và phần còn lại bị trùng"
    return {**a, **b}


def main():
    expected = load_expected(next(BENCH.glob("expectedresults*.csv")))
    findings, truth, _, cat_of = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", expected)
    _, test = split(sorted(expected))
    test = set(test)
    ids = sorted(f.id for f in findings if f.id.split(":")[0] in test)
    truth = {i: truth[i] for i in ids}
    s1, s3 = load_all("S1_single"), load_all("S3_court")
    assert set(s1) == set(ids) == set(s3), (len(s1), len(s3), len(ids))
    n_real = sum(truth.values())
    real_tests = {n for n in test if expected[n]["real"]}
    found = {i.split(":")[0] for i, r in truth.items() if r}
    sem_recall = len(found) / len(real_tests)

    res = {"n": len(ids), "n_real": n_real, "n_fake": len(ids) - n_real,
           "semgrep": {"precision": n_real / len(ids), "recall": sem_recall, "found": len(found), "real_tests": len(real_tests)}}
    for name, v in (("S1", s1), ("S3", s3)):
        lab = {i: v[i]["label"] for i in ids}
        m = metrics(ids, truth, lab)
        res[name] = {**m, "ci": boot(ids, truth, lab), "tokens": sum(tk(v[i]) for i in ids) / len(ids),
                     "unparsable": sum(1 for i in ids if v[i]["reasoning"].startswith(FAILED)) / len(ids),
                     "recall_end_to_end": sem_recall * (1 - m["recall_loss"])}
    curve = []
    for th in (0.8, 0.85, 0.9, 0.95, 0.98, 1.01):
        m, lab, _ = cascade(s1, s3, truth, th)
        curve.append({"theta": th, **m})
        if th == THETA:
            res["S5"] = {**m, "ci": boot(ids, truth, lab), "recall_end_to_end": sem_recall * (1 - m["recall_loss"])}
    res["theta_curve"] = curve
    # theo loại lỗi (S5)
    _, lab5, _ = cascade(s1, s3, truth, THETA)
    # so sánh cặp: cùng một mẫu bootstrap cho cả hai cách lọc nên khoảng tin cậy của HIỆU hẹp hơn so sánh hai khoảng riêng
    import random

    lab1, lab3 = {i: s1[i]["label"] for i in ids}, {i: s3[i]["label"] for i in ids}

    def paired(la, lb, key, n=2000, seed=5):
        rng, d = random.Random(seed), []
        for _ in range(n):
            s = [rng.choice(ids) for _ in ids]
            d.append(metrics(s, truth, la)[key] - metrics(s, truth, lb)[key])
        d.sort()
        return {"diff": metrics(ids, truth, la)[key] - metrics(ids, truth, lb)[key], "ci": (d[int(0.025 * n)], d[int(0.975 * n)])}

    res["paired"] = {"S5_vs_S1_fp_reduction": paired(lab5, lab1, "fp_reduction"), "S1_vs_S3_fp_reduction": paired(lab1, lab3, "fp_reduction"),
                     "S5_vs_S3_fp_reduction": paired(lab5, lab3, "fp_reduction"), "S3_vs_S1_recall_loss": paired(lab3, lab1, "recall_loss")}
    res["lost_real"] = {"S1": sum(1 for i in ids if truth[i] and lab1[i] == "false_positive"),
                        "S3": sum(1 for i in ids if truth[i] and lab3[i] == "false_positive"),
                        "S5": sum(1 for i in ids if truth[i] and lab5[i] == "false_positive")}
    cat = {}
    for i in ids:
        c = cat.setdefault(cat_of[i], {"fake": 0, "removed": 0, "real": 0, "lost": 0})
        c["real" if truth[i] else "fake"] += 1
        if lab5[i] == "false_positive":
            c["lost" if truth[i] else "removed"] += 1
    res["by_category_S5"] = cat
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "analysis_full.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    f = lambda x: f"{x * 100:.1f}%"  # noqa: E731
    print(f"toàn tập thi: {len(ids)} cảnh báo ({n_real} thật, {len(ids) - n_real} sai); Semgrep Recall {sem_recall:.3f} ({len(found)}/{len(real_tests)})")
    for k in ("S1", "S3", "S5"):
        r = res[k]
        tkn = r.get("tokens", r.get("tokens"))
        print(f"{k}: giảm sai {f(r['fp_reduction'])} (CI {f(r['ci']['fp_reduction'][0])}–{f(r['ci']['fp_reduction'][1])}), loại nhầm {f(r['recall_loss'])} "
              f"(CI {f(r['ci']['recall_loss'][0])}–{f(r['ci']['recall_loss'][1])}), P {r['precision']:.3f}, chuyển người xem {f(r['abstain'])}, "
              f"token {tkn:,.0f}, recall đầu-cuối {r['recall_end_to_end']:.3f}")
    print("S5 chuyển hội đồng:", f(res["S5"]["escalated"]), "| không đọc được S1/S3:", f(res["S1"]["unparsable"]), f(res["S3"]["unparsable"]))
    for c in curve:
        print("theta", c["theta"], f(c["fp_reduction"]), f(c["recall_loss"]), f(c["abstain"]), f"{c['tokens']:,.0f}", f(c["escalated"]))


if __name__ == "__main__":
    main()
