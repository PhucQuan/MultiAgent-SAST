"""Đánh giá S5 (S1 trước, hội đồng cho ca chưa chắc).

Ngưỡng theta chọn trên mẫu TẬP LUYỆN; sau đó áp nguyên ngưỡng đó lên tập thi, không chỉnh lại.
Dùng lại verdict đã có của S1 và S3 nên không gọi thêm LLM: mỗi ca nhận kết luận của S1 nếu S1 chắc,
ngược lại nhận kết luận của S3, và chi phí = token S1 + (token S3 nếu có chuyển).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from analyze_bench import boot, load, metrics  # noqa: E402
from aegis.eval.owasp import build_cases, load_expected  # noqa: E402

BENCH = Path("D:/BenchmarkPython")
DEV = ROOT / "artifacts/aegis_v3/bench_dev60"
OUT = ROOT / "artifacts/aegis_v3/bench_test120"
THETAS = (0.80, 0.85, 0.90, 0.95, 0.98, 1.01)  # 1.01 = chuyển mọi ca (tức S3 + chi phí S1)


def tk(v):
    return v["prompt_tokens"] + v["completion_tokens"]


def cascade(s1, s3, truth, theta):
    ids = sorted(s1)
    lab, tok, esc = {}, 0, 0
    for i in ids:
        a, b = s1[i], s3[i]
        t = tk(a)
        if a["label"] == "abstain" or a["confidence"] < theta:
            esc += 1
            t += tk(b)
            lab[i] = b["label"]
        else:
            lab[i] = a["label"]
        tok += t
    m = metrics(ids, truth, lab)
    m.update(escalated=esc / len(ids), tokens=tok / len(ids), n=len(ids))
    return m, lab, ids


def main():
    # ---- tập luyện: chọn theta
    dev_truth = json.loads((DEV / "truth.json").read_text(encoding="utf-8"))
    d1 = {v["finding_id"]: v for v in json.loads((DEV / "S1_single.json").read_text(encoding="utf-8"))}
    d3 = {v["finding_id"]: v for v in json.loads((DEV / "S3_court.json").read_text(encoding="utf-8"))}
    dev_rows = []
    for th in THETAS:
        m, _, _ = cascade(d1, d3, dev_truth, th)
        dev_rows.append({"theta": th, **m})
    ok = [r for r in dev_rows if r["recall_loss"] == 0 and r["theta"] <= 1.0] or [r for r in dev_rows if r["theta"] <= 1.0]
    best = sorted(ok, key=lambda r: (-r["fp_reduction"], r["tokens"]))[0]["theta"]

    # ---- tập thi: áp ngưỡng đã chọn
    exp = load_expected(next(BENCH.glob("expectedresults*.csv")))
    _, truth, _, _ = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", exp)
    t1, t3 = load("S1_single"), load("S3_court")
    test_rows = []
    for th in THETAS:
        m, _, _ = cascade(t1, t3, truth, th)
        test_rows.append({"theta": th, **m})
    m, lab, ids = cascade(t1, t3, truth, best)
    out = {"theta_chon_tren_tap_luyen": best, "dev": dev_rows, "test_tat_ca_theta": test_rows,
           "test_chon": {**m, "ci": boot(ids, truth, lab)},
           "s1_test": {**metrics(sorted(t1), truth, {i: v["label"] for i, v in t1.items()}), "tokens": sum(map(tk, t1.values())) / len(t1)},
           "s3_test": {**metrics(sorted(t3), truth, {i: v["label"] for i, v in t3.items()}), "tokens": sum(map(tk, t3.values())) / len(t3)}}
    out["dev_s1"] = metrics(sorted(d1), dev_truth, {i: v["label"] for i, v in d1.items()})
    out["dev_s3"] = metrics(sorted(d3), dev_truth, {i: v["label"] for i, v in d3.items()})
    (OUT / "cascade.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print("dev n =", len(d1), "| số lỗi thật trong mẫu luyện =", sum(dev_truth.values()))
    for r in dev_rows:
        print("dev ", {k: round(v, 3) for k, v in r.items()})
    print("theta chọn trên tập luyện:", best)
    for r in test_rows:
        print("test", {k: round(v, 3) for k, v in r.items()})
    print("test (theta đã chọn) CI giảm sai:", [round(x, 3) for x in out["test_chon"]["ci"]["fp_reduction"]])


if __name__ == "__main__":
    main()
