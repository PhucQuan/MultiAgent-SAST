"""Dựng bảng scorecard kiểu OWASP Benchmark từ summary.json: TPR, FPR, Score = TPR - FPR theo từng loại lỗi."""
import json
import sys


def table(path, title):
    s = json.load(open(path, encoding="utf-8"))
    rows = []
    for name, c in sorted(s["by_category"].items()):
        pos, neg = c["tp"] + c["fn"], c["fp"] + c["tn"]
        tpr = c["tp"] / pos if pos else 0.0
        fpr = c["fp"] / neg if neg else 0.0
        rows.append((name, c["tp"], c["fn"], c["tn"], c["fp"], tpr, fpr, tpr - fpr))
    t = s["score"]
    pos, neg = t["tp"] + t["fn"], t["fp"] + t["tn"]
    tpr, fpr = t["tp"] / pos, t["fp"] / neg
    out = [f"### {title}", "", "| Loại lỗi | TP | FN | TN | FP | TPR | FPR | Score |", "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]:.1%} | {r[6]:.1%} | {r[7]:+.1%} |")
    out.append(f"| **Tổng** | {t['tp']} | {t['fn']} | {t['tn']} | {t['fp']} | {tpr:.1%} | {fpr:.1%} | **{tpr - fpr:+.1%}** |")
    out.append("")
    out.append(f"Precision {t['precision']:.3f}, Recall {t['recall']:.3f}, F1 {t['f1']:.3f}; {t['cases']} ca; Score = TPR − FPR (chuẩn OWASP).")
    return "\n".join(out)


if __name__ == "__main__":
    for _s in (sys.stdout, sys.stderr):
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(encoding="utf-8")
    for i in range(1, len(sys.argv), 2):
        print(table(sys.argv[i], sys.argv[i + 1]))
        print()
