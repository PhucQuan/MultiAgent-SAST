"""Chấm lại Bảng 6.4 (OWASP Benchmark Python, phần test 887 ca) từ kết quả gốc đã lưu.

Đầu vào:
- ketqua-owasp/python-test-findings.json.gz: mọi cảnh báo (Semgrep và bộ truy vết) của lượt chạy
  ngày 25/11/2026 kèm kết luận S1 của từng cảnh báo (cùng lượt với python-test-summary.json).
- expectedresults-0.1.csv của OWASP Benchmark Python (nhãn chuẩn).

Cả bốn cấu hình trong Bảng 6.4 được tính từ cùng một tệp, chỉ khác bộ lọc:
1. Semgrep chạy riêng: chỉ lấy cảnh báo của Semgrep, không lọc.
2. Semgrep + S1: cảnh báo của Semgrep mà S1 không loại.
3. Semgrep + truy vết, chưa lọc: mọi cảnh báo.
4. Cấu hình đầy đủ: mọi cảnh báo mà S1 không loại.

Một ca được tính là "bị báo" khi có ít nhất một cảnh báo mang đúng mã CWE của ca đó.

Chạy từ thư mục gốc của repository:
    python -I -X utf8 docs/thesis/nop-bai/minh-chung/cham-lai-owasp.py --bench D:/BenchmarkPython

Thêm --sarif <tệp> để chấm thêm một lượt Semgrep chạy độc lập (ngoài hệ thống) bằng cùng quy tắc.
"""
from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT))

from aegis.detect.sarif import parse_sarif  # noqa: E402
from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import load_expected  # noqa: E402

CASE_RE = re.compile(r"(BenchmarkTest\d+)")
NAMES = {
    "cmdi": "Chèn lệnh hệ điều hành", "codeinj": "Chèn mã", "deserialization": "Giải tuần tự không an toàn",
    "hash": "Băm yếu", "ldapi": "Chèn LDAP", "pathtraver": "Duyệt đường dẫn", "redirect": "Chuyển hướng mở",
    "securecookie": "Cookie thiếu cờ an toàn", "sqli": "Chèn SQL", "trustbound": "Vi phạm ranh giới tin cậy",
    "weakrand": "Số ngẫu nhiên yếu", "xpathi": "Chèn XPath", "xss": "XSS", "xxe": "XXE",
}
CONFIGS = [
    ("Semgrep chạy riêng", lambda f, v: f["engine"] == "semgrep"),
    ("Semgrep + S1", lambda f, v: f["engine"] == "semgrep" and v["label"] != "false_positive"),
    ("Semgrep + truy vết, chưa lọc", lambda f, v: True),
    ("Cấu hình đầy đủ (truy vết + đặc tả + S1)", lambda f, v: v["label"] != "false_positive"),
]


def score(names, expected, flagged):
    tp = fp = fn = tn = 0
    for n in names:
        hit, real = n in flagged, expected[n]["real"]
        tp += hit and real
        fn += (not hit) and real
        fp += hit and not real
        tn += (not hit) and not real
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return tp, fp, fn, tn, p, r, f1


def fmt(x):
    return f"{x:.3f}".replace(".", ",")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench", type=Path, default=Path("D:/BenchmarkPython"))
    ap.add_argument("--sarif", type=Path, help="SARIF của một lượt Semgrep chạy độc lập để chấm đối chiếu.")
    ap.add_argument("-o", "--output", type=Path, default=HERE / "ketqua-owasp" / "CHAM-LAI-OWASP.md")
    args = ap.parse_args()

    expected = load_expected(args.bench / "expectedresults-0.1.csv")
    _, test = split(sorted(expected))
    names = sorted(test)
    with gzip.open(HERE / "ketqua-owasp" / "python-test-findings.json.gz", "rt", encoding="utf-8") as fh:
        items = json.load(fh)

    def flagged_by(rule):
        out = set()
        for it in items:
            f, v = it["finding"], it["verdict"]
            case = CASE_RE.search(f["file"]).group(1)
            if case in test and rule(f, v) and f["cwe"] == expected[case]["cwe"]:
                out.add(case)
        return out

    flagged = {label: flagged_by(rule) for label, rule in CONFIGS}
    sarif_row = None
    if args.sarif:
        opener = gzip.open if args.sarif.suffix == ".gz" else open
        with opener(args.sarif, "rt", encoding="utf-8") as fh:
            raw = parse_sarif(json.load(fh), "semgrep")
        hits = set()
        for f in raw:
            m = CASE_RE.search(f.file)
            if m and m.group(1) in test and f.cwe == expected[m.group(1)]["cwe"]:
                hits.add(m.group(1))
        sarif_row = (f"Semgrep chạy độc lập ({args.sarif.name}, {len(raw)} cảnh báo)", hits)
    lines = ["# Chấm lại OWASP Benchmark Python, phần test 887 ca", "",
             f"Số ca: {len(names)} ({sum(expected[n]['real'] for n in names)} có lỗ hổng, "
             f"{sum(not expected[n]['real'] for n in names)} an toàn). Số cảnh báo trong tệp gốc: {len(items)}.", "",
             "## Tổng hợp bốn cấu hình", "",
             "| Cấu hình | TP | FP | FN | TN | Precision | Recall | F1 |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for label, _ in CONFIGS:
        tp, fp, fn, tn, p, r, f1 = score(names, expected, flagged[label])
        lines.append(f"| {label} | {tp} | {fp} | {fn} | {tn} | {fmt(p)} | {fmt(r)} | {fmt(f1)} |")
    if sarif_row:
        tp, fp, fn, tn, p, r, f1 = score(names, expected, sarif_row[1])
        lines.append(f"| {sarif_row[0]} | {tp} | {fp} | {fn} | {tn} | {fmt(p)} | {fmt(r)} | {fmt(f1)} |")

    groups = defaultdict(list)
    for n in names:
        groups[expected[n]["category"]].append(n)
    base, full = CONFIGS[0][0], CONFIGS[3][0]
    lines += ["", "## Theo nhóm lỗi: Semgrep chạy riêng so với cấu hình đầy đủ", "",
              "| Nhóm lỗi | CWE | Số ca (lỗi/an toàn) | Semgrep TP/FP/FN | Semgrep F1 | Đầy đủ TP/FP/FN | Đầy đủ F1 |",
              "|---|---|---|---|---:|---|---:|"]
    for cat in sorted(groups, key=lambda c: NAMES.get(c, c)):
        cases = groups[cat]
        real = sum(expected[n]["real"] for n in cases)
        b = score(cases, expected, flagged[base])
        a = score(cases, expected, flagged[full])
        lines.append(f"| {NAMES.get(cat, cat)} | {expected[cases[0]]['cwe']} | {real}/{len(cases) - real} | "
                     f"{b[0]}/{b[1]}/{b[2]} | {fmt(b[6])} | {a[0]}/{a[1]}/{a[2]} | {fmt(a[6])} |")

    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
