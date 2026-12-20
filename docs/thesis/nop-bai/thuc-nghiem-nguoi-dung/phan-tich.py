"""Analyse the user study data sheet (ghi-du-lieu.csv) and print a Markdown summary.

Usage:
    python -I -X utf8 phan-tich.py ghi-du-lieu.csv dap-an.csv > ket-qua.md

ghi-du-lieu.csv: one row per participant x condition (see mau-ghi-du-lieu.csv for the columns).
  - set: which study set (1 or 2) the participant used in this condition
  - t2_answers: the 12 labels the participant gave, as case_id=real|fp separated by ';'
  - sus1..sus10: 1-5, only filled on the row of the condition the participant finished last (or both)
Nothing is invented: an empty cell stays empty and is left out of the averages, and n is printed per cell.
"""
from __future__ import annotations

import csv
import statistics
import sys


def sus_score(items: list[int]) -> float:
    # Brooke (1996): odd items contribute (x-1), even items (5-x); sum x 2.5 -> 0..100.
    return sum((x - 1) if i % 2 == 0 else (5 - x) for i, x in enumerate(items)) * 2.5


def _num(v: str) -> float | None:
    v = (v or "").strip()
    return float(v) if v else None


def _fmt(vals: list[float]) -> str:
    if not vals:
        return "—"
    if len(vals) == 1:
        return f"{vals[0]:.1f} (n=1)"
    return f"{statistics.mean(vals):.1f} ± {statistics.stdev(vals):.1f} (n={len(vals)})"


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    with open(sys.argv[2], encoding="utf-8") as fh:
        keys: dict[str, dict[str, bool]] = {}
        for r in csv.DictReader(fh):
            keys.setdefault(r["set"].strip(), {})[r["case_id"]] = r["real_vulnerability"] == "true"
    with open(sys.argv[1], encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if (r.get("participant") or "").strip()]

    by_cond: dict[str, dict[str, list[float]]] = {}
    sus_all: list[float] = []
    for r in rows:
        c = by_cond.setdefault(r["condition"].strip().upper(), {"t1": [], "t2": [], "t3": [], "wrong": [], "missed_real": [],
                                                                 "slips": [], "sus": []})
        for k in ("t1", "t2", "t3"):
            v = _num(r.get(f"{k}_seconds", ""))
            if v is not None:
                c[k].append(v)
        v = _num(r.get("ui_slips", ""))
        if v is not None:
            c["slips"].append(v)
        answers = {}
        for part in (r.get("t2_answers") or "").split(";"):
            if "=" in part:
                cid, lab = part.split("=", 1)
                answers[cid.strip()] = lab.strip().lower() == "real"
        key = keys.get((r.get("set") or "").strip(), {})
        if answers and key:
            c["wrong"].append(sum(1 for cid, real in key.items() if cid in answers and answers[cid] != real)
                              + sum(1 for cid in key if cid not in answers))
            c["missed_real"].append(sum(1 for cid, real in key.items() if real and not answers.get(cid, False)))
        items = [_num(r.get(f"sus{i}", "")) for i in range(1, 11)]
        if all(x is not None for x in items):
            s = sus_score([int(x) for x in items])
            c["sus"].append(s)
            sus_all.append(s)

    people = {r["participant"].strip() for r in rows}
    print(f"# Kết quả thực nghiệm người dùng\n\nSố người tham gia: {len(people)}. Số dòng dữ liệu: {len(rows)}.\n")
    print("| Điều kiện | T1 chạy quét (s) | T2 phân loại 12 cảnh báo (s) | T2 phân loại sai (/12) | Bỏ sót lỗ hổng thật (/6) "
          "| T3 đề xuất sửa + xuất SARIF (s) | Lỗi thao tác | SUS (0–100) |")
    print("|---|---|---|---|---|---|---|---|")
    for cond in sorted(by_cond):
        c = by_cond[cond]
        label = {"A": "A — danh sách Semgrep thô", "B": "B — Aegis"}.get(cond, cond)
        print(f"| {label} | {_fmt(c['t1'])} | {_fmt(c['t2'])} | {_fmt(c['wrong'])} | {_fmt(c['missed_real'])} | "
              f"{_fmt(c['t3'])} | {_fmt(c['slips'])} | {_fmt(c['sus'])} |")
    if sus_all:
        print(f"\nSUS chung: {_fmt(sus_all)}. Mốc tham chiếu thường dùng: 68 là mức trung bình (Sauro, 2011).")
    if len(people) < 5:
        print(f"\n> Cảnh báo: mới có {len(people)} người; kế hoạch cần ít nhất 5.")
    print("\nVới cỡ mẫu nhỏ như vậy, chỉ nên mô tả xu hướng, không kết luận ý nghĩa thống kê.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
