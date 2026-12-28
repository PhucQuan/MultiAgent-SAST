"""So kết quả Semgrep chạy riêng với báo cáo của Aegis trên cùng một dự án.

    python scripts/compare_semgrep_aegis.py <semgrep.json> <thư mục out của aegis> [-o so-sanh.md]

Khớp theo (tệp, dòng). Cảnh báo Aegis bị loại là các cảnh báo có nhãn false_positive.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def _norm(path: str, root: str = "") -> str:
    path = path.replace("\\", "/")
    if root and path.lower().startswith(root.lower()):
        path = path[len(root):]
    return path.removeprefix("./").lstrip("/")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("semgrep_json")
    ap.add_argument("aegis_out")
    ap.add_argument("--root", default="", help="thư mục dự án đã quét, để đổi đường dẫn của Semgrep về dạng tương đối")
    ap.add_argument("-o", "--output", default=None)
    args = ap.parse_args()
    root = args.root.replace("\\", "/").rstrip("/") + "/" if args.root else ""

    sg = json.loads(Path(args.semgrep_json).read_text(encoding="utf-8"))
    sg_hits = {(_norm(r["path"], root), r["start"]["line"]): r["check_id"].rsplit(".", 1)[-1] for r in sg.get("results", [])}

    report = json.loads((Path(args.aegis_out) / "aegis-report.json").read_text(encoding="utf-8"))
    kept, dropped, engines = {}, {}, Counter()
    for item in report:
        f, v = item["finding"], item["verdict"]
        key = (_norm(f["file"], root), f["line"])
        engines[f.get("engine", "?")] += 1
        (dropped if v.get("label") == "false_positive" else kept)[key] = (f.get("cwe") or "-", f.get("engine", "?"), v.get("label"))

    both_kept = sg_hits.keys() & kept.keys()
    sg_dropped = sg_hits.keys() & dropped.keys()
    sg_only = sg_hits.keys() - kept.keys() - dropped.keys()
    aegis_only = kept.keys() - sg_hits.keys()

    lines = [
        "# Semgrep chạy riêng so với Aegis", "",
        "| Chỉ số | Số lượng |", "|---|---:|",
        f"| Semgrep chạy riêng: cảnh báo | {len(sg_hits)} |",
        f"| Aegis: tổng cảnh báo sau gộp | {len(kept) + len(dropped)} |",
        f"| Aegis: còn giữ | {len(kept)} |",
        f"| Aegis: bị loại (FP) | {len(dropped)} |",
        f"| Semgrep báo, Aegis vẫn giữ | {len(both_kept)} |",
        f"| Semgrep báo, Aegis loại | {len(sg_dropped)} |",
        f"| Semgrep báo, Aegis không có (luật bị lọc hoặc khác bộ luật) | {len(sg_only)} |",
        f"| Aegis giữ mà Semgrep không báo (truy vết, Bandit, luật khác) | {len(aegis_only)} |",
        "", "Theo bộ phát hiện của Aegis: " + ", ".join(f"{k} {n}" for k, n in engines.most_common()), "",
    ]
    for title, keys, src in (("Aegis loại so với Semgrep", sg_dropped, dropped),
                             ("Aegis giữ mà Semgrep không báo", aegis_only, kept),
                             ("Semgrep báo mà Aegis không có", sg_only, None)):
        lines += [f"## {title}", ""]
        for file, line in sorted(keys)[:200]:
            extra = f" {src[(file, line)][0]} ({src[(file, line)][1]}, {src[(file, line)][2]})" if src else f" {sg_hits[(file, line)]}"
            lines.append(f"- `{file}:{line}`{extra}")
        lines.append("")

    text = "\n".join(lines)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    print(text.split("\n## ")[0])


if __name__ == "__main__":
    main()
