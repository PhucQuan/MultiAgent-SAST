"""Run and score the default Aegis-SAST product pipeline on OWASP Benchmark Python.

Inputs: a local OWASP BenchmarkPython checkout containing testcode/ and
expectedresults-0.1.csv. By default, the checkout is datasets/BenchmarkPython.
Outputs: the unified scan report and OWASP-style score tables under reports/.

This evaluates the default deterministic product path: Aegis + Semgrep,
cross-engine merging, and the unified report/gate. Optional LLM discovery and
multi-agent triage are intentionally disabled because they need external model
credentials and are not part of the reproducible default score.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.orchestrator.pipeline import EnterpriseOptions, run_enterprise_scan  # noqa: E402
from scripts.score_owasp_benchmark import OWASP_CATEGORY_TO_FAMILY  # noqa: E402


CATEGORY_NAMES = {
    "cmdi": "Chèn lệnh hệ điều hành",
    "codeinj": "Chèn mã",
    "deserialization": "Giải tuần tự hóa không an toàn",
    "hash": "Thuật toán băm yếu",
    "ldapi": "Chèn truy vấn LDAP",
    "pathtraver": "Duyệt đường dẫn",
    "redirect": "Chuyển hướng mở",
    "securecookie": "Cookie thiếu thuộc tính bảo mật",
    "sqli": "Chèn truy vấn SQL",
    "trustbound": "Vượt ranh giới tin cậy",
    "weakrand": "Số ngẫu nhiên yếu",
    "xpathi": "Chèn biểu thức XPath",
    "xss": "Chèn mã kịch bản trên trang",
    "xxe": "Chèn thực thể XML ngoài",
}
CASE_ID_RE = re.compile(r"BenchmarkTest\d+", re.IGNORECASE)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Quét và chấm toàn bộ luồng mặc định của Aegis-SAST trên OWASP Benchmark Python."
    )
    parser.add_argument(
        "benchmark_root",
        nargs="?",
        type=Path,
        default=ROOT / "datasets" / "BenchmarkPython",
        help="Thư mục BenchmarkPython (mặc định: datasets/BenchmarkPython).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Thư mục lưu báo cáo; mặc định là reports/benchmark/full_product/<thời điểm chạy>.",
    )
    return parser.parse_args()


def case_id_from_path(value: Any) -> str | None:
    match = CASE_ID_RE.search(str(value or "").replace("\\", "/"))
    return match.group(0).lower() if match else None


def safe_divide(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def load_expected(path: Path) -> list[dict[str, Any]]:
    cases = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.reader(handle):
            if not row or len(row) < 4 or row[0].lstrip().startswith("#"):
                continue
            category = row[1].strip()
            if category not in OWASP_CATEGORY_TO_FAMILY:
                continue
            cases.append({
                "id": (case_id_from_path(row[0]) or row[0].strip()).lower(),
                "category": category,
                "family": OWASP_CATEGORY_TO_FAMILY[category],
                "vulnerable": row[2].strip().lower() == "true",
                "cwe": row[3].strip(),
            })
    if not cases:
        raise ValueError(f"Không đọc được ca OWASP từ: {path}")
    return cases


def score_findings(cases: list[dict[str, Any]], findings: list[dict[str, Any]]) -> dict[str, Any]:
    by_case_family: dict[tuple[str, str], bool] = defaultdict(bool)
    unmapped = []
    for finding in findings:
        case_id = case_id_from_path(finding.get("file"))
        family = str(finding.get("family") or "").upper()
        if not case_id or not family:
            unmapped.append({"file": finding.get("file", ""), "family": family})
            continue
        by_case_family[(case_id, family)] = True

    rows = []
    total = {key: 0 for key in ("tp", "fp", "fn", "tn", "cases")}
    for category in CATEGORY_NAMES:
        category_cases = [case for case in cases if case["category"] == category]
        family = OWASP_CATEGORY_TO_FAMILY[category]
        tp = fp = fn = tn = 0
        for case in category_cases:
            detected = by_case_family[(case["id"], family)]
            if case["vulnerable"]:
                tp += int(detected)
                fn += int(not detected)
            else:
                fp += int(detected)
                tn += int(not detected)
        precision = safe_divide(tp, tp + fp)
        recall = safe_divide(tp, tp + fn)
        f1 = safe_divide(2 * precision * recall, precision + recall)
        fpr = safe_divide(fp, fp + tn)
        owasp_score = 100 * (recall - fpr)
        rows.append({
            "category": category,
            "name_vi": CATEGORY_NAMES[category],
            "family": family,
            "cases": len(category_cases),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1,
            "fpr": fpr, "owasp_score": owasp_score,
        })
        for key, value in (("tp", tp), ("fp", fp), ("fn", fn), ("tn", tn), ("cases", len(category_cases))):
            total[key] += value

    precision = safe_divide(total["tp"], total["tp"] + total["fp"])
    recall = safe_divide(total["tp"], total["tp"] + total["fn"])
    micro_f1 = safe_divide(2 * precision * recall, precision + recall)
    summary = {
        **total,
        "precision": precision,
        "recall": recall,
        "micro_f1": micro_f1,
        "macro_f1": safe_divide(sum(row["f1"] for row in rows), len(rows)),
        "owasp_score": safe_divide(sum(row["owasp_score"] for row in rows), len(rows)),
    }
    return {"summary": summary, "categories": rows, "unmapped_findings": unmapped}


def write_outputs(output_dir: Path, scan: dict[str, Any], score: dict[str, Any]) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "full_product_report.json").write_text(
        json.dumps(scan, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output_dir / "score.json").write_text(
        json.dumps(score, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    with (output_dir / "score.csv").open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Nhóm lỗ hổng", "Số ca", "TP", "FP", "FN", "TN", "Precision (%)", "Recall (%)", "F1 (%)", "Điểm OWASP (%)"])
        for row in score["categories"]:
            writer.writerow([
                row["name_vi"], row["cases"], row["tp"], row["fp"], row["fn"], row["tn"],
                f"{row['precision'] * 100:.2f}", f"{row['recall'] * 100:.2f}",
                f"{row['f1'] * 100:.2f}", f"{row['owasp_score']:.2f}",
            ])
    lines = [
        "# Kết quả chấm toàn bộ luồng mặc định Aegis-SAST",
        "",
        "Cấu hình: Aegis + Semgrep + hợp nhất cảnh báo + báo cáo thống nhất. Các lớp khám phá LLM và phân loại đa tác tử tùy chọn không được bật.",
        "",
        "| Nhóm lỗ hổng | Số ca | TP | FP | FN | TN | Precision (%) | Recall (%) | F1 (%) | Điểm OWASP (%) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in score["categories"]:
        lines.append(
            f"| {row['name_vi']} | {row['cases']} | {row['tp']} | {row['fp']} | {row['fn']} | {row['tn']} | "
            f"{row['precision'] * 100:.2f} | {row['recall'] * 100:.2f} | {row['f1'] * 100:.2f} | {row['owasp_score']:.2f} |"
        )
    summary = score["summary"]
    lines.extend([
        f"| **Tổng vi mô / trung bình điểm OWASP** | **{summary['cases']}** | **{summary['tp']}** | **{summary['fp']}** | **{summary['fn']}** | **{summary['tn']}** | **{summary['precision'] * 100:.2f}** | **{summary['recall'] * 100:.2f}** | **{summary['micro_f1'] * 100:.2f}** | **{summary['owasp_score']:.2f}** |",
        "",
        f"F1 vĩ mô theo 14 nhóm: {summary['macro_f1'] * 100:.2f}%. Điểm OWASP được tính theo từng nhóm là 100 × (Recall − FPR), rồi lấy trung bình đều trên 14 nhóm.",
        "",
        "Đối chiếu dùng họ lỗ hổng chuẩn hóa của báo cáo hợp nhất với nhóm OWASP của từng ca. Đây là phép chấm theo nhóm CWE/loại lỗi, không phải đối sánh chính xác toàn bộ mã CWE của từng cảnh báo.",
        f"",
        f"Số cảnh báo không gắn được với mã ca: {len(score['unmapped_findings'])}.",
        "",
    ])
    (output_dir / "score.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = parse_args()
    benchmark_root = args.benchmark_root.resolve()
    testcode = benchmark_root / "testcode"
    expected_path = benchmark_root / "expectedresults-0.1.csv"
    if not testcode.is_dir() or not expected_path.is_file():
        print("Không tìm thấy testcode/ hoặc expectedresults-0.1.csv trong thư mục bộ OWASP.", file=sys.stderr)
        print("Hãy đặt đúng bộ BenchmarkPython hoặc truyền đường dẫn thư mục làm đối số.", file=sys.stderr)
        return 2

    output_dir = args.output_dir
    if output_dir is None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = ROOT / "reports" / "benchmark" / "full_product" / stamp
    output_dir = output_dir.resolve()
    cases = load_expected(expected_path)

    print(f"Đang quét {len(cases)} ca bằng Aegis + Semgrep; có thể mất nhiều phút...")
    scan = run_enterprise_scan(
        target=str(testcode),
        output_dir=str(output_dir / "scan"),
        engines=("aegis", "semgrep"),
        options=EnterpriseOptions(ai_triage=False, discovery=False),
    )
    engine_errors = [item for item in scan.get("engines", []) if item.get("status") != "completed"]
    if engine_errors:
        for item in engine_errors:
            print(f"LỖI {item.get('engine')}: {item.get('error') or item.get('status')}", file=sys.stderr)
        print("Không tạo điểm số vì một hay nhiều bộ quét chưa hoàn tất.", file=sys.stderr)
        return 3

    score = score_findings(cases, scan.get("findings", []))
    write_outputs(output_dir, scan, score)
    summary = score["summary"]
    print("\nKết quả toàn bộ luồng mặc định: Aegis + Semgrep + hợp nhất")
    print("Nhóm lỗ hổng                              TP   FP   FN   TN    P%    R%    F1%   OWASP")
    for row in score["categories"]:
        print(
            f"{row['name_vi'][:39]:39} {row['tp']:4} {row['fp']:4} {row['fn']:4} {row['tn']:4} "
            f"{row['precision'] * 100:6.2f} {row['recall'] * 100:6.2f} {row['f1'] * 100:6.2f} {row['owasp_score']:7.2f}"
        )
    print(
        f"\nTổng vi mô: TP={summary['tp']} FP={summary['fp']} FN={summary['fn']} TN={summary['tn']} | "
        f"P={summary['precision'] * 100:.2f}% R={summary['recall'] * 100:.2f}% "
        f"F1={summary['micro_f1'] * 100:.2f}% | F1 vĩ mô={summary['macro_f1'] * 100:.2f}% | "
        f"Điểm OWASP={summary['owasp_score']:.2f}/100"
    )
    print(f"Tệp kết quả: {output_dir}")
    if score["unmapped_findings"]:
        print(f"Cảnh báo: {len(score['unmapped_findings'])} cảnh báo không gắn được với ca chuẩn; xem score.json.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
