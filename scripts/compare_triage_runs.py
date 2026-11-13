"""So sánh các lần triage trên cùng tập cảnh báo đã gán nhãn.

Ví dụ: python scripts/compare_triage_runs.py --labels labels.json
  --run khong_bang_chung=run1.json --run co_bang_chung=run2.json
  --run co_validator=run3.json --output comparison.json

Nhãn: [{"finding_id": "...", "is_vulnerable": true}, ...]. Mỗi tệp kết
quả là bảng theo finding_id hoặc object chứa trường results như enterprise.
Không tự chạy AI, không bịa chi phí khi dữ liệu đầu vào không có chi phí.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def compare(labels: list[dict], runs: dict[str, dict]) -> dict:
    truth = {}
    for item in labels:
        fid = str(item["finding_id"])
        if fid in truth or type(item["is_vulnerable"]) is not bool:
            raise ValueError("Nhãn trùng hoặc is_vulnerable không phải boolean")
        truth[fid] = item["is_vulnerable"]
    if not truth or len(runs) < 2:
        raise ValueError("Cần nhãn và ít nhất hai lần chạy")
    summary = {}
    for name, document in runs.items():
        rows = document.get("results", document)
        if not isinstance(rows, dict) or set(rows) != set(truth):
            raise ValueError(f"{name}: tập finding_id không trùng tập nhãn")
        counts = {"loi_that_con_hien": 0, "loi_that_bi_an": 0,
                  "canh_bao_sai_con_hien": 0, "canh_bao_sai_da_an": 0}
        durations, costs = [], []
        for fid, vulnerable in truth.items():
            row = rows[fid]
            status = row.get("ai_triage_state")
            if status not in {"suppressed", "confirmed", "likely", "needs-review"}:
                raise ValueError(f"{name}/{fid}: trạng thái đầu ra không hợp lệ")
            hidden = status == "suppressed"
            key = ("loi_that_bi_an" if hidden else "loi_that_con_hien") if vulnerable else (
                "canh_bao_sai_da_an" if hidden else "canh_bao_sai_con_hien")
            counts[key] += 1
            durations.append(row.get("elapsed_sec"))
            costs.append(row.get("cost_usd"))
        summary[name] = {**counts, "so_canh_bao": len(truth),
                         "tong_thoi_gian_xu_ly_giay": sum(durations) if all(isinstance(x, (int, float)) for x in durations) else None,
                         "tong_chi_phi_usd": sum(costs) if all(isinstance(x, (int, float)) for x in costs) else None}
    return {"luu_y": "Thời gian là tổng từng cảnh báo, không phải thời gian thực khi chạy song song; null nghĩa là thiếu dữ liệu.", "ket_qua": summary}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", required=True, type=Path)
    parser.add_argument("--run", required=True, action="append", help="TEN=duong_dan.json")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    runs = {}
    for spec in args.run:
        name, path = spec.split("=", 1)
        if not name or name in runs:
            raise ValueError("Tên lần chạy rỗng hoặc trùng")
        runs[name] = json.loads(Path(path).read_text(encoding="utf-8"))
    result = compare(json.loads(args.labels.read_text(encoding="utf-8")), runs)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
