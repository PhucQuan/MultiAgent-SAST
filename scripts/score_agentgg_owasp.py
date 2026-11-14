"""Chấm báo cáo AgentGG đã hoàn tất theo cùng nhóm và nhãn OWASP với Aegis."""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.orchestrator.merge import map_family
from scripts.score_owasp_benchmark import load_expected_cases, score_report, write_outputs


def normalize_agentgg(result: dict) -> dict:
    """Giữ mọi cảnh báo; nhãn AgentGG không thay thế nhãn chuẩn."""
    findings = []
    for item in result.get("findings", []):
        family = map_family(rule_id=item.get("rule_id") or "", title=item.get("title") or "",
                            cwe=item.get("cwe") or "", vuln_type=item.get("vuln_type") or "")
        findings.append({**item, "type": family, "triage_status": "needs-review",
                         "agentgg_validation": item.get("triage_status")})
    return {"findings": findings, "scan_metadata": {
        "target": result.get("metadata", {}).get("target"),
        "files_scanned": result.get("metadata", {}).get("files_scanned", 0),
    }}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agentgg-result", type=Path, required=True)
    parser.add_argument("--baseline-summary", type=Path, required=True)
    parser.add_argument("--expected-results", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    result = json.loads(args.agentgg_result.read_text(encoding="utf-8"))
    if result.get("status") != "completed":
        parser.error("AgentGG chưa hoàn tất; không chấm kết quả dở dang")
    if re.search(r"\b[1-9]\d* batch\(es\) failed\b", result.get("raw_output") or ""):
        parser.error("AgentGG báo có batch thất bại; cần chạy tiếp trước khi chấm")
    baseline = json.loads(args.baseline_summary.read_text(encoding="utf-8"))
    families = baseline.get("families")
    if not families:
        parser.error("Báo cáo đối chứng không có danh sách nhóm lỗ hổng")
    metadata = result.get("metadata", {})
    if metadata.get("coverage_request") != "all_candidates":
        parser.error("AgentGG không được yêu cầu xét toàn bộ tệp phù hợp; chưa chấm như lượt đầy đủ")
    baseline_files = baseline.get("files_scanned")
    if not baseline_files or metadata.get("files_scanned") != baseline_files:
        parser.error("Số tệp AgentGG và đối chứng khác nhau hoặc không được xác nhận")
    report = normalize_agentgg(result)
    summary = score_report(report, load_expected_cases(args.expected_results), families=families)
    summary["normalization"] = {
        "method": "Aegis map_family; AgentGG validation is retained but not treated as ground truth",
        "family_counts": dict(Counter(f["type"] for f in report["findings"])),
        "outside_baseline_family_count": sum(f["type"] not in families for f in report["findings"]),
        "latest_attempt_duration_seconds": result.get("duration_sec"),
        "duration_note": "Latest invocation only; previous resumed attempts are not included.",
        "coverage_note": "Matching counts do not prove the same file set; verify the dataset version separately.",
    }
    write_outputs(summary, args.output_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
