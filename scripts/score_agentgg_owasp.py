"""Chấm báo cáo AgentGG đã hoàn tất theo cùng nhóm và nhãn OWASP với Aegis."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.orchestrator.merge import map_family
from scripts.score_owasp_benchmark import extract_case_id, load_expected_cases, score_report, write_outputs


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


def mapping_diagnostics(report: dict, families: list[str], expected_cases: list) -> dict:
    """Đếm riêng cảnh báo không thể đối chiếu với nhãn, không coi đó là TN."""
    selected = [f for f in report.get("findings", []) if f.get("type") in families]
    expected_ids = {case.case_id for case in expected_cases}
    missing = [f for f in selected if not extract_case_id(f)]
    unknown = [f for f in selected if (case_id := extract_case_id(f)) and case_id not in expected_ids]
    return {
        "selected_family_finding_count": len(selected),
        "missing_case_id_count": len(missing),
        "case_id_absent_from_labels_count": len(unknown),
        "note": "Missing case IDs are excluded from scoring; unknown IDs are counted by the scorer as out-of-category findings.",
    }


def load_raw_state(state: Path, target: Path) -> dict:
    """Đọc các finding trước khi gộp, chỉ sau lượt hoàn tất và kiểm tra mã nguồn."""
    plan = json.loads((state / "plan.json").read_text(encoding="utf-8"))
    scan = json.loads((state / "scan.json").read_text(encoding="utf-8"))
    run = json.loads((state / "runs" / (plan["runId"] + ".json")).read_text(encoding="utf-8"))
    if run.get("phase") != "done" or Path(scan["root"]).resolve() != target.resolve():
        raise ValueError("State chưa hoàn tất hoặc không cùng mã nguồn")
    agents = {d["slug"] for d in plan["decisions"]}
    target = target.resolve()
    hashes: dict[Path, str] = {}
    findings = []
    for path in (state / "files").rglob("*.json"):
        record = json.loads(path.read_text(encoding="utf-8"))
        if record.get("agentSlug") not in agents:
            continue
        source = (target / record["filePath"]).resolve()
        if not source.is_relative_to(target) or not source.is_file():
            raise ValueError("State trỏ tới tệp không thuộc mục tiêu")
        if source not in hashes:
            hashes[source] = hashlib.sha256(source.read_bytes()).hexdigest()
        if hashes[source] != record.get("contentHash"):
            raise ValueError("Mã nguồn đã đổi so với state AgentGG")
        for finding in record.get("findings", []):
            findings.append({
                "id": finding.get("id"), "file": finding.get("filePath"),
                "rule_id": finding.get("vulnSlug"), "vuln_type": finding.get("vulnSlug"),
                "title": finding.get("title"),
                "triage_status": (finding.get("validation") or {}).get("verdict"),
                "dedup": finding.get("dedup"),
            })
    if run.get("stats", {}).get("findingsCount") != len(findings):
        raise ValueError("Số finding trong state không khớp lượt chạy hoàn tất")
    return normalize_agentgg({"findings": findings, "metadata": {"target": str(target),
                                                                    "files_scanned": len(hashes)}})


def verify_snapshot(target: Path, baseline_report: dict) -> int:
    """Kiểm tra đủ tập tệp và mã băm từ lần đối chứng, không chỉ đếm tệp."""
    expected = baseline_report.get("snapshot", {}).get("files")
    if not isinstance(expected, dict) or not expected:
        raise ValueError("Báo cáo đối chứng không có danh sách mã băm")
    target = target.resolve()
    actual = {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()}
    if actual != set(expected):
        raise ValueError("Tập tệp hiện tại khác snapshot đối chứng")
    for name, digest in expected.items():
        source = (target / name).resolve()
        if not source.is_relative_to(target) or hashlib.sha256(source.read_bytes()).hexdigest() != digest:
            raise ValueError("Nội dung tệp khác snapshot đối chứng")
    return len(expected)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agentgg-result", type=Path, required=True)
    parser.add_argument("--baseline-summary", type=Path, required=True)
    parser.add_argument("--expected-results", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--agentgg-state", type=Path, help="Chấm thêm dữ liệu trước khi AgentGG gộp")
    parser.add_argument("--snapshot-report", type=Path, help="Báo cáo gốc chứa mã băm toàn bộ snapshot")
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
    verified_snapshot_files = None
    if args.snapshot_report:
        try:
            original = json.loads(args.snapshot_report.read_text(encoding="utf-8"))
            verified_snapshot_files = verify_snapshot(Path(baseline["target"]), original)
            if verified_snapshot_files != baseline_files:
                raise ValueError("Snapshot và báo cáo đối chứng có số tệp khác nhau")
        except (OSError, KeyError, ValueError, TypeError) as exc:
            parser.error(f"Không xác minh được snapshot: {exc}")
    report = normalize_agentgg(result)
    expected_cases = load_expected_cases(args.expected_results)
    summary = score_report(report, expected_cases, families=families)
    summary["normalization"] = {
        "method": "Aegis map_family; AgentGG validation is retained but not treated as ground truth",
        "family_counts": dict(Counter(f["type"] for f in report["findings"])),
        "outside_baseline_family_count": sum(f["type"] not in families for f in report["findings"]),
        "latest_attempt_duration_seconds": result.get("duration_sec"),
        "duration_note": "Latest invocation only; previous resumed attempts are not included.",
        "coverage_note": "Matching counts do not prove the same file set; verify the dataset version separately.",
        "mapping_diagnostics": mapping_diagnostics(report, families, expected_cases),
        "verified_snapshot_file_count": verified_snapshot_files,
    }
    raw_summary = None
    if args.agentgg_state:
        if args.agentgg_state.resolve() != (args.agentgg_result.parent / "state").resolve():
            parser.error("State phải thuộc cùng thư mục với kết quả AgentGG")
        try:
            raw = load_raw_state(args.agentgg_state, Path(baseline["target"]))
        except (OSError, KeyError, ValueError, TypeError) as exc:
            parser.error(f"Không thể xác minh state AgentGG: {exc}")
        raw_summary = score_report(raw, expected_cases, families=families)
        raw_summary["normalization"] = {
            "method": "AgentGG stored findings before report deduplication; validation is not ground truth",
            "finding_count": len(raw["findings"]),
            "deduplicated_count": sum(bool(f.get("dedup")) for f in raw["findings"]),
            "mapping_diagnostics": mapping_diagnostics(raw, families, expected_cases),
            "coverage_note": "File hashes are checked for stored records; record count does not prove all files were analyzed.",
        }
    write_outputs(summary, args.output_dir)
    if raw_summary is not None:
        write_outputs(raw_summary, args.output_dir / "before-dedup")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
