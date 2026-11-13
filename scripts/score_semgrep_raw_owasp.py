"""Chấm Semgrep trực tiếp từ JSON gốc trên OWASP, không qua DFG/AI."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis_sast.integrations.taint_bridge import TaintBridge  # noqa: E402
from scripts.score_owasp_benchmark import load_expected_cases, score_report, write_outputs  # noqa: E402


def convert_raw(data: dict, target: str) -> dict:
    if not isinstance(data.get("results"), list) or data.get("errors"):
        raise ValueError("Semgrep JSON thiếu kết quả hoặc có lỗi; không chấm")
    mapper = TaintBridge()
    findings = []
    for item in data["results"]:
        extra = item.get("extra") or {}
        check_id = item.get("check_id") or ""
        family = mapper._map_cwe_to_vuln_type((extra.get("metadata") or {}).get("cwe", []), check_id)
        if family is None:
            continue
        findings.append({"file": item.get("path", ""), "line": (item.get("start") or {}).get("line"),
                         "type": family.value, "rule_id": check_id, "triage_status": "needs-review"})
    paths = data.get("paths") or {}
    scanned = paths.get("scanned")
    return {"scan_metadata": {"tool": "semgrep-raw", "target": target,
                              "files_scanned": len(scanned) if isinstance(scanned, list) else None},
            "findings": findings}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--semgrep-json", type=Path, required=True)
    parser.add_argument("--expected-results", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    raw = json.loads(args.semgrep_json.read_text(encoding="utf-8"))
    report = convert_raw(raw, args.target)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "semgrep_direct_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    summary = score_report(report, load_expected_cases(args.expected_results))
    write_outputs(summary, args.output_dir)
    print(json.dumps(summary["modes"]["all"]["aggregate"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
