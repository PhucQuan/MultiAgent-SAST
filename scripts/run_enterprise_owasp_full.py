"""Chạy enterprise thật trên OWASP và chấm Core trước/sau AI theo cùng nhãn."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.orchestrator.pipeline import EnterpriseOptions, run_enterprise_scan  # noqa: E402
from scripts.score_owasp_benchmark import load_expected_cases, score_report, write_outputs  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--expected-results", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--ai-limit", type=int, default=20)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--engines", nargs="+", default=["aegis"])
    parser.add_argument("--shannon-target", default="")
    parser.add_argument("--configured-llm-for-engines", action="store_true")
    parser.add_argument("--agentgg-local-sast-only", action="store_true")
    parser.add_argument("--agentgg-full-coverage", action="store_true")
    parser.add_argument("--agentgg-timeout", type=int, default=900,
                        help="giới hạn thời gian AgentGG, tính bằng giây")
    parser.add_argument("--no-snapshot", action="store_true")
    args = parser.parse_args()
    if args.ai_limit < 1 or args.agentgg_timeout < 1:
        parser.error("--ai-limit và --agentgg-timeout phải lớn hơn 0")
    run_dir = args.output_dir / datetime.now().strftime("enterprise_%Y%m%d_%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=False)
    engine_llm = {}
    if args.configured_llm_for_engines:
        from ai.config import get_settings
        settings = get_settings()
        engine_llm = {"base_url": settings.base_url, "api_key": settings.api_key,
                      "model": settings.model_auditor}
    result = run_enterprise_scan(
        str(args.target), str(run_dir), engines=args.engines,
        options=EnterpriseOptions(ai_triage=True, ai_triage_limit=args.ai_limit,
                                  workers=args.workers, use_snapshot=not args.no_snapshot,
                                  shannon_target=args.shannon_target,
                                  agentgg_local_sast_only=args.agentgg_local_sast_only,
                                  agentgg_full_coverage=args.agentgg_full_coverage,
                                  agentgg_timeout_sec=args.agentgg_timeout),
        **engine_llm,
    )
    (run_dir / "enterprise_result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    core = next((r for r in result["engines"] if r["engine"] == "aegis"), None)
    path = (core or {}).get("metadata", {}).get("report_path")
    if not core or core["status"] != "completed" or not path:
        print("Core chưa hoàn tất; không chấm benchmark.", flush=True)
        return 2
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    labels = load_expected_cases(args.expected_results)
    baseline = score_report(report, labels)
    write_outputs(baseline, run_dir / "score_core")
    # Overlay giữ nguyên tất cả finding chưa triage; không làm mất FN/FP.
    overlay = json.loads(json.dumps(report))
    rows = result.get("triage", {}).get("results", {})
    applied = 0
    for finding in overlay.get("findings", []):
        row = rows.get(finding.get("id"))
        if row and row.get("applies_to_output"):
            finding["triage_status"] = row.get("ai_triage_state") or "needs-review"
            applied += 1
    overlay_path = run_dir / "ai_overlay.json"
    overlay_path.write_text(json.dumps(overlay, ensure_ascii=False, indent=2), encoding="utf-8")
    score = score_report(overlay, labels)
    write_outputs(score, run_dir / "score_ai")
    triage = result.get("triage", {})
    print("Đường dẫn:", run_dir, flush=True)
    print("Gate:", result.get("gate"), flush=True)
    print("AI:", json.dumps({"enabled": triage.get("enabled"), "skipped": triage.get("skipped"),
                              "reason": triage.get("reason"), "total": triage.get("total"),
                              "applied": applied, "ai_mode": triage.get("ai_mode"),
                              "llm_failed": sum(bool(r.get("llm_failed")) for r in rows.values()),
                              "gate_skipped": sum(bool(r.get("gate_skipped")) for r in rows.values()),
                              "tool_backend": triage.get("tool_backend")}, ensure_ascii=False), flush=True)
    for name, summary in (("core", baseline), ("ai", score)):
        print(name, json.dumps(summary["modes"]["visible"]["aggregate"], ensure_ascii=False), flush=True)
    return int(result.get("gate", {}).get("exit_code", 2))


if __name__ == "__main__":
    raise SystemExit(main())
