"""Self-scan: run the Aegis-SAST enterprise pipeline on Aegis-SAST itself.

    python scripts/self_scan.py [--engines aegis,semgrep] [--max-depth 5]
                                [--ai-triage] [--discovery]

The repo is scanned per source tree (aegis_sast / ai / backend / scripts) so
each engine run stays within memory limits on a dev laptop, then the
per-tree results are consolidated into one report:
``selfscan/self_scan_result.json``.

This is the "scanner scans itself" proof point: the same 5-layer pipeline
(detection -> merge -> discovery -> triage -> gate) that runs customer code
also runs on the product's own codebase.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(REPO_ROOT), str(REPO_ROOT / "backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Never let the scanner walk into virtualenvs, vendored OSS scanners,
# generated reports, or its own output directory.
DEFAULT_EXCLUDE_DIRS = (
    ".venv",
    ".venv-cpython",
    ".git",
    ".pytest_cache",
    "__pycache__",
    "node_modules",
    "integrations",
    "examples",
    "benchmarks",
    "reports",
    "selfscan",
    "build",
    "dist",
    ".next",
)

SOURCE_TREES = ("aegis_sast", "ai", "backend", "scripts")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan the Aegis-SAST codebase with itself.")
    parser.add_argument("--engines", default="aegis,semgrep",
                        help="comma list: aegis,semgrep,agentgg,shannon,"
                             "skillspector")
    parser.add_argument("--trees", default=",".join(SOURCE_TREES),
                        help="comma list of source trees to scan")
    parser.add_argument("--top-k", type=int, default=3,
                        help="entropy discovery regions (with --discovery)")
    parser.add_argument("--ai-triage", action="store_true",
                        help="run multi-agent AI triage (needs LLM config)")
    parser.add_argument("--discovery", action="store_true",
                        help="run entropy-guided discovery (needs LLM config)")
    parser.add_argument("--fail-on", default="none",
                        choices=["none", "any", "high", "critical",
                                 "confirmed"])
    parser.add_argument("--max-depth", type=int, default=5)
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "selfscan")
    parser.add_argument("--ai-triage-limit", type=int, default=5)
    parser.add_argument("--agentgg-local-sast-only", action="store_true")
    parser.add_argument("--agentgg-full-coverage", action="store_true",
                        help="xét toàn bộ tệp phù hợp và batch của AgentGG")
    parser.add_argument("--agentgg-timeout", type=int, default=900)
    parser.add_argument("--agentgg-max-batches", type=int)
    parser.add_argument("--agentgg-max-turns", type=int, default=6)
    parser.add_argument("--agentgg-concurrency", type=int, default=3)
    parser.add_argument("--shannon-target", default="")
    parser.add_argument("--configured-llm-for-engines", action="store_true")
    args = parser.parse_args()
    if (args.agentgg_timeout < 1 or args.agentgg_max_turns < 1 or args.agentgg_concurrency < 1
            or (args.agentgg_max_batches is not None and args.agentgg_max_batches < 1)):
        parser.error("Giới hạn AgentGG phải là số nguyên dương")

    from orchestrator.pipeline import EnterpriseOptions, run_enterprise_scan

    out_dir = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    engines = [e.strip() for e in args.engines.split(",") if e.strip()]
    trees = [t.strip() for t in args.trees.split(",") if t.strip()]
    t0 = time.time()
    consolidated = {
        "target": str(REPO_ROOT),
        "selfscan": True,
        "trees": [],
        "engines": [],
        "findings": [],
    }
    worst_gate = ("PASS", 0, "none")
    engine_llm = {}
    if args.configured_llm_for_engines:
        from ai.config import get_settings
        settings = get_settings()
        engine_llm = {"base_url": settings.base_url, "api_key": settings.api_key,
                      "model": settings.model_auditor}

    for tree in trees:
        tree_path = REPO_ROOT / tree
        if not tree_path.is_dir():
            print(f"[skip] {tree} (not found)")
            continue
        print(f"[scan] {tree} ...", flush=True)
        res = run_enterprise_scan(
            target=str(tree_path),
            output_dir=str(out_dir / tree),
            engines=engines,
            options=EnterpriseOptions(
                ai_triage=args.ai_triage,
                discovery=args.discovery,
                top_k=args.top_k,
                fail_on=args.fail_on,
                max_depth=args.max_depth,
                ai_triage_limit=args.ai_triage_limit,
                agentgg_local_sast_only=args.agentgg_local_sast_only,
                agentgg_full_coverage=args.agentgg_full_coverage,
                agentgg_timeout_sec=args.agentgg_timeout,
                agentgg_max_batches=args.agentgg_max_batches,
                agentgg_max_turns=args.agentgg_max_turns,
                agentgg_concurrency=args.agentgg_concurrency,
                shannon_target=args.shannon_target,
                exclude_dir_names=DEFAULT_EXCLUDE_DIRS,
                exclude_globs=("*.min.js",),
            ), **engine_llm,
        )
        consolidated["trees"].append({
            "tree": tree,
            "engines": res["engines"],
            "summary": res["summary"],
            "gate": res["gate"],
            "discovery": res["discovery"],
            "triage": res["triage"],
        })
        for eng in res["engines"]:
            consolidated["engines"].append(
                {**eng, "engine": f"{eng['engine']}@{tree}"})
        for f in res["findings"]:
            f2 = dict(f)
            if f2.get("file") and not f2["file"].startswith(tree + "/"):
                f2["file"] = f"{tree}/{f2['file']}"
            consolidated["findings"].append(f2)
        (out_dir / "self_scan_partial.json").write_text(
            json.dumps(consolidated, indent=2, default=str), encoding="utf-8")
        g = res["gate"]
        if g["exit_code"] > worst_gate[1]:
            worst_gate = (g["gate"], g["exit_code"], g["fail_on"])

    findings = consolidated["findings"]
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    raw_total = sum(
        sum(e["findings_count"] for e in t["engines"])
        for t in consolidated["trees"])
    agreement = {"single_engine": 0, "two_engines": 0,
                 "three_plus_engines": 0}
    for f in findings:
        n = int(f.get("agreement") or 1)
        if n >= 3:
            agreement["three_plus_engines"] += 1
        elif n == 2:
            agreement["two_engines"] += 1
        else:
            agreement["single_engine"] += 1
    consolidated["summary"] = {
        "total": len(findings),
        "raw_total": raw_total,
        "deduped": raw_total - len(findings),
        "by_severity": by_sev,
        "agreement": agreement,
        "duration_sec": round(time.time() - t0, 2),
    }
    consolidated["gate"] = {
        "gate": worst_gate[0],
        "exit_code": worst_gate[1],
        "fail_on": worst_gate[2],
    }

    report_path = out_dir / "self_scan_result.json"
    report_path.write_text(
        json.dumps(consolidated, indent=2, default=str), encoding="utf-8")

    summary = consolidated["summary"]
    print("=" * 72)
    print("AEGIS-SAST SELF-SCAN (per source tree, consolidated)")
    print("=" * 72)
    for eng in consolidated["engines"]:
        flag = "ok" if eng["status"] == "completed" else eng["status"]
        err = f"  {eng['error'][:90]}" if eng.get("error") else ""
        print(f"  engine {eng['engine']:<22} {flag:<10} "
              f"{eng['findings_count']} findings "
              f"({eng['duration_sec']}s){err}")
    print(f"  raw={summary['raw_total']}  merged={summary['total']}  "
          f"deduped={summary['deduped']}  "
          f"duration={summary['duration_sec']}s")
    print(f"  by_severity={summary['by_severity']}")
    print(f"  consensus={summary['agreement']}")
    print(f"  gate: {consolidated['gate']}")
    print("-" * 72)
    print("TOP FINDINGS (by severity, consensus, confidence):")
    for f in findings[:30]:
        agree = f" x{f['agreement']}" if f.get("agreement", 1) > 1 else ""
        print(f"  [{f['severity']:<8}] {f['file']}:{f['line']} "
              f"{f['family']}{agree}  {f['title'][:64]}")
    print("-" * 72)
    print(f"report: {report_path}")
    return worst_gate[1]


if __name__ == "__main__":
    sys.exit(main())
