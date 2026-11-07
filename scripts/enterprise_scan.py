"""Aegis-SAST Enterprise — Full Security Pipeline.

Combines: Deterministic Detection + Shannon Entropy Discovery + Quality Gate.

Usage:
    python scripts/enterprise_scan.py <target> [--discovery] [--top-k 5] -o sarif -o json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegis_sast.analysis.entropy_scoring import compute_codebase_entropy
from aegis_sast.orchestration import ScanPipelineRequest, ScanPipelineService


def _run_scan(target: Path, output_dir: Path, output_formats: list,
              engine: str, max_depth: int) -> dict:
    """Run deterministic SAST scan."""
    request = ScanPipelineRequest(
        target_path=target, enable_ai_verification=False,
        max_analysis_depth=max_depth, output_formats=output_formats,
        output_dir=output_dir, scan_engine=engine,
    )
    result = ScanPipelineService().run(request)
    sr = result.scan_result
    return {"vulns": len(sr.vulnerabilities), "crit": sr.critical_count,
            "high": sr.high_count, "med": sr.medium_count,
            "low": sr.low_count, "files": sr.files_scanned}


def _run_discovery(target: Path, top_k: int, base_url: str,
                   api_key: str, model: str) -> dict:
    """Run Shannon-entropy-guided LLM discovery."""
    from scripts.run_discovery import call_llm, _parse_json_response
    report, targets = compute_codebase_entropy(target, top_k=top_k)
    if not targets:
        return {"files": report.metadata["total_files_scored"],
                "fns": report.metadata["total_functions"],
                "findings": [], "tokens": 0, "analyzed": 0}
    findings, tokens, analyzed = [], 0, 0
    for t in targets[:top_k]:
        fp, fn = t["file_path"], t["function"]
        ls, le = int(t.get("line_start", 0)), int(t.get("line_end", 0))
        try:
            lines = Path(fp).read_text(encoding="utf-8",
                                       errors="replace").splitlines()
            code = "\n".join(lines[max(0, ls-4):min(len(lines), le+4)])
        except OSError:
            continue
        if len(code) > 3000:
            code = code[:3000] + "\n# ..."
        prompt = (
            f"Find security vulns in this code that pattern-based tools "
            f"miss. Focus: logic flaws, auth bypass, IDOR, race conditions."
            f"\n\nFile: {fp}\nFn: {fn}\nRisk: {t['risk_score']}"
            f"\n\n```python\n{code}\n```\n\n"
            f'Return JSON: {{"vulnerabilities":[],"is_likely_secure":bool}}'
        )
        try:
            resp, tok = call_llm(prompt, model, base_url, api_key)
            tokens += tok; analyzed += 1
        except Exception:
            continue
        parsed = _parse_json_response(resp)
        if parsed and parsed.get("vulnerabilities"):
            for v in parsed["vulnerabilities"]:
                v.update({"discovered_by": "entropy_agent",
                          "source_function": fn, "source_file": fp,
                          "entropy_score": t["risk_score"]})
            findings.extend(parsed["vulnerabilities"])
    return {"files": report.metadata["total_files_scored"],
            "fns": report.metadata["total_functions"],
            "findings": findings, "tokens": tokens, "analyzed": analyzed}


def main():
    parser = argparse.ArgumentParser(
        description="Aegis-SAST Enterprise Security Pipeline")
    parser.add_argument("target", type=Path)
    parser.add_argument("--discovery", action="store_true",
                        help="Enable Shannon-entropy active discovery")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--engine", choices=["semgrep", "builtin"],
                        default="semgrep")
    parser.add_argument("-o", "--output", action="append",
                        choices=["json", "markdown", "sarif"],
                        default=["json"])
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    parser.add_argument("--fail-on",
                        choices=["critical", "high", "confirmed",
                                 "any", "none"], default="none")
    parser.add_argument("--max-depth", type=int, default=5)
    parser.add_argument("--base-url", default="")
    parser.add_argument("--api-key", default="")
    parser.add_argument("--model", default="")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    if not args.target.exists():
        print(f"Error: {args.target} not found", file=sys.stderr)
        sys.exit(1)
    # LLM config comes only from the environment (AEGIS_LLM_*).
    # Never hardcode an endpoint or an API key in the codebase.
    if not args.base_url:
        args.base_url = os.environ.get("AEGIS_LLM_BASE_URL", "")
    if not args.api_key:
        args.api_key = os.environ.get("AEGIS_LLM_API_KEY", "")
    if not args.model:
        args.model = os.environ.get("AEGIS_LLM_MODEL", "")
    if args.discovery and not args.api_key:
        print("[!] --discovery requested but AEGIS_LLM_API_KEY is not set; "
              "discovery layer will be skipped.", file=sys.stderr)

    q = args.quiet
    t0 = time.time()
    if not q:
        print(f"\n{'='*55}")
        print(f"  AEGIS-SAST ENTERPRISE PIPELINE")
        print(f"  Target: {args.target}")
        print(f"{'='*55}")

    # Layer 1: Deterministic
    if not q:
        print(f"\n  [1/3] Deterministic (engine={args.engine})...")
    t1 = time.time()
    scan = _run_scan(args.target, args.output_dir, args.output,
                     args.engine, args.max_depth)
    t1e = time.time() - t1
    if not q:
        print(f"      {scan['vulns']} findings "
              f"({scan['crit']}C/{scan['high']}H/{scan['med']}M/"
              f"{scan['low']}L) in {t1e:.1f}s")

    # Layer 2: Active Discovery
    disc = {"enabled": False}
    if args.discovery:
        if not q:
            print(f"\n  [2/3] Entropy Discovery (top_k={args.top_k})...")
        t2 = time.time()
        disc = _run_discovery(args.target, args.top_k,
                              args.base_url, args.api_key, args.model)
        t2e = time.time() - t2
        disc["time_sec"] = round(t2e, 2)
        if not q:
            print(f"      Scored {disc['files']} files, {disc['fns']} fns")
            print(f"      {len(disc['findings'])} new findings, "
                  f"{disc['tokens']} tokens, {t2e:.1f}s")

    # Layer 3: Summary + Gate
    total = scan["vulns"] + (len(disc.get("findings", [])) if args.discovery else 0)
    t_total = time.time() - t0

    exit_code = 0
    gate = "PASS"
    if args.fail_on == "critical" and scan["crit"] > 0:
        exit_code, gate = 2, f"FAIL: {scan['crit']} critical"
    elif args.fail_on == "high" and (scan["crit"] + scan["high"]) > 0:
        exit_code, gate = 1, f"FAIL: {scan['crit']+scan['high']} crit/high"
    elif args.fail_on == "any" and total > 0:
        exit_code, gate = 1, f"FAIL: {total} findings"

    if not q:
        print(f"\n  [3/3] Summary")
        print(f"{'-'*55}")
        print(f"  Findings:   {total} (det={scan['vulns']}, "
              f"disc={len(disc.get('findings',[])) if args.discovery else 0})")
        print(f"  Time:       {t_total:.1f}s")
        print(f"  Gate:       {gate}")
        print(f"{'='*55}")

    # Write report
    args.output_dir.mkdir(parents=True, exist_ok=True)
    rpt = {
        "target": str(args.target), "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "deterministic": scan,
        "discovery": disc,
        "summary": {"total": total, "time_sec": round(t_total, 2), "gate": gate},
    }
    out = args.output_dir / "enterprise_report.json"
    out.write_text(json.dumps(rpt, indent=2, default=str), encoding="utf-8")
    if not q:
        print(f"  Report:   {out}\n")

    sys.exit(exit_code)


if __name__ == "__main__":
    main()