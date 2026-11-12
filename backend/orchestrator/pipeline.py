"""Aegis-SAST Enterprise pipeline — the full multi-engine, multi-agent flow.

    Layer 1  Detection        Aegis core + selected external engines
                               (Semgrep / AgentGG / Shannon / SkillSpector)
    Layer 2  Normalize+Merge  cross-engine dedup by (file, line±2, family)
                               with deterministic consensus scoring
    Layer 3  Discovery        Shannon-entropy-guided LLM discovery of regions
                               the deterministic engines did NOT flag
                               (optional, LLM)
    Layer 4  AI Triage        multi-agent auditor/skeptic/judge review of the
                               core findings -> FP reduction
                               (optional, LLM)
    Layer 5  Gate + Report    quality gate, unified JSON, SARIF export

Everything LLM-backed is optional and fail-soft: a missing LLM never breaks
a deterministic scan, it only marks the layer ``skipped`` with a reason.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .engines import EngineResult, EngineRunner
from . import merge as merge_mod


@dataclass
class EnterpriseOptions:
    ai_triage: bool = False
    discovery: bool = False
    top_k: int = 5
    workers: int = 4
    ai_triage_limit: int = 20
    fail_on: str = "none"
    max_depth: int = 5
    exclude_dir_names: tuple = ()
    exclude_globs: tuple = ()


def _validate_target(target_path: Path, allowed_roots: Sequence[str]) -> None:
    """Restrict scans to trusted roots when explicitly configured.

    CLI usage (no allowed_roots) stays unrestricted; the API layer passes
    the configured roots so an HTTP client cannot make the scanner process
    arbitrary paths on the host.
    """
    roots = [
        Path(raw).expanduser().resolve()
        for raw in allowed_roots
        if str(raw).strip()
    ]
    if not roots:
        return
    for root in roots:
        if target_path == root or root in target_path.parents:
            return
    raise PermissionError(
        f"scan target '{target_path}' is outside the allowed roots: "
        f"{[str(r) for r in roots]}")


def _final_status(finding: Dict[str, Any]) -> str:
    """Status used for gating: AI verdict when applied, else core status."""
    triage = finding.get("triage") or {}
    if triage.get("applies_to_output"):
        return str(triage.get("ai_triage_state")
                   or finding.get("triage_status") or "likely")
    return str(finding.get("triage_status") or "likely")


def _apply_triage(merged: List[Dict[str, Any]],
                  triage_summary: Dict[str, Any]) -> None:
    """Attach multi-agent verdicts to merged findings that contain core hits."""
    if triage_summary.get("skipped") or not triage_summary.get("results"):
        return
    results = triage_summary["results"]
    for row in merged:
        for prov in row.get("provenance", []):
            if prov.get("engine") != "aegis":
                continue
            verdict = results.get(prov.get("id"))
            if not verdict:
                continue
            row["triage"] = {
                "finding_id": prov.get("id"),
                "ai_triage_state": verdict.get("ai_triage_state",
                                               "needs-review"),
                "verdict_status": verdict.get("verdict_status", ""),
                "applies_to_output": bool(verdict.get("applies_to_output")),
                "ai_mode": verdict.get("ai_mode", ""),
                "confidence": verdict.get("confidence"),
                "safe_suppression": bool(verdict.get("safe_suppression")),
                "gate_skipped": bool(verdict.get("gate_skipped")),
                "llm_failed": bool(verdict.get("llm_failed")),
                "prompt_version": verdict.get("prompt_version", ""),
                "graph_version": verdict.get("graph_version", ""),
                "policy_version": verdict.get("policy_version", ""),
            }
            break


def _run_discovery_layer(target: Path, covered: Sequence[tuple],
                         options: EnterpriseOptions,
                         base_url: str, api_key: str, model: str,
                         merged: List[Dict[str, Any]]) -> Dict[str, Any]:
    from .discovery import run_entropy_discovery
    summary = run_entropy_discovery(
        target=str(target),
        top_k=options.top_k,
        covered=list(covered),
        model=model,
        base_url=base_url,
        api_key=api_key,
    )
    if summary.get("skipped"):
        return summary
    from .merge import map_family, normalize_file
    for vuln in summary.get("findings", []):
        vuln_type = str(vuln.get("type") or "OTHER")
        family = vuln_type.upper()
        if family not in merge_mod.FAMILIES:
            family = map_family(title=vuln_type,
                                cwe=str(vuln.get("cwe") or ""))
        file_path = str(vuln.get("source_file") or "")
        merged.append({
            "id": f"DISC-{len(merged) + 1:03d}",
            "family": family,
            "severity": str(vuln.get("severity") or "medium").lower(),
            "file": normalize_file(file_path, target),
            "line": 0,
            "title": f"{vuln_type} (entropy discovery)",
            "description": str(vuln.get("description") or ""),
            "engines": ["discovery"],
            "agreement": 1,
            "confidence": max(0.0,
                              min(1.0, float(vuln.get("confidence") or 0.5))),
            "rule_ids": [],
            "triage_status": "needs-review",
            "core_engines": [],
            "provenance": [{
                "engine": "discovery",
                "id": f"DISC-{len(merged) + 1:03d}",
                "rule_id": vuln_type,
                "severity": str(vuln.get("severity") or "medium").lower(),
                "line": 0,
            }],
            "discovered_by": "entropy_agent",
            "source_function": vuln.get("source_function"),
            "entropy_score": vuln.get("entropy_score"),
        })
    return summary


def run_enterprise_scan(
    target: str,
    output_dir: str,
    engines: Sequence[str] = ("aegis", "semgrep"),
    options: Optional[EnterpriseOptions] = None,
    base_url: str = "",
    api_key: str = "",
    model: str = "",
    allowed_roots: Sequence[str] = (),
) -> Dict[str, Any]:
    """Run the full enterprise pipeline and return the unified result dict."""
    options = options or EnterpriseOptions()
    runner = EngineRunner(Path(__file__).resolve().parents[2])
    target_path = Path(target).resolve()
    if allowed_roots:
        _validate_target(target_path, allowed_roots)
    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    started = time.strftime("%Y-%m-%d %H:%M:%S")
    t0 = time.time()
    engine_results: List[EngineResult] = []

    # ---- Layer 1: detection --------------------------------------------
    for name in engines:
        engine = (name or "").strip().lower()
        if engine == "aegis":
            engine_results.append(runner.run_aegis(
                str(target_path), str(out_root / "aegis"),
                max_depth=options.max_depth,
                exclude_dir_names=options.exclude_dir_names,
                exclude_globs=options.exclude_globs))
        elif engine == "semgrep":
            engine_results.append(runner.run_semgrep(
                str(target_path), str(out_root / "semgrep"),
                exclude_dirs=options.exclude_dir_names,
                exclude_globs=options.exclude_globs))
        elif engine == "agentgg":
            engine_results.append(runner.run_agentgg(
                str(target_path), str(out_root / "agentgg"),
                base_url, api_key, model))
        elif engine == "shannon":
            engine_results.append(runner.run_shannon(
                str(target_path), str(out_root / "shannon"),
                base_url, api_key, model))
        elif engine == "skillspector":
            engine_results.append(runner.run_skillspector(
                str(target_path), str(out_root / "skillspector"),
                base_url, api_key))

    raw_findings: List[Dict[str, Any]] = []
    for res in engine_results:
        for finding in res.findings:
            raw_findings.append({**finding, "engine": res.engine})

    # ---- Layer 2: normalize + cross-engine merge ------------------------
    merged = merge_mod.merge_findings(raw_findings, root=target_path)
    by_severity: Dict[str, int] = {}
    for row in merged:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1

    # ---- Layer 3: entropy-guided discovery (optional) -------------------
    discovery_summary: Dict[str, Any] = {"enabled": False}
    if options.discovery:
        covered = [(row["file"], row["line"], row["line"])
                   for row in merged]
        discovery_summary = _run_discovery_layer(
            target_path, covered, options, base_url, api_key, model, merged)
        by_severity = {}
        for row in merged:
            by_severity[row["severity"]] = by_severity.get(
                row["severity"], 0) + 1

    # ---- Layer 4: multi-agent AI triage (optional) ----------------------
    triage_summary: Dict[str, Any] = {"enabled": False}
    if options.ai_triage:
        core_report = next(
            (r.metadata.get("report_path") for r in engine_results
             if r.engine == "aegis" and r.metadata.get("report_path")),
            None,
        )
        if core_report:
            from .ai_triage import run_ai_triage
            triage_summary = run_ai_triage(
                core_report,
                target_root=str(target_path),
                workers=options.workers,
                limit=options.ai_triage_limit,
                run_id="enterprise",
            )
            _apply_triage(merged, triage_summary)
        else:
            triage_summary = {
                "enabled": True,
                "skipped": True,
                "reason": "aegis core engine not selected; multi-agent "
                          "triage needs core findings",
                "results": {},
                "stats": {},
            }

    # ---- Layer 5: quality gate -------------------------------------------
    gate = "PASS"
    exit_code = 0
    actionable = [
        row for row in merged
        if _final_status(row) not in ("suppressed", "confirmed-fp")
    ]
    crit = sum(1 for r in actionable if r["severity"] == "critical")
    high = sum(1 for r in actionable if r["severity"] == "high")
    if options.fail_on == "critical" and crit:
        gate, exit_code = f"FAIL: {crit} critical", 2
    elif options.fail_on == "high" and (crit + high):
        gate, exit_code = f"FAIL: {crit + high} critical/high", 1
    elif options.fail_on == "any" and actionable:
        gate, exit_code = f"FAIL: {len(actionable)} findings", 1
    elif options.fail_on == "confirmed":
        confirmed = sum(
            1 for r in actionable if _final_status(r) == "confirmed")
        if confirmed:
            gate, exit_code = f"FAIL: {confirmed} confirmed", 1

    duration = round(time.time() - t0, 2)
    return {
        "target": str(target_path),
        "started_at": started,
        "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "duration_sec": duration,
        "engines": [
            {
                "engine": r.engine,
                "status": r.status,
                "findings_count": len(r.findings),
                "duration_sec": r.duration_sec,
                "error": r.error,
            }
            for r in engine_results
        ],
        "findings": merged,
        "summary": {
            "total": len(merged),
            "raw_total": len(raw_findings),
            "deduped": len(raw_findings) - len(merged),
            "by_severity": by_severity,
            "by_engine": {r.engine: len(r.findings)
                          for r in engine_results},
            "agreement": merge_mod.agreement_stats(merged),
            "duration_sec": duration,
        },
        "discovery": discovery_summary,
        "triage": triage_summary,
        "gate": {"gate": gate, "exit_code": exit_code,
                 "fail_on": options.fail_on},
    }
