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
from concurrent.futures import ThreadPoolExecutor, as_completed
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlsplit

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
    use_snapshot: bool = False
    shannon_target: str = ""
    agentgg_local_sast_only: bool = False
    agentgg_full_coverage: bool = False
    agentgg_timeout_sec: int = 900
    agentgg_max_batches: Optional[int] = None
    agentgg_max_turns: int = 6
    agentgg_concurrency: int = 3
    parallel_engines: bool = False


def _git_version(target: Path) -> dict:
    """Thông tin Git quan sát được; không coi là snapshot bất biến."""
    if not target.exists():
        return {"status": "unavailable", "reason": "target_missing"}
    workdir = target if target.is_dir() else target.parent
    pathspec = "." if target.is_dir() else target.name
    try:
        def git(*args: str) -> subprocess.CompletedProcess:
            return subprocess.run(["git", "-C", str(workdir), *args],
                                  capture_output=True, timeout=10, check=False)
        head = git("rev-parse", "--verify", "HEAD")
        if head.returncode:
            return {"status": "unavailable", "reason": "not_a_git_repository_or_no_commit"}
        status = git("status", "--porcelain=v1", "-z", "--untracked-files=all", "--", pathspec)
        if status.returncode:
            return {"status": "unavailable", "reason": "git_status_failed"}
        return {"status": "available", "commit_sha": head.stdout.decode("ascii").strip(),
                "dirty": bool(status.stdout), "scope": "target",
                "snapshot_immutable": False}
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
        return {"status": "unavailable", "reason": "git_unavailable_or_timeout"}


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
            other_engine = any(p.get("engine") not in (None, "", "aegis")
                               for p in row.get("provenance", []))
            requested_apply = bool(verdict.get("applies_to_output"))
            cross_engine_hold = (requested_apply and other_engine and
                                 verdict.get("ai_triage_state") == "suppressed")
            row["triage"] = {
                "finding_id": prov.get("id"),
                "ai_triage_state": verdict.get("ai_triage_state",
                                               "needs-review"),
                "verdict_status": verdict.get("verdict_status", ""),
                "applies_to_output": requested_apply and not cross_engine_hold,
                "output_hold_reason": "other_engine_finding_not_reviewed" if cross_engine_hold else "",
                "ai_mode": verdict.get("ai_mode", ""),
                "confidence": verdict.get("confidence"),
                "safe_suppression": bool(verdict.get("safe_suppression")),
                "gate_skipped": bool(verdict.get("gate_skipped")),
                "llm_failed": bool(verdict.get("llm_failed")),
                "prompt_version": verdict.get("prompt_version", ""),
                "graph_version": verdict.get("graph_version", ""),
                "policy_version": verdict.get("policy_version", ""),
                "evidence": verdict.get("evidence", []),
                "evidence_assessments": verdict.get("evidence_assessments", []),
                "hypotheses": verdict.get("hypotheses", []),
                "usage": verdict.get("usage", {}),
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
    progress_callback: Optional[Callable[[dict], None]] = None,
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
    version_before = _git_version(target_path)
    engine_results: List[EngineResult] = []
    snapshot_manifest: Dict[str, Any] = {"status": "disabled"}
    scan_target = target_path
    snapshot_damaged = False
    if options.use_snapshot:
        from .snapshot import create_snapshot
        try:
            scan_target, snapshot_manifest = create_snapshot(target_path, out_root)
        except (OSError, ValueError) as exc:
            snapshot_manifest = {"status": "error", "reason": str(exc)}
            snapshot_damaged = True
    engine_output = (scan_target.parent / "engine-results"
                     if options.use_snapshot and not snapshot_damaged else out_root)

    def snapshot_intact() -> bool:
        if not options.use_snapshot:
            return True
        if snapshot_manifest.get("status") != "created":
            return False
        from .snapshot import verify_snapshot
        try:
            return verify_snapshot(scan_target, snapshot_manifest)
        except (OSError, ValueError):
            return False

    # ---- Layer 1: detection --------------------------------------------
    # Snapshot verification can stop the next engine only when run sequentially.
    # Never concurrently give mutable snapshot files to untrusted subprocesses.
    parallel = bool(options.parallel_engines and not options.use_snapshot)
    names = [(name or "").strip().lower() for name in engines]

    def notify_engine(engine: str, status: str, error: str = "") -> None:
        if progress_callback:
            try:
                progress_callback({"engine": engine, "status": status, "error": error})
            except Exception:
                pass  # Observability must not abort scanning.

    def run_engine(engine: str) -> EngineResult:
        notify_engine(engine, "running")
        try:
            if engine in {"aegis", "semgrep", "agentgg", "shannon", "skillspector"}:
                (engine_output / engine).mkdir(parents=True, exist_ok=True)
            if engine == "aegis":
                result = runner.run_aegis(
                    str(scan_target), str(engine_output / "aegis"),
                    max_depth=options.max_depth, exclude_dir_names=options.exclude_dir_names,
                    exclude_globs=options.exclude_globs, no_git_ignore=options.use_snapshot)
            elif engine == "semgrep":
                result = runner.run_semgrep(
                    str(scan_target), str(engine_output / "semgrep"),
                    exclude_dirs=options.exclude_dir_names, exclude_globs=options.exclude_globs,
                    no_git_ignore=options.use_snapshot)
            elif engine == "agentgg":
                result = runner.run_agentgg(
                    str(scan_target), str(engine_output / "agentgg"), base_url, api_key, model,
                    local_sast_only=options.agentgg_local_sast_only,
                    timeout=options.agentgg_timeout_sec, max_batches=options.agentgg_max_batches,
                    max_turns=options.agentgg_max_turns, concurrency=options.agentgg_concurrency,
                    full_coverage=options.agentgg_full_coverage)
            elif engine == "shannon":
                try:
                    url = urlsplit(options.shannon_target)
                    valid_url = (url.scheme.lower() in {"http", "https"} and bool(url.hostname)
                                 and not url.username and not url.password)
                except ValueError:
                    valid_url = False
                result = (runner.run_shannon(
                    options.shannon_target, str(engine_output / "shannon"),
                    base_url, api_key, model, repo_path=str(scan_target)) if valid_url else
                    EngineResult(engine="shannon", status="error",
                                 error="Cần shannon_target là URL HTTP(S) riêng, không chứa thông tin đăng nhập"))
            elif engine == "skillspector":
                result = runner.run_skillspector(str(scan_target), str(engine_output / "skillspector"),
                                                 base_url, api_key)
            else:
                result = EngineResult(engine=engine or "unknown", status="error",
                                      error="unrecognized scan engine")
        except Exception as exc:
            result = EngineResult(engine=engine or "unknown", status="error",
                                  error=f"{type(exc).__name__}: {exc}")
        notify_engine(engine, result.status, result.error)
        return result

    # Duplicate engine names would write to the same output directory.
    if len(names) != len(set(names)):
        engine_results.append(EngineResult(engine="configuration", status="error",
                                           error="Không được chọn trùng công cụ"))
    elif parallel and len(names) > 1:
        with ThreadPoolExecutor(max_workers=min(len(names), 4), thread_name_prefix="aegis-engine") as pool:
            futures = {pool.submit(run_engine, name): index for index, name in enumerate(names)}
            ordered = {}
            for future in as_completed(futures):
                ordered[futures[future]] = future.result()
            engine_results.extend(ordered[i] for i in range(len(names)))
    else:
        for engine in names:
            if not snapshot_intact():
                snapshot_damaged = True
                engine_results.append(EngineResult(engine=engine or "unknown", status="error",
                                                   error="snapshot không khả dụng hoặc đã thay đổi"))
                break
            engine_results.append(run_engine(engine))
            if not snapshot_intact():
                snapshot_damaged = True
                engine_results[-1].status = "error"
                engine_results[-1].error = "snapshot thay đổi trong khi engine chạy"
                break

    raw_findings: List[Dict[str, Any]] = []
    for res in engine_results:
        for finding in res.findings:
            raw_findings.append({**finding, "engine": res.engine})

    # ---- Layer 2: normalize + cross-engine merge ------------------------
    merged = merge_mod.merge_findings(raw_findings, root=scan_target)
    by_severity: Dict[str, int] = {}
    for row in merged:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1

    # ---- Layer 3: entropy-guided discovery (optional) -------------------
    discovery_summary: Dict[str, Any] = {"enabled": False}
    if options.discovery and not snapshot_damaged:
        covered = [(row["file"], row["line"], row["line"])
                   for row in merged]
        discovery_summary = _run_discovery_layer(
            scan_target, covered, options, base_url, api_key, model, merged)
        by_severity = {}
        for row in merged:
            by_severity[row["severity"]] = by_severity.get(
                row["severity"], 0) + 1

    # ---- Layer 4: multi-agent AI triage (optional) ----------------------
    triage_summary: Dict[str, Any] = {"enabled": False}
    if options.use_snapshot and not snapshot_intact():
        snapshot_damaged = True
    if options.ai_triage and not snapshot_damaged:
        core_report = next(
            (r.metadata.get("report_path") for r in engine_results
             if r.engine == "aegis" and r.metadata.get("report_path")),
            None,
        )
        if core_report:
            from .ai_triage import run_ai_triage
            triage_summary = run_ai_triage(
                core_report,
                target_root=str(scan_target),
                workers=options.workers,
                limit=options.ai_triage_limit,
                run_id="enterprise",
                commit_sha=version_before.get("commit_sha", ""),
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

    if options.use_snapshot:
        snapshot_damaged = snapshot_damaged or not snapshot_intact()
        snapshot_manifest["integrity"] = ("unavailable" if snapshot_manifest["status"] == "error"
                                          else "changed" if snapshot_damaged else "verified")
        if snapshot_damaged:
            if options.discovery and not discovery_summary.get("enabled"):
                discovery_summary = {"enabled": True, "skipped": True, "reason": "snapshot_changed"}
            if options.ai_triage and not triage_summary.get("enabled"):
                triage_summary.update(enabled=True, skipped=True, reason="snapshot_changed")
            triage_summary["invalidated"] = True
            triage_summary["invalidation_reason"] = "snapshot_changed"
            for row in merged:
                if row.get("triage", {}).get("applies_to_output"):
                    row["triage"]["applies_to_output"] = False
                    row["triage"]["output_hold_reason"] = "snapshot_changed"

    # ---- Layer 5: quality gate -------------------------------------------
    gate = "PASS"
    exit_code = 0
    actionable = [
        row for row in merged
        if _final_status(row) not in ("suppressed", "confirmed-fp")
    ]
    crit = sum(1 for r in actionable if r["severity"] == "critical")
    high = sum(1 for r in actionable if r["severity"] == "high")
    incomplete = [r.engine for r in engine_results if r.status != "completed"]
    if options.ai_triage and (
        (triage_summary.get("skipped") and triage_summary.get("reason") != "no findings to triage")
        or any(row.get("llm_failed") for row in (triage_summary.get("results") or {}).values())
        or any(row.get("reason") == "invalid_finding" for row in
               (triage_summary.get("selection") or {}).get("decisions", []))
    ):
        incomplete.append("ai_triage")
    if snapshot_damaged:
        gate, exit_code = ("INCOMPLETE: snapshot unavailable" if snapshot_manifest.get("status") == "error"
                           else "INCOMPLETE: snapshot changed"), 2
    elif not engine_results:
        gate, exit_code = "INCOMPLETE: no engines selected", 2
    elif incomplete:
        gate, exit_code = f"INCOMPLETE: {', '.join(incomplete)}", 2
    elif options.fail_on == "critical" and crit:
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

    version_after = _git_version(target_path)
    duration = round(time.time() - t0, 2)
    return {
        "target": str(target_path),
        "started_at": started,
        "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "duration_sec": duration,
        "source_version": {"before": version_before, "after": version_after},
        "snapshot": snapshot_manifest,
        "execution": {"parallel_requested": options.parallel_engines,
                      "parallel_used": parallel and len(names) > 1 and len(names) == len(set(names)),
                      "sequential_reason": "snapshot_integrity" if options.parallel_engines and options.use_snapshot else ""},
        "engines": [
            {
                "engine": r.engine,
                "status": r.status,
                "findings_count": len(r.findings),
                "duration_sec": r.duration_sec,
                "error": r.error,
                "metadata": r.metadata,
            }
            for r in engine_results
        ],
        "findings": merged,
        "raw_findings": raw_findings,
        "summary": {
            "total": len(merged),
            "files_scanned": next((r.metadata.get("files_scanned") for r in engine_results
                                   if r.engine == "aegis" and r.metadata.get("files_scanned") is not None),
                                  next((r.metadata.get("files_scanned") for r in engine_results
                                        if r.engine == "semgrep" and r.metadata.get("files_scanned") is not None), None)),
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
