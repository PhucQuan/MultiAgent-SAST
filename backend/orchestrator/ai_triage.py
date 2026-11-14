"""Multi-agent AI triage layer for enterprise FP reduction (optional).

Runs the Aegis multi-agent workflow (Planner -> Hypothesis -> Knowledge ->
Auditor -> Skeptic -> Judge, via ``AITriageService``) over the findings of
the Aegis core engine. The same code path is used by the benchmark
(``scripts/run_ai_multiagent_benchmark.py``), so enterprise triage and thesis
experiments share one implementation:

- eligibility gate runs first (no token spent on ineligible findings);
- policy suppression runs after the model (an FP verdict only sticks when
  the deterministic validator proved it);
- every verdict carries provenance (model, prompt/graph/policy versions).

Findings produced by external engines (Semgrep/AgentGG/...) are NOT sent to
the multi-agent graph: the eligibility gate would reject them for missing
data-flow evidence, and their FP signal comes from cross-engine consensus
(see ``merge.py``) instead. This keeps the claim honest.

The layer is lazy-imported: the enterprise backend must start and serve
scans even on machines without the ``ai/`` dependencies installed.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (str(REPO_ROOT), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def llm_configured() -> tuple[bool, str]:
    """Cheap preflight: can the multi-agent layer run at all?"""
    try:
        from ai.config import get_settings
        settings = get_settings()
        if not settings.llm_enabled:
            return False, f"AI mode '{settings.ai_mode}' does not call the LLM"
        return True, ""
    except Exception as exc:
        return False, f"multi-agent LLM not configured: {exc}"


def select_triage_candidates(findings: list[dict], settings: Any, limit: Optional[int]) -> tuple[list[dict], dict]:
    """Xếp hạng và áp chính sách trước khi tiêu ngân sách AI của một lượt quét."""
    from ai.policies.eligibility import select_for_llm
    from scripts.run_ai_multiagent_benchmark import to_ai_finding

    by_id: dict[str, dict] = {}
    normalized = []
    rejected = []
    for raw in findings:
        if not isinstance(raw, dict):
            rejected.append({"finding_id": "", "eligible": False, "reason": "invalid_finding"})
            continue
        try:
            item = to_ai_finding(raw)
            if item.finding_id in by_id:
                raise ValueError("finding_id trùng")
            by_id[item.finding_id] = raw
            normalized.append(item)
        except (TypeError, ValueError, KeyError) as exc:
            rejected.append({"finding_id": str(raw.get("id") or ""), "eligible": False,
                             "reason": "invalid_finding", "error_type": type(exc).__name__})

    budget = max(0, int(settings.max_llm_findings_per_scan))
    if limit is not None:
        budget = min(budget, max(0, int(limit)))
    selection_settings = settings.model_copy(update={"max_llm_findings_per_scan": budget})
    selected, decisions = select_for_llm(normalized, selection_settings)
    return [by_id[item.finding_id] for item in selected], {
        "method": "eligibility_priority_v1",
        "available": len(findings),
        "budget": budget,
        "selected": len(selected),
        "decisions": [decision.to_dict() for decision in decisions] + rejected,
    }


def summarize_model_usage(results: dict[str, dict]) -> dict:
    """Tổng hợp số liệu đã nhận; không biến dữ liệu thiếu thành chi phí bằng 0."""
    fields = ("input_tokens", "output_tokens", "api_calls", "failed_calls",
              "cache_hits", "unreported_responses")
    summary = {field: 0 for field in fields}
    summary.update(findings_with_usage=0, findings_with_incomplete_usage=0)
    for row in results.values():
        usage = row.get("usage")
        if not isinstance(usage, dict):
            summary["findings_with_incomplete_usage"] += 1
            continue
        summary["findings_with_usage"] += 1
        if usage.get("usage_status") != "complete":
            summary["findings_with_incomplete_usage"] += 1
        for field in fields:
            value = usage.get(field)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
                summary[field] += value
    summary["usage_status"] = "partial" if summary["findings_with_incomplete_usage"] else "complete"
    return summary


def run_ai_triage(
    report_path: str,
    target_root: str = "",
    workers: int = 4,
    limit: Optional[int] = None,
    run_id: str = "",
    commit_sha: str = "",
) -> Dict[str, Any]:
    """Triage the findings of one Aegis core report.

    Returns a summary dict; per-finding verdicts are in ``results`` keyed by
    finding id (same shape the benchmark overlay consumes).
    """
    result: Dict[str, Any] = {
        "enabled": True,
        "skipped": False,
        "reason": "",
        "total": 0,
        "triaged": 0,
        "elapsed_sec": 0.0,
        "results": {},
        "stats": {},
        "ai_mode": "",
    }
    t0 = time.time()

    ok, reason = llm_configured()
    if not ok:
        result.update(skipped=True, reason=reason,
                      elapsed_sec=round(time.time() - t0, 2))
        return result

    try:
        from aegis_sast.ai.api import AITriageService
        from scripts.run_ai_multiagent_benchmark import triage_findings
        from ai.config import get_settings
    except Exception as exc:
        result.update(skipped=True,
                      reason=f"multi-agent stack not importable: {exc}",
                      elapsed_sec=round(time.time() - t0, 2))
        return result

    report_file = Path(report_path)
    if not report_file.exists():
        result.update(skipped=True,
                      reason=f"core report not found: {report_path}",
                      elapsed_sec=round(time.time() - t0, 2))
        return result

    try:
        report = json.loads(report_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result.update(skipped=True, reason=f"report unreadable: {exc}",
                      elapsed_sec=round(time.time() - t0, 2))
        return result

    findings = report.get("findings") or []
    if not findings:
        result.update(skipped=True, reason="no findings to triage",
                      elapsed_sec=round(time.time() - t0, 2))
        return result

    settings = get_settings()
    try:
        findings, selection = select_triage_candidates(findings, settings, limit)
    except Exception as exc:
        result.update(skipped=True, reason=f"AI selection failed: {type(exc).__name__}",
                      elapsed_sec=round(time.time() - t0, 2))
        return result
    result["selection"] = selection
    if not findings:
        result.update(reason="no findings selected by AI policy",
                      elapsed_sec=round(time.time() - t0, 2), ai_mode=settings.ai_mode)
        return result
    # Luôn dùng bộ công cụ riêng, kể cả khi không thể dựng backend: không
    # được vô tình kế thừa singleton đã gắn với một dự án khác.
    from ai.tools.code_tools import CodeToolsInterface
    scoped_tools = CodeToolsInterface()
    tool_info = {"status": "unavailable", "reason": "thiếu thư mục mã nguồn"}
    if target_root:
        try:
            from scripts.python_code_tools_backend import create_python_code_tools
            root = Path(target_root).resolve()
            if not root.exists():
                raise ValueError("thư mục mã nguồn không tồn tại")
            scoped_tools, backend = create_python_code_tools(root)
            tool_info = {"status": "ready", "functions_indexed": backend.function_count}
        except (OSError, ValueError) as exc:
            tool_info = {"status": "unavailable", "reason": str(exc)}
    service = AITriageService(run_id=run_id or "enterprise", code_tools=scoped_tools)
    try:
        results, elapsed = triage_findings(
            findings,
            workers=max(1, int(workers)),
            service=service,
            commit_sha=commit_sha or "",
            run_id=run_id or "enterprise",
            repo_profile={"target": target_root} if target_root else {},
        )
    except Exception as exc:
        result.update(skipped=True, reason=f"triage failed: {exc}",
                      elapsed_sec=round(time.time() - t0, 2))
        return result

    stats: Dict[str, int] = {}
    for row in results.values():
        state = row.get("ai_triage_state", "needs-review")
        stats[state] = stats.get(state, 0) + 1

    result.update(
        total=len(findings),
        triaged=len(results),
        elapsed_sec=round(elapsed, 1),
        results=results,
        stats=stats,
        usage_summary=summarize_model_usage(results),
        ai_mode=settings.ai_mode,
        tool_backend=tool_info,
    )
    return result
