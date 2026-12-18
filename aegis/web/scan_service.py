"""Unified Polyglot SAST scan runner for Web UI, CLI, and Autonomous Agent.

Supports all major languages (Python, Java, JS/TS/React, Go, PHP, C/C++, C#, Ruby, Rust, IaC/Docker/K8s, Secrets):
- Runs deep AST/Call-Graph + Semgrep when Python or Java files are present.
- Runs Polyglot Multi-Language + IaC + Secrets engine across all detected languages.
- Filters unit test files from expensive LLM triage by default and prioritizes Critical/High candidates
  with parallel workers (default 6) + continuous SSE progress updates.
"""
from __future__ import annotations

import os
import threading
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from ..detect.polyglot import is_test_path, profile_repository, scan_polyglot
from ..trace.routes import DEFAULT_MAX_HOPS
from .legacy_report import build_report

ROOT = Path(__file__).resolve().parents[2]
_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "build", ".next", "dist"}
_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_POLYGLOT_RULE_MAP: dict[str, str] = {
    "java": "java.yaml",
    "javascript": "javascript.yaml",
    "typescript": "javascript.yaml",
    "go": "go.yaml",
    "php": "php.yaml",
    "c": "c_cpp.yaml",
    "cpp": "c_cpp.yaml",
    "csharp": "csharp.yaml",
    "ruby": "ruby.yaml",
    "rust": "rust.yaml",
    "iac": "iac.yaml",
}


def _select_semgrep_configs(lang_profile: dict[str, int], req_lang: str) -> tuple[str, list[str]]:
    """Select primary + extra Semgrep AST rule packs matching the detected/requested languages."""
    poly_dir = ROOT / "rules" / "polyglot-semgrep"
    configs: list[str] = []

    active_langs = (
        set(lang_profile.keys())
        if req_lang in {"auto", "all"}
        else {req_lang}
    )
    if "python" in active_langs:
        py_rules = ROOT / "rules" / "semgrep-oss-full"
        if py_rules.exists():
            configs.append(str(py_rules))

    seen_files: set[str] = set()
    for lang in sorted(active_langs):
        fname = _POLYGLOT_RULE_MAP.get(lang)
        if not fname or fname in seen_files:
            continue
        p = poly_dir / fname
        if p.is_file():
            seen_files.add(fname)
            configs.append(str(p))

    if not configs:
        configs.append(str(ROOT / "rules" / "semgrep-oss-full"))
    return configs[0], configs[1:]


def detect_language(target: Path) -> str:
    """Detect primary deep-analysis language (java if more .java than .py, otherwise python)."""
    counts = profile_repository(target)
    if counts.get("java", 0) > counts.get("python", 0):
        return "java"
    return "python"


def run_scan(
    target: Path,
    enable_ai: bool,
    progress: Callable[..., None] | None = None,
    workers: int | None = None,
    language: str | None = None,
    include_tests: bool = False,
    max_analysis_depth: int = DEFAULT_MAX_HOPS,
) -> dict:
    """Run polyglot static detection + evidence-grounded AI triage on a target directory."""
    from ..cli import make_strategies
    from ..ir.models import Label, Verdict
    from ..llm.client import OpenAICompatLLM
    from ..pipeline import Config, Pipeline, scan_health
    from ..report import to_markdown

    def say(stage: str, message: str, level: str = "info", **extra) -> None:
        if progress is not None:
            progress(stage, message, level=level, **extra)

    target = Path(target).resolve()
    if not target.is_dir():
        raise FileNotFoundError(f"Target directory does not exist: {target}")

    started = time.time()
    effective_workers = workers or int(os.environ.get("AEGIS_TRIAGE_WORKERS", "6"))
    max_ai_budget = int(os.environ.get("AEGIS_MAX_AI_FINDINGS", "80"))

    lang_profile = profile_repository(target)
    req_lang = (language or "auto").strip().lower()
    deep_lang = (
        req_lang
        if req_lang in {"python", "java"}
        else ("java" if lang_profile.get("java", 0) > lang_profile.get("python", 0) else "python")
    )
    all_files = sum(lang_profile.values()) or sum(
        1 for p in target.rglob("*") if p.is_file() and not (set(p.parts) & _SKIP)
    )
    profile_str = ", ".join(f"{k} ({v})" for k, v in list(lang_profile.items())[:6]) or "auto"
    say(
        "request",
        f"Target: {target.name} ({all_files} source files). Detected: {profile_str}. "
        f"Triage: {'Evidence-Grounded AI (S1, parallel x' + str(effective_workers) + ')' if enable_ai else 'Static Only (S0)'}.",
        node="profile",
    )

    ai_requested = enable_ai
    ai_error = None
    llm = None
    if ai_requested:
        try:
            llm = OpenAICompatLLM.from_env(max_tokens=8192)
        except KeyError:
            ai_error = "AI is not configured. The scan will continue with static analysis."
            say("triage", ai_error, level="warning", node="ai")
    enable_ai = llm is not None
    strategy = "S1" if enable_ai else "S0"
    primary_cfg, extra_cfgs = _select_semgrep_configs(lang_profile, req_lang)
    has_deep_lang = lang_profile.get("python", 0) > 0 or lang_profile.get("java", 0) > 0
    cfg = Config(
        semgrep_config=primary_cfg,
        extra_rules=extra_cfgs,
        mode="product",
        workers=max(1, effective_workers),
        language=deep_lang,
        max_analysis_depth=max_analysis_depth,
        trace_routes=req_lang in {"auto", "all", "python", "java"} and (has_deep_lang or req_lang in {"python", "java"}),
    )
    pipe = Pipeline(make_strategies([strategy], llm, target, 0.8)[0], cfg, llm=llm)

    # 1. Run Semgrep AST + Taint rules across ALL detected languages (+ Call-Graph Taint for Python/Java)
    findings = []
    engines = ["polyglot"]
    if lang_profile or req_lang not in {"auto", "all"}:
        active_pack_count = 1 + len(extra_cfgs)
        say("detect", f"Running Semgrep AST & taint analysis ({active_pack_count} rule pack(s): {profile_str})...", node="rules_taint")
        findings.extend(pipe.detect(target))
        if "semgrep" not in pipe.stats["skipped"]:
            engines.insert(0, "semgrep")
        if "trace_routes" in pipe.stats:
            engines.append("trace-routes")
    for engine, reason in pipe.stats["skipped"].items():
        say("detect", f"{engine}: {reason}", level="warning", node="rules_taint")

    # 2. Run complementary Polyglot Secrets + IaC fallback detector
    say("detect", "Running complementary Polyglot Secrets & IaC scanner...", node="secrets_iac")
    poly_findings = scan_polyglot(
        target,
        requested_language=None if req_lang in {"auto", "all"} else req_lang,
        include_tests=include_tests,
    )

    # 3. Merge, deduplicate, and separate test-file noise
    merged = []
    seen: set[tuple[str, int, str]] = set()
    skipped_tests = 0
    for f in [*findings, *poly_findings]:
        norm_file = f.file.replace("\\", "/")
        if not include_tests and is_test_path(norm_file):
            skipped_tests += 1
            continue
        key = (norm_file, f.line, (f.cwe or f.rule_id or "").upper())
        if key in seen:
            continue
        seen.add(key)
        merged.append(f)

    # Prioritize highest severity findings first so AI triage focuses on Critical/High immediately
    merged.sort(key=lambda f: (_SEV_RANK.get((f.severity or "MEDIUM").upper(), 3), f.file, f.line))

    by_engine = Counter(f.engine for f in merged)
    engine_summary = ", ".join(f"{n} {e}" for e, n in sorted(by_engine.items())) or "0 candidates"
    test_note = f" (excluded {skipped_tests} unit-test candidate(s) for speed)" if skipped_tests else ""
    say("detect", f"Detection finished: {len(merged)} candidate(s) ({engine_summary}){test_note}.", findings=len(merged), node="merge")

    trace = pipe.stats.get("trace_routes")
    if trace and "resolved_calls" in trace:
        say(
            "detect",
            f"Call graph: {trace['files']} files, {trace['resolved_calls']} resolved calls, "
            f"{trace.get('unresolved_calls', 0)} unresolved. Route candidates: {trace['candidates']} "
            f"(maximum {trace['max_hops']} calls).",
            node="rules_taint",
        )
    for cwe, n in Counter(f.cwe or "unknown" for f in merged).most_common(6):
        say("detect", f"  {cwe}: {n}", level="debug", node="merge")

    # 4. Budgeted AI Triage: triage top Critical/High candidates in parallel; overflow stays needs-review
    to_triage = merged[:max_ai_budget] if enable_ai else merged
    overflow = merged[max_ai_budget:] if enable_ai else []
    if overflow:
        say(
            "triage",
            f"Prioritizing top {len(to_triage)} Critical/High candidate(s) for AI triage; "
            f"{len(overflow)} lower-priority candidate(s) queued for manual review.",
            level="info",
        )

    say("evidence", f"Building evidence packs for {len(to_triage)} candidate(s)...", node="evidence")
    packs = pipe.evidence(target, to_triage)
    say("evidence", f"Evidence packs ready: {len(packs)}.", node="evidence")
    say(
        "triage",
        "AI Triage: verifying exploitability with real code citations."
        if enable_ai
        else "AI Triage off: reporting all candidates for analyst review.",
        node="ai",
    )

    total, done, lock = len(to_triage), [0], threading.Lock()

    def on_verdict(f, v) -> None:
        with lock:
            done[0] += 1
            n = done[0]
        # Never go silent after 150: emit every item up to 40, then every 5th item + final item
        if n > 40 and n != total and n % 5 != 0:
            return
        label = {"FP": "dismissed", "TP": "kept", "ABSTAIN": "needs review"}.get(
            getattr(v.label, "name", ""), "needs review"
        )
        if v.strategy == "S0_none":
            label, level = "needs review", "debug"
        else:
            level = "success" if label == "dismissed" else "warning" if label == "kept" else "info"
        say(
            "triage",
            f"[{n}/{total}] {f.cwe or 'unknown'} {f.file}:{f.line} -> {label}",
            level=level,
            triaged=n,
            total=total,
            node="ai",
        )

    pipe.on_verdict = on_verdict
    items = pipe.triage_all(to_triage, packs)
    for f in overflow:
        items.append(
            (
                f,
                Verdict(
                    finding_id=f.id,
                    label=Label.ABSTAIN,
                    confidence=0.5,
                    reasoning="Deferred due to AI triage budget; review manually.",
                    strategy="budget_defer",
                ),
            )
        )

    dismissed = sum(1 for _, v in items if v.label is Label.FP)
    say(
        "triage",
        f"Triage finished: {len(items) - dismissed} kept, {dismissed} dismissed."
        if enable_ai
        else f"{len(items)} finding(s) ready for review.",
        triaged=total,
        total=total,
        node="ai",
    )

    surface = pipe._trace_surface
    routes = dict(pipe._python_routes)
    for r in pipe._java_routes.values():
        routes.setdefault((r.file.replace("\\", "/"), r.line, r.cwe), r)

    pipe.stats.update(engines=engines, rule_profile=Path(primary_cfg).stem)
    health = scan_health(pipe.stats)
    if ai_error:
        health["reasons"].insert(0, ai_error)
    if overflow:
        health["reasons"].append(f"{len(overflow)} lower-priority finding(s) exceeded the AI budget and were kept for manual review")
    for r in health["reasons"]:
        say("triage", r, level="warning", node="deferred" if "exceeded the AI budget" in r else "ai")
    report = build_report(items, target, routes, surface, time.time() - started, all_files, pipe.stats)
    return {
        "report": report,
        "items": items,
        "markdown": to_markdown(items, title=f"Aegis Security Audit: {target.name}"),
        "files": all_files,
        "languages": lang_profile,
        "ai": {"requested": ai_requested, "enabled": enable_ai, "error": ai_error},
        "health": health,
    }
