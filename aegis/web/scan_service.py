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

from ..detect.merge import merge_same_sink
from ..detect.polyglot import is_auxiliary_path, is_test_path, profile_repository, scan_polyglot
from ..detect.semgrep import SemgrepDetector
from ..poc import choose_runner, witness_route
from ..trace.routes import DEFAULT_MAX_HOPS
from ..triage.strategies.agent_tools import RouteVerifier, ToolBox
from ..triage.verify import constant_sink_verdict, context_evidence, priority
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


def semgrep_timeout(files: int) -> int:
    """Thời gian chờ Semgrep (giây) theo số tệp nguồn: 10 phút cho kho nhỏ, tối đa 60 phút."""
    return min(3600, 600 + files // 2)


def run_scan(
    target: Path,
    enable_ai: bool,
    progress: Callable[..., None] | None = None,
    workers: int | None = None,
    language: str | None = None,
    include_tests: bool = False,
    max_analysis_depth: int = DEFAULT_MAX_HOPS,
    poc: str | None = None,
    untrusted_source: bool = False,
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
    if "AEGIS_SEMGREP_TIMEOUT" not in os.environ:
        for detector in pipe.detectors:
            if isinstance(detector, SemgrepDetector):
                # Kho 2.700 tệp mất gần 10 phút: ngưỡng cố định khiến cùng một kho lúc quét đủ, lúc quét thiếu tùy tải máy.
                detector.timeout = semgrep_timeout(all_files)

    # 1. Run Semgrep AST + Taint rules across ALL detected languages (+ Call-Graph Taint for Python/Java)
    findings = []
    engines = ["polyglot"]
    if lang_profile or req_lang not in {"auto", "all"}:
        active_pack_count = 1 + len(extra_cfgs)
        say("detect", f"Running Semgrep AST & taint analysis ({active_pack_count} rule pack(s): {profile_str})...", node="rules_taint")
        pipe.on_stage = lambda name, seconds, n: say(
            "detect", f"{name.capitalize()} finished in {seconds:.0f} s: {n} raw match(es).", node="rules_taint")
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

    routes_by_loc = {(k[0].replace("\\", "/"), k[1], k[2]): r for k, r in pipe._python_routes.items()}

    def route_of(f):
        return routes_by_loc.get((f.file.replace("\\", "/"), f.line, f.cwe))

    # One dangerous line reported by several engines is one thing to review, not three.
    merged, also_reported = merge_same_sink(merged, lambda f: (priority(f, route_of(f)), f.engine != "trace"))
    pipe.stats["also_reported_by"] = also_reported

    by_engine = Counter(f.engine for f in merged)
    engine_summary = ", ".join(f"{n} {e}" for e, n in sorted(by_engine.items())) or "0 candidates"
    test_note = f" (excluded {skipped_tests} unit-test candidate(s) for speed)" if skipped_tests else ""
    say("detect", f"Detection finished: {len(merged)} candidate(s) ({engine_summary}){test_note}.", findings=len(merged), node="merge")
    dropped = pipe.stats.get("detectors", {}).get("non_security_dropped", 0)
    if dropped:
        say("detect", f"Left out {dropped} Semgrep match(es) from code-quality rules (maintainability, correctness, "
            "best practice) that carry no CWE; only security rules are reported.", node="merge")

    if also_reported:
        say("detect", f"Merged {sum(map(len, also_reported.values()))} duplicate report(s): the same line flagged by several "
            "engines is one finding that lists every rule.", node="merge")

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

    # 3b. Deterministic verification: a sink fed only by constants cannot carry attacker data. Dismiss it with the
    #     definition lines as proof, before any model call, so the AI budget goes to candidates that need judgement.
    const_items, remaining = [], []
    for f in merged:
        decided = constant_sink_verdict(target, f, getattr(route_of(f), "api", None))
        if decided is not None:
            const_items.append((f, decided[0]))
        else:
            remaining.append(f)
    merged = remaining
    if const_items:
        say("verify", f"Constant-argument check: {len(const_items)} candidate(s) dismissed with proof "
            "(every value reaching the sink is a literal defined in the code).", node="evidence")

    # Product code first, then traced routes before plain weaknesses before hotspots, then severity.
    merged.sort(key=lambda f: (is_auxiliary_path(f.file), priority(f, route_of(f)),
                               _SEV_RANK.get((f.severity or "MEDIUM").upper(), 3), f.file, f.line))
    tiers = Counter(priority(f, route_of(f)) for f in merged)
    say("verify", f"Tiers: {tiers.get(0, 0)} traced route(s), {tiers.get(1, 0)} other vulnerability candidate(s), "
        f"{tiers.get(2, 0)} hotspot(s) (sink matched, no source traced).", node="merge")

    # 4. Budgeted AI Triage: triage top Critical/High candidates in parallel; overflow stays needs-review
    to_triage = merged[:max_ai_budget] if enable_ai else merged
    overflow = merged[max_ai_budget:] if enable_ai else []
    if overflow:
        say(
            "triage",
            f"Prioritizing top {len(to_triage)} candidate(s) for AI triage (traced routes first); "
            f"{len(overflow)} lower-priority candidate(s) "
            "go to batch review afterwards.",
            level="info",
        )

    say("evidence", f"Building evidence packs for {len(to_triage)} candidate(s)...", node="evidence")
    packs = pipe.evidence(target, to_triage)
    for f in to_triage:   # definitions, functions on the route and callees of the sink: the guard is often there
        extra = context_evidence(target, f, route_of(f), pipe._trace_surface)
        if extra and f.id in packs:
            packs[f.id].items[1:1] = extra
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
    max_verifier = int(os.environ.get("AEGIS_MAX_ROUTE_VERIFIER", "40"))
    # to_triage is already ordered by priority, so the first traced routes get the verifier
    verify_ids = {f.id for f in to_triage if priority(f, route_of(f)) == 0}
    verify_ids = {i for i in [f.id for f in to_triage if f.id in verify_ids][:max_verifier]} if enable_ai else set()
    verified = [f for f in to_triage if f.id in verify_ids]
    others = [f for f in to_triage if f.id not in verify_ids]
    items = []
    if verified:
        say("triage", f"Route verifier: {len(verified)} traced route(s) reviewed by an independent critic agent that "
            "reads the call chain and tries to disprove each one.", node="ai")
        items += pipe.triage_all(verified, packs, strategy=RouteVerifier(llm, ToolBox(target)))
    items += pipe.triage_all(others, packs)
    items = [*const_items, *items]

    # 4b. Dynamic witness (opt-in): call the entry function of each traced route with a canary payload in a sandbox.
    #     Only a confirmed hit changes the verdict; a miss in a mocked run proves nothing, so the AI verdict stays.
    runner = choose_runner(poc)
    poc_skipped = None
    if runner == "local" and untrusted_source:
        poc_skipped = ("light local mode only runs code from a local folder you chose; "
                       "uploaded or cloned code needs the Docker runner")
        say("verify", f"PoC witness skipped: {poc_skipped}.", level="warning", node="poc")
        runner = None
    elif runner is None:
        mode = (poc or os.environ.get("AEGIS_POC", "auto")).strip().lower()
        poc_skipped = ("turned off (AEGIS_POC=off)" if mode in ("", "0", "off", "false", "no")
                       else "Docker is not available on this machine, so no code was executed")
        say("verify", f"PoC witness skipped: {poc_skipped}. Verdicts rest on static evidence only.",
            level="warning", node="poc")
    if runner:
        items = _poc_stage(items, target, route_of, pipe._trace_surface, packs, runner, say)
    # 4c. Full coverage: candidates past the per-finding budget are still read by the model, several per call, each
    #     with its own code context and the same citation policy. Only what is left after the cap stays unreviewed.
    batch_cap = int(os.environ.get("AEGIS_MAX_BATCH_FINDINGS", "4000"))
    if overflow and enable_ai and llm is not None and os.environ.get("AEGIS_COVERAGE_TRIAGE", "1") != "0" and batch_cap > 0:
        from ..triage.batch import BatchTriage
        from ..triage.policy import apply_policy

        size = int(os.environ.get("AEGIS_BATCH_SIZE", "8"))
        batch_in, overflow = overflow[:batch_cap], overflow[batch_cap:]
        say("triage", f"Coverage triage: the model reviews the remaining {len(batch_in)} candidate(s) in batches of {size} "
            f"(about {-(-len(batch_in) // size)} call(s)), each with its own code context and citation check.", node="ai")
        tally = Counter()

        def on_batch(n, total_b, chunk):
            tally.update(v.label.name for _, v in chunk)
            if n == total_b or n % 10 == 0:
                say("triage", f"[batch {n}/{total_b}] so far: {tally.get('FP', 0)} dismissed with citations, "
                    f"{tally.get('TP', 0)} confirmed, {tally.get('ABSTAIN', 0)} need review.", node="ai",
                    level="success" if n == total_b else "info")

        items += BatchTriage(llm, target, size=size).run(
            batch_in, lambda v, f, pk: apply_policy(v, f, pk, pipe.cfg.mode, pipe.cfg.min_fp_confidence),
            workers=max(1, effective_workers), on_batch=on_batch, packs=packs)
    # 4c'. Second opinion: what is still open is re-read by an independent reviewer that sees the callers. Two agreeing,
    #      cited reviews dismiss; a disagreement goes to a third agent that can open more code.
    if enable_ai and os.environ.get("AEGIS_SECOND_OPINION", "1") != "0":
        from ..triage.second_opinion import SecondOpinion, eligible

        n_open = sum(eligible(v) for _, v in items)
        if n_open:
            say("triage", f"Second opinion: {n_open} undecided finding(s) go to an independent reviewer with their callers; "
                "a dismissal needs valid citations, and High or Critical needs both reviews to agree.", node="ai")
            items, votes = SecondOpinion(llm, target, pipe._trace_surface, tiebreaker=RouteVerifier(llm, ToolBox(target))).run(
                items, packs, workers=max(1, effective_workers), limit=int(os.environ.get("AEGIS_MAX_SECOND_OPINION", "400")),
                on_batch=lambda n, m: say("triage", f"[second opinion {n}/{m}]", level="debug", node="ai") if n % 5 == 0 else None)
            pipe.stats["second_opinion"] = dict(votes)
            say("triage", f"Second opinion finished: {votes['dismissed']} dismissed, {votes['likely']} likely, "
                f"{votes['still_open']} still need a human; {votes['disagreements']} disagreement(s) went to the third agent.",
                level="success", node="ai")
    # 4d. Execution-audited dismissals: a false-positive verdict that relies on a guard is accepted only if no payload
    #     variant gets through that guard to the sink when the code is actually run.
    if runner:
        items = _audit_dismissals(items, target, route_of, pipe._trace_surface, packs, runner, say)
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

    pipe.stats.update(engines=engines, rule_profile=Path(primary_cfg).stem, poc_runner=runner, poc_skipped=poc_skipped)
    health = scan_health(pipe.stats)
    if ai_error:
        health["reasons"].insert(0, ai_error)
    if overflow:
        health["reasons"].append(f"{len(overflow)} lower-priority finding(s) exceeded the AI budget and were kept for manual review")
    for r in health["reasons"]:
        say("triage", r, level="warning", node="deferred" if "exceeded the AI budget" in r else "ai")
    report = build_report(items, target, routes, surface, time.time() - started, all_files, pipe.stats, packs=packs)
    return {
        "report": report,
        "items": items,
        "markdown": to_markdown(items, title=f"Aegis Security Audit: {target.name}"),
        "files": all_files,
        "languages": lang_profile,
        "ai": {"requested": ai_requested, "enabled": enable_ai, "error": ai_error},
        "health": health,
    }


def _poc_stage(items, target, route_of, surface, packs, runner, say):
    from ..ir.models import Evidence, Label, Verdict
    from ..triage.verify import route_proven

    limit = int(os.environ.get("AEGIS_MAX_POC", "15"))
    picks = [i for i, (f, v) in enumerate(items)
             if v.label is not Label.FP and route_proven(route_of(f)) and f.engine == "trace"][:limit]
    if not picks:
        return items
    note = "Docker (no network, read-only, 512 MB)" if runner == "docker" else "local child process (light mode, audit-hook blocking)"
    say("verify", f"PoC witness: running {len(picks)} traced route(s) with a canary payload in {note}.", node="poc")
    out, confirmed = list(items), 0
    for n, i in enumerate(picks, 1):
        f, v = out[i]
        res = witness_route(target, route_of(f), surface, runner)
        ref = f"poc:{f.id}"
        if f.id in packs:
            packs[f.id].items.append(Evidence(kind="poc", ref=ref, content=res.evidence_text()))
        if res.confirmed:
            confirmed += 1
            out[i] = (f, Verdict(finding_id=f.id, label=Label.TP, confidence=0.95, cited_refs=[ref, *v.cited_refs[:3]],
                                 reasoning=res.evidence_text() + ("\n\nAI review: " + v.reasoning if v.reasoning else ""),
                                 strategy=f"S6_poc_{runner}", policy_events=[*v.policy_events, f"poc:{res.status}"],
                                 prompt_tokens=v.prompt_tokens, completion_tokens=v.completion_tokens, llm_calls=v.llm_calls))
        else:
            out[i] = (f, v.model_copy(update={"policy_events": [*v.policy_events, f"poc:{res.status}"]}))
        level = "warning" if res.confirmed else "info"
        say("verify", f"[PoC {n}/{len(picks)}] {f.cwe} {f.file}:{f.line} -> {res.status}"
            + (f" ({res.detail[:90]})" if res.detail and not res.confirmed else ""), level=level, node="poc")
    say("verify", f"PoC witness finished: {confirmed} of {len(picks)} route(s) confirmed with a payload reaching the sink.",
        level="success" if confirmed else "info", node="poc")
    return out


def _audit_dismissals(items, target, route_of, surface, packs, runner, say):
    from ..ir.models import Evidence, Label
    from ..poc.audit import SUPPORTED_CWES, audit_dismissal

    limit = int(os.environ.get("AEGIS_MAX_DISMISSAL_AUDIT", "30"))
    picks = [i for i, (f, v) in enumerate(items) if v.label is Label.FP and f.cwe in SUPPORTED_CWES
             and f.file.endswith(".py") and "deterministic:constant_args" not in v.policy_events][:limit]
    if not picks:
        return items
    say("verify", f"Dismissal audit: executing {len(picks)} dismissed finding(s) with payload variants to check that the "
        "guard the model cited really stops them.", node="poc")
    out, overturned = list(items), 0
    for i in picks:
        f, v = out[i]
        v2, res = audit_dismissal(target, f, v, route_of(f), surface, runner)
        if res is not None and f.id in packs:
            packs[f.id].items.append(Evidence(kind="poc", ref=f"poc:{f.id}", content=res.evidence_text()))
        if "dismissal_overturned_by_execution" in v2.policy_events:
            overturned += 1
            say("verify", f"Dismissal overturned: {f.cwe} {f.file}:{f.line}, payload {res.payload!r} reached the sink "
                "past the cited guard.", level="warning", node="poc")
        out[i] = (f, v2)
    say("verify", f"Dismissal audit finished: {overturned} of {len(picks)} dismissal(s) overturned by execution.",
        level="warning" if overturned else "success", node="poc")
    return out
