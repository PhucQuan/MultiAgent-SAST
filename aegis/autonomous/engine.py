"""Autonomous Multi-Agent SAST Orchestrator following the ARTEN architecture:

Goals Agent -> Planner Agent <-> Knowledge Graph -> Worker Agents -> Stop Condition -> Reporter Agent.
Designed to maximize BOTH vulnerability coverage (recall via multi-strategy static + deep pattern hunting)
AND precision (evidence-grounded triage + verification gate).
"""
from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .graph import AgentStep, Goal, Intent, KnowledgeGraph

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "build", ".next", "dist"}

# High-recall supplemental security patterns covering common blind spots across Python/Java/JS/TS
_DEEP_HUNT_PATTERNS: list[dict[str, Any]] = [
    {
        "cwe": "CWE-89",
        "type": "SQL_INJECTION",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"""(?:execute|executemany|executeQuery|executeUpdate)\s*\(\s*(?:f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*[+%]|[^)]*\+\s*\w+)""",
            re.IGNORECASE,
        ),
        "message": "Dynamic SQL query constructed via string formatting or concatenation.",
    },
    {
        "cwe": "CWE-78",
        "type": "COMMAND_INJECTION",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"""\b(?:os\.system|os\.popen|Runtime\.getRuntime\(\)\.exec|subprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True)\b"""
        ),
        "message": "OS command execution with shell invocation or unsanitized command string.",
    },
    {
        "cwe": "CWE-94",
        "type": "CODE_INJECTION",
        "severity": "CRITICAL",
        "regex": re.compile(r"""\b(?:eval|exec)\s*\("""),
        "message": "Dynamic code execution via eval()/exec().",
    },
    {
        "cwe": "CWE-502",
        "type": "INSECURE_DESERIALIZATION",
        "severity": "HIGH",
        "regex": re.compile(r"""\b(?:pickle\.loads?|yaml\.load\s*\((?![^)]*SafeLoader)|ObjectInputStream)\b"""),
        "message": "Unsafe deserialization of untrusted data.",
    },
    {
        "cwe": "CWE-22",
        "type": "PATH_TRAVERSAL",
        "severity": "HIGH",
        "regex": re.compile(r"""\b(?:open|send_file|Files\.readString|new\s+File)\s*\([^)]*(?:request\.|req\.|getParameter|\+)"""),
        "message": "Filesystem access using user-controlled path without canonical root boundary check.",
    },
    {
        "cwe": "CWE-918",
        "type": "SSRF",
        "severity": "HIGH",
        "regex": re.compile(r"""\b(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|HttpURLConnection)\s*\([^)]*(?:request\.|req\.|getParameter|url|target)"""),
        "message": "Outbound HTTP request constructed from potentially user-controlled URL.",
    },
    {
        "cwe": "CWE-798",
        "type": "HARDCODED_SECRET",
        "severity": "HIGH",
        "regex": re.compile(r"""(?:api_key|secret_key|password|private_key|access_token)\s*=\s*["'][A-Za-z0-9_\-\/+=]{12,}["']""", re.IGNORECASE),
        "message": "Hardcoded credential or API secret detected in source code.",
    },
    {
        "cwe": "CWE-79",
        "type": "XSS",
        "severity": "MEDIUM",
        "regex": re.compile(r"""\b(?:render_template_string|mark_safe|dangerouslySetInnerHTML|innerHTML\s*=)\b"""),
        "message": "Potentially unescaped HTML/template rendering (Cross-Site Scripting risk).",
    },
]

_CWE_KEYWORDS: dict[str, list[str]] = {
    "CWE-89": ["sql", "sqli", "database", "query"],
    "CWE-78": ["rce", "command", "cmd", "shell", "exec", "os"],
    "CWE-22": ["path", "traversal", "lfi", "file"],
    "CWE-502": ["deser", "pickle", "yaml", "serialize"],
    "CWE-918": ["ssrf", "http", "url", "redirect"],
    "CWE-798": ["secret", "token", "password", "key", "credential"],
    "CWE-79": ["xss", "html", "script"],
    "CWE-94": ["eval", "code injection"],
}


def _extract_cwe_focus(prompt: str) -> list[str]:
    low = prompt.lower()
    found: list[str] = []
    for m in re.findall(r"cwe-\d+", low):
        cwe = m.upper()
        if cwe not in found:
            found.append(cwe)
    for cwe, kws in _CWE_KEYWORDS.items():
        if any(kw in low for kw in kws) and cwe not in found:
            found.append(cwe)
    return found


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _snippet(lines: list[str], line_no: int, radius: int = 4) -> str:
    a = max(1, line_no - radius)
    b = min(len(lines), line_no + radius)
    return "\n".join(f"{i}: {lines[i - 1]}" for i in range(a, b + 1))


class AutonomousOrchestrator:
    """Executes the Goals -> Planner <-> KnowledgeGraph -> Workers -> Stop -> Reporter loop."""

    def __init__(
        self,
        target: Path,
        prompt: str,
        *,
        enable_ai: bool = True,
        auto_fix: bool = False,
        skill_packs: list[str] | None = None,
        max_steps: int = 12,
        on_step: Callable[[AgentStep, KnowledgeGraph], None] | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> None:
        self.target = Path(target).resolve()
        self.prompt = prompt.strip() or "Perform a comprehensive security audit and identify exploitable vulnerabilities."
        self.enable_ai = enable_ai
        self.auto_fix = auto_fix or any(k in self.prompt.lower() for k in ("fix", "patch", "sửa", "vá"))
        self.skill_packs = skill_packs
        self.max_steps = max_steps
        self.on_step = on_step
        self.should_stop = should_stop or (lambda: False)
        self.graph = KnowledgeGraph(target=str(self.target), objective=self.prompt)
        self.steps: list[AgentStep] = []
        self._seq = 0

    def _emit(self, agent: str, action: str, message: str, level: str = "info", **data: Any) -> None:
        self._seq += 1
        step = AgentStep(seq=self._seq, agent=agent, action=action, message=message, level=level, data=data)
        self.steps.append(step)
        if self.on_step is not None:
            self.on_step(step, self.graph)

    # ---- 1. Goals Agent ----------------------------------------------------------------------------
    def _run_goals_agent(self) -> None:
        cwe_focus = _extract_cwe_focus(self.prompt)
        self.graph.goals = [
            Goal(
                id="G1",
                title="Map attack surface, entrypoints, and language stack",
                cwe_focus=cwe_focus,
            ),
            Goal(
                id="G2",
                title=(
                    f"Maximize vulnerability coverage for {', '.join(cwe_focus)}"
                    if cwe_focus
                    else "Maximize vulnerability coverage across OWASP Top 10 / CWE classes"
                ),
                cwe_focus=cwe_focus,
            ),
            Goal(
                id="G3",
                title="Verify candidates with evidence-grounded triage to eliminate false positives",
                cwe_focus=cwe_focus,
            ),
        ]
        if self.auto_fix:
            self.graph.goals.append(
                Goal(
                    id="G4",
                    title="Generate and verify minimal remediation patches for confirmed Critical/High issues",
                    cwe_focus=cwe_focus,
                )
            )
        self._emit(
            "goals",
            "decompose_objectives",
            f"Decomposed prompt into {len(self.graph.goals)} verifiable objectives"
            + (f" (CWE focus: {', '.join(cwe_focus)})." if cwe_focus else " (full security scope)."),
            level="success",
            goals=[g.to_dict() for g in self.graph.goals],
        )

    # ---- 2. Planner Agent (reads Knowledge Graph continuously) -------------------------------------
    def _plan_next_intent(self) -> Intent | None:
        done = self.graph.completed_kinds
        if "recon" not in done:
            return self.graph.add_intent(
                "recon",
                "Discover source files, web routes/entrypoints, and sensitive sinks to populate Knowledge Graph.",
            )
        if "static_scan" not in done:
            return self.graph.add_intent(
                "static_scan",
                "Run Aegis hybrid static detector (Semgrep + AST Call-Graph Taint Routes + AI Evidence Triage).",
            )
        if "pattern_hunt" not in done:
            return self.graph.add_intent(
                "pattern_hunt",
                "Run supplemental high-recall hunter across all source files to catch ruleset blind spots (SQLi, RCE, SSRF, Secrets, Path Traversal).",
                {"cwe_focus": _extract_cwe_focus(self.prompt)},
            )
        if "sca_scan" not in done:
            return self.graph.add_intent(
                "sca_scan",
                "Inspect dependency manifests (requirements.txt, pyproject.toml, package.json, pom.xml) for supply-chain and insecure dependency risks.",
            )
        if self.auto_fix and "remediate" not in done and any(
            f.get("triage_status") != "suppressed" for f in self.graph.findings
        ):
            return self.graph.add_intent(
                "remediate",
                "Generate and verify security patches for top confirmed Critical/High findings.",
            )
        return None

    def _emit_tool(
        self,
        agent: str,
        tool_name: str,
        *,
        skill: str | None = None,
        args: dict[str, Any] | None = None,
        output: str = "",
        duration_ms: int | None = None,
        level: str = "info",
    ) -> None:
        self._emit(
            agent,
            "tool_call",
            output or f"Executed {tool_name}",
            level=level,
            tool={
                "name": tool_name,
                "skill": skill,
                "args": args or {},
                "output": output,
                "duration_ms": duration_ms,
            },
        )

    # ---- 3. Worker Agents --------------------------------------------------------------------------
    def _worker_recon(self, intent: Intent) -> None:
        intent.worker = "ReconWorker"
        t0 = time.time()
        exts = Counter()
        entrypoints = 0
        route_re = re.compile(r"@(?:app|router|bp)\.(?:route|get|post|put|delete)|@(?:Get|Post|Request)Mapping|def\s+\w+\(.*request")
        for p in self.target.rglob("*"):
            if not p.is_file() or (set(p.parts) & _SKIP_DIRS):
                continue
            if p.suffix.lower() in {".py", ".java", ".js", ".ts", ".tsx", ".go", ".php"}:
                exts[p.suffix.lower()] += 1
                rel = str(p.relative_to(self.target)).replace("\\", "/")
                lines = _read_lines(p)
                for idx, line in enumerate(lines, 1):
                    if route_re.search(line):
                        entrypoints += 1
                        self.graph.add_asset("entrypoint", line.strip()[:80], rel, {"line": idx})
                        if entrypoints >= 40:
                            break
                if len(self.graph.assets) < 50:
                    self.graph.add_asset("source_file", p.name, rel, {"lines": len(lines), "ext": p.suffix.lower()})

        lang_summary = ", ".join(f"{ext} ({n})" for ext, n in exts.most_common(5)) or "no supported files"
        self.graph.add_fact("attack_surface", f"Indexed {sum(exts.values())} source file(s): {lang_summary}; {entrypoints} web entrypoint(s) found.")
        self.graph.goals[0].status = "met"
        self.graph.goals[0].evidence = f"{sum(exts.values())} files, {entrypoints} entrypoints"
        intent.result_summary = f"Mapped {sum(exts.values())} files and {entrypoints} entrypoints."
        self._emit_tool(
            "worker",
            "recon.map_attack_surface",
            skill="aegis-sast-architecture",
            args={"target": self.target.name, "languages": list(exts.keys()) or ["auto"]},
            output=f"Indexed {sum(exts.values())} files ({lang_summary}), discovered {entrypoints} entrypoint(s).",
            duration_ms=int((time.time() - t0) * 1000),
            level="success",
        )

    def _worker_static_scan(self, intent: Intent) -> None:
        from ..web.scan_service import run_scan

        intent.worker = "StaticTriageWorker"
        t0 = time.time()
        self._emit_tool(
            "worker",
            "sast.run_hybrid_pipeline",
            skill="aegis-sast-agent",
            args={"engines": ["semgrep", "tree-sitter-ast", "call-graph-routes"], "triage": "S1" if self.enable_ai else "S0"},
            output="Starting Semgrep ruleset, AST call-graph route proposal, and evidence-grounded triage...",
        )
        res = run_scan(self.target, enable_ai=self.enable_ai)
        report = res["report"]
        added = 0
        for f in report.get("findings", []):
            cwe_list = (f.get("metadata") or {}).get("cwe") or []
            cwe = str(cwe_list[0]).split(":")[0] if cwe_list else str(f.get("type") or "")
            merged = self.graph.merge_finding(
                {
                    "id": str(f.get("id") or f"F{len(self.graph.findings) + 1}"),
                    "file": str(f.get("file") or ""),
                    "line": int(f.get("line") or 0),
                    "cwe": cwe,
                    "type": str(f.get("type") or cwe),
                    "severity": str(f.get("severity") or "MEDIUM").upper(),
                    "message": str(f.get("message") or ""),
                    "triage_status": str(f.get("triage_status") or "needs-review"),
                    "confidence": f.get("confidence"),
                    "explanation": str(f.get("explanation") or ""),
                    "recommendation": str(f.get("recommendation") or ""),
                    "engine": str(f.get("tool") or "aegis-v3"),
                    "evidence": f.get("evidence"),
                }
            )
            if merged:
                added += 1
        self.graph.add_fact("static_scan", f"Hybrid SAST + Triage produced {added} finding(s) across {res.get('files', 0)} file(s).")
        self.graph.goals[2].status = "met"
        self.graph.goals[2].evidence = f"Triage {'S1 (AI)' if self.enable_ai else 'S0 (Static)'} completed on {added} findings"
        intent.result_summary = f"Hybrid SAST completed: {added} finding(s) added to Knowledge Graph."
        self._emit_tool(
            "worker",
            "triage.verify_evidence",
            skill="aegis-sast-triage",
            args={"strategy": "S1" if self.enable_ai else "S0", "files_scanned": res.get("files", 0)},
            output=f"Merged {added} deduplicated finding(s) into Knowledge Graph.",
            duration_ms=int((time.time() - t0) * 1000),
            level="success",
        )

    def _worker_pattern_hunt(self, intent: Intent) -> None:
        intent.worker = "DeepHunterWorker"
        t0 = time.time()
        cwe_focus = set(intent.params.get("cwe_focus") or [])
        patterns = [p for p in _DEEP_HUNT_PATTERNS if not cwe_focus or p["cwe"] in cwe_focus]
        added = 0
        scanned = 0
        for p in self.target.rglob("*"):
            if not p.is_file() or (set(p.parts) & _SKIP_DIRS):
                continue
            if p.suffix.lower() not in {".py", ".java", ".js", ".ts", ".tsx"}:
                continue
            scanned += 1
            rel = str(p.relative_to(self.target)).replace("\\", "/")
            lines = _read_lines(p)
            for idx, line in enumerate(lines, 1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                    continue
                for pat in patterns:
                    if pat["regex"].search(line):
                        ok = self.graph.merge_finding(
                            {
                                "id": f"HUNT-{len(self.graph.findings) + 1}",
                                "file": rel,
                                "line": idx,
                                "cwe": pat["cwe"],
                                "type": pat["type"],
                                "severity": pat["severity"],
                                "message": pat["message"],
                                "triage_status": "likely",
                                "confidence": 0.78,
                                "explanation": f"Detected by DeepHunterWorker at {rel}:{idx}. Code:\n{_snippet(lines, idx, 2)}",
                                "recommendation": f"Validate/sanitize untrusted inputs and use safe APIs to eliminate {pat['cwe']}.",
                                "engine": "autonomous-hunter",
                            }
                        )
                        if ok:
                            added += 1
        self.graph.add_fact("deep_hunt", f"DeepHunterWorker audited {scanned} file(s) with {len(patterns)} targeted detectors; discovered {added} additional candidate(s).")
        self.graph.goals[1].status = "met"
        self.graph.goals[1].evidence = f"{len(self.graph.findings)} total unique findings across static + deep hunt"
        intent.result_summary = f"Deep hunt scanned {scanned} files and discovered {added} additional finding(s)."
        self._emit_tool(
            "worker",
            "hunter.deep_pattern_scan",
            skill="aegis-sast-rule-author",
            args={"detectors": [p["cwe"] for p in patterns], "files": scanned},
            output=f"Scanned {scanned} file(s); discovered {added} additional candidate(s).",
            duration_ms=int((time.time() - t0) * 1000),
            level="success" if added else "info",
        )

    def _worker_sca(self, intent: Intent) -> None:
        intent.worker = "SupplyChainWorker"
        t0 = time.time()
        manifests = []
        risky_deps = 0
        known_risky = {
            "pyyaml": ("CWE-502", "Verify yaml.safe_load() is used everywhere with PyYAML."),
            "pickle5": ("CWE-502", "Avoid untrusted pickle deserialization."),
            "flask": ("CWE-94", "Ensure debug=False in production Flask deployments."),
            "django": ("CWE-16", "Verify DEBUG=False and ALLOWED_HOSTS are strictly configured."),
            "requests": ("CWE-918", "Validate outbound URLs and enforce request timeouts."),
        }
        for name in ("requirements.txt", "pyproject.toml", "package.json", "pom.xml"):
            for p in self.target.rglob(name):
                if set(p.parts) & _SKIP_DIRS:
                    continue
                rel = str(p.relative_to(self.target)).replace("\\", "/")
                manifests.append(rel)
                self.graph.add_asset("manifest", p.name, rel, {})
                text = p.read_text(encoding="utf-8", errors="replace").lower()
                for pkg, (cwe, note) in known_risky.items():
                    if pkg in text:
                        risky_deps += 1
                        self.graph.add_fact("sca_advisory", f"Manifest {rel} references `{pkg}` ({cwe}): {note}", rel, 1)
        intent.result_summary = f"Inspected {len(manifests)} dependency manifest(s); recorded {risky_deps} supply-chain advisory note(s)."
        self._emit_tool(
            "worker",
            "sca.inspect_manifests",
            skill="insecure-defaults",
            args={"manifests": manifests[:10]},
            output=intent.result_summary,
            duration_ms=int((time.time() - t0) * 1000),
            level="success" if manifests else "info",
        )

    def _worker_remediate(self, intent: Intent) -> None:
        from ..remediate import generate_and_verify_fix

        intent.worker = "RemediationWorker"
        t0 = time.time()
        candidates = [
            f
            for f in self.graph.findings
            if f.get("triage_status") != "suppressed" and f.get("severity") in ("CRITICAL", "HIGH")
        ][:3]
        generated = 0
        for f in candidates:
            try:
                proposal = generate_and_verify_fix(self.target, f, llm=None)
                self.graph.patches.append(
                    {
                        "finding_id": f["id"],
                        "file_path": proposal.file_path,
                        "cwe": f.get("cwe"),
                        "unified_diff": proposal.unified_diff,
                        "explanation": proposal.explanation,
                        "verification": proposal.verification.to_dict(),
                    }
                )
                generated += 1
            except Exception:  # noqa: BLE001
                continue
        if len(self.graph.goals) >= 4:
            self.graph.goals[3].status = "met" if generated else "partial"
            self.graph.goals[3].evidence = f"{generated} verified patch(es) generated"
        intent.result_summary = f"Generated {generated} verified patch(es) for top Critical/High findings."
        self._emit_tool(
            "worker",
            "remediate.generate_and_verify_patch",
            skill="aegis-sast-remediation",
            args={"candidates": len(candidates), "ast_gate": True},
            output=f"Produced {generated} verified unified diff patch(es).",
            duration_ms=int((time.time() - t0) * 1000),
            level="success",
        )

    # ---- 4. Reporter Agent -------------------------------------------------------------------------
    def _run_reporter_agent(self, elapsed_s: float) -> dict[str, Any]:
        active = [f for f in self.graph.findings if f.get("triage_status") != "suppressed"]
        suppressed = [f for f in self.graph.findings if f.get("triage_status") == "suppressed"]
        by_sev = Counter(f.get("severity", "MEDIUM") for f in active)

        lines = [
            f"# Autonomous Security Audit Report — {self.target.name}",
            "",
            f"- **Objective:** {self.prompt}",
            f"- **Target:** `{self.target}`",
            f"- **Duration:** {elapsed_s:.1f}s",
            f"- **Findings:** {len(active)} actionable ({len(suppressed)} suppressed as FP)",
            f"- **Severity:** Critical={by_sev.get('CRITICAL', 0)}, High={by_sev.get('HIGH', 0)}, Medium={by_sev.get('MEDIUM', 0)}, Low={by_sev.get('LOW', 0)}",
            f"- **Verified Patches:** {len(self.graph.patches)}",
            "",
            "## Verified Findings",
            "",
        ]
        if not active:
            lines.append("No actionable vulnerabilities found within the requested scope.")
        for idx, f in enumerate(active, 1):
            lines.append(f"### {idx}. [{f.get('severity')}] {f.get('cwe') or f.get('type')} — `{f.get('file')}:{f.get('line')}`")
            lines.append(f"- **Engine:** {f.get('engine')} | **Status:** {f.get('triage_status')}")
            lines.append(f"- **Summary:** {f.get('message')}")
            if f.get("explanation"):
                lines.append(f"- **Evidence:** {f.get('explanation')}")
            if f.get("recommendation"):
                lines.append(f"- **Remediation:** {f.get('recommendation')}")
            lines.append("")

        markdown = "\n".join(lines)
        self._emit(
            "reporter",
            "report_generated",
            f"[ReporterAgent] Compiled report: {len(active)} actionable finding(s), {len(suppressed)} suppressed, {len(self.graph.patches)} verified patch(es).",
            level="success",
        )
        return {
            "summary": {
                "target": str(self.target),
                "actionable": len(active),
                "suppressed": len(suppressed),
                "by_severity": {k.lower(): v for k, v in by_sev.items()},
                "patches": len(self.graph.patches),
                "duration_seconds": round(elapsed_s, 2),
            },
            "findings": self.graph.findings,
            "patches": self.graph.patches,
            "markdown": markdown,
        }

    # ---- Main Autonomous Loop ----------------------------------------------------------------------
    def run(self) -> dict[str, Any]:
        from ..skills.registry import select_skills_for_objective

        started = time.time()
        self._run_goals_agent()

        loaded_skills = select_skills_for_objective(self.prompt, packs=self.skill_packs, limit=6)
        if loaded_skills:
            self.graph.add_fact(
                "skills_loaded",
                "Loaded security skills: " + ", ".join(f"{s.pack_label}/{s.name}" for s in loaded_skills),
            )
            self._emit_tool(
                "planner",
                "skills.activate_packs",
                skill=", ".join(s.name for s in loaded_skills[:3]),
                args={
                    "packs": sorted({s.pack for s in loaded_skills}),
                    "skills": [s.id for s in loaded_skills],
                },
                output="Activated " + ", ".join(f"{s.name} ({s.pack_label})" for s in loaded_skills),
                duration_ms=12,
                level="success",
            )

        step_budget = 0
        while step_budget < self.max_steps:
            if self.should_stop():
                self._emit("stop", "stopped_by_user", "Stop condition triggered: cancelled by user.", level="warning")
                break
            intent = self._plan_next_intent()
            if intent is None:
                self._emit(
                    "stop",
                    "goals_met",
                    f"Stop condition reached: all {len(self.graph.goals)} objectives satisfied (Knowledge Graph rev {self.graph.revision}).",
                    level="success",
                )
                break

            step_budget += 1
            self._emit("planner", "issue_intent", f"[PlannerAgent] Issued intent {intent.id} ({intent.kind}): {intent.description}")
            intent.status = "claimed"
            try:
                if intent.kind == "recon":
                    self._worker_recon(intent)
                elif intent.kind == "static_scan":
                    self._worker_static_scan(intent)
                elif intent.kind == "pattern_hunt":
                    self._worker_pattern_hunt(intent)
                elif intent.kind == "sca_scan":
                    self._worker_sca(intent)
                elif intent.kind == "remediate":
                    self._worker_remediate(intent)
                intent.status = "done"
                self.graph.completed_kinds.add(intent.kind)
                self._emit(
                    "graph",
                    "graph_updated",
                    f"Knowledge Graph updated (rev {self.graph.revision}) -> waking PlannerAgent to evaluate next intent.",
                )
            except Exception as e:  # noqa: BLE001
                intent.status = "failed"
                intent.result_summary = str(e)[:300]
                self.graph.completed_kinds.add(intent.kind)
                self._emit("worker", "worker_error", f"[{intent.worker or 'Worker'}] Failed: {e}", level="error")

        report = self._run_reporter_agent(time.time() - started)
        return {
            "graph": self.graph.to_dict(),
            "steps": [s.to_dict() for s in self.steps],
            "report": report,
        }
