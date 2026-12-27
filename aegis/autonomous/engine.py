"""Điều phối tác tử tự trị: Goals -> Planner <-> Đồ thị tri thức + Sổ độ phủ -> Workers/Investigators -> Reporter.

Thiết kế lấy ý tưởng từ kiến trúc ARTEN và từ cách VEASM/Strix/DeepAudit tổ chức nhiều tác tử quanh trạng thái dùng chung
(đồ thị, sổ độ phủ, tác tử điều tra có công cụ). Phần cài đặt là của riêng Aegis-SAST.
Mục tiêu: tăng độ phủ (recall) bằng săn mẫu và điều tra thêm, giữ độ chính xác bằng chính sách kiểm tra trích dẫn bằng mã.
"""
from __future__ import annotations

import os
import re
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from .api_models import ApiModelStore, label_apis
from .boundary import find_boundaries
from .explorer import Explorer
from .graph import REACHES, AgentStep, Goal, Intent, KnowledgeGraph
from .investigator import Investigator, TraceStore
from .kg_build import build_graph
from .planner import DESCRIPTIONS, Planner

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


# intent phục vụ mục tiêu nào (cạnh SPAWNS trong đồ thị khám phá)
_INTENT_GOAL = {"recon": "G1", "build_graph": "G1", "trust_boundary": "G1", "static_scan": "G2", "pattern_hunt": "G2", "sca_scan": "G2",
                "investigate": "G3", "remediate": "G5"}


def _is_test_path(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    return any(p in {"test", "tests", "__tests__", "testing"} for p in parts[:-1]) or name.startswith("test_") or name.endswith(("_test.py", "test.java", "tests.java", ".test.ts", ".test.js", ".spec.ts", ".spec.js"))


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _snippet(lines: list[str], line_no: int, radius: int = 4) -> str:
    a = max(1, line_no - radius)
    b = min(len(lines), line_no + radius)
    return "\n".join(f"{i}: {lines[i - 1]}" for i in range(a, b + 1))


# Cảnh báo còn chờ kết luận: mô hình abstain (needs-review) hoặc chưa được triage (vượt ngân sách, AI tắt).
_OPEN_STATUSES = ("needs-review", "untriaged")

class AutonomousOrchestrator:
    """Vòng lặp: Goals -> Planner <-> Đồ thị tri thức + Sổ độ phủ -> Workers/Investigators -> Reporter.

    Planner có thể do LLM quyết định (rơi về luật khi không có LLM); danh sách hành động được phép do code tính.
    Chỉ bước lọc trong quét tĩnh và tác tử điều tra dùng LLM để kết luận về cảnh báo; mọi kết luận qua chính sách kiểm tra bằng mã.
    """

    def __init__(
        self,
        target: Path,
        prompt: str,
        *,
        enable_ai: bool = True,
        auto_fix: bool = False,
        skill_packs: list[str] | None = None,
        max_steps: int = 14,
        on_step: Callable[[AgentStep, KnowledgeGraph], None] | None = None,
        should_stop: Callable[[], bool] | None = None,
        llm: Any = None,
        investigate_budget: int | None = None,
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
        self._llm = llm
        self._investigate_budget = investigate_budget if investigate_budget is not None else int(os.environ.get("AEGIS_AGENT_INVESTIGATE_MAX", "12"))
        self._investigated: set[str] = set()
        self._rounds = {"investigate": 0}
        self.graph_stats: dict[str, Any] = {}
        self.planner: Planner | None = None
        self.traces = TraceStore()
        self._directive: str | None = None  # chỉ dẫn mới của người vận hành đang được xử lý
        self._directive_goal = ""
        self._explored = False
        self.hints: list[str] = []
        self._explore_note = ""
        self.last_resume: dict[str, Any] = {}

    # ---- tiện ích -----------------------------------------------------------------------------------
    def _emit(self, agent: str, action: str, message: str, level: str = "info", **data: Any) -> None:
        self._seq += 1
        step = AgentStep(seq=self._seq, agent=agent, action=action, message=message, level=level, data=data)
        self.steps.append(step)
        if self.on_step is not None:
            self.on_step(step, self.graph)

    def _emit_tool(self, agent: str, tool_name: str, *, skill: str | None = None, args: dict[str, Any] | None = None,
                   output: str = "", duration_ms: int | None = None, level: str = "info") -> None:
        self._emit(agent, "tool_call", output or f"Executed {tool_name}", level=level,
                   tool={"name": tool_name, "skill": skill, "args": args or {}, "output": output, "duration_ms": duration_ms})

    def _get_llm(self) -> Any:
        if self._llm is None and self.enable_ai:
            try:
                from ..llm.client import OpenAICompatLLM

                self._llm = OpenAICompatLLM.from_env(max_tokens=4096)
            except Exception as e:  # noqa: BLE001
                self._emit("planner", "llm_unavailable", f"Could not initialise the LLM ({type(e).__name__}); falling back to default rules.", level="warning")
                self.enable_ai = False
        return self._llm if self.enable_ai else None

    # ---- 1. Goals Agent -------------------------------------------------------------------------------
    def _run_goals_agent(self) -> None:
        cwe_focus = _extract_cwe_focus(self.prompt)
        self.graph.goals = [
            Goal("G1", "Map attack surface, entrypoints and call graph", cwe_focus),
            Goal("G2", f"Maximize vulnerability coverage for {', '.join(cwe_focus)}" if cwe_focus
                 else "Maximize vulnerability coverage across OWASP Top 10 / CWE classes", cwe_focus),
            Goal("G3", "Resolve candidates with evidence-grounded triage and investigation", cwe_focus),
            Goal("G4", "Close the coverage ledger: every reachable surface has a recorded outcome", cwe_focus),
        ]
        if self.auto_fix:
            self.graph.goals.append(Goal("G5", "Generate and verify minimal patches for confirmed Critical/High issues", cwe_focus))
        for g in self.graph.goals:
            self.graph.add_goal_node(g)
        self._emit("goals", "decompose_objectives",
                   f"Decomposed prompt into {len(self.graph.goals)} verifiable objectives"
                   + (f" (CWE focus: {', '.join(cwe_focus)})." if cwe_focus else " (full security scope)."),
                   level="success", goals=[g.to_dict() for g in self.graph.goals])

    def _goal(self, gid: str) -> Goal | None:
        return next((g for g in self.graph.goals if g.id == gid), None)

    # ---- 2. Planner -------------------------------------------------------------------------------------
    def _candidates(self) -> list[dict[str, Any]]:
        """Cảnh báo còn dở và chưa điều tra, xếp theo mức nghiêm trọng rồi độ phơi bày trong đồ thị."""
        sev = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        pool = [f for f in self.graph.findings if f.get("triage_status") in _OPEN_STATUSES and str(f.get("id")) not in self._investigated]
        pool.sort(key=lambda f: (f.get("tier") == "hotspot", sev.get(str(f.get("severity", "")).upper(), 4), -self.graph.exposure(f)))
        return pool

    def _allowed(self) -> list[str]:
        done = self.graph.completed_kinds
        out: list[str] = []
        if "recon" not in done:
            out.append("recon")
        if "build_graph" not in done and "recon" in done:
            out.append("build_graph")
        if "build_graph" in done and "trust_boundary" not in done:
            out.append("trust_boundary")
        if "static_scan" not in done:
            out.append("static_scan")
        if "static_scan" in done and "pattern_hunt" not in done:
            out.append("pattern_hunt")
        if "sca_scan" not in done:
            out.append("sca_scan")
        can_investigate = (self.enable_ai and {"static_scan", "build_graph"} <= done and self._rounds["investigate"] < 3
                           and bool(self._candidates()) and self._investigate_budget > 0)
        if not self._explored and self.enable_ai and {"static_scan", "build_graph", "trust_boundary"} <= done:
            out.append("explore")
        if can_investigate:
            out.append("investigate")
        if self.auto_fix and "remediate" not in done and any(
                f.get("triage_status") != "suppressed" and f.get("severity") in ("CRITICAL", "HIGH") for f in self.graph.findings):
            out.append("remediate")
        waiting_explore = not self._explored and self.enable_ai
        boundary_pending = "build_graph" in done and "trust_boundary" not in done
        if ("static_scan" in done and "recon" in done and not waiting_explore and not boundary_pending
                and not (can_investigate and self._rounds["investigate"] == 0 and self._candidates())):
            out.append("finish")
        return out

    def _plan_state(self) -> dict[str, Any]:
        cands = self._candidates()
        return {
            "done": sorted(self.graph.completed_kinds),
            "graph": {k: v for k, v in self.graph.stats().items() if k in ("nodes", "edges", "n_function", "n_sink")},
            "entries": len(self.graph.entry_points()),
            "findings": len(self.graph.findings),
            "unresolved_candidates": len(cands),
            "unresolved_high": sum(1 for f in cands if str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")),
            "coverage": self.graph.coverage.counts(),
            "investigate_rounds_used": self._rounds["investigate"],
            "ai_enabled": self.enable_ai,
            "directive": self._directive,
            "operator_hints": self.hints[-5:],
        }

    def _plan_next_intent(self) -> Intent | None:
        allowed = self._allowed()
        if not allowed:
            return None
        if self.planner is None:
            self.planner = Planner(self._get_llm())
            self.planner.todo = [dict(t) for t in self.graph.todo]
        objective = self.prompt if not self._directive else f"{self.prompt}\nChỉ dẫn mới của người vận hành: {self._directive}"
        d = self.planner.decide(allowed, self._plan_state(), objective)
        if d.kind == "finish":
            self._emit("planner", "decide_finish", f"[PlannerAgent] {d.rationale}", level="success")
            return None
        params: dict[str, Any] = {}
        if d.kind == "pattern_hunt":
            params["cwe_focus"] = _extract_cwe_focus(self._directive or self.prompt)
        if d.kind == "investigate":
            params["budget"] = min(self._investigate_budget, len(self._candidates()))
        intent = self.graph.add_intent(d.kind, DESCRIPTIONS[d.kind], params)
        intent.decided_by, intent.rationale = d.decided_by, d.rationale
        gid = self._directive_goal if self._directive and d.kind in ("explore", "pattern_hunt", "investigate") else _INTENT_GOAL.get(d.kind, "G2")
        self.graph.link_intent_to_goal(intent, gid)
        self.graph.todo = [dict(t) for t in self.planner.todo]
        return intent

    # ---- 3. Workers -------------------------------------------------------------------------------------
    def _worker_recon(self, intent: Intent) -> None:
        intent.worker = "ReconWorker"
        t0 = time.time()
        exts: Counter[str] = Counter()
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
                    if route_re.search(line) and entrypoints < 40:
                        entrypoints += 1
                        self.graph.add_asset("entrypoint", line.strip()[:80], rel, {"line": idx})
                if len(self.graph.assets) < 50:
                    self.graph.add_asset("source_file", p.name, rel, {"lines": len(lines), "ext": p.suffix.lower()})
        lang_summary = ", ".join(f"{ext} ({n})" for ext, n in exts.most_common(5)) or "no supported files"
        self.graph.add_fact("attack_surface", f"Indexed {sum(exts.values())} source file(s): {lang_summary}; {entrypoints} web entrypoint(s) found.")
        intent.result_summary = f"Mapped {sum(exts.values())} files and {entrypoints} entrypoints."
        self._emit_tool("worker", "recon.map_attack_surface", skill="aegis-sast-architecture",
                        args={"target": self.target.name, "languages": list(exts.keys()) or ["auto"]},
                        output=f"Indexed {sum(exts.values())} files ({lang_summary}), discovered {entrypoints} entrypoint(s).",
                        duration_ms=int((time.time() - t0) * 1000), level="success")

    def _worker_build_graph(self, intent: Intent) -> None:
        intent.worker = "GraphBuilderWorker"
        t0 = time.time()
        self.graph_stats = build_graph(self.graph, self.target)
        s = self.graph_stats
        self.graph.add_fact("call_graph", f"Built knowledge graph: {s['functions']} function(s), {s['entries']} entry point(s), {s['sinks']} sink(s), "
                            f"{s['reaches']} entry-to-sink route(s); {s['unresolved_calls']} call(s) left unresolved (not guessed).")
        g1 = self._goal("G1")
        if g1:
            g1.status, g1.evidence = "met", f"{s['functions']} functions, {s['entries']} entries, {s['reaches']} reachable sinks"
        intent.result_summary = f"Graph: {s['functions']} functions, {s['sinks']} sinks, {s['reaches']} entry-to-sink routes."
        self._emit_tool("worker", "graph.build_knowledge_graph", skill="aegis-sast-architecture", args={"python_files": s["python_files"]},
                        output=intent.result_summary, duration_ms=int((time.time() - t0) * 1000), level="success")

    def _worker_trust_boundary(self, intent: Intent) -> None:
        """Vẽ ranh giới tin cậy: dữ liệu từ điểm vào (route web, hoặc API công khai nếu là thư viện) đi tới API bên ngoài.

        API nào chưa có trong kho mô hình thì LLM gán nhãn một lần. Chỗ nào rơi vào sink thành ứng viên cho tác tử điều tra;
        chỗ còn lại ghi vào sổ độ phủ kèm lý do, để báo cáo nói được đã xét gì chứ không chỉ tìm thấy gì.
        """
        intent.worker = "TrustBoundaryWorker"
        t0 = time.time()
        res = find_boundaries(self.target)
        bs, st = res["boundaries"], res["stats"]
        store = ApiModelStore()
        llm = self._get_llm() if self.enable_ai else None
        labeled: dict[str, int] = {}
        if llm is not None and bs:
            labeled = label_apis(llm, self.target, bs, store, max_new=int(os.environ.get("AEGIS_BOUNDARY_LABELS", "40")))
        led = self.graph.coverage
        flagged = 0

        def _cwe(m: Any) -> str:
            return m.cwe if re.fullmatch(r"CWE-\d+", m.cwe or "") else "CWE-20"

        # Nhiều API là sink trên cùng một dòng (ví dụ lời gọi lồng nhau) gộp thành một cảnh báo, liệt kê API trong cùng trước.
        groups: dict[tuple[str, int, str], list[Any]] = {}
        for b in bs:
            m = store.get(b.api)
            if m is not None and m.kind == "sink":
                groups.setdefault((b.file, b.line, _cwe(m)), []).append(b)
        for g in groups.values():
            g.sort(key=lambda x: -x.snippet.rfind(x.api.rsplit(".", 1)[-1].split(" ")[-1]))
        for i, b in enumerate(bs, 1):
            m = store.get(b.api)
            kind = m.kind if m else "unknown"
            if i <= 80:
                self.graph.add_asset("trust_boundary", b.api, b.file, {"line": b.line, "entry": b.entry, "label": kind})
            surface = f"{b.file}:{b.line} {b.api}"
            if m is not None and kind == "sink":
                cwe = _cwe(m)
                group = groups[(b.file, b.line, cwe)]
                if b is not group[0]:
                    continue
                m = store.get(group[0].api) or m
                apis = "; ".join(f"{x.api} (argument {', '.join(map(str, x.args))})" for x in group)
                flagged += self.graph.merge_finding({
                    "id": f"TB-{i}", "file": b.file, "line": b.line, "cwe": cwe, "type": "trust-boundary", "severity": "MEDIUM",
                    "message": (f"Data from the public entry {b.entry} reaches {apis}, "
                                f"which is modelled as a sink: {m.reason}")[:600],
                    "triage_status": "needs-review", "confidence": None,
                    "explanation": (f"Call chain: {' -> '.join(b.chain)}.\nCode: {b.snippet}\nAPI label: {kind} {m.cwe} "
                                    f"({m.provenance}{', ' + m.model if m.model else ''}). Not yet verified."),
                    "recommendation": "Validate or allow-list the value before it reaches this API, or use a non-interpreting alternative.",
                    "engine": "trust-boundary", "tier": "vulnerability",
                })
            elif i <= 200:
                if m is None or kind == "unknown":
                    led.record(surface, "BOUNDARY", "needs_follow_up", "External API has no model yet (not labelled or the model did not know it).", "static_trace")
                else:
                    led.record(surface, "BOUNDARY", "no_issue_found", f"API labelled {kind} ({m.provenance}): {m.reason}"[:240], "static_trace")
        modes = ", ".join(f"{lang}: {s['mode']} mode, {s['entries']} entry point(s)" for lang, s in st.items() if isinstance(s, dict)) or "no Java/Python code"
        tally = ", ".join(f"{k}={v}" for k, v in sorted(labeled.items())) or "none (all known or AI off)"
        self.graph.add_fact("trust_boundary", f"Trust boundaries ({modes}): {len(bs)} call(s) where entry data reaches "
                            f"{st.get('distinct_apis', 0)} external API(s). New API labels: {tally}. {flagged} flagged as sink.")
        intent.result_summary = f"{len(bs)} boundary call(s) over {st.get('distinct_apis', 0)} external API(s); {flagged} reach a sink."
        self._emit_tool("worker", "boundary.map_trust_boundaries", skill="aegis-sast-architecture",
                        args={"modes": modes, "labelled": labeled}, output=intent.result_summary,
                        duration_ms=int((time.time() - t0) * 1000), level="success" if flagged else "info")

    def _worker_static_scan(self, intent: Intent) -> None:
        from ..web.scan_service import run_scan

        intent.worker = "StaticTriageWorker"
        t0 = time.time()
        self._emit_tool("worker", "sast.run_hybrid_pipeline", skill="aegis-sast-agent",
                        args={"engines": ["semgrep", "tree-sitter-ast", "call-graph-routes"], "triage": "S1" if self.enable_ai else "S0"},
                        output="Starting Semgrep ruleset, AST call-graph route proposal, and evidence-grounded triage...")
        # Mã do người dùng tải lên hoặc clone về: chỉ được chạy thử trong Docker, không bao giờ chạy trực tiếp trên máy.
        res = run_scan(self.target, enable_ai=self.enable_ai, untrusted_source=True)
        added = 0
        for f in res["report"].get("findings", []):
            cwe_list = (f.get("metadata") or {}).get("cwe") or []
            cwe = str(cwe_list[0]).split(":")[0] if cwe_list else str(f.get("type") or "")
            added += self.graph.merge_finding({
                "id": str(f.get("id") or f"F{len(self.graph.findings) + 1}"), "file": str(f.get("file") or ""),
                "line": int(f.get("line") or 0), "cwe": cwe, "type": str(f.get("type") or cwe),
                "severity": str(f.get("severity") or "MEDIUM").upper(), "message": str(f.get("message") or ""),
                "triage_status": str(f.get("triage_status") or "needs-review"), "confidence": f.get("confidence"),
                "explanation": str(f.get("explanation") or ""), "recommendation": str(f.get("recommendation") or ""),
                "engine": str(f.get("tool") or "aegis-v3"), "evidence": f.get("evidence"),
                "tier": str(f.get("tier") or (f.get("metadata") or {}).get("tier") or "vulnerability"),
                "poc_status": f.get("poc_status"), "exploitability_evidence": list(f.get("exploitability_evidence") or []),
                "original_severity": (f.get("metadata") or {}).get("original_severity"),
            })
        self.graph.add_fact("static_scan", f"Hybrid SAST + Triage produced {added} finding(s) across {res.get('files', 0)} file(s).")
        poc = (res["report"].get("workflow_summary") or {}).get("poc") or {}
        if poc.get("runner"):
            tally = ", ".join(f"{n} {k}" for k, n in sorted((poc.get("by_status") or {}).items())) or "no traced route qualified"
            self.graph.add_fact("poc", f"PoC witness ran in the {poc['runner']} sandbox: {tally}.")
        elif poc.get("skipped_reason"):
            self.graph.add_fact("poc", f"PoC witness skipped: {poc['skipped_reason']}.")
        pending = sum(1 for f in self.graph.findings if f.get("triage_status") in _OPEN_STATUSES)
        g2 = self._goal("G2")
        if g2:
            g2.status, g2.evidence = "partial", f"{len(self.graph.findings)} findings from static scan"
        intent.result_summary = f"Hybrid SAST completed: {added} finding(s); {pending} still need a verdict."
        self._emit_tool("worker", "triage.verify_evidence", skill="aegis-sast-triage",
                        args={"strategy": "S1" if self.enable_ai else "S0", "files_scanned": res.get("files", 0)},
                        output=intent.result_summary, duration_ms=int((time.time() - t0) * 1000), level="success")

    def _worker_pattern_hunt(self, intent: Intent) -> None:
        intent.worker = "DeepHunterWorker"
        t0 = time.time()
        cwe_focus = set(intent.params.get("cwe_focus") or [])
        patterns = [p for p in _DEEP_HUNT_PATTERNS if not cwe_focus or p["cwe"] in cwe_focus]
        added = scanned = 0
        for p in self.target.rglob("*"):
            if not p.is_file() or (set(p.parts) & _SKIP_DIRS) or p.suffix.lower() not in {".py", ".java", ".js", ".ts", ".tsx"}:
                continue
            rel = str(p.relative_to(self.target)).replace("\\", "/")
            if _is_test_path(rel) or added >= 300:
                continue
            scanned += 1
            lines = _read_lines(p)
            for idx, line in enumerate(lines, 1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                    continue
                for pat in patterns:
                    if pat["regex"].search(line):
                        # Ứng viên từ regex chưa được kiểm chứng: không gắn nhãn "likely" hay độ tin cậy, chờ tác tử điều tra.
                        added += self.graph.merge_finding({
                            "id": f"HUNT-{len(self.graph.findings) + 1}", "file": rel, "line": idx, "cwe": pat["cwe"], "type": pat["type"],
                            "severity": pat["severity"], "message": pat["message"], "triage_status": "needs-review", "confidence": None,
                            "explanation": f"Regex candidate at {rel}:{idx} (not yet verified). Code:\n{_snippet(lines, idx, 2)}",
                            "recommendation": f"Validate/sanitize untrusted inputs and use safe APIs to eliminate {pat['cwe']}.",
                            "engine": "autonomous-hunter",
                        })
        self.graph.add_fact("deep_hunt", f"DeepHunterWorker scanned {scanned} non-test file(s) with {len(patterns)} detector(s); {added} new unverified candidate(s).")
        intent.result_summary = f"Deep hunt scanned {scanned} files and queued {added} unverified candidate(s)."
        self._emit_tool("worker", "hunter.deep_pattern_scan", skill="aegis-sast-rule-author",
                        args={"detectors": [p["cwe"] for p in patterns], "files": scanned}, output=intent.result_summary,
                        duration_ms=int((time.time() - t0) * 1000), level="success" if added else "info")

    def _worker_sca(self, intent: Intent) -> None:
        intent.worker = "SupplyChainWorker"
        t0 = time.time()
        manifests: list[str] = []
        risky_deps = 0
        dependency_names: set[str] = set()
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
                        dependency_names.add(pkg)
                        self.graph.add_fact("sca_advisory", f"Manifest {rel} references `{pkg}` ({cwe}): {note}", rel, 1)
        cve_notes = 0
        mcp_url = os.environ.get("AEGIS_MCP_URL", "").strip()
        if mcp_url and dependency_names:
            from ..research.mcp import McpClient, McpError
            client = McpClient(mcp_url)
            for package in sorted(dependency_names)[:8]:
                try:
                    result = client.research_cve(package)
                    self.graph.add_fact("cve_research", f"MCP CVE research for `{package}`: {str(result)[:700]}")
                    cve_notes += 1
                except McpError as exc:
                    self.graph.add_fact("cve_research_error", f"MCP lookup `{package}` failed safely: {exc}")
        lookup = f"; MCP CVE lookups={cve_notes}" if mcp_url else "; MCP CVE lookup disabled (AEGIS_MCP_URL not configured)"
        intent.result_summary = f"Inspected {len(manifests)} dependency manifest(s); recorded {risky_deps} advisory note(s){lookup}."
        self._emit_tool("worker", "sca.inspect_manifests", skill="insecure-defaults", args={"manifests": manifests[:10]},
                        output=intent.result_summary, duration_ms=int((time.time() - t0) * 1000),
                        level="success" if manifests else "info")

    def _worker_investigate(self, intent: Intent) -> None:
        intent.worker = "InvestigatorAgents"
        t0 = time.time()
        llm = self._get_llm()
        if llm is None:
            intent.result_summary = "AI unavailable; no candidate was investigated."
            return
        budget = int(intent.params.get("budget") or self._investigate_budget)
        batch = self._candidates()[:budget]
        self._rounds["investigate"] += 1
        inv = Investigator(llm, self.target, self.graph, traces=self.traces, skill_packs=self.skill_packs)
        workers = max(1, min(int(os.environ.get("AEGIS_TRIAGE_WORKERS", "4")), 6, len(batch) or 1))
        outcomes: Counter[str] = Counter()
        self._emit("investigator", "dispatch", f"[Investigators] {len(batch)} candidate(s) queued, highest exposure first (workers={workers}).",
                   candidates=[{"id": f.get("id"), "file": f.get("file"), "line": f.get("line"), "exposure": self.graph.exposure(f)} for f in batch[:10]])
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(inv.investigate, f): f for f in batch}
            for fut in as_completed(futures):
                f = futures[fut]
                self._investigated.add(str(f.get("id")))
                if self.should_stop():
                    break
                try:
                    update = fut.result()
                except Exception as e:  # noqa: BLE001 - một ca lỗi không làm hỏng cả đợt
                    outcomes["error"] += 1
                    self._emit("investigator", "investigate_error", f"{f.get('file')}:{f.get('line')} failed: {type(e).__name__}", level="warning")
                    continue
                f.update(update)
                f["engine"] = f"{f.get('engine')}+investigator"
                self.graph.revision += 1
                node = self.graph.nodes.get(f"finding:{f.get('id')}")
                if node:
                    node.attrs["status"] = f["triage_status"]
                outcomes[f["triage_status"]] += 1
                inv_info = update["investigation"]
                self.graph.record_investigation(intent.id, f, f"{f['triage_status']}: {(f.get('explanation') or '')[:120]}")
                self._emit("investigator", "investigated",
                           f"{f.get('cwe') or f.get('type')} {f.get('file')}:{f.get('line')} -> {f['triage_status']} "
                           f"({inv_info['tools_used']} tool call(s), {len(inv_info['refs'])} citation(s))",
                           level={"suppressed": "success", "confirmed": "warning", "likely": "warning"}.get(f["triage_status"], "info"),
                           policy=inv_info["policy_events"])
        g3 = self._goal("G3")
        if g3:
            left = len(self._candidates())
            g3.status, g3.evidence = ("met" if left == 0 else "partial"), f"{len(self._investigated)} investigated, {left} still unresolved"
        intent.result_summary = "Investigated " + ", ".join(f"{k}={v}" for k, v in sorted(outcomes.items())) if outcomes else "No candidate investigated."
        self._emit_tool("investigator", "investigate.batch", skill="aegis-sast-triage", args={"budget": budget, "workers": workers},
                        output=intent.result_summary, duration_ms=int((time.time() - t0) * 1000), level="success")

    def _worker_explore(self, intent: Intent) -> None:
        intent.worker = "ExplorerAgent"
        t0 = time.time()
        self._explored = True  # dù lỗi hay không cũng chỉ chạy một lần cho mỗi chỉ dẫn
        llm = self._get_llm()
        if llm is None:
            intent.result_summary = "AI unavailable; exploration skipped."
            return
        general = ("Tự động rà toàn bộ mã để tìm source-to-sink, lỗi kiểm soát truy cập, injection, SSRF, "
                   "secret, cấu hình không an toàn và biến thể CVE; chỉ giữ giả thuyết có bằng chứng đọc được.")
        # Trước đây khi chưa có chỉ dẫn mới, explorer chỉ nhận câu chung chung ở trên và bỏ qua yêu cầu gốc của người vận hành.
        objective = self._directive or (f"{self.prompt}\n{general}" if (self.prompt or "").strip() else general)
        out = Explorer(llm, self.target, self.graph, traces=self.traces,
                       skill_packs=self.skill_packs).explore(objective)
        added = 0
        for c in out["candidates"]:
            added += self.graph.merge_finding({
                "id": f"EXP-{len(self.graph.findings) + 1}", "file": c["file"], "line": c["line"], "cwe": c["cwe"], "type": "agent-hunt",
                "severity": c["severity"], "message": c["reason"], "triage_status": "needs-review", "confidence": None,
                "explanation": f"Operator-directed exploration (unverified): {c['reason']}", "recommendation": "", "engine": "explorer",
            })
        d = out["dropped"]
        self.graph.add_fact("explore", f"Explorer for \"{objective[:60]}\": {added} candidate(s) kept; dropped "
                            f"{d['bad_location']} bad location, {d['ungrounded']} ungrounded, {d['duplicate']} duplicate.")
        self._explore_note = out["summary"]
        intent.result_summary = f"Explorer proposed {added} grounded candidate(s) after {out['tools_used']} tool call(s)."
        self._emit_tool("explorer", "explore.autonomous_search", skill="aegis-sast-agent",
                        args={"directive": objective[:120], "tools_used": out["tools_used"]},
                        output=intent.result_summary + (f" {out['summary']}" if out["summary"] else ""),
                        duration_ms=int((time.time() - t0) * 1000), level="success" if added else "info")

    def _worker_remediate(self, intent: Intent) -> None:
        from ..remediate import generate_and_verify_fix

        intent.worker = "RemediationWorker"
        t0 = time.time()
        candidates = [f for f in self.graph.findings if f.get("triage_status") != "suppressed" and f.get("severity") in ("CRITICAL", "HIGH")][:3]
        generated = 0
        for f in candidates:
            try:
                proposal = generate_and_verify_fix(self.target, f, llm=self._get_llm())
                self.graph.patches.append({
                    "finding_id": f["id"], "file_path": proposal.file_path, "cwe": f.get("cwe"), "unified_diff": proposal.unified_diff,
                    "explanation": proposal.explanation, "verification": proposal.verification.to_dict(),
                })
                generated += 1
            except Exception:  # noqa: BLE001
                continue
        g5 = self._goal("G5")
        if g5:
            g5.status, g5.evidence = ("met" if generated else "partial"), f"{generated} patch(es) passed the gates"
        intent.result_summary = f"Generated {generated} patch(es) that passed the syntax and dangerous-pattern gates (not behaviour-tested)."
        self._emit_tool("worker", "remediate.generate_and_verify_patch", skill="aegis-sast-remediation",
                        args={"candidates": len(candidates), "ast_gate": True}, output=intent.result_summary,
                        duration_ms=int((time.time() - t0) * 1000), level="success")

    # ---- sổ độ phủ -----------------------------------------------------------------------------------
    def _refresh_coverage(self) -> None:
        """Ghi sổ độ phủ từ đồ thị và kết luận hiện có. Dòng do máy quan sát ghi nguồn static_trace; dòng đã điều tra ghi investigator."""
        led = self.graph.coverage
        by_loc = {(str(f.get("file", "")).replace("\\", "/"), int(f.get("line") or 0), str(f.get("cwe") or "").upper()): f for f in self.graph.findings}
        with_route: set[str] = set()
        for e in self.graph.edges:
            if e.kind != REACHES:
                continue
            entry, sink = self.graph.nodes.get(e.src), self.graph.nodes.get(e.dst)
            if entry is None or sink is None:
                continue
            with_route.add(entry.id)
            cwe = str(e.attrs.get("cwe") or sink.attrs.get("cwe") or "")
            f = by_loc.get((str(sink.attrs.get("file")), int(sink.attrs.get("line") or 0), cwe.upper()))
            where = f"{sink.attrs.get('file')}:{sink.attrs.get('line')}"
            src = "investigator" if f and f.get("investigation") else "static_trace"
            if f is None:
                if e.attrs.get("tainted"):
                    led.record(entry.label, cwe, "needs_follow_up", f"Entry-point data may reach {where}, but no matching finding exists yet.", "static_trace")
                else:
                    led.record(entry.label, cwe, "no_issue_found", f"Taint analysis did not show data reaching {where} ({e.attrs.get('hops')} hops); limits: sink catalogue and depth 4.", "static_trace")
                continue
            status = f.get("triage_status")
            if status in ("confirmed", "likely"):
                led.record(entry.label, cwe, "reported", f"Finding {f.get('id')} at {where}, status {status}.", src)
            elif status == "suppressed":
                led.record(entry.label, cwe, "ruled_out", (f.get("explanation") or "Ruled out with a valid citation.")[:240], src)
            else:
                led.record(entry.label, cwe, "needs_follow_up", f"Finding {f.get('id')} at {where} has no verdict yet (abstain or outside the AI budget).", src)
        for f in self.graph.findings:
            if f.get("type") != "trust-boundary":
                continue
            surface = f"{f.get('file')}:{f.get('line')} " + str(f.get("message", "")).split(" reaches ", 1)[-1].split(" (argument", 1)[0]
            status, src = f.get("triage_status"), "investigator" if f.get("investigation") else "static_trace"
            if status in ("confirmed", "likely"):
                led.record(surface, "BOUNDARY", "reported", f"Finding {f.get('id')}, status {status}.", src)
            elif status == "suppressed":
                led.record(surface, "BOUNDARY", "ruled_out", (f.get("explanation") or "Ruled out with a valid citation.")[:240], src)
            else:
                led.record(surface, "BOUNDARY", "needs_follow_up", f"Finding {f.get('id')} has no verdict yet.", src)
        for n in self.graph.entry_points():
            if n.id not in with_route:
                led.record(n.label, "TAINT", "no_issue_found",
                           "No catalogued sink is reachable within 4 call hops; this does not rule out logic bugs or dynamic calls.", "static_trace")
        g4 = self._goal("G4")
        if g4:
            c = led.counts()
            g4.status = "met" if c["total"] and c["needs_follow_up"] == 0 else "partial"
            g4.evidence = f"{c['total']} surface-risk pair(s): " + ", ".join(f"{k}={v}" for k, v in c.items() if k != "total" and v)

    # ---- 4. Reporter ----------------------------------------------------------------------------------
    def _run_reporter_agent(self, elapsed_s: float) -> dict[str, Any]:
        open_ = [f for f in self.graph.findings if f.get("triage_status") != "suppressed"]
        active = [f for f in open_ if f.get("tier") != "hotspot"]
        hotspots = [f for f in open_ if f.get("tier") == "hotspot"]
        suppressed = [f for f in self.graph.findings if f.get("triage_status") == "suppressed"]
        by_sev = Counter(f.get("severity", "MEDIUM") for f in active)
        cov = self.graph.coverage.counts()
        lines = [
            f"# Autonomous Security Audit Report — {self.target.name}", "",
            f"- **Objective:** {self.prompt}", f"- **Target:** `{self.target}`", f"- **Duration:** {elapsed_s:.1f}s",
            f"- **Findings:** {len(active)} actionable, {len(hotspots)} hotspot(s) to review "
            f"(sink pattern without a traced source), {len(suppressed)} dismissed with grounded citations",
            f"- **Severity:** Critical={by_sev.get('CRITICAL', 0)}, High={by_sev.get('HIGH', 0)}, Medium={by_sev.get('MEDIUM', 0)}, Low={by_sev.get('LOW', 0)}",
            f"- **Investigated by agents:** {len(self._investigated)}",
            f"- **Coverage ledger:** {cov['total']} surface-risk pair(s) — " + ", ".join(f"{k}={v}" for k, v in cov.items() if k != "total" and v),
            f"- **Patches passing gates:** {len(self.graph.patches)}", "",
            "## Findings", "",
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
        open_items = self.graph.coverage.open_items()
        lines += ["## Coverage gaps", ""]
        lines += [f"- `{e.surface}` / {e.risk_area}: {e.evidence}" for e in open_items[:25]] or ["- None recorded."]
        lines += ["", "## Limits", "",
                  "- The graph is deep for Python only; other languages have file nodes and Semgrep findings only.",
                  "- Unresolved calls are dropped, not guessed, so some real call paths are missing.",
                  "- `no_issue_found` means no cataloged sink was reached within 4 call hops, not that the code is safe."]
        markdown = "\n".join(lines)
        self._emit("reporter", "report_generated",
                   f"[ReporterAgent] Compiled report: {len(active)} actionable, {len(hotspots)} hotspot(s), {len(suppressed)} dismissed, coverage {cov['total']} pair(s).", level="success")
        return {
            "summary": {
                "target": str(self.target), "actionable": len(active), "hotspots": len(hotspots), "suppressed": len(suppressed),
                "by_severity": {k.lower(): v for k, v in by_sev.items()}, "patches": len(self.graph.patches),
                "duration_seconds": round(elapsed_s, 2), "investigated": len(self._investigated), "coverage": cov,
                "planner_decisions": dict(Counter(i.decided_by for i in self.graph.intents)),
            },
            "findings": self.graph.findings, "patches": self.graph.patches, "coverage": self.graph.coverage.to_dict(), "markdown": markdown,
        }

    def _loop(self) -> None:
        workers = {"recon": self._worker_recon, "build_graph": self._worker_build_graph, "static_scan": self._worker_static_scan,
                   "pattern_hunt": self._worker_pattern_hunt, "sca_scan": self._worker_sca, "investigate": self._worker_investigate,
                   "remediate": self._worker_remediate, "explore": self._worker_explore,
                   "trust_boundary": self._worker_trust_boundary}
        step_budget = 0
        while step_budget < self.max_steps:
            if self.should_stop():
                self._emit("stop", "stopped_by_user", "Stop condition triggered: cancelled by user.", level="warning")
                break
            intent = self._plan_next_intent()
            if intent is None:
                self._emit("stop", "goals_met", f"Stop condition reached (graph rev {self.graph.revision}); planner has nothing valuable left.", level="success")
                break
            step_budget += 1
            self._emit("planner", "issue_intent", f"[PlannerAgent:{intent.decided_by}] {intent.kind} — {intent.rationale}",
                       intent=intent.to_dict())
            intent.status = "claimed"
            self.graph.current_intent = intent.id
            try:
                workers[intent.kind](intent)
                intent.status = "done"
                if intent.kind != "investigate":
                    self.graph.completed_kinds.add(intent.kind)
                if intent.kind in ("static_scan", "pattern_hunt", "investigate", "build_graph", "trust_boundary"):
                    self._refresh_coverage()
                    g2 = self._goal("G2")
                    if g2 and {"static_scan", "pattern_hunt"} <= self.graph.completed_kinds:
                        g2.status, g2.evidence = "met", f"{len(self.graph.findings)} unique candidates across static scan and deep hunt"
                self._emit("graph", "graph_updated", f"Knowledge graph updated (rev {self.graph.revision}, {len(self.graph.nodes)} nodes, "
                           f"{len(self.graph.edges)} edges) -> planner re-evaluates.")
            except Exception as e:  # noqa: BLE001
                intent.status = "failed"
                intent.result_summary = str(e)[:300]
                self.graph.completed_kinds.add(intent.kind)
                if intent.kind == "explore":
                    self._explored = True
                self._emit("worker", "worker_error", f"[{intent.worker or 'Worker'}] Failed: {e}", level="error")
            finally:
                self.graph.current_intent = None
            if intent.kind == "investigate" and self._rounds["investigate"] >= 3:
                self.graph.completed_kinds.add("investigate")

    def resume(self, directive: str) -> dict[str, Any]:
        """Chạy tiếp trên đồ thị đã có theo một chỉ dẫn mới, không quét lại từ đầu."""
        started = time.time()
        directive = directive.strip()[:600]
        k = 1 + sum(1 for g in self.graph.goals if g.id.startswith("D"))
        goal = Goal(f"D{k}", f"Follow operator directive: {directive[:110]}", _extract_cwe_focus(directive))
        self.graph.goals.append(goal)
        self.graph.add_goal_node(goal)
        self._directive, self._directive_goal, self._explored = directive, goal.id, False
        self.hints.append(directive)
        before = {str(f.get("id")) for f in self.graph.findings}
        self._explore_note = ""
        self.graph.completed_kinds -= {"pattern_hunt", "investigate"}  # cho phép săn và điều tra lại theo chỉ dẫn mới
        self._rounds["investigate"] = 0
        self._emit("planner", "operator_directive", f"[Operator] New directive: {directive}", level="info", goal=goal.to_dict())
        try:
            self._loop()
        finally:
            goal.status = "met" if not self._candidates() else "partial"
            goal.evidence = f"{len(self.graph.findings)} findings in graph; {len(self._candidates())} still unresolved"
            self._directive = None
        self._refresh_coverage()
        new = [f for f in self.graph.findings if str(f.get("id")) not in before]
        self.last_resume = {
            "directive": directive, "new_findings": len(new),
            "confirmed": sum(1 for f in new if f.get("triage_status") in ("confirmed", "likely")),
            "unresolved": len(self._candidates()), "explorer": self._explore_note,
        }
        report = self._run_reporter_agent(time.time() - started)
        return {"graph": self.graph.to_dict(), "steps": [s.to_dict() for s in self.steps], "report": report}

    # ---- lưu và nạp phiên --------------------------------------------------------------------------------
    def export_session(self) -> dict[str, Any]:
        return {
            "version": 1, "prompt": self.prompt, "target": str(self.target), "enable_ai": self.enable_ai, "auto_fix": self.auto_fix,
            "skill_packs": self.skill_packs, "graph": self.graph.state(), "investigated": sorted(self._investigated),
            "rounds": self._rounds, "graph_stats": self.graph_stats, "hints": self.hints, "seq": self._seq,
            "investigate_budget": self._investigate_budget,
        }

    @classmethod
    def from_session(cls, data: dict[str, Any], **kwargs: Any) -> AutonomousOrchestrator:
        kwargs.setdefault("enable_ai", bool(data.get("enable_ai", True)))
        orch = cls(Path(data["target"]), data["prompt"], auto_fix=bool(data.get("auto_fix")), skill_packs=data.get("skill_packs"),
                   investigate_budget=data.get("investigate_budget"), **kwargs)
        orch.graph = KnowledgeGraph.from_state(data["graph"])
        orch._investigated = set(data.get("investigated", []))
        orch._rounds.update(data.get("rounds", {}))
        orch.graph_stats = dict(data.get("graph_stats", {}))
        orch.hints = list(data.get("hints", []))
        orch._seq = int(data.get("seq", 0))
        return orch

    # ---- vòng lặp chính -----------------------------------------------------------------------------------
    def run(self) -> dict[str, Any]:
        from ..skills.registry import select_skills_for_objective

        started = time.time()
        self._run_goals_agent()
        loaded_skills = select_skills_for_objective(self.prompt, packs=self.skill_packs, limit=6)
        if loaded_skills:
            self.graph.add_fact("skills_loaded", "Loaded security skills: " + ", ".join(f"{s.pack_label}/{s.name}" for s in loaded_skills))
            self._emit_tool("planner", "skills.activate_packs", skill=", ".join(s.name for s in loaded_skills[:3]),
                            args={"packs": sorted({s.pack for s in loaded_skills}), "skills": [s.id for s in loaded_skills]},
                            output="Activated " + ", ".join(f"{s.name} ({s.pack_label})" for s in loaded_skills), level="success")

        self._loop()
        self._refresh_coverage()
        report = self._run_reporter_agent(time.time() - started)
        return {"graph": self.graph.to_dict(), "steps": [s.to_dict() for s in self.steps], "report": report}
