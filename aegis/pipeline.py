"""Pipeline hoàn chỉnh: Context -> Spec -> Detect -> Hunt -> Evidence -> Triage -> Policy -> Witness -> Report.

Mọi tầng dùng LLM đều tùy chọn và fail-soft: thiếu LLM/CodeQL/Shannon chỉ khiến tầng đó bị bỏ qua
(ghi vào `stats["skipped"]`), không bao giờ làm hỏng một lần quét deterministic.
"""
from __future__ import annotations

import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .context.sca import Advisory, sca_findings
from .detect.codeql import QueryBackend
from .detect.semgrep import BackendUnavailable, SemgrepDetector
from .evidence.builder import build_evidence
from .hunt.agent import HuntAgent
from .ir.models import Evidence, EvidencePack, Finding, Label, Verdict
from .knowledge.agentgg import AgentGGKnowledge
from .llm.client import LLM
from .spec import emitter, taint_labeler, verifier
from .trace.routes import DEFAULT_MAX_HOPS
from .triage.base import Strategy
from .triage.policy import apply_policy
from .witness.shannon import match_findings, parse_report, poc_evidence, promote


@dataclass
class Config:
    semgrep_config: str = "auto"
    extra_rules: list[str] = field(default_factory=list)
    agentgg_regex_lane: bool = False
    agentgg_playbooks: bool = True
    spec_cwes: list[str] = field(default_factory=list)      # bật Spec Agent cho các CWE này
    hunt: bool = False
    hunt_language: str = "java"
    advisories: list[Advisory] = field(default_factory=list)  # bật SCA reachability
    shannon_report: str | None = None                         # báo cáo Shannon có sẵn (lane động)
    mode: str = "product"
    min_fp_confidence: float = 0.0
    workers: int = 4
    language: str = "python"
    trace_routes: bool = False
    max_analysis_depth: int = DEFAULT_MAX_HOPS
    verify_paths: bool = False
    project_skills: bool = False          # tự sinh kỹ năng theo dự án trước khi lọc
    skills_root: str | None = None        # thư mục để đọc hàm tiện ích (mặc định: thư mục quét)
    security_rules_only: bool = True      # bỏ luật chất lượng mã (maintainability, correctness...) của gói luật OSS


@dataclass
class ScanResult:
    items: list[tuple[Finding, Verdict]]
    stats: dict


def _relative_to(root: Path, file: str) -> str:
    """Đưa đường dẫn về dạng tương đối so với thư mục quét (dấu gạch chéo xuôi) để gộp trùng giữa các bộ dò và không lộ đường dẫn máy."""
    try:
        return Path(file).resolve().relative_to(Path(root).resolve()).as_posix()
    except (ValueError, OSError):
        return file.replace("\\", "/")


def _dedupe(fs: list[Finding]) -> list[Finding]:
    """Gộp cảnh báo trùng vị trí và loại lỗi. Khi trùng, ưu tiên bản từ tuyến dữ liệu vì nó mang kèm nguồn và đường đi."""
    seen, out = {}, []
    for f in fs:
        k = (f.file, f.line, f.cwe or f.rule_id)
        if k in seen:
            if f.origin == "trace" and seen[k].origin != "trace":
                out[out.index(seen[k])] = f
                seen[k] = f
            continue
        seen[k] = f
        out.append(f)
    return out


class Pipeline:
    def __init__(self, strategy: Strategy, cfg: Config | None = None, llm: LLM | None = None,
                 query_backend: QueryBackend | None = None, detectors: list | None = None,
                 knowledge: AgentGGKnowledge | None = None):
        self.strategy, self.cfg, self.llm = strategy, cfg or Config(), llm
        self.backend, self.knowledge = query_backend, knowledge
        if detectors is not None:
            self.detectors = detectors
        else:
            self.detectors = [SemgrepDetector(self.cfg.semgrep_config, self.cfg.extra_rules,
                                              security_only=self.cfg.security_rules_only)]
            if (self.cfg.language or "").lower() == "python":
                from .detect.bandit import BanditDetector
                self.detectors.append(BanditDetector())   # second Python engine; skips itself if not installed
        self.stats: dict = {"skipped": {}}
        self._trace_surface = None
        self._python_routes: dict = {}
        self._java_routes: dict = {}
        self.on_stage = None            # gọi sau mỗi bộ dò và sau bước phân tích luồng: (tên, số giây, số cảnh báo)
        self.on_verdict = None          # gọi sau mỗi cảnh báo được lọc xong: (finding, verdict); dùng để hiện nhật ký quét trực tiếp

    # ---- Spec (hướng 3) ---------------------------------------------------
    def _spec_rules(self, root: Path) -> list[str]:
        if not (self.cfg.spec_cwes and self.llm):
            return []
        symbols = taint_labeler.collect_api_symbols(root)
        paths, accepted = [], 0
        tmp = Path(tempfile.mkdtemp(prefix="aegis-spec-"))
        for cwe in self.cfg.spec_cwes:
            spec = verifier.verify(self.llm, taint_labeler.label(self.llm, cwe, symbols, self.cfg.language))
            if spec.verified:
                p = tmp / f"{cwe.lower()}.yml"
                p.write_text(emitter.to_semgrep_rule(spec), encoding="utf-8")
                paths.append(str(p))
                accepted += 1
        self.stats["spec"] = {"requested": len(self.cfg.spec_cwes), "accepted": accepted}
        return paths

    def detect(self, root: Path) -> list[Finding]:
        findings: list[Finding] = []
        spec_rules = self._spec_rules(root)
        det = self.stats.setdefault("detectors", {"ran": [], "failed": {}})
        for d in self.detectors:
            name = getattr(d, "name", "detector")
            started, before = time.monotonic(), len(findings)
            try:
                if spec_rules and isinstance(d, SemgrepDetector):
                    d = SemgrepDetector(d.config, [*d.extra_rules, *spec_rules], d.timeout, d.rule_timeout, d.jobs,
                                        security_only=d.security_only)
                findings += d.run(str(root))
                det["ran"].append(name)
                if self.on_stage:
                    self.on_stage(name, time.monotonic() - started, len(findings) - before)
                if getattr(d, "dropped", 0):
                    det["non_security_dropped"] = det.get("non_security_dropped", 0) + d.dropped
            except BackendUnavailable as e:
                self.stats["skipped"][name] = str(e)
                det["failed"][name] = str(e)
            except Exception as e:  # noqa: BLE001 - một bộ dò hỏng không được làm hỏng cả lượt quét, nhưng phải ghi là quét thiếu
                msg = f"{type(e).__name__}: {e}"[:500]
                self.stats["skipped"][name] = msg
                det["failed"][name] = msg
        if self.cfg.agentgg_regex_lane:
            if self.knowledge is None:
                self.knowledge = AgentGGKnowledge()
            findings += self.knowledge.regex_scan(root)
        if self.cfg.hunt:
            if self.llm and self.backend:
                try:
                    agent = HuntAgent(self.llm, self.backend, language=self.cfg.hunt_language)
                    findings += agent.hunt(self._summary(root), str(root))
                    self.stats["hunt"] = vars(agent.stats)
                except BackendUnavailable as e:
                    self.stats["skipped"]["hunt"] = str(e)
            else:
                self.stats["skipped"]["hunt"] = "requires an LLM and a QueryBackend"
        if self.cfg.advisories:
            reach, dropped = sca_findings(root, self.cfg.advisories)
            findings += reach
            self.stats["sca"] = {"reachable": len(reach), "dropped_unreachable": len(dropped)}
        if self.cfg.trace_routes:
            lang = self.cfg.language.lower()
            if lang == "java":
                findings += self._java_route_findings(root)
            elif lang != "python":
                self.stats["skipped"]["trace_routes"] = "route proposal currently supports Python and Java only"
            else:
                from .trace import Surface, generate_routes
                started = time.monotonic()
                self._trace_surface = Surface(root)
                routes = generate_routes(self._trace_surface, max_hops=self.cfg.max_analysis_depth)
                if self.on_stage:
                    self.on_stage("data-flow analysis", time.monotonic() - started, len(routes))
                best = {}
                for route in routes:
                    key = (route.file, route.line, route.cwe, route.api)
                    best.setdefault(key, route)  # generate_routes đã xếp theo điểm giảm dần
                # Semgrep thường báo ở dòng nguồn, tuyến báo ở dòng điểm nguy hiểm: cùng một lỗi thì giữ bản của tuyến.
                covered = {(r.file.replace("\\", "/"), r.cwe, ln) for r in best.values() for ln in [r.line, *r.source_lines]}
                findings = [f for f in findings
                            if (_relative_to(root, f.file), f.cwe, f.line) not in covered or f.origin == "trace"]
                self._python_routes.clear()
                for route in best.values():
                    self._python_routes.setdefault((route.file, route.line, route.cwe), route)
                    findings.append(Finding(
                        engine="trace", rule_id=f"trace.{route.cwe}", cwe=route.cwe,
                        file=route.file, line=route.line, severity="medium",
                        message=f"{route.label}: {route.api}; {route.hops} lời gọi; "
                                f"điểm tuyến {route.score:.2f}; dữ liệu có thể nhiễm={route.tainted}",
                        origin="trace"))
                self.stats["trace_routes"] = {
                    "files": self._trace_surface.stats["files"],
                    "candidates": len(best),
                    "max_hops": self.cfg.max_analysis_depth,
                    "resolved_calls": self._trace_surface.stats["resolved_calls"],
                    "unresolved_calls": self._trace_surface.stats["unresolved_calls"],
                }
        for f in findings:
            f.file = _relative_to(root, f.file)
        return _dedupe(findings)

    def _java_route_findings(self, root: Path) -> list[Finding]:
        """Đề cử tuyến Java bằng cây cú pháp; ghi lại tuyến để quyết định bằng luật hoặc đưa cho mô hình."""
        from .trace.java_routes import generate_java_routes
        best: dict = {}
        for r in generate_java_routes(root, props_root=root):
            best.setdefault((r.file, r.cwe, r.api, r.line), r)   # tuyến điểm cao nhất cho mỗi vị trí và loại lỗi
        out = []
        for r in best.values():
            f = Finding(engine="trace", rule_id=f"trace.{r.cwe}", cwe=r.cwe, file=r.file, line=r.line,
                        severity="medium", message=f"{r.label}: {r.api}", origin="trace")
            self._java_routes[f.id] = r
            out.append(f)
        self.stats["trace_routes"] = {"language": "java", "candidates": len(out)}
        return out

    def _java_rule_verdict(self, f: Finding) -> Verdict | None:
        """Luật quyết định cho tuyến Java không cần mô hình: kiểm tra thuật toán, cờ cookie, hoặc không có nguồn dữ liệu."""
        r = self._java_routes.get(f.id)
        if r is None:
            return None
        if not r.flow:
            return Verdict(finding_id=f.id, label=Label.TP if r.weak else Label.FP, confidence=1.0, strategy="rule_nonflow_sink",
                           reasoning="Algorithm/security-flag rule: " + ("weak" if r.weak else "safe"))
        if not r.tainted:
            return Verdict(finding_id=f.id, label=Label.FP, confidence=0.9, strategy="rule_no_source",
                           reasoning="The method does not read user-controlled data.")
        return None

    @staticmethod
    def _summary(root: Path, limit: int = 4000) -> str:
        parts = []
        for p in sorted(root.rglob("*.py"))[:30]:
            parts.append(f"# {p.relative_to(root)}\n" + "\n".join(p.read_text(encoding="utf-8", errors="replace").splitlines()[:40]))
        return "\n\n".join(parts)[:limit]

    def evidence(self, root: Path, findings: list[Finding]) -> dict[str, EvidencePack]:
        packs = {f.id: build_evidence(f, root) for f in findings}
        if self._java_routes:
            from .trace.java_routes import method_span
            for f in findings:
                if f.id in self._java_routes and packs[f.id].items:
                    a, b, lines = method_span(Path(root) / f.file, f.line)   # cả phương thức để thấy nguồn, hàm làm sạch, điểm nguy hiểm
                    body = "\n".join(f"{a + i}: {t}" for i, t in enumerate(lines))
                    packs[f.id].items[0] = Evidence(kind="code_slice", ref=f"{f.file}:{a}-{b}", content=body)
        if self.cfg.project_skills and self.llm is not None and findings:
            if getattr(self, "_skills", None) is None:
                from .skills import synthesize
                self._skills = synthesize(self.llm, Path(self.cfg.skills_root or root), self.cfg.language)
                self.stats["project_skills"] = self._skills.stats
            for f in findings:
                try:
                    text = (Path(root) / f.file).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                packs[f.id].items[1:1] = self._skills.for_file(text)   # ngay sau đoạn mã, trước tri thức chung (tránh bị cắt)
        if self.cfg.agentgg_playbooks:
            if self.knowledge is None:
                self.knowledge = AgentGGKnowledge()
            for f in findings:
                packs[f.id].items += self.knowledge.evidence(f, k=1, language=self.cfg.language)
        return packs

    def triage_all(self, findings: list[Finding], packs: dict[str, EvidencePack],
                   strategy: Strategy | None = None) -> list[tuple[Finding, Verdict]]:
        strategy = strategy or self.strategy
        tri = {"strategy": strategy.name, "total": len(findings), "rule_decided": 0, "model_calls_ok": 0, "errors": 0}
        tri_lock = threading.Lock()

        def one(f: Finding) -> tuple[Finding, Verdict]:
            rule = self._java_rule_verdict(f)
            if rule is not None:
                with tri_lock:
                    tri["rule_decided"] += 1
                return f, rule
            try:
                v = strategy.triage(f, packs[f.id])
                with tri_lock:
                    tri["model_calls_ok"] += 1
            except Exception as e:  # noqa: BLE001 - fail-open: lỗi => giữ finding
                with tri_lock:
                    tri["errors"] += 1
                v = Verdict(finding_id=f.id, label=Label.ABSTAIN, strategy=strategy.name, reasoning=f"error: {e}")
            return f, apply_policy(v, f, packs[f.id], self.cfg.mode, self.cfg.min_fp_confidence)

        def reported(f: Finding) -> tuple[Finding, Verdict]:
            item = one(f)
            if self.on_verdict is not None:
                try:
                    self.on_verdict(*item)
                except Exception:  # noqa: BLE001 - nhật ký không được làm hỏng lượt quét
                    pass
            return item

        with ThreadPoolExecutor(max_workers=self.cfg.workers) as ex:
            out = list(ex.map(reported, findings))
        self.stats["triage"] = tri
        return out

    def run(self, target: str | Path) -> ScanResult:
        root = Path(target).resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"scan target directory does not exist: {root}")
        findings = self.detect(root)
        packs = self.evidence(root, findings)
        if self.cfg.shannon_report:
            md = Path(self.cfg.shannon_report).read_text(encoding="utf-8")
            matched = match_findings(findings, parse_report(md))
            for fid, ex in matched.items():
                packs[fid].items.append(poc_evidence(ex))
        else:
            matched = {}
        strategy = self.strategy
        if self.cfg.verify_paths:
            if self.cfg.language.lower() != "python":
                self.stats["skipped"]["path_verification"] = "path verification currently supports Python only"
            elif self.llm is None:
                self.stats["skipped"]["path_verification"] = "path verification requires an LLM"
            else:
                if self._trace_surface is None:
                    from .trace import Surface
                    self._trace_surface = Surface(root)
                from .triage.strategies.pathgate import PathGate
                strategy = PathGate(self.llm, self._trace_surface, base_strategy=self.strategy)
        items = self.triage_all(findings, packs, strategy=strategy)
        if matched:
            items = [(f, promote(v, matched[f.id]) if f.id in matched else v) for f, v in items]
            self.stats["shannon_confirmed"] = len(matched)
        self.stats["findings"] = len(items)
        self.stats["kept"] = sum(1 for _, v in items if v.label is not Label.FP)
        return ScanResult(items=items, stats=self.stats)


def scan_health(stats: dict) -> dict:
    """Kết luận lượt quét đủ hay thiếu, dùng chung cho CLI, API và báo cáo.

    `partial` khi có bộ dò không chạy được, hoặc khi đã bật mô hình mà mọi lần gọi triage đều lỗi
    (khi đó mọi cảnh báo chỉ được giữ lại theo fail-open, chưa hề được lọc).
    """
    det = stats.get("detectors") or {"ran": [], "failed": {}}
    tri = stats.get("triage") or {}
    reasons = [f"detector {k} failed: {v}" for k, v in (det.get("failed") or {}).items()]
    uses_model = tri.get("strategy") not in (None, "S0_none")
    model_cases = int(tri.get("total", 0)) - int(tri.get("rule_decided", 0))
    errors = int(tri.get("errors", 0))
    if uses_model and model_cases > 0 and errors >= model_cases:
        reasons.append(f"all {errors} AI triage call(s) failed; findings were kept unfiltered")
    elif uses_model and errors:
        reasons.append(f"{errors}/{model_cases} AI triage call(s) failed; those findings were kept for review")
    hard = bool(det.get("failed")) or (uses_model and model_cases > 0 and errors >= model_cases)
    return {"status": "partial" if hard else "complete", "reasons": reasons,
            "detectors": {"ran": list(det.get("ran") or []), "failed": dict(det.get("failed") or {})},
            "triage": dict(tri)}
