"""Tác tử điều tra: xem lại một cảnh báo còn dở bằng công cụ và đồ thị tri thức, rồi kết luận có trích dẫn.

Dùng cho các cảnh báo mà bước lọc thường chưa kịp xem (vượt ngân sách AI) hoặc đã abstain, và cho các ứng viên do bước săn mẫu
tìm thấy. Tác tử được gọi công cụ để tự lấy thêm mã; mọi đoạn mã lấy về được thêm vào gói bằng chứng. Kết luận đi qua đúng chính
sách kiểm tra bằng mã của lọc thường: muốn bác bỏ cảnh báo phải trích dẫn đoạn mã nằm trong gói bằng chứng, nếu không thì hạ thành
abstain; cảnh báo High và Critical không bao giờ bị loại ở chế độ product.
"""
from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Any

from ..evidence.builder import build_evidence
from ..ir.models import Evidence, EvidencePack, Finding, Label, Verdict
from ..llm.client import LLM
from ..skills.runtime import skill_context
from ..triage.base import Tracked, ask_json, finding_header, parse_label
from ..triage.policy import apply_policy
from ..triage.strategies.agent_tools import ToolBox
from .graph import KnowledgeGraph
from .obligations import ObligationLedger

SYSTEM = (
    "Bạn là tác tử điều tra bảo mật. Bạn nhận một cảnh báo SAST còn nghi ngờ, kèm bằng chứng ban đầu và các quan sát của máy phân tích "
    "(đường gọi từ điểm vào web). Hãy dùng công cụ để tự kiểm tra rồi kết luận. Mỗi lượt trả MỘT JSON:\n"
    '  {"action":"read_file","file":"...","start":N,"end":M}\n'
    '  {"action":"function","file":"...","name":"ten_ham"}   (toàn bộ thân hàm)\n'
    '  {"action":"callers","name":"ten_ham"}   (nơi hàm được gọi)\n'
    '  {"action":"kg_neighbors","file":"...","line":N}   (hàm gọi tới và hàm được gọi từ hàm chứa dòng N, theo đồ thị)\n'
    '  {"action":"grep","pattern":"regex"}\n'
    '  {"action":"search_traces","query":"từ khóa"}   (tìm trong quá trình điều tra của các tác tử khác cùng đợt chạy, vd tên hàm làm sạch)\n'
    '  {"action":"final","label":"true_positive|false_positive|abstain","confidence":0-1,"reasoning":"...","cited_refs":["file:a-b"]}\n'
    "Quy tắc: chỉ dựa vào mã đã đọc. Chỉ kết luận false_positive khi chỉ ra được cơ chế chặn cụ thể (làm sạch, kiểm tra, hằng số, mã chết) "
    "và trích ref của đoạn mã đó. Nếu chưa đủ căn cứ, chọn abstain. Quan sát của máy là gợi ý, không phải bằng chứng đã kiểm chứng."
)

_ACTIONS = {"read_file", "function", "callers", "kg_neighbors", "grep", "search_traces"}
READ_WINDOW = 120  # số dòng đọc khi model không ghi dòng kết thúc
_FINAL_ONLY = ("Đã hết ngân sách công cụ, không được gọi thêm công cụ nào. Chỉ trả MỘT JSON dạng "
               '{"action":"final","label":"true_positive|false_positive|abstain","confidence":0-1,"reasoning":"...","cited_refs":["file:a-b"]} '
               "dựa trên mã đã đọc ở trên; nếu chưa đủ căn cứ thì chọn abstain.")
_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def to_finding(f: dict[str, Any]) -> Finding:
    return Finding(
        id=str(f.get("id") or ""), engine=str(f.get("engine") or "unknown"), rule_id=str(f.get("type") or ""),
        cwe=str(f.get("cwe") or ""), severity=_SEV.get(str(f.get("severity", "")).upper(), "low"),  # type: ignore[arg-type]
        file=str(f.get("file") or ""), line=int(f.get("line") or 1), message=str(f.get("message") or ""),
    )


def status_of(v: Verdict) -> str:
    if v.label is Label.FP:
        return "suppressed"
    if v.label is Label.TP:
        return "confirmed" if v.confidence >= 0.8 else "likely"
    return "needs-review"


def _func_evidence(root: Path, node, max_lines: int = 40) -> Evidence | None:
    try:
        lines = (root / node.attrs["file"]).read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, KeyError):
        return None
    a, b = int(node.attrs["line"]), int(node.attrs["end"])
    body = "\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, min(b, a + max_lines - 1, len(lines)) + 1))
    return Evidence(kind="call_path", ref=f"{node.attrs['file']}:{a}-{min(b, a + max_lines - 1)}", content=body)


class TraceStore:
    """Kho dùng chung các lần điều tra trong một đợt chạy: tác tử sau tận dụng bằng chứng tác tử trước đã thu, không đọc lại từ đầu."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: list[dict[str, Any]] = []

    def add(self, finding_id: str, label: str, reasoning: str, evidence: list[Evidence]) -> None:
        with self._lock:
            self._rows.append({"finding_id": finding_id, "label": label, "reasoning": reasoning, "evidence": list(evidence)})

    def search(self, query: str, exclude: str, limit: int = 3) -> list[Evidence]:
        words = [w for w in re.findall(r"\w{3,}", query.lower())][:6]
        if not words:
            return []
        with self._lock:
            rows = [r for r in self._rows if r["finding_id"] != exclude]
        out: list[Evidence] = []
        for r in rows:
            for e in r["evidence"]:
                hay = f"{e.content} {r['reasoning']}".lower()
                if sum(w in hay for w in words) >= max(1, len(words) // 2):
                    out.append(Evidence(kind="worker_trace", ref=e.ref,
                                        content=f"[từ lần điều tra {r['finding_id']}, kết luận {r['label']}]\n{e.content}"))
                if len(out) >= limit:
                    return out
        return out


class Investigator:
    name = "investigator"

    def __init__(self, llm: LLM, root: Path, graph: KnowledgeGraph, max_steps: int = 5, mode: str = "product",
                 traces: TraceStore | None = None, skill_packs: list[str] | None = None,
                 evidence_guided: bool = False):
        self.llm, self.root, self.graph, self.max_steps, self.mode = llm, Path(root), graph, max_steps, mode
        self.tools = ToolBox(self.root)
        self.traces = traces if traces is not None else TraceStore()
        self.skill_packs = skill_packs
        self.evidence_guided = evidence_guided

    # ---- bối cảnh từ đồ thị -----------------------------------------------------------------------
    def graph_context(self, f: Finding) -> tuple[str, list[Evidence]]:
        func = self.graph.function_at(f.file, f.line)
        if func is None:
            return "Quan sát của máy: chưa xác định được hàm chứa dòng này trong đồ thị.", []
        paths = self.graph.entries_reaching(func.id)
        if not paths:
            return (f"Quan sát của máy: hàm {func.attrs['qual']} không có đường gọi tới từ điểm vào web nào đã biết "
                    f"(có thể là mã nội bộ, hoặc đồ thị thiếu cạnh vì lời gọi động)."), []
        best = min(paths, key=len)
        names = " -> ".join(self.graph.nodes[i].attrs.get("qual", i) for i in best)
        items = [e for e in (_func_evidence(self.root, self.graph.nodes[i]) for i in best[:-1]) if e]
        return (f"Quan sát của máy: có {len(paths)} đường gọi từ điểm vào web tới hàm này; ngắn nhất: {names} "
                f"({len(best) - 1} bước). Điểm vào đầu tiên: {self.graph.nodes[best[0]].attrs.get('entry')}."), items

    def _run_tool(self, act: str, data: dict, f: Finding) -> Evidence | list[Evidence] | None:
        try:
            if act == "read_file":
                start = int(data.get("start") or 1)
                # Model hay bỏ "end": trước đây mặc định end=1 nên chỉ đọc đúng một dòng rồi coi như đã đọc tệp.
                end = int(data.get("end") or start + READ_WINDOW - 1)
                return self.tools.read_file(str(data.get("file", "")), start, end)
            if act == "function":
                return self.tools.function(str(data.get("file", "")), str(data.get("name", "")))
            if act == "callers":
                return self.tools.callers(str(data.get("name", "")))
            if act == "grep":
                return self.tools.grep(str(data.get("pattern", "")))
            if act == "search_traces":
                return self.traces.search(str(data.get("query", "")), exclude=f.id)
            if act == "kg_neighbors":
                func = self.graph.function_at(str(data.get("file", f.file)), int(data.get("line", f.line)))
                if func is None:
                    return None
                near = [*self.graph.callers(func.id)[:3], *self.graph.callees(func.id)[:3]]
                return [e for e in (_func_evidence(self.root, n) for n in near) if e]
        except (ValueError, TypeError):
            return None
        return None

    # ---- điều tra một cảnh báo --------------------------------------------------------------------
    def investigate(self, item: dict[str, Any]) -> dict[str, Any]:
        f = to_finding(item)
        guidance, skills = skill_context(f"security audit taint fp-check {f.cwe} {f.message}", self.skill_packs)
        t = Tracked(self.llm)
        pack: EvidencePack = build_evidence(f, self.root)
        ctx, ctx_items = self.graph_context(f)
        for e in ctx_items:
            if e.ref not in pack.refs():
                pack.items.append(e)
        trace: list[dict] = []
        ledger = ObligationLedger()
        attempted: set[str] = set()
        redundant_calls = 0
        tools_used = 0
        data: dict = {}
        for step in range(self.max_steps + 1):
            force = step == self.max_steps
            user = f"{finding_header(f)}\n\n{ctx}\n\n{pack.render(8000)}"
            if force:
                user += "\n\nHết ngân sách công cụ: bắt buộc trả action=final."
            user += "\n\nHướng dẫn kiểm toán tham khảo. Hãy thu thập mã để kiểm chứng từng giả thuyết.\n" + guidance
            focus = ledger.next_focus() if self.evidence_guided else None
            if self.evidence_guided:
                focused_guidance, focused_skills = skill_context(f"{f.cwe} {focus or 'impact'} security audit", self.skill_packs,
                                                     limit=1, max_chars=1800)
                for skill in focused_skills:
                    if skill not in skills:
                        skills.append(skill)
                user += ("\n\nSổ nghĩa vụ bằng chứng:\n" + ledger.render()
                         + '\nMỗi JSON có thể thêm "obligations":[{"id":"source|reachability|sink|mitigation|impact",'
                         '"reason":"nhận định dựa mã","refs":["file:a-b"]}]. Ưu tiên câu hỏi next_focus và công cụ gợi ý.'
                         + "\nHướng dẫn theo trạng thái:\n" + focused_guidance)
            data = ask_json(self.llm, SYSTEM, user) or {}
            if self.evidence_guided:
                ledger.update(data.get("obligations"), pack)
            trace.append({k: data.get(k) for k in ("action", "file", "name", "pattern", "line", "start", "end") if k in data})
            act = data.get("action")
            if act == "final" or force or act not in _ACTIONS:
                break
            signature = str([(key, data.get(key)) for key in
                             ("action", "file", "start", "end", "name", "line", "pattern", "query")])
            ledger.record_attempt(focus)
            if self.evidence_guided and signature in attempted:
                redundant_calls += 1
                trace.append({"note": "bỏ lời gọi trùng, hãy đổi câu hỏi hoặc tham số"})
                continue
            attempted.add(signature)
            tools_used += 1
            got = self._run_tool(act, data, f)
            new = [got] if isinstance(got, Evidence) else list(got or [])
            fresh = [e for e in new if e.ref not in pack.refs()]
            pack.items.extend(fresh)
            if not fresh:
                trace.append({"note": "công cụ không trả bằng chứng mới"})
        if data.get("action") != "final" and "label" not in data:
            # The model asked for another tool after the budget ran out. Ask once more for the verdict alone,
            # instead of throwing away everything this investigation gathered.
            trace.append({"note": "budget_exhausted_without_final: asked once more for a verdict"})
            data = ask_json(self.llm, SYSTEM, user + "\n\n" + _FINAL_ONLY) or {}
        final = data if data.get("action") == "final" or "label" in data else None
        label, conf, why, refs = parse_label(final)
        if final is None:
            why = "The investigation used its whole tool budget without returning a verdict; kept for manual review."
        v = Verdict(finding_id=f.id, label=label, confidence=conf, reasoning=why, cited_refs=refs,
                    strategy="agent_investigator", transcript=trace)
        v.extra_refs = sorted(pack.refs())
        v = apply_policy(v, f, pack, mode=self.mode, min_fp_confidence=0.0)  # type: ignore[arg-type]
        v = t.fill(v)
        gathered = [e for e in pack.items if e.kind in {"code_slice", "call_path", "sanitizer"}]
        self.traces.add(f.id, v.label.value, v.reasoning, gathered)
        return {
            "triage_status": status_of(v),
            "confidence": v.confidence if v.label is not Label.ABSTAIN else item.get("confidence"),
            "explanation": v.reasoning or item.get("explanation", ""),
            "investigation": {
                "label": v.label.value, "tools_used": tools_used, "refs": v.cited_refs, "policy_events": v.policy_events,
                "graph_context": ctx, "llm_calls": v.llm_calls, "trace": trace,
                "prompt_tokens": v.prompt_tokens, "completion_tokens": v.completion_tokens,
                "skills": skills,
                "evidence_guided": self.evidence_guided, "obligations": ledger.export(),
                "redundant_calls_avoided": redundant_calls,
            },
        }
