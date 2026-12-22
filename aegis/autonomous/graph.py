"""Đồ thị tri thức dùng chung cho chế độ tác tử tự trị.

Khác với bản đầu (chỉ là vài danh sách), đây là đồ thị thuộc tính có kiểu: nút (tệp, hàm, điểm vào, điểm nguy hiểm,
cảnh báo) và cạnh (chứa, gọi, đi tới, có sink, gắn cảnh báo). Các tác tử truy vấn đồ thị để biết hàm nào gọi hàm nào,
từ điểm vào nào dữ liệu có thể tới một điểm nguy hiểm, và cảnh báo nào nên điều tra trước.

Ý tưởng thiết kế tham khảo cách VEASM/Strix/DeepAudit dùng trạng thái dùng chung giữa các tác tử; phần cài đặt là của riêng Aegis.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .coverage import CoverageLedger

# ---- kiểu nút và cạnh ------------------------------------------------------------------------------------
FILE, FUNC, SINK, FINDING, DEP = "file", "function", "sink", "finding", "dependency"
CONTAINS, CALLS, REACHES, HAS_SINK, FLAGS = "contains", "calls", "reaches", "has_sink", "flags"
# Đồ thị khám phá (tiến trình điều tra), tách khỏi đồ thị mã. Cạnh đi từ cha xuống con; neo (anchors) nối hai đồ thị.
GOAL, INTENT, FACT = "goal", "intent", "fact"
SPAWNS, YIELDS, DERIVED_FROM, PROVES, ANCHORS = "spawns", "yields", "derived_from", "proves", "anchors"
LINEAGE_KINDS = {SPAWNS, YIELDS, DERIVED_FROM, PROVES}


def _ts() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class Goal:
    id: str
    title: str
    cwe_focus: list[str] = field(default_factory=list)
    status: str = "pending"  # pending | in_progress | met | partial
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "title": self.title, "cwe_focus": self.cwe_focus, "status": self.status, "evidence": self.evidence}


@dataclass
class Intent:
    id: str
    kind: str  # recon | build_graph | static_scan | pattern_hunt | sca_scan | investigate | remediate
    description: str
    params: dict[str, Any] = field(default_factory=dict)
    status: str = "pending"  # pending | claimed | done | failed
    worker: str = ""
    result_summary: str = ""
    decided_by: str = "rules"  # rules | llm
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "kind": self.kind, "description": self.description, "params": self.params,
            "status": self.status, "worker": self.worker, "result_summary": self.result_summary,
            "decided_by": self.decided_by, "rationale": self.rationale,
        }


@dataclass
class AgentStep:
    seq: int
    agent: str  # goals | planner | worker | investigator | graph | stop | reporter
    action: str
    message: str
    level: str = "info"  # info | success | warning | error
    timestamp: str = field(default_factory=_ts)
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq, "agent": self.agent, "action": self.action, "message": self.message,
            "level": self.level, "timestamp": self.timestamp, "data": self.data,
        }


@dataclass
class Node:
    id: str
    kind: str
    label: str
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "label": self.label, **self.attrs}


@dataclass
class Edge:
    src: str
    dst: str
    kind: str
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"src": self.src, "dst": self.dst, "kind": self.kind, **self.attrs}


def _fkey(f: dict[str, Any]) -> tuple[str, int, str]:
    return (
        str(f.get("file", "")).replace("\\", "/"),
        int(f.get("line") or 0),
        str(f.get("cwe") or f.get("type") or "").upper(),
    )


@dataclass
class KnowledgeGraph:
    """Đồ thị tri thức trung tâm: cấu trúc ứng dụng, điểm nguy hiểm, cảnh báo, và trạng thái điều phối."""

    target: str
    objective: str
    goals: list[Goal] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    facts: list[dict[str, Any]] = field(default_factory=list)
    intents: list[Intent] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    patches: list[dict[str, Any]] = field(default_factory=list)
    completed_kinds: set[str] = field(default_factory=set)
    revision: int = 0
    current_intent: str | None = None
    todo: list[dict[str, str]] = field(default_factory=list)
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    coverage: CoverageLedger = field(default_factory=CoverageLedger)
    _out: dict[str, list[Edge]] = field(default_factory=dict, repr=False)
    _in: dict[str, list[Edge]] = field(default_factory=dict, repr=False)

    # ---- ghi ------------------------------------------------------------------------------------------
    def add_node(self, id: str, kind: str, label: str, **attrs: Any) -> Node:
        node = self.nodes.get(id)
        if node is None:
            node = Node(id, kind, label, dict(attrs))
            self.nodes[id] = node
            self.revision += 1
        else:
            node.attrs.update(attrs)
        return node

    def add_edge(self, src: str, dst: str, kind: str, **attrs: Any) -> bool:
        if src not in self.nodes or dst not in self.nodes:
            return False
        for e in self._out.get(src, []):
            if e.dst == dst and e.kind == kind:
                return False
        edge = Edge(src, dst, kind, dict(attrs))
        self.edges.append(edge)
        self._out.setdefault(src, []).append(edge)
        self._in.setdefault(dst, []).append(edge)
        self.revision += 1
        return True

    def add_asset(self, kind: str, name: str, path: str, meta: dict[str, Any] | None = None) -> None:
        self.assets.append({"kind": kind, "name": name, "path": path, **(meta or {})})
        self.revision += 1

    def add_fact(self, category: str, summary: str, file: str | None = None, line: int | None = None) -> None:
        self.facts.append({"category": category, "summary": summary, "file": file, "line": line})
        fid = f"fact:{len(self.facts)}"
        self.add_node(fid, FACT, summary[:90], category=category)
        if self.current_intent:
            self.add_edge(f"intent:{self.current_intent}", fid, YIELDS)
        self.revision += 1

    def add_intent(self, kind: str, description: str, params: dict[str, Any] | None = None) -> Intent:
        intent = Intent(id=f"int_{len(self.intents) + 1}", kind=kind, description=description, params=params or {})
        self.intents.append(intent)
        self.add_node(f"intent:{intent.id}", INTENT, f"{kind}", action=kind)
        self.revision += 1
        return intent

    def add_goal_node(self, goal: Goal) -> None:
        self.add_node(f"goal:{goal.id}", GOAL, f"{goal.id} {goal.title}"[:80], status=goal.status)

    def link_intent_to_goal(self, intent: Intent, goal_id: str) -> None:
        self.add_edge(f"goal:{goal_id}", f"intent:{intent.id}", SPAWNS)

    def merge_finding(self, finding: dict[str, Any]) -> bool:
        """Gộp trùng theo (tệp, dòng, CWE). Trả về True nếu là cảnh báo mới."""
        key = _fkey(finding)
        for existing in self.findings:
            if _fkey(existing) == key:
                if (finding.get("confidence") or 0) > (existing.get("confidence") or 0):
                    existing.update(finding)
                return False
        self.findings.append(finding)
        self.revision += 1
        self._link_finding(finding)
        if self.current_intent:
            self.add_edge(f"intent:{self.current_intent}", f"finding:{finding.get('id')}", YIELDS)
        return True

    def record_investigation(self, intent_id: str, finding: dict[str, Any], summary: str) -> None:
        """Ghi một lần điều tra thành nút sự kiện: do intent sinh ra, neo vào hàm chứa cảnh báo, chứng minh cảnh báo nếu được xác nhận."""
        fid = f"finding:{finding.get('id')}"
        fact = f"fact:inv:{finding.get('id')}"
        self.add_node(fact, FACT, summary[:90], category="investigation")
        self.add_edge(f"intent:{intent_id}", fact, YIELDS)
        self.add_edge(fid, f"intent:{intent_id}", DERIVED_FROM)
        func = self.function_at(str(finding.get("file", "")), int(finding.get("line") or 0))
        if func is not None:
            self.add_edge(fact, func.id, ANCHORS)
        if finding.get("triage_status") in ("confirmed", "likely"):
            self.add_edge(f"intent:{intent_id}", fid, PROVES)

    def _link_finding(self, finding: dict[str, Any]) -> None:
        """Gắn cảnh báo vào đồ thị: nút cảnh báo, nối tới hàm chứa nó (nếu đồ thị đã được dựng)."""
        fid = f"finding:{finding.get('id')}"
        self.add_node(
            fid, FINDING, f"{finding.get('cwe') or finding.get('type')} {finding.get('file')}:{finding.get('line')}",
            severity=str(finding.get("severity", "")).lower(), status=finding.get("triage_status", ""),
        )
        func = self.function_at(str(finding.get("file", "")), int(finding.get("line") or 0))
        if func is not None:
            self.add_edge(fid, func.id, FLAGS)

    # ---- đọc ------------------------------------------------------------------------------------------
    def out_edges(self, node_id: str, kind: str | None = None) -> list[Edge]:
        return [e for e in self._out.get(node_id, []) if kind is None or e.kind == kind]

    def in_edges(self, node_id: str, kind: str | None = None) -> list[Edge]:
        return [e for e in self._in.get(node_id, []) if kind is None or e.kind == kind]

    def callers(self, func_id: str) -> list[Node]:
        return [self.nodes[e.src] for e in self.in_edges(func_id, CALLS) if e.src in self.nodes]

    def callees(self, func_id: str) -> list[Node]:
        return [self.nodes[e.dst] for e in self.out_edges(func_id, CALLS) if e.dst in self.nodes]

    def function_at(self, file: str, line: int) -> Node | None:
        """Hàm bao quanh một dòng (hàm hẹp nhất chứa dòng đó)."""
        file = file.replace("\\", "/")
        best: Node | None = None
        for n in self.nodes.values():
            if n.kind != FUNC or n.attrs.get("file") != file:
                continue
            a, b = int(n.attrs.get("line") or 0), int(n.attrs.get("end") or 0)
            if a <= line <= b and (best is None or (b - a) < (int(best.attrs["end"]) - int(best.attrs["line"]))):
                best = n
        return best

    def entry_points(self) -> list[Node]:
        return [n for n in self.nodes.values() if n.kind == FUNC and n.attrs.get("entry")]

    def call_path(self, src: str, dst: str, max_hops: int = 6) -> list[str] | None:
        """Đường gọi ngắn nhất từ hàm src tới hàm dst (duyệt theo chiều rộng); None nếu không có."""
        if src not in self.nodes or dst not in self.nodes:
            return None
        if src == dst:
            return [src]
        prev: dict[str, str | None] = {src: None}
        q: deque[tuple[str, int]] = deque([(src, 0)])
        while q:
            cur, d = q.popleft()
            if d >= max_hops:
                continue
            for e in self.out_edges(cur, CALLS):
                if e.dst in prev:
                    continue
                prev[e.dst] = cur
                if e.dst == dst:
                    path = [dst]
                    while prev[path[-1]] is not None:
                        path.append(prev[path[-1]])  # type: ignore[arg-type]
                    return path[::-1]
                q.append((e.dst, d + 1))
        return None

    def entries_reaching(self, func_id: str, max_hops: int = 6) -> list[list[str]]:
        """Các đường từ điểm vào tới hàm func_id (ngược theo cạnh gọi). Mỗi đường là danh sách id từ điểm vào xuống."""
        out: list[list[str]] = []
        seen = {func_id}
        q: deque[list[str]] = deque([[func_id]])
        while q:
            path = q.popleft()
            node = self.nodes.get(path[0])
            if node is not None and node.attrs.get("entry"):
                out.append(path)
            if len(path) > max_hops:
                continue
            for e in self.in_edges(path[0], CALLS):
                if e.src not in seen:
                    seen.add(e.src)
                    q.append([e.src, *path])
        return out

    def exposure(self, finding: dict[str, Any]) -> int:
        """Độ phơi bày của một cảnh báo: số điểm vào có đường gọi tới hàm chứa nó (0 nếu chưa rõ). Dùng để xếp thứ tự điều tra."""
        func = self.function_at(str(finding.get("file", "")), int(finding.get("line") or 0))
        return len(self.entries_reaching(func.id)) if func else 0

    def neighborhood(self, node_id: str, depth: int = 1) -> dict[str, Any]:
        seen = {node_id}
        frontier = [node_id]
        for _ in range(depth):
            nxt: list[str] = []
            for nid in frontier:
                for e in [*self._out.get(nid, []), *self._in.get(nid, [])]:
                    for other in (e.src, e.dst):
                        if other not in seen:
                            seen.add(other)
                            nxt.append(other)
            frontier = nxt
        return {
            "nodes": [self.nodes[i].to_dict() for i in seen if i in self.nodes],
            "edges": [e.to_dict() for e in self.edges if e.src in seen and e.dst in seen],
        }

    def stats(self) -> dict[str, int]:
        kinds: dict[str, int] = {}
        for n in self.nodes.values():
            kinds[n.kind] = kinds.get(n.kind, 0) + 1
        ekinds: dict[str, int] = {}
        for e in self.edges:
            ekinds[e.kind] = ekinds.get(e.kind, 0) + 1
        return {
            "nodes": len(self.nodes), "edges": len(self.edges),
            **{f"n_{k}": v for k, v in kinds.items()}, **{f"e_{k}": v for k, v in ekinds.items()},
        }

    def lineage(self, limit: int = 80) -> dict[str, Any]:
        """Chuỗi tiến trình của đợt chạy: mục tiêu sinh ra intent, intent sinh ra sự kiện và cảnh báo, cảnh báo dẫn tới intent điều tra."""
        explore = {GOAL, INTENT, FACT}
        ids = [n.id for n in self.nodes.values() if n.kind in explore]
        ids += [n.id for n in self.nodes.values() if n.kind == FINDING and (self.in_edges(n.id, YIELDS) or self.in_edges(n.id, PROVES))]
        keep = ids[:limit]
        idset = set(keep)
        return {
            "nodes": [self.nodes[i].to_dict() for i in keep],
            "edges": [e.to_dict() for e in self.edges if e.kind in LINEAGE_KINDS and e.src in idset and e.dst in idset],
        }

    def viz(self, limit: int = 120) -> dict[str, Any]:
        """Phần đồ thị đáng xem cho giao diện: điểm vào, điểm nguy hiểm, cảnh báo và các hàm nằm trên đường nối chúng."""
        keep: set[str] = set()
        for n in self.nodes.values():
            if n.kind in (SINK, FINDING) or (n.kind == FUNC and n.attrs.get("entry")):
                keep.add(n.id)
        for e in self.edges:
            if e.kind == REACHES and e.src in self.nodes and e.dst in self.nodes:
                keep.update(e.attrs.get("path", []))
        for e in self.edges:
            if e.kind in (HAS_SINK, FLAGS) and e.dst in keep:
                keep.add(e.src)
            if e.kind in (HAS_SINK, FLAGS) and e.src in keep:
                keep.add(e.dst)
        # Nodes on tainted routes first; then a fixed share per column so thousands of findings cannot push every
        # entry point and function out of the view.
        hot: set[str] = set()
        for e in self.edges:
            if e.kind == REACHES and (e.attrs.get("tainted") or e.attrs.get("proven")):
                hot.update([e.src, e.dst, *e.attrs.get("path", [])])

        def column(i: str) -> str:
            n = self.nodes[i]
            if n.kind == FUNC:
                return "entry" if n.attrs.get("entry") else "func"
            return n.kind

        share = {"entry": 0.2, "func": 0.25, SINK: 0.25, FINDING: 0.3}
        by_col: dict[str, list[str]] = {}
        for i in sorted(keep, key=lambda i: (i not in hot, i)):
            by_col.setdefault(column(i), []).append(i)
        ids = []
        for col, members in by_col.items():
            ids += members[: max(1, int(limit * share.get(col, 0.1)))]
        idset = set(ids)
        return {
            "nodes": [self.nodes[i].to_dict() for i in ids],
            "edges": [e.to_dict() for e in self.edges if e.src in idset and e.dst in idset],
            "truncated": len(keep) > limit,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "objective": self.objective,
            "revision": self.revision,
            "counts": {
                "goals": len(self.goals),
                "goals_met": sum(1 for g in self.goals if g.status == "met"),
                "assets": len(self.assets),
                "facts": len(self.facts),
                "intents": len(self.intents),
                "findings": len(self.findings),
                "confirmed": sum(1 for f in self.findings if f.get("triage_status") in ("confirmed", "likely")),
                "suppressed": sum(1 for f in self.findings if f.get("triage_status") == "suppressed"),
                "patches": len(self.patches),
                **self.stats(),
            },
            "goals": [g.to_dict() for g in self.goals],
            "assets": self.assets[:60],
            "facts": self.facts[:60],
            "intents": [i.to_dict() for i in self.intents],
            "graph": self.viz(),
            "lineage": self.lineage(),
            "todo": self.todo,
            "coverage": self.coverage.to_dict(),
        }

    # ---- lưu và nạp lại toàn bộ phiên (để chạy tiếp ở lần sau) -------------------------------------------
    def state(self) -> dict[str, Any]:
        """Toàn bộ trạng thái đủ để dựng lại đồ thị y như cũ (khác to_dict: không cắt bớt để hiển thị)."""
        return {
            "target": self.target, "objective": self.objective, "revision": self.revision, "todo": self.todo,
            "completed_kinds": sorted(self.completed_kinds),
            "goals": [g.to_dict() for g in self.goals], "assets": self.assets, "facts": self.facts,
            "intents": [i.to_dict() for i in self.intents], "findings": self.findings, "patches": self.patches,
            "nodes": [{"id": n.id, "kind": n.kind, "label": n.label, "attrs": n.attrs} for n in self.nodes.values()],
            "edges": [{"src": e.src, "dst": e.dst, "kind": e.kind, "attrs": e.attrs} for e in self.edges],
            "coverage": [e.to_dict() for e in self.coverage.rows()],
        }

    @classmethod
    def from_state(cls, data: dict[str, Any]) -> KnowledgeGraph:
        g = cls(target=str(data.get("target", "")), objective=str(data.get("objective", "")))
        g.revision = int(data.get("revision", 0))
        g.todo = [dict(t) for t in data.get("todo", [])]
        g.completed_kinds = set(data.get("completed_kinds", []))
        g.goals = [Goal(**{k: v for k, v in x.items() if k in Goal.__dataclass_fields__}) for x in data.get("goals", [])]
        g.assets, g.facts = list(data.get("assets", [])), list(data.get("facts", []))
        g.intents = [Intent(**{k: v for k, v in x.items() if k in Intent.__dataclass_fields__}) for x in data.get("intents", [])]
        g.findings, g.patches = list(data.get("findings", [])), list(data.get("patches", []))
        for n in data.get("nodes", []):
            g.nodes[n["id"]] = Node(n["id"], n["kind"], n["label"], dict(n.get("attrs", {})))
        for e in data.get("edges", []):
            edge = Edge(e["src"], e["dst"], e["kind"], dict(e.get("attrs", {})))
            g.edges.append(edge)
            g._out.setdefault(edge.src, []).append(edge)
            g._in.setdefault(edge.dst, []).append(edge)
        g.coverage.load(data.get("coverage", []))
        return g
