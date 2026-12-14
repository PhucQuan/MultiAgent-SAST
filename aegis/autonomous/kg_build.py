"""Dựng đồ thị tri thức từ bản đồ ứng dụng (AST/cấu trúc) cho Python, Java và PHP."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..trace import generate_routes
from ..trace.multi_surface import MultiSurface
from ..trace.surface import SKIP_DIRS, Surface
from .graph import CALLS, CONTAINS, FILE, FUNC, HAS_SINK, REACHES, SINK, KnowledgeGraph

_LANG_EXT = {".py": "python", ".java": "java", ".js": "javascript", ".ts": "typescript", ".tsx": "typescript", ".go": "go", ".php": "php"}


def sink_id(file: str, line: int, cwe: str, api: str) -> str:
    return f"sink:{file}:{line}:{cwe}:{api}"


def build_graph(graph: KnowledgeGraph, root: Path, max_files: int = 4000) -> dict[str, Any]:
    """Thêm nút tệp, hàm, điểm nguy hiểm và các cạnh gọi, có sink, đi tới. Trả về thống kê dựng đồ thị."""
    root = Path(root)
    n_files = 0
    for p in root.rglob("*"):
        if n_files >= max_files:
            break
        if not p.is_file() or p.suffix.lower() not in _LANG_EXT or (SKIP_DIRS & set(p.relative_to(root).parts)):
            continue
        rel = p.relative_to(root).as_posix()
        graph.add_node(f"file:{rel}", FILE, rel, language=_LANG_EXT[p.suffix.lower()])
        n_files += 1

    surface = Surface(root)
    for f in surface.funcs.values():
        if f.name == "<module>":
            continue
        graph.add_node(f.id, FUNC, f"{f.file}::{f.qual}", file=f.file, line=f.line, end=f.end, name=f.name,
                       qual=f.qual, entry=f.entry_kind or ("source" if f.source_lines else None))
        graph.add_node(f"file:{f.file}", FILE, f.file, language="python")
        graph.add_edge(f"file:{f.file}", f.id, CONTAINS)
    unresolved_edges = 0
    for f in surface.funcs.values():
        for cs in f.calls:
            for cid in cs.callees:
                if not graph.add_edge(f.id, cid, CALLS, line=cs.line):
                    unresolved_edges += 1 if cid not in graph.nodes else 0
        for sk in f.sinks:
            sid = sink_id(sk.file, sk.line, sk.cwe, sk.api)
            graph.add_node(sid, SINK, f"{sk.cwe} {sk.api}", file=sk.file, line=sk.line, cwe=sk.cwe, api=sk.api, flow=sk.flow, weak=sk.weak)
            graph.add_edge(f.id, sid, HAS_SINK)

    n_reach = 0
    for r in generate_routes(surface):
        if not r.entry or r.entry not in graph.nodes:
            continue
        sid = sink_id(r.file, r.line, r.cwe, r.api)
        if sid in graph.nodes and graph.add_edge(r.entry, sid, REACHES, path=list(r.path), hops=r.hops, score=r.score,
                                                 tainted=r.tainted, cwe=r.cwe):
            n_reach += 1

    # Bổ sung đồ thị liên tệp cho Java và PHP (không cần biên dịch)
    ms = MultiSurface(root, languages=("java", "php"), max_files=max_files)
    for mf in ms.funcs.values():
        graph.add_node(
            mf.id, FUNC, f"{mf.file}::{mf.qual}", file=mf.file, line=mf.line, end=mf.end,
            name=mf.name, qual=mf.qual, language=mf.language,
            entry=mf.entry_kind or ("source" if mf.source_lines else None),
        )
        graph.add_node(f"file:{mf.file}", FILE, mf.file, language=mf.language)
        graph.add_edge(f"file:{mf.file}", mf.id, CONTAINS)
    for mf in ms.funcs.values():
        for cs in mf.calls:
            for cid in cs.callees:
                graph.add_edge(mf.id, cid, CALLS, line=cs.line)
        for sk in mf.sinks:
            sid = sink_id(sk.file, sk.line, sk.cwe, sk.api)
            graph.add_node(sid, SINK, f"{sk.cwe} {sk.api}", file=sk.file, line=sk.line, cwe=sk.cwe, api=sk.api,
                           language=sk.language, flow=True, weak=False)
            graph.add_edge(mf.id, sid, HAS_SINK)
            for path in ms.backward_paths_to_entry(mf.id, max_depth=6, max_paths=3):
                entry_id = path[0]
                if entry_id in graph.nodes and graph.add_edge(
                    entry_id, sid, REACHES, path=list(path), hops=len(path) - 1, score=0.75, tainted=True, cwe=sk.cwe
                ):
                    n_reach += 1

    stats = {
        "files": n_files,
        "python_files": surface.stats["files"],
        "java_files": ms.stats["java_files"],
        "php_files": ms.stats["php_files"],
        "functions": sum(1 for n in graph.nodes.values() if n.kind == FUNC),
        "entries": len(graph.entry_points()),
        "sinks": sum(1 for n in graph.nodes.values() if n.kind == SINK),
        "reaches": n_reach,
        "resolved_calls": surface.stats["resolved_calls"] + ms.stats["resolved_calls"],
        "unresolved_calls": surface.stats["unresolved_calls"] + ms.stats["unresolved_calls"],
    }
    return stats
