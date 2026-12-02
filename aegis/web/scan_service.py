"""Một chỗ duy nhất chạy quét Aegis v3 cho mọi giao diện (cầu nối Next.js, máy chủ FastAPI cũ, trang web gọn)."""
from __future__ import annotations

import threading
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from .legacy_report import build_report

ROOT = Path(__file__).resolve().parents[2]
_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "build"}


def detect_language(target: Path) -> str:
    """Chọn ngôn ngữ theo số tệp nguồn: nhiều tệp .java hơn .py thì quét Java, ngược lại quét Python."""
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "build"}
    counts = {".py": 0, ".java": 0}
    for p in Path(target).rglob("*"):
        if p.suffix in counts and not (set(p.parts) & skip):
            counts[p.suffix] += 1
    return "java" if counts[".java"] > counts[".py"] else "python"


def run_scan(target: Path, enable_ai: bool, progress: Callable[..., None] | None = None, workers: int = 2,
             language: str | None = None) -> dict:
    """Quét một thư mục Python hoặc Java (tự nhận nếu không chỉ định). enable_ai=True dùng bộ lọc có bằng chứng bằng mô hình (S1), False thì không cần mô hình (S0).

    Trả về: {"report": báo cáo theo định dạng bảng điều khiển, "items": [(finding, verdict)], "markdown": str, "files": int}.
    """
    from ..cli import make_strategies
    from ..ir.models import Label
    from ..llm.client import OpenAICompatLLM
    from ..pipeline import Config, Pipeline
    from ..report import to_markdown
    from ..trace import generate_routes

    def say(stage: str, message: str, level: str = "info", **extra) -> None:
        if progress is not None:
            progress(stage, message, level=level, **extra)

    target = Path(target).resolve()
    if not target.is_dir():
        raise FileNotFoundError(f"Thư mục cần quét không tồn tại: {target}")
    started = time.time()
    strategy = "S1" if enable_ai else "S0"
    language = (language or detect_language(target)).lower()
    all_files = sum(1 for p in target.rglob("*") if p.is_file() and not (set(p.parts) & _SKIP))
    say("request", f"Target: {target.name} ({all_files} files). Language: {language}. Triage: "
                   f"{'evidence-grounded AI (S1)' if enable_ai else 'off (S0, every finding goes to manual review)'}.")
    llm = OpenAICompatLLM.from_env(max_tokens=8192) if enable_ai else None
    cfg = Config(semgrep_config=str(ROOT / "rules" / "semgrep-oss-full"), mode="product", workers=max(1, workers),
                 language=language, trace_routes=True)
    pipe = Pipeline(make_strategies([strategy], llm, target, 0.8)[0], cfg, llm=llm)

    say("detect", "Running Semgrep rules and the structural route proposal (call graph + taint sources).")
    findings = pipe.detect(target)
    by_engine = Counter(f.engine for f in findings)
    say("detect", f"Detection finished: {len(findings)} candidate(s) ("
                  + ", ".join(f"{n} {e}" for e, n in sorted(by_engine.items())) + ").", findings=len(findings))
    trace = pipe.stats.get("trace_routes")
    if trace and "resolved_calls" in trace:      # chỉ Python có đồ thị lời gọi; Java dùng tuyến theo từng phương thức
        say("detect", f"Call graph: {trace['files']} files, {trace['resolved_calls']} resolved calls, "
                      f"{trace.get('unresolved_calls', 0)} unresolved. Route candidates: {trace['candidates']}.")
    elif trace:
        say("detect", f"Route candidates: {trace.get('candidates', 0)}.")
    for cwe, n in Counter(f.cwe or "unknown" for f in findings).most_common(6):
        say("detect", f"  {cwe}: {n}", level="debug")
    say("evidence", f"Building evidence packs for {len(findings)} candidate(s).")
    packs = pipe.evidence(target, findings)
    say("evidence", f"Evidence packs ready: {len(packs)}.")
    say("triage", "Triage: the model must cite real code before it may dismiss a finding." if enable_ai
        else "Triage skipped: AI is off for this scan.")
    total, done, lock = len(findings), [0], threading.Lock()

    def on_verdict(f, v) -> None:
        with lock:
            done[0] += 1
            n = done[0]
        if n > 150 and n != total:     # nhật ký không cần từng dòng khi có quá nhiều cảnh báo
            return
        label = {"FP": "dismissed", "TP": "kept", "ABSTAIN": "needs review"}.get(getattr(v.label, "name", ""), "needs review")
        if v.strategy == "S0_none":     # không có bước lọc: mọi cảnh báo chờ người xem, dòng riêng lẻ chỉ hiện ở chế độ chi tiết
            label, level = "needs review", "debug"
        else:
            level = "success" if label == "dismissed" else "warning" if label == "kept" else "info"
        say("triage", f"[{n}/{total}] {f.cwe or 'unknown'} {f.file}:{f.line} -> {label}", level=level, triaged=n, total=total)

    pipe.on_verdict = on_verdict
    items = pipe.triage_all(findings, packs)
    dismissed = sum(1 for _, v in items if v.label is Label.FP)
    say("triage", (f"Triage finished: {len(items) - dismissed} kept, {dismissed} dismissed." if enable_ai
                   else f"{len(items)} finding(s) are waiting for manual review."), triaged=total, total=total)

    surface = pipe._trace_surface
    routes = {}
    if surface is not None:
        for r in generate_routes(surface):
            routes.setdefault((r.file.replace("\\", "/"), r.line, r.cwe), r)
    for r in pipe._java_routes.values():    # tuyến Java: nguồn và điểm nguy hiểm nằm cùng một tệp
        routes.setdefault((r.file.replace("\\", "/"), r.line, r.cwe), r)
    suffix = ".java" if language == "java" else ".py"
    files = surface.stats["files"] if surface is not None else sum(1 for _ in target.rglob(f"*{suffix}"))
    report = build_report(items, target, routes, surface, time.time() - started, files, pipe.stats)
    return {"report": report, "items": items, "markdown": to_markdown(items, title=f"Aegis scan: {target.name}"), "files": files}
