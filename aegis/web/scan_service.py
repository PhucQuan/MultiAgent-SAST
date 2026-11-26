"""Một chỗ duy nhất chạy quét Aegis v3 cho mọi giao diện (cầu nối Next.js, máy chủ FastAPI cũ, trang web gọn)."""
from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

from .legacy_report import build_report

ROOT = Path(__file__).resolve().parents[2]


def run_scan(target: Path, enable_ai: bool, progress: Callable[[str, str], None] | None = None, workers: int = 2) -> dict:
    """Quét một thư mục Python. enable_ai=True dùng bộ lọc có bằng chứng bằng mô hình (S1), False thì không cần mô hình (S0).

    Trả về: {"report": báo cáo theo định dạng bảng điều khiển, "items": [(finding, verdict)], "markdown": str, "files": int}.
    """
    from ..cli import make_strategies
    from ..llm.client import OpenAICompatLLM
    from ..pipeline import Config, Pipeline
    from ..report import to_markdown
    from ..trace import generate_routes

    say = progress or (lambda stage, message: None)
    target = Path(target).resolve()
    if not target.is_dir():
        raise FileNotFoundError(f"Thư mục cần quét không tồn tại: {target}")
    started = time.time()
    strategy = "S1" if enable_ai else "S0"
    say("request", "Khởi động Aegis v3.")
    llm = OpenAICompatLLM.from_env(max_tokens=8192) if enable_ai else None
    cfg = Config(semgrep_config=str(ROOT / "rules" / "semgrep-oss-full"), mode="product", workers=max(1, workers),
                 language="python", trace_routes=True)
    pipe = Pipeline(make_strategies([strategy], llm, target, 0.8)[0], cfg, llm=llm)

    say("detect", "Chạy bộ dò (Semgrep) và đề cử tuyến dữ liệu bằng phân tích cấu trúc mã.")
    findings = pipe.detect(target)
    say("evidence", f"Đóng gói bằng chứng cho {len(findings)} cảnh báo.")
    packs = pipe.evidence(target, findings)
    say("triage", "Lọc cảnh báo có bằng chứng." if enable_ai else "Bỏ qua bước lọc bằng mô hình.")
    items = pipe.triage_all(findings, packs)

    surface = pipe._trace_surface
    routes = {}
    if surface is not None:
        for r in generate_routes(surface):
            routes.setdefault((r.file.replace("\\", "/"), r.line, r.cwe), r)
    files = surface.stats["files"] if surface is not None else sum(1 for _ in target.rglob("*.py"))
    report = build_report(items, target, routes, surface, time.time() - started, files, pipe.stats)
    return {"report": report, "items": items, "markdown": to_markdown(items, title=f"Aegis scan: {target.name}"), "files": files}
