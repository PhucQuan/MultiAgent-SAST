"""Máy chủ web cục bộ: `python -m aegis serve`. Mọi thứ nằm trong gói aegis, không cần dựng giao diện riêng."""
from __future__ import annotations

import json
import threading
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from ..ir.models import Label
from ..workdir import configured

STATIC = Path(__file__).parent / "static"
DATA = Path(__file__).parent / "data"
ROOT = Path(__file__).resolve().parents[2]
STRATEGIES = {"S0": "Không lọc (như SAST truyền thống)",
              "S1": "Lọc có bằng chứng bằng mô hình (khuyến nghị)",
              "S5": "Lọc có bằng chứng, hội đồng nhiều vai cho ca khó"}


class ScanRequest(BaseModel):
    path: str
    strategy: str = "S1"
    trace_routes: bool = True
    workers: int = 2


def _store() -> Path:
    base = configured() or Path(".aegis_cache")
    d = base / "web_scans"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _meta_path(sid: str) -> Path:
    if not sid.isalnum():
        raise HTTPException(404, "không có lượt quét này")
    return _store() / sid / "meta.json"


def _read_meta(sid: str) -> dict:
    p = _meta_path(sid)
    if not p.is_file():
        raise HTTPException(404, "không có lượt quét này")
    return json.loads(p.read_text(encoding="utf-8"))


def _write_meta(sid: str, meta: dict) -> None:
    p = _meta_path(sid)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")


def _run_scan(sid: str, req: ScanRequest, rules: str | None = None) -> None:
    from ..cli import make_strategies
    from ..llm.client import OpenAICompatLLM
    from ..pipeline import Config, Pipeline
    from ..report import write_all

    meta = _read_meta(sid)
    started = time.time()
    try:
        root = Path(req.path).resolve()
        llm = OpenAICompatLLM.from_env(max_tokens=8192) if req.strategy != "S0" else None
        cfg = Config(semgrep_config=rules or str(ROOT / "rules" / "semgrep-oss-full"), mode="product",
                     workers=max(1, req.workers), language="python", trace_routes=req.trace_routes)
        pipe = Pipeline(make_strategies([req.strategy], llm, root, 0.8)[0], cfg, llm=llm)
        res = pipe.run(root)
        write_all(res.items, _store() / sid, title=f"Aegis scan: {root.name}")
        items = res.items
        kept = sum(1 for _, v in items if v.label is not Label.FP)
        meta.update(status="done", total=len(items), kept=kept, dropped=len(items) - kept,
                    traditional_alerts=sum(1 for f, _ in items if f.engine == "semgrep"),
                    skipped=res.stats.get("skipped", {}),
                    tokens=sum(v.prompt_tokens + v.completion_tokens for _, v in items))
    except Exception as e:  # noqa: BLE001 - lỗi nào cũng phải hiện ra cho người dùng, không để treo trạng thái
        meta.update(status="error", error=str(e)[:500])
    meta["seconds"] = round(time.time() - started, 1)
    _write_meta(sid, meta)


app = FastAPI(title="Aegis-SAST", docs_url=None, redoc_url=None)


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/info")
def info():
    ex = ROOT / "examples"
    return {"strategies": STRATEGIES,
            "examples": [{"name": p.name, "path": str(p)} for p in sorted(ex.iterdir()) if p.is_dir()] if ex.is_dir() else []}


@app.post("/api/scans")
def create_scan(req: ScanRequest):
    root = Path(req.path)
    if not root.is_dir():
        raise HTTPException(400, f"Không tìm thấy thư mục: {req.path}")
    if req.strategy not in STRATEGIES:
        raise HTTPException(400, "Chiến lược không hợp lệ")
    sid = uuid.uuid4().hex[:10]
    _write_meta(sid, {"id": sid, "name": root.resolve().name, "path": str(root.resolve()), "strategy": req.strategy,
                      "trace_routes": req.trace_routes, "status": "running",
                      "created": time.strftime("%Y-%m-%d %H:%M:%S")})
    threading.Thread(target=_run_scan, args=(sid, req), daemon=True).start()
    return {"id": sid}


@app.get("/api/scans")
def list_scans():
    paths = sorted(_store().glob("*/meta.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:50]
    return [json.loads(p.read_text(encoding="utf-8")) for p in paths]


def _snippet(root: Path, rel: str, line: int, radius: int = 6) -> dict | None:
    try:
        p = (root / rel).resolve()
        p.relative_to(root.resolve())  # chặn đường dẫn thoát khỏi thư mục đã quét
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except (ValueError, OSError):
        return None
    a, b = max(1, line - radius), min(len(lines), line + radius)
    return {"start": a, "line": line, "code": lines[a - 1:b]}


@app.get("/api/scans/{sid}")
def get_scan(sid: str):
    meta = _read_meta(sid)
    if meta["status"] != "done":
        return {"meta": meta, "findings": []}
    root = Path(meta["path"])
    raw = json.loads((_store() / sid / "aegis-report.json").read_text(encoding="utf-8"))
    findings = []
    for x in raw:
        f, v = x["finding"], x["verdict"]
        findings.append({"file": f["file"], "line": f["line"], "cwe": f["cwe"], "engine": f["engine"],
                         "severity": f["severity"], "message": f["message"], "label": v["label"],
                         "confidence": v["confidence"], "reasoning": v["reasoning"], "refs": v["cited_refs"],
                         "policy": v["policy_events"], "snippet": _snippet(root, f["file"], f["line"])})
    order = {"true_positive": 0, "abstain": 1, "false_positive": 2}
    findings.sort(key=lambda r: (order.get(r["label"], 1), -r["confidence"]))
    return {"meta": meta, "findings": findings}


@app.get("/api/scans/{sid}/download/{fmt}")
def download(sid: str, fmt: str):
    names = {"json": "aegis-report.json", "sarif": "aegis.sarif", "md": "aegis-report.md"}
    if fmt not in names:
        raise HTTPException(404, "định dạng không hỗ trợ")
    _read_meta(sid)
    p = _store() / sid / names[fmt]
    if not p.is_file():
        raise HTTPException(404, "chưa có báo cáo")
    return FileResponse(p, filename=names[fmt])


@app.get("/api/evaluation")
def evaluation():
    return JSONResponse(json.loads((DATA / "evaluation.json").read_text(encoding="utf-8")))


def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    import uvicorn

    print(f"Aegis-SAST: mở http://{host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="warning")
