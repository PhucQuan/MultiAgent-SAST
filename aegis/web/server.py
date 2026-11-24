"""Máy chủ web của Aegis-SAST: `python -m aegis serve` (mặc định cổng 8000).

- API cho bảng điều khiển Next.js (apps/findings-dashboard): /api/v1/scan, trạng thái, kết quả, xuất SARIF/Markdown,
  ghi nhận đánh giá của người xem.
- Trang gọn ở "/" để quét và xem kết quả khi không có Node.js.
Mọi lượt quét đi qua cùng một dịch vụ (scan_service) nên kết quả trên hai giao diện là một.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

from ..ir.models import Label
from ..workdir import configured

STATIC = Path(__file__).parent / "static"
DATA = Path(__file__).parent / "data"
ROOT = Path(__file__).resolve().parents[2]
STRATEGIES = {"S0": "Không lọc (như SAST truyền thống)",
              "S1": "Lọc có bằng chứng bằng mô hình (khuyến nghị)"}

app = FastAPI(title="Aegis-SAST", version="3.0", docs_url="/api/docs", redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=os.environ.get(
    "AEGIS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3100,http://127.0.0.1:3100").split(","),
    allow_methods=["*"], allow_headers=["*"])
_LOCK = threading.Lock()


# ---- lưu trữ lượt quét ----------------------------------------------------------------------------
def _store() -> Path:
    d = (configured() or ROOT / ".aegis_cache") / "web_scans"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _dir(sid: str) -> Path:
    if not sid.replace("_", "").replace("-", "").isalnum():
        raise HTTPException(404, "không có lượt quét này")
    return _store() / sid


def _read(sid: str) -> dict:
    p = _dir(sid) / "job.json"
    if not p.is_file():
        raise HTTPException(404, "không có lượt quét này")
    return json.loads(p.read_text(encoding="utf-8"))


def _write(sid: str, job: dict) -> None:
    d = _dir(sid)
    d.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        (d / "job.json").write_text(json.dumps(job, ensure_ascii=False, indent=1), encoding="utf-8")


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _start(target: Path, enable_ai: bool) -> dict:
    sid = f"{''.join(c if c.isalnum() else '_' for c in target.name)}_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    job = {"scan_id": sid, "status": "queued", "started_at": _now(), "finished_at": None, "target": str(target),
           "enable_ai": enable_ai, "progress": [{"stage": "queued", "message": "Đã xếp hàng lượt quét.", "timestamp": _now()}],
           "result": None, "error": None}
    _write(sid, job)
    threading.Thread(target=_run, args=(sid, target, enable_ai), daemon=True).start()
    return job


def _run(sid: str, target: Path, enable_ai: bool) -> None:
    from ..report import to_sarif
    from .scan_service import run_scan

    job = _read(sid)
    job["status"] = "running"
    _write(sid, job)

    def progress(stage: str, message: str) -> None:
        job["progress"].append({"stage": stage, "message": message, "timestamp": _now()})
        _write(sid, job)

    try:
        res = run_scan(target, enable_ai, progress)
        report, items = res["report"], res["items"]
        d = _dir(sid)
        summary = dict(report["summary"])
        (d / "aegis.sarif").write_text(json.dumps(to_sarif(items), ensure_ascii=False, indent=1), encoding="utf-8")
        (d / "aegis-report.md").write_text(res["markdown"], encoding="utf-8")
        (d / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        kept = sum(1 for _, v in items if v.label is not Label.FP)
        job["result"] = {"summary": summary, "ai": {"requested": enable_ai, "enabled": enable_ai, "error": None},
                         "workflow_metadata": report["workflow_summary"],
                         "counts": {"total": len(items), "kept": kept, "dropped": len(items) - kept,
                                    "traditional_alerts": sum(1 for f, _ in items if f.engine == "semgrep")}}
        job["status"] = "completed"
        progress("complete", f"Xong: {len(items)} cảnh báo, giữ {kept}.")
    except Exception as e:  # noqa: BLE001 - lỗi nào cũng phải hiện ra cho người dùng, không để treo trạng thái
        job["status"], job["error"] = "failed", str(e)[:500]
        job["progress"].append({"stage": "error", "message": f"Quét không thành công: {e}", "timestamp": _now()})
    job["finished_at"] = _now()
    _write(sid, job)


# ---- API cho bảng điều khiển -------------------------------------------------------------------
class ScanConfig(BaseModel):
    enable_ai_verification: bool | None = None


class ScanRequest(BaseModel):
    path: str | None = None
    target: str | None = None
    repo_path: str | None = None
    strategy: str | None = None          # dùng cho trang gọn: S0 hoặc S1
    config: ScanConfig | None = None


def _target(req: ScanRequest) -> Path:
    raw = req.path or req.target or req.repo_path
    if not raw:
        raise HTTPException(400, "Thiếu đường dẫn thư mục cần quét")
    p = Path(raw).expanduser()
    p = (p if p.is_absolute() else ROOT / p).resolve()
    if not p.is_dir():
        raise HTTPException(400, f"Không tìm thấy thư mục: {raw}")
    return p


def _job_view(job: dict) -> dict:
    return {k: job[k] for k in ("scan_id", "status", "started_at", "finished_at", "progress", "result", "error")}


@app.get("/api/v1/status")
def status():
    return {"status": "ok", "engine": "aegis-v3", "languages": ["python", "java"]}


@app.post("/api/v1/scan")
def start_scan(req: ScanRequest):
    if req.strategy is not None and req.strategy not in STRATEGIES:
        raise HTTPException(400, "Chiến lược không hợp lệ")
    enable_ai = req.strategy == "S1" if req.strategy else bool(req.config and req.config.enable_ai_verification)
    return JSONResponse(_job_view(_start(_target(req), enable_ai)))


@app.get("/api/v1/scan/{sid}/status")
def scan_status(sid: str):
    return JSONResponse(_job_view(_read(sid)))


@app.get("/api/v1/scan/{sid}/results")
def scan_results(sid: str):
    job = _read(sid)
    if job["status"] != "completed":
        raise HTTPException(409, "Lượt quét chưa xong")
    report = json.loads((_dir(sid) / "report.json").read_text(encoding="utf-8"))
    return {"scan_id": sid, "summary": report["summary"], "findings": report["findings"], "evidence_bundles": [],
            "triage_records": [], "repo_profile": {"target": job["target"], "timestamp": job["finished_at"]},
            "workflow_metadata": report["workflow_summary"],
            "ai": {"requested": job["enable_ai"], "enabled": job["enable_ai"], "error": None}}


def _file(sid: str, name: str, media: str):
    _read(sid)
    p = _dir(sid) / name
    if not p.is_file():
        raise HTTPException(404, "chưa có báo cáo")
    return FileResponse(p, filename=name, media_type=media)


@app.get("/api/v1/scan/{sid}/export/sarif")
def export_sarif(sid: str):
    return _file(sid, "aegis.sarif", "application/sarif+json")


@app.get("/api/v1/scan/{sid}/export/markdown")
def export_markdown(sid: str):
    return _file(sid, "aegis-report.md", "text/markdown")


@app.get("/api/v1/scan/{sid}/export/patch")
def export_patch(sid: str):
    _read(sid)
    return PlainTextResponse("# Aegis-SAST chưa sinh bản vá tự động; xem mục gợi ý sửa của từng cảnh báo.\n",
                             media_type="text/x-diff")


class Disposition(BaseModel):
    disposition: str
    note: str | None = None
    reviewer: str | None = "reviewer"


@app.post("/api/v1/findings/{fingerprint}/disposition")
def save_disposition(fingerprint: str, req: Disposition):
    if req.disposition not in {"confirmed", "false_positive", "needs_review", "suppressed"}:
        raise HTTPException(400, "Đánh giá không hợp lệ")
    p = _store() / "reviewer_feedback.json"
    with _LOCK:
        data = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
        data[fingerprint[:200]] = {**req.model_dump(), "at": _now()}
        p.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return {"ok": True}


# ---- trang gọn ---------------------------------------------------------------------------------
@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/info")
def info():
    ex = ROOT / "examples"
    return {"strategies": STRATEGIES,
            "examples": [{"name": p.name, "path": str(p)} for p in sorted(ex.iterdir()) if p.is_dir()] if ex.is_dir() else []}


@app.get("/api/scans")
def list_scans():
    jobs = []
    for p in sorted(_store().glob("*/job.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:50]:
        j = json.loads(p.read_text(encoding="utf-8"))
        c = (j.get("result") or {}).get("counts", {})
        jobs.append({"id": j["scan_id"], "name": Path(j["target"]).name, "path": j["target"], "created": j["started_at"],
                     "strategy": "S1" if j["enable_ai"] else "S0",
                     "status": {"completed": "done", "failed": "error"}.get(j["status"], "running"), **c})
    return jobs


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
    job = _read(sid)
    c = (job.get("result") or {}).get("counts", {})
    meta = {"id": sid, "name": Path(job["target"]).name, "path": job["target"], "strategy": "S1" if job["enable_ai"] else "S0",
            "status": {"completed": "done", "failed": "error"}.get(job["status"], "running"), "error": job.get("error"),
            "skipped": ((job.get("result") or {}).get("workflow_metadata") or {}).get("skipped", {}),
            "seconds": (job.get("result") or {}).get("summary", {}).get("duration_seconds"), "tokens": None, **c}
    if job["status"] != "completed":
        return {"meta": meta, "findings": []}
    report = json.loads((_dir(sid) / "report.json").read_text(encoding="utf-8"))
    root = Path(job["target"])
    label = {"confirmed": "true_positive", "likely": "true_positive", "needs-review": "abstain", "suppressed": "false_positive"}
    out = [{"file": f["file"], "line": f["line"], "cwe": (f["metadata"].get("cwe") or ["-"])[0].split(":")[0],
            "engine": f["tool"].replace("aegis-v3-", ""), "severity": f["severity"], "message": f["message"],
            "label": label.get(f["triage_status"], "abstain"), "confidence": f["confidence"], "reasoning": f["explanation"],
            "refs": [r[5:] for r in f["triage_decision"]["reason_codes"] if r.startswith("cite:")],
            "snippet": _snippet(root, f["file"], f["line"])} for f in report["findings"]]
    order = {"true_positive": 0, "abstain": 1, "false_positive": 2}
    out.sort(key=lambda r: (order.get(r["label"], 1), -r["confidence"]))
    return {"meta": meta, "findings": out}


@app.get("/api/scans/{sid}/download/{fmt}")
def download(sid: str, fmt: str):
    names = {"json": ("report.json", "application/json"), "sarif": ("aegis.sarif", "application/sarif+json"),
             "md": ("aegis-report.md", "text/markdown")}
    if fmt not in names:
        raise HTTPException(404, "định dạng không hỗ trợ")
    return _file(sid, *names[fmt])


@app.get("/api/evaluation")
def evaluation():
    return JSONResponse(json.loads((DATA / "evaluation.json").read_text(encoding="utf-8")))


def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    import uvicorn

    print(f"Aegis-SAST: mở http://{host}:{port} (API cho bảng điều khiển ở cùng cổng)")
    uvicorn.run(app, host=host, port=port, log_level="warning")
