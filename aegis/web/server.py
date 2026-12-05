"""Máy chủ web của Aegis-SAST: `python -m aegis serve` (mặc định cổng 8000).

- API cho bảng điều khiển Next.js (apps/findings-dashboard): /api/v1/scan, trạng thái, kết quả, xuất SARIF/Markdown,
  ghi nhận đánh giá của người xem.
- Trang gọn ở "/" để quét và xem kết quả khi không có Node.js.
Mọi lượt quét đi qua cùng một dịch vụ (scan_service) nên kết quả trên hai giao diện là một.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from ..ir.models import Label
from ..workdir import configured
from . import database

STATIC = Path(__file__).parent / "static"
DATA = Path(__file__).parent / "data"
ROOT = Path(__file__).resolve().parents[2]
STRATEGIES = {"S0": "Không lọc (như SAST truyền thống)",
              "S1": "Lọc có bằng chứng bằng mô hình (khuyến nghị)"}

@asynccontextmanager
async def lifespan(_: FastAPI):
    database.initialize()
    yield


app = FastAPI(title="Veritrace", version="3.0", docs_url="/api/docs", redoc_url=None, lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=os.environ.get(
    "AEGIS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3100,http://127.0.0.1:3100").split(","),
    allow_methods=["*"], allow_headers=["*"])
_LOCK = threading.Lock()
_ACTIVE: set[str] = set()          # lượt quét đang chạy trong tiến trình này
_STALE_SECONDS = 1800
_LEGACY_SYNC_LOCK = threading.Lock()


# ---- lưu trữ lượt quét ----------------------------------------------------------------------------
def _store() -> Path:
    d = (configured() or ROOT / ".aegis_cache") / "web_scans"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _dir(sid: str) -> Path:
    if not sid.replace("_", "").replace("-", "").isalnum():
        raise HTTPException(404, "không có lượt quét này")
    return _store() / sid


def _load(path: Path) -> dict:
    """Đọc job.json. Giữ khóa để không đọc đúng lúc _write đang thay tệp (trên Windows việc đó làm hỏng cả hai bên)."""
    for attempt in range(40):
        try:
            with _LOCK:
                job = json.loads(path.read_text(encoding="utf-8"))
                mtime = path.stat().st_mtime
            stale = (isinstance(job, dict) and job.get("status") in ("queued", "running")
                     and job.get("scan_id", path.parent.name) not in _ACTIVE and time.time() - mtime > _STALE_SECONDS)
            if stale:
                # lượt quét bị bỏ dở khi dịch vụ tắt hoặc khởi động lại: không để hiện "đang quét" mãi
                job["status"], job["error"] = "failed", "Interrupted: the scan service stopped while this scan was running."
                job["finished_at"] = _now()
                database.record_scan_status(job.get("scan_id", path.parent.name), "failed", job["error"], job["finished_at"])
                _write(job.get("scan_id", path.parent.name), job)
            return job
        except (PermissionError, json.JSONDecodeError):    # trình quét virus hoặc tiến trình khác đang giữ tệp trong chốc lát
            if attempt == 39:
                raise
            time.sleep(0.05)
    raise AssertionError("unreachable")


def _read(sid: str) -> dict:
    p = _dir(sid) / "job.json"
    if not p.is_file():
        raise HTTPException(404, "không có lượt quét này")
    return _load(p)


def _write(sid: str, job: dict) -> None:
    d = _dir(sid)
    d.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        temp_path = d / f".job.{threading.get_ident()}.tmp"
        temp_path.write_text(json.dumps(job, ensure_ascii=False, indent=1), encoding="utf-8")
        for attempt in range(40):       # Windows từ chối thay tệp nếu nơi khác đang mở nó; thử lại thay vì làm chết lượt quét
            try:
                temp_path.replace(d / "job.json")
                break
            except PermissionError:
                if attempt == 39:
                    raise
                time.sleep(0.05)


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _project_id(target: str | Path) -> str:
    canonical = os.path.normcase(str(Path(target).expanduser().resolve()))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return f"project_{digest}"


def _start(target: Path, enable_ai: bool, language: str | None = None, *, name: str | None = None,
           project_key: str | None = None, source: str | None = None, events: list[dict] | None = None,
           project_id: str | None = None) -> dict:
    """Xếp hàng một lượt quét. name/project_key/source dùng cho mã nguồn tải lên (tên dự án theo tên tệp zip)."""
    label = name or target.name
    sid = f"{''.join(c if c.isalnum() else '_' for c in label)}_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    if project_id:
        project = database.get_project(project_id)
        if project is None:
            raise HTTPException(404, "không có dự án này")
        pid, label = project_id, project["name"]
    else:
        pid = ("project_" + hashlib.sha256(project_key.encode("utf-8")).hexdigest()[:24]) if project_key else _project_id(target)
        project = database.get_project(pid)
        if project is None:
            database.upsert_project(pid, label, source or str(target), "upload" if source else "folder",
                                    primary_language=language)
        else:
            label = project["name"]
    job = {"scan_id": sid, "status": "queued", "started_at": _now(), "finished_at": None, "target": str(target),
           "project_id": pid, "project_name": label, "source": source, "enable_ai": enable_ai, "language": language,
           "progress": [*(events or []), {"stage": "queued", "message": "Scan queued.", "level": "info", "timestamp": _now()}],
           "result": None, "error": None}
    _write(sid, job)
    database.record_scan_started(sid, pid, label, source or str(target), job["started_at"],
                                 {"language": language, "enable_ai": enable_ai})
    _ACTIVE.add(sid)
    threading.Thread(target=_run, args=(sid, target, enable_ai, language), daemon=True).start()
    return job


def _run(sid: str, target: Path, enable_ai: bool, language: str | None = None) -> None:
    from ..report import to_sarif
    from .scan_service import run_scan

    job = _read(sid)
    job["status"] = "running"
    _write(sid, job)
    database.record_scan_status(sid, "running")

    def progress(stage: str, message: str, level: str = "info", **extra) -> None:
        job["progress"].append({"stage": stage, "message": message, "level": level, "timestamp": _now(), **extra})
        try:
            _write(sid, job)
        except OSError:      # mất một dòng nhật ký còn hơn làm chết cả lượt quét
            pass

    try:
        res = run_scan(target, enable_ai, progress, language=language)
        report, items = res["report"], res["items"]
        _attach_source_contexts(report, target)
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
        job["finished_at"] = _now()
        database.record_scan_completed(sid, report, job["finished_at"])
        job["status"] = "completed"
        progress("complete", f"Done: {len(items)} finding(s), {kept} kept, {len(items) - kept} dismissed. "
                             f"Reports written (SARIF, Markdown, JSON).", level="success")
    except Exception as e:  # noqa: BLE001 - lỗi nào cũng phải hiện ra cho người dùng, không để treo trạng thái
        job["status"], job["error"] = "failed", str(e)[:500]
        job["finished_at"] = _now()
        database.record_scan_status(sid, "failed", job["error"], job["finished_at"])
        job["progress"].append({"stage": "error", "message": f"Scan failed: {e}", "level": "error", "timestamp": _now()})
    finally:
        job["finished_at"] = job.get("finished_at") or _now()
        _write(sid, job)
        _ACTIVE.discard(sid)


# ---- API cho bảng điều khiển -------------------------------------------------------------------
class ScanConfig(BaseModel):
    enable_ai_verification: bool | None = None
    language: str | None = None          # python hoặc java; bỏ trống thì tự nhận theo số tệp nguồn


class ProjectPayload(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    source_path: str = Field(min_length=1, max_length=2048)
    source_type: str = "folder"
    description: str = Field(default="", max_length=2000)
    primary_language: str | None = Field(default=None, max_length=40)


class FindingStatusPayload(BaseModel):
    status: str
    note: str | None = Field(default=None, max_length=2000)


class ScanRequest(BaseModel):
    path: str | None = None
    target: str | None = None
    repo_path: str | None = None
    project_id: str | None = None
    strategy: str | None = None          # dùng cho trang gọn: S0 hoặc S1
    language: str | None = None          # python, java hoặc auto (mặc định: tự nhận)
    config: ScanConfig | None = None


def _requested_language(req: ScanRequest) -> str | None:
    """Ngôn ngữ người dùng chọn; auto hoặc bỏ trống nghĩa là để dịch vụ tự nhận theo tệp nguồn."""
    raw = req.language or (req.config.language if req.config else None)
    if raw is None or raw.strip().lower() in {"", "auto"}:
        return None
    if raw.strip().lower() not in {"python", "java"}:
        raise HTTPException(400, "Ngôn ngữ chưa được hỗ trợ (chỉ python hoặc java)")
    return raw.strip().lower()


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
    view = {k: job[k] for k in ("scan_id", "status", "started_at", "finished_at", "progress", "result", "error")}
    view["project_id"] = job.get("project_id") or _project_id(job["target"])
    return view


def _saved_jobs() -> list[dict]:
    jobs = []
    for path in _store().glob("*/job.json"):
        job = _load(path)
        if isinstance(job, dict) and isinstance(job.get("target"), str):
            job.setdefault("scan_id", path.parent.name)
            jobs.append(job)
    return jobs


def _project_history() -> list[dict]:
    if not database.legacy_imported():
        with _LEGACY_SYNC_LOCK:
            if not database.legacy_imported():
                for job in _saved_jobs():
                    report = None
                    report_path = _dir(job["scan_id"]) / "report.json"
                    if report_path.is_file():
                        report = json.loads(report_path.read_text(encoding="utf-8"))
                    database.import_legacy_scan(job, report)
                database.mark_legacy_imported()
    return database.list_projects()


def _ai_status() -> dict:
    """Mô hình lọc đã được cấu hình chưa. Chỉ trả tên mô hình, không bao giờ trả khóa hay địa chỉ máy chủ."""
    from ..llm.client import load_env

    env = load_env(".env", ".env.local")
    ready = bool(env.get("OPENAI_COMPATIBLE_MODEL") and env.get("OPENAI_COMPATIBLE_BASE_URL"))
    return {"configured": ready, "model": env.get("OPENAI_COMPATIBLE_MODEL") if ready else None}


@app.get("/api/v1/status")
def status():
    return {"status": "ok", "engine": "aegis-v3", "languages": ["python", "java"], "ai": _ai_status()}


@app.post("/api/v1/scan")
def start_scan(req: ScanRequest):
    if req.strategy is not None and req.strategy not in STRATEGIES:
        raise HTTPException(400, "Chiến lược không hợp lệ")
    enable_ai = req.strategy == "S1" if req.strategy else bool(req.config and req.config.enable_ai_verification)
    language = _requested_language(req)
    return JSONResponse(_job_view(_start(_target(req), enable_ai, language, project_id=req.project_id)))


_UPLOADS = "_uploads"


@app.post("/api/v1/scan/upload")
def start_upload_scan(file: UploadFile = File(...), strategy: str | None = Form(None),
                      language: str | None = Form(None), project_id: str | None = Form(None)):
    """Quét mã nguồn tải lên dưới dạng zip: lưu, giải nén an toàn rồi xếp hàng như một lượt quét thường."""
    from .upload import MAX_ZIP_BYTES, UploadError, extract_zip

    if strategy is not None and strategy not in STRATEGIES:
        raise HTTPException(400, "Invalid strategy")
    lang = (language or "").strip().lower()
    if lang not in {"", "auto", "python", "java"}:
        raise HTTPException(400, "Unsupported language (python or java only)")
    name = Path(file.filename or "upload.zip").name
    if not name.lower().endswith(".zip"):
        raise HTTPException(400, "Upload a .zip archive of the source code")
    stem = name[:-4] or "upload"
    work = _store() / _UPLOADS / uuid.uuid4().hex
    work.mkdir(parents=True, exist_ok=True)
    archive, started = work / "upload.zip", time.time()
    try:
        size = 0
        with open(archive, "wb") as out:
            while chunk := file.file.read(1 << 20):
                size += len(chunk)
                if size > MAX_ZIP_BYTES:
                    raise UploadError(f"The zip is too large (limit {MAX_ZIP_BYTES // 2**20} MB).")
                out.write(chunk)
        res = extract_zip(archive, work / "src")
    except UploadError as e:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(400, str(e)) from e
    finally:
        archive.unlink(missing_ok=True)
    note = f"; skipped {res.skipped} (links, .git, node_modules, caches)" if res.skipped else ""
    events = [
        {"stage": "upload", "message": f"Received {name} ({size / 2**20:.1f} MB).", "level": "info", "timestamp": _now()},
        {"stage": "upload", "message": f"Unpacked {res.files} file(s), {res.bytes / 2**20:.1f} MB in "
                                       f"{time.time() - started:.1f}s{note}.", "level": "success", "timestamp": _now()},
    ]
    enable_ai = strategy == "S1"
    job = _start(res.root, enable_ai, None if lang in {"", "auto"} else lang, name=stem,
                 project_key=f"upload:{stem.lower()}", source=f"Uploaded: {name}", events=events,
                 project_id=project_id)
    return JSONResponse(_job_view(job))


class ChatTurn(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str
    scan_id: str | None = None
    finding_id: str | None = None
    history: list[ChatTurn] = []
    mode: str = "auto"            # auto: hiểu rõ ý thì trả lời ngay từ dữ liệu, còn lại dùng mô hình; local; ai


def _chat_llm():
    """Mô hình dùng cho Copilot, hoặc None nếu chưa cấu hình (khi đó Copilot trả lời từ dữ liệu quét)."""
    if not _ai_status()["configured"]:
        return None
    from ..llm.client import OpenAICompatLLM

    return OpenAICompatLLM.from_env(".env", ".env.local", max_tokens=4096, cache_dir=None, timeout=90, retries=2)


@app.post("/api/v1/chat")
def chat(req: ChatRequest):
    """Hỏi đáp về một lượt quét đã xong. Không bao giờ trả khóa hay địa chỉ máy chủ mô hình."""
    from . import chat as copilot

    if len(req.message) > copilot.MAX_MESSAGE:
        raise HTTPException(400, f"Message too long (limit {copilot.MAX_MESSAGE} characters)")
    if req.mode not in {"auto", "local", "ai"}:
        raise HTTPException(400, "Invalid mode")
    report = None
    if req.scan_id:
        job = _read(req.scan_id)
        report_path = _dir(req.scan_id) / "report.json"
        if job.get("status") == "completed" and report_path.is_file():
            report = json.loads(report_path.read_text(encoding="utf-8"))
    history = [{"role": "assistant" if t.role == "assistant" else "user", "content": t.content[:copilot.MAX_MESSAGE]}
               for t in req.history[-8:]]
    try:
        return copilot.answer(req.message, report, history, req.finding_id, _chat_llm, req.mode)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@app.get("/api/v1/projects")
def list_projects():
    return {"projects": _project_history()}


@app.post("/api/v1/projects", status_code=201)
def create_project(req: ProjectPayload):
    name, source_path = req.name.strip(), req.source_path.strip()
    if not name or not source_path:
        raise HTTPException(400, "Project name and source path are required.")
    if req.source_type not in {"folder", "file", "repository", "upload"}:
        raise HTTPException(400, "Unsupported project source type.")
    project_id = f"project_{uuid.uuid4().hex[:24]}"
    return database.create_project(project_id, name, source_path, req.source_type,
                                   req.description.strip(), req.primary_language)


@app.get("/api/v1/projects/{project_id}")
def get_project(project_id: str):
    if not project_id.startswith("project_") or len(project_id) != 32 or any(
        char not in "0123456789abcdef" for char in project_id[8:]
    ):
        raise HTTPException(404, "không có dự án này")
    _project_history()
    project = database.get_project(project_id)
    if project is None:
        raise HTTPException(404, "không có dự án này")
    return project


@app.put("/api/v1/projects/{project_id}")
def update_project(project_id: str, req: ProjectPayload):
    _project_history()
    if not req.name.strip() or not req.source_path.strip():
        raise HTTPException(400, "Project name and source path are required.")
    if req.source_type not in {"folder", "file", "repository", "upload"}:
        raise HTTPException(400, "Unsupported project source type.")
    project = database.update_project(project_id, req.name.strip(), req.source_path.strip(),
                                      req.source_type, req.description.strip(), req.primary_language)
    if project is None:
        raise HTTPException(404, "không có dự án này")
    return project


@app.delete("/api/v1/projects/{project_id}")
def remove_project(project_id: str):
    _project_history()
    if not database.delete_project(project_id):
        raise HTTPException(404, "không có dự án này")
    return {"deleted": True, "project_id": project_id}


@app.get("/api/v1/projects/{project_id}/scans")
def list_project_scans(project_id: str):
    project = get_project(project_id)
    return {"project_id": project_id, "scans": project["scans"]}


@app.get("/api/v1/dashboard/overview")
def dashboard_overview():
    _project_history()
    return database.dashboard_overview()


@app.get("/api/v1/dashboard/severity-distribution")
def severity_distribution():
    _project_history()
    return database.dashboard_overview()["severity_distribution"]


@app.get("/api/v1/dashboard/findings-trend")
def findings_trend():
    _project_history()
    return database.dashboard_overview()["findings_trend"]


@app.get("/api/v1/dashboard/top-projects")
def dashboard_top_projects():
    _project_history()
    return database.dashboard_overview()["top_projects"]


@app.get("/api/v1/dashboard/cwe-distribution")
def dashboard_cwe_distribution():
    _project_history()
    return database.dashboard_overview()["cwe_distribution"]


@app.get("/api/v1/dashboard/scan-activity")
def dashboard_scan_activity():
    _project_history()
    return database.dashboard_overview()["scan_activity"]


@app.get("/api/v1/scans")
def list_scans_api(project_id: str | None = None, status: str | None = None, search: str | None = None,
                   started_after: str | None = None, started_before: str | None = None,
                   limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    _project_history()
    if status and status not in {"queued", "running", "completed", "partial", "failed"}:
        raise HTTPException(400, "Invalid scan status.")
    for date_value in (started_after, started_before):
        if date_value:
            try:
                time.strptime(date_value, "%Y-%m-%d")
            except ValueError as exc:
                raise HTTPException(400, "Dates must use YYYY-MM-DD.") from exc
    return database.list_scans(project_id, status, search, started_after, started_before, limit, offset)


@app.get("/api/v1/scans/compare")
def compare_scans_api(scan_a: str, scan_b: str):
    _project_history()
    try:
        comparison = database.compare_scans(scan_a, scan_b)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    if comparison is None:
        raise HTTPException(404, "Scans must exist and belong to the same project.")
    return comparison


@app.get("/api/v1/scans/{scan_id}")
def get_scan_api(scan_id: str):
    _project_history()
    scan = database.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "không có lượt quét này")
    return scan


@app.get("/api/v1/scans/{scan_id}/findings")
def list_scan_findings_api(scan_id: str):
    _project_history()
    scan = database.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "không có lượt quét này")
    return {"scan_id": scan_id, "findings": (scan["report"] or {}).get("findings", [])}


@app.get("/api/v1/findings")
def list_findings_api(project_id: str | None = None, severity: str | None = None, status: str | None = None,
                      cwe_id: str | None = None, search: str | None = None,
                      limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    _project_history()
    if status and status not in database.FINDING_STATUSES:
        raise HTTPException(400, "Invalid finding status.")
    return database.list_findings(project_id, severity, status, cwe_id, search, limit, offset)


@app.get("/api/v1/findings/{fingerprint}")
def get_finding_api(fingerprint: str):
    _project_history()
    finding = database.get_finding(fingerprint)
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    return finding


@app.patch("/api/v1/findings/{fingerprint}/status")
def update_finding_status_api(fingerprint: str, req: FindingStatusPayload):
    _project_history()
    if req.status not in database.FINDING_STATUSES:
        raise HTTPException(400, "Invalid finding status.")
    finding = database.update_finding_status(fingerprint, req.status, req.note)
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    return finding


@app.get("/api/v1/scan/{sid}/status")
def scan_status(sid: str):
    return JSONResponse(_job_view(_read(sid)))


@app.get("/api/v1/scan/{sid}/results")
def scan_results(sid: str):
    job = _read(sid)
    if job["status"] != "completed":
        raise HTTPException(409, "Lượt quét chưa xong")
    _project_history()
    report = database.scan_report(sid)
    if report is None:
        report_path = _dir(sid) / "report.json"
        if not report_path.is_file():
            raise HTTPException(404, "chưa có báo cáo")
        report = json.loads(report_path.read_text(encoding="utf-8"))
    return {"scan_id": sid, "project_id": job.get("project_id") or _project_id(job["target"]),
            "started_at": job.get("started_at"), "finished_at": job.get("finished_at"),
            "summary": report["summary"], "findings": report["findings"], "evidence_bundles": [],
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
    return PlainTextResponse("# Veritrace chưa sinh bản vá tự động; xem mục gợi ý sửa của từng cảnh báo.\n",
                             media_type="text/x-diff")


class Disposition(BaseModel):
    disposition: str
    note: str | None = None
    reviewer: str | None = "reviewer"


@app.post("/api/v1/findings/{fingerprint}/disposition")
def save_disposition(fingerprint: str, req: Disposition):
    _project_history()
    aliases = {
        "confirmed": "open", "needs_review": "open", "needs-review": "open",
        "false_positive": "false_positive", "false-positive": "false_positive",
        "suppressed": "false_positive",
    }
    if req.disposition not in aliases:
        raise HTTPException(400, "Đánh giá không hợp lệ")
    saved = database.update_finding_status(fingerprint, aliases[req.disposition], req.note)
    if saved is not None:
        return {"ok": True}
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
        j = _load(p)
        c = (j.get("result") or {}).get("counts", {})
        jobs.append({"id": j["scan_id"], "name": j.get("project_name") or Path(j["target"]).name, "path": j["target"], "created": j["started_at"],
                     "strategy": "S1" if j["enable_ai"] else "S0",
                     "status": {"completed": "done", "failed": "error"}.get(j["status"], "running"), **c})
    return jobs


def _snippet(root: Path, rel: str, line: int, radius: int = 6) -> dict | None:
    if line < 1:
        return None
    lines = _source_lines(root, rel)
    if lines is None or line > len(lines):
        return None
    a, b = max(1, line - radius), min(len(lines), line + radius)
    return {"start": a, "line": line, "code": lines[a - 1:b]}


def _source_lines(root: Path, rel: str) -> list[str] | None:
    try:
        resolved_root = root.resolve()
        path = (resolved_root / rel).resolve()
        path.relative_to(resolved_root)  # chặn đường dẫn thoát khỏi thư mục đã quét
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (ValueError, OSError, RuntimeError):
        return None


def _attach_source_contexts(report: dict, root: Path) -> None:
    nodes_by_file: dict[str, list[dict]] = {}
    for finding in report.get("findings", []):
        evidence = finding.get("evidence") if isinstance(finding, dict) else None
        if not isinstance(evidence, dict):
            continue
        nodes = [evidence.get("source"), *evidence.get("intermediate_steps", []), evidence.get("sink")]
        for node in nodes:
            if not isinstance(node, dict):
                continue
            file_path, line = node.get("file"), node.get("line")
            if isinstance(file_path, str) and isinstance(line, int) and not isinstance(line, bool) and line > 0:
                nodes_by_file.setdefault(file_path, []).append(node)

    for file_path, nodes in nodes_by_file.items():
        lines = _source_lines(root, file_path)
        if lines is None:
            continue
        for node in nodes:
            focus_line = node["line"]
            if focus_line > len(lines):
                continue
            start_line = max(1, focus_line - 8)
            end_line = min(len(lines), focus_line + 8)
            node["context"] = {
                "file": file_path,
                "focus_line": focus_line,
                "start_line": start_line,
                "end_line": end_line,
                "lines": lines[start_line - 1:end_line],
            }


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
    out.sort(key=lambda r: (order.get(r["label"], 1), -(r["confidence"] or 0)))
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

    print(f"Veritrace: mở http://{host}:{port} (API cho bảng điều khiển ở cùng cổng)")
    uvicorn.run(app, host=host, port=port, log_level="warning")
