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
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from ..db import AegisStore
from ..detect.polyglot import EXT_TO_LANG, SUPPORTED_LANGUAGES
from ..ir.models import Label
from ..trace.routes import DEFAULT_MAX_HOPS
from ..workdir import configured
from . import auth, lifecycle

_CONCRETE_LANGUAGES = sorted(lang for lang in SUPPORTED_LANGUAGES if lang not in {"auto", "all"})
_LANG_DEFAULT_EXT: dict[str, str] = {
    "python": ".py",
    "java": ".java",
    "javascript": ".js",
    "typescript": ".ts",
    "go": ".go",
    "php": ".php",
    "c": ".c",
    "cpp": ".cpp",
    "csharp": ".cs",
    "ruby": ".rb",
    "rust": ".rs",
    "iac": ".yaml",
}


def _normalize_language(raw: str | None) -> str | None:
    """Validate and normalize requested language; empty/auto/all means full polyglot auto-detect."""
    if raw is None:
        return None
    norm = raw.strip().lower()
    if norm in {"", "auto", "all"}:
        return None
    if norm not in SUPPORTED_LANGUAGES:
        allowed = ", ".join(_CONCRETE_LANGUAGES)
        raise HTTPException(400, f"Unsupported language '{raw}'. Supported: auto, all, {allowed}")
    return norm

STATIC = Path(__file__).parent / "static"
DATA = Path(__file__).parent / "data"
ROOT = Path(__file__).resolve().parents[2]
STRATEGIES = {"S0": "No filtering (traditional SAST)",
              "S1": "Evidence-grounded model triage (recommended)"}

app = FastAPI(title="Aegis-SAST", version="3.0", docs_url="/api/docs", redoc_url=None)


class _AuthMiddleware:
    """Chặn yêu cầu chưa đăng nhập hoặc không đủ quyền. ASGI thuần để không làm chậm các luồng SSE."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not auth.required() or scope["method"] == "OPTIONS":
            return await self.inner(scope, receive, send)
        request = Request(scope)
        path, method = request.url.path, request.method
        raw = auth.key_from(request.headers, request.cookies)
        who = await run_in_threadpool(auth.identify, _db(), raw) if raw else None
        if not auth.is_public(path):
            if who is None:
                return await JSONResponse({"detail": "Sign in with an access key to continue."}, 401)(scope, receive, send)
            if not auth.allowed(who, method, path):
                needed = "a token with the right scope" if who["kind"] == "token" else f"the {auth.minimum_role(method, path)} role"
                return await JSONResponse({"detail": f"This action needs {needed}."}, 403)(scope, receive, send)
        token = auth.set_actor(who)
        try:
            await self.inner(scope, receive, send)
        finally:
            auth.reset_actor(token)


# CORS thêm sau nên nằm ngoài: phản hồi 401/403 vẫn có header CORS để giao diện đọc được lý do.
app.add_middleware(_AuthMiddleware)
app.add_middleware(CORSMiddleware, allow_origins=os.environ.get(
    "AEGIS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3100,http://127.0.0.1:3100").split(","),
    allow_methods=["*"], allow_headers=["*"], allow_credentials=True)
_LOCK = threading.RLock()
_ACTIVE: set[str] = set()          # lượt quét đang chạy trong tiến trình này
_CANCELLED: set[str] = set()       # lượt quét được yêu cầu hủy
_AUTO_RUNS: dict[str, dict] = {}   # phiên Multi-Agent tự trị (ARTEN architecture)
_AUTO_STOP: set[str] = set()
_AUTO_ORCH: dict[str, object] = {}  # bộ điều phối còn giữ trong bộ nhớ để chạy tiếp theo chỉ dẫn của người dùng
_FIX_JOBS: dict[str, dict] = {}    # tác vụ AI Auto-Fix toàn bộ lỗi chạy nền song song
_DB_CACHE: dict[str, AegisStore] = {}
_STALE_SECONDS = 1800
_PROCESS_STARTED = time.time()   # a queued/running job last written before this process started was interrupted
_UPLOAD_TTL_SECONDS = 86400


# ---- lưu trữ lượt quét ----------------------------------------------------------------------------
def _store() -> Path:
    d = (configured() or ROOT / ".aegis_cache") / "web_scans"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _db() -> AegisStore:
    store_dir = _store()
    key = os.environ.get("AEGIS_DATABASE_URL") or os.environ.get("DATABASE_URL") or str(store_dir.resolve())
    store = _DB_CACHE.get(key)
    if store is None:
        store = AegisStore.for_dir(store_dir)
        _DB_CACHE[key] = store
    return store


def _audit(action: str, target: str, detail: str, actor: str | None = None) -> None:
    _db().record_audit(f"log_{uuid.uuid4().hex[:10]}", actor or auth.actor(), action, target, detail, _now())


def _guard_local_path() -> None:
    """Khi dùng chung máy chủ, đọc đường dẫn bất kỳ trên đĩa của máy chủ chỉ dành cho admin."""
    if auth.required() and auth.actor_role() != "admin":
        raise HTTPException(403, "Scanning a path on the server needs the admin role. Upload a ZIP or use a Git URL instead.")


def _cleanup_stale_uploads() -> None:
    """Dọn các thư mục tạm trong _uploads cũ hơn 24h (không đụng vào lượt quét đang chạy)."""
    up = _store() / _UPLOADS
    if not up.is_dir():
        return
    cutoff = time.time() - _UPLOAD_TTL_SECONDS
    for entry in up.iterdir():
        try:
            if entry.is_dir() and entry.stat().st_mtime < cutoff:
                shutil.rmtree(entry, ignore_errors=True)
        except OSError:
            pass


def _dir(sid: str) -> Path:
    if not sid.replace("_", "").replace("-", "").isalnum():
        raise HTTPException(404, "scan not found")
    return _store() / sid


def _load(path: Path) -> dict:
    """Đọc job.json. Giữ khóa để không đọc đúng lúc _write đang thay tệp (trên Windows việc đó làm hỏng cả hai bên)."""
    for attempt in range(40):
        try:
            with _LOCK:
                job = json.loads(path.read_text(encoding="utf-8"))
                mtime = path.stat().st_mtime
            if (isinstance(job, dict) and job.get("status") in ("queued", "running")
                    and job.get("scan_id", path.parent.name) not in _ACTIVE
                    and (mtime < _PROCESS_STARTED or time.time() - mtime > _STALE_SECONDS)):
                # lượt quét bị bỏ dở khi dịch vụ tắt hoặc khởi động lại: không để hiện "đang quét" mãi
                job["status"], job["error"] = "failed", "Interrupted: the scan service stopped while this scan was running."
            return job
        except (PermissionError, json.JSONDecodeError):    # trình quét virus hoặc tiến trình khác đang giữ tệp trong chốc lát
            if attempt == 39:
                raise
            time.sleep(0.05)
    raise AssertionError("unreachable")


def _read(sid: str) -> dict:
    p = _dir(sid) / "job.json"
    if not p.is_file():
        raise HTTPException(404, "scan not found")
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
    try:
        _db().upsert_job(job)
    except Exception:  # noqa: BLE001 - DB sync error must not crash an active scan
        pass


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _project_id(target: str | Path) -> str:
    canonical = os.path.normcase(str(Path(target).expanduser().resolve()))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return f"project_{digest}"


def _finding_fingerprint(project_id: str, finding: dict) -> str:
    """Fingerprint v1 (theo số dòng). Chỉ còn dùng để đọc nhãn reviewer đã lưu trước khi có v2."""
    identity = [project_id, str(finding.get("file") or "").replace("\\", "/"),
                finding.get("line"), finding.get("rule_id") or finding.get("type")]
    return hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode("utf-8")).hexdigest()


def _sink_text(finding: dict) -> str:
    sink = (finding.get("evidence") or {}).get("sink") or {}
    return " ".join(str(sink.get("snippet") or "").split())


def _assign_fingerprints(project_id: str, findings: list[dict]) -> None:
    """Fingerprint v2: tệp + luật + nội dung dòng sink (+ thứ tự khi một dòng giống hệt xuất hiện nhiều lần trong tệp).

    Không phụ thuộc số dòng, nên nhãn reviewer vẫn khớp khi mã phía trên bị thêm hoặc bớt dòng. Báo cáo cũ lưu
    fingerprint v1 trong trường fingerprint; v1 được giữ ở fingerprint_v1 để vẫn đọc được nhãn đã lưu."""
    seen: Counter = Counter()
    for f in sorted(findings, key=lambda x: (str(x.get("file") or ""), x.get("line") or 0)):
        if f.get("fingerprint_version") == 2:
            continue
        legacy = f.get("fingerprint") or _finding_fingerprint(project_id, f)
        text = _sink_text(f)
        base = [project_id, str(f.get("file") or "").replace("\\", "/"), f.get("rule_id") or f.get("type"),
                text or f.get("line")]
        key = json.dumps(base, ensure_ascii=False)
        seen[key] += 1
        f["fingerprint"] = hashlib.sha256(json.dumps([*base, seen[key]], ensure_ascii=False).encode("utf-8")).hexdigest()
        f["fingerprint_v1"] = legacy
        f["fingerprint_version"] = 2


_NOT_TRIAGED_CODES = {"strategy:S0_none", "strategy:budget_defer"}
_EXECUTION_CODES = {"dismissal_overturned_by_execution", "poc:confirmed"}


def _normalize_status(finding: dict) -> None:
    """Đưa báo cáo lưu trước khi có trạng thái untriaged về cùng quy ước với báo cáo mới.

    Trước đây finding vượt ngân sách AI hiện là needs-review với độ tin cậy 0,5, và kết luận true positive của mô hình
    với độ tin cậy từ 0,8 hiện là confirmed. Nay confirmed chỉ dành cho kết luận được thực thi xác nhận."""
    if finding.get("decision_source"):
        return
    decision = finding.get("triage_decision") or {}
    codes = set(decision.get("reason_codes") or [])
    status = finding.get("triage_status")
    if codes & _NOT_TRIAGED_CODES:
        source = "not_triaged"
    elif codes & _EXECUTION_CODES or any(c.startswith("shannon_confirmed:") for c in codes):
        source = "execution"
    elif any(c.startswith(("strategy:S0_constant_args", "strategy:rule_")) for c in codes):
        source = "rule"
    else:
        source = "ai"
    if source == "not_triaged" and status in ("needs-review", "confirmed", "likely"):
        status, finding["confidence"] = "untriaged", None
    elif status == "confirmed" and source != "execution":
        status = "likely"
    finding["triage_status"], finding["decision_source"] = status, source
    if decision:
        decision.update(status=status, confidence=finding.get("confidence"), source=source)


def _start(target: Path, enable_ai: bool, language: str | None = None, *, name: str | None = None,
           project_key: str | None = None, source: str | None = None, events: list[dict] | None = None,
           max_analysis_depth: int = DEFAULT_MAX_HOPS, git_branch: str | None = None) -> dict:
    """Xếp hàng một lượt quét. name/project_key/source dùng cho mã nguồn tải lên (tên dự án theo tên tệp zip)."""
    label = name or target.name
    sid = f"{''.join(c if c.isalnum() else '_' for c in label)}_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    pid = ("project_" + hashlib.sha256(project_key.encode("utf-8")).hexdigest()[:24]) if project_key else _project_id(target)
    job = {"scan_id": sid, "status": "queued", "started_at": _now(), "finished_at": None, "target": str(target),
           "project_id": pid, "project_name": label, "source": source, "enable_ai": enable_ai, "language": language,
           "git_branch": git_branch, "started_by": auth.actor(),
           "progress": [*(events or []), {"stage": "queued", "message": "Scan queued.", "level": "info", "timestamp": _now(), "node": "intake"}],
           "result": None, "error": None, "config": {"max_analysis_depth": max_analysis_depth}}
    with _LOCK:
        _write(sid, job)
        _ACTIVE.add(sid)
    threading.Thread(target=_run, args=(sid, target, enable_ai, language), daemon=True).start()
    return job


def _git_state() -> dict:
    from ..eval.provenance import _run as git

    return {"commit": git(["git", "rev-parse", "HEAD"]) or None,
            "dirty": bool(git(["git", "status", "--porcelain", "--untracked-files=no"]))}


def _model_name() -> str | None:
    """Tên model theo đúng cách client LLM đọc cấu hình (.env, .env.local, rồi biến môi trường); chỉ lấy tên, không lấy khóa."""
    from ..llm.client import load_env

    return load_env(".env", ".env.local").get("OPENAI_COMPATIBLE_MODEL") or None


_SEMGREP_VERSION: list[str | None] = []


def _semgrep_version() -> str | None:
    """Gọi semgrep --version một lần cho cả tiến trình: lệnh này mất vài giây, không chạy lại ở mỗi lần quét."""
    if not _SEMGREP_VERSION:
        from ..eval.provenance import _run as run

        exe = shutil.which("semgrep")
        _SEMGREP_VERSION.append((run([exe, "--version"]) if exe else "") or None)
    return _SEMGREP_VERSION[0]


# Mã engine được nạp một lần khi tiến trình web khởi động; ghi lại commit lúc đó.
_LOADED_ENGINE = _git_state()


def _engine_info(enable_ai: bool) -> dict:
    """Phiên bản engine của lượt quét. Nếu cây làm việc đã đổi sau khi web khởi động thì lượt quét vẫn chạy mã cũ:
    khi đó loaded_commit khác head_commit (hoặc loaded_dirty là true) và kết quả không gắn được với một commit."""
    now = _git_state()
    return {"loaded_commit": _LOADED_ENGINE["commit"], "loaded_dirty": _LOADED_ENGINE["dirty"],
            "head_commit": now["commit"], "head_dirty": now["dirty"], "semgrep": None,   # điền khi quét xong
            "python": sys.version.split()[0],
            "model": _model_name() if enable_ai else None,
            "security_rules_only": True}


def _run(sid: str, target: Path, enable_ai: bool, language: str | None = None) -> None:
    from ..report import to_sarif
    from .scan_service import run_scan

    job = _read(sid)
    def progress(stage: str, message: str, level: str = "info", **extra) -> None:
        with _LOCK:
            if sid in _CANCELLED:
                raise InterruptedError("Scan cancelled by user.")
            job["progress"].append({"stage": stage, "message": message, "level": level, "timestamp": _now(), **extra})
            try:
                _write(sid, job)
            except OSError:      # mất một dòng nhật ký còn hơn làm chết cả lượt quét
                pass

    try:
        with _LOCK:
            if sid in _CANCELLED:
                raise InterruptedError("Scan cancelled by user.")
            job["status"] = "running"
            _write(sid, job)
        try:
            job["engine"] = _engine_info(enable_ai)
        except Exception:  # noqa: BLE001 - thiếu git hay semgrep không được làm hỏng lượt quét
            job["engine"] = None
        _cleanup_stale_uploads()
        depth = (job.get("config") or {}).get("max_analysis_depth", DEFAULT_MAX_HOPS)
        # uploads, snippets and clones are someone else's code: never run them outside Docker
        res = run_scan(target, enable_ai, progress, language=language, max_analysis_depth=depth,
                       untrusted_source=bool(job.get("source")))
        if sid in _CANCELLED:
            raise InterruptedError("Scan cancelled by user.")
        if job.get("engine"):
            try:
                job["engine"]["semgrep"] = _semgrep_version()
            except Exception:  # noqa: BLE001
                pass
        report, items = res["report"], res["items"]
        _assign_fingerprints(job["project_id"], report["findings"])
        _attach_source_contexts(report, target)
        d = _dir(sid)
        summary = dict(report["summary"])
        health = res.get("health") or {"status": "complete", "reasons": []}
        report.setdefault("workflow_summary", {})["scan_health"] = health
        (d / "aegis.sarif").write_text(json.dumps(to_sarif(items, health), ensure_ascii=False, indent=1), encoding="utf-8")
        (d / "aegis-report.md").write_text(res["markdown"], encoding="utf-8")
        (d / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        kept = sum(1 for _, v in items if v.label is not Label.FP)
        job["result"] = {"summary": summary, "ai": res["ai"],
                         "health": health,
                         "languages": sorted(res.get("languages") or {}),
                         "workflow_metadata": report["workflow_summary"],
                         "counts": {"total": len(items), "kept": kept, "dropped": len(items) - kept,
                                    "traditional_alerts": sum(1 for f, _ in items if f.engine == "semgrep")}}
        job["status"] = "completed"
        job["progress"].append({"stage": "complete", "node": "report", "level": "warning" if health["status"] == "partial" else "success",
                                "timestamp": _now(),
                                "message": f"Done: {len(items)} finding(s), {kept} kept, {len(items) - kept} dismissed. "
                                           "Reports written (SARIF, Markdown, JSON)."
                                           + (" PARTIAL SCAN: results are incomplete." if health["status"] == "partial" else "")})
    except InterruptedError as e:
        job["status"], job["error"] = "cancelled", str(e)
    except Exception as e:  # noqa: BLE001 - lỗi nào cũng phải hiện ra cho người dùng, không để treo trạng thái
        job["status"], job["error"] = "failed", str(e)[:500]
        job["progress"].append({"stage": "error", "message": f"Scan failed: {e}", "level": "error", "timestamp": _now()})
    with _LOCK:
        if sid in _CANCELLED or job["status"] == "cancelled":
            job["status"], job["error"], job["result"] = "cancelled", "Scan cancelled by user.", None
            job["progress"] = [event for event in job["progress"] if event["stage"] != "complete"]
            job["progress"].append({"stage": "error", "message": job["error"], "level": "warning", "timestamp": _now()})
        job["finished_at"] = _now()
        try:
            _write(sid, job)
        finally:
            _ACTIVE.discard(sid)
            _CANCELLED.discard(sid)


# ---- API cho bảng điều khiển -------------------------------------------------------------------
AnalysisDepth = Annotated[int, Field(ge=1, le=20)]


class ScanConfig(BaseModel):
    enable_ai_verification: bool | None = None
    language: str | None = None          # python hoặc java; bỏ trống thì tự nhận theo số tệp nguồn
    max_analysis_depth: AnalysisDepth = DEFAULT_MAX_HOPS


class ScanRequest(BaseModel):
    path: str | None = None
    target: str | None = None
    repo_path: str | None = None
    strategy: str | None = None          # dùng cho trang gọn: S0 hoặc S1
    language: str | None = None          # python, java hoặc auto (mặc định: tự nhận)
    config: ScanConfig | None = None


def _requested_language(req: ScanRequest) -> str | None:
    """Ngôn ngữ người dùng chọn; auto/all hoặc bỏ trống nghĩa là tự nhận đa ngôn ngữ (polyglot)."""
    raw = req.language or (req.config.language if req.config else None)
    return _normalize_language(raw)


def _target(req: ScanRequest) -> Path:
    _guard_local_path()
    raw = req.path or req.target or req.repo_path
    if not raw:
        raise HTTPException(400, "Missing the directory path to scan")
    p = Path(raw).expanduser()
    p = (p if p.is_absolute() else ROOT / p).resolve()
    if not p.is_dir():
        raise HTTPException(400, f"Directory not found: {raw}")
    return p


def _job_view(job: dict) -> dict:
    view = {k: job[k] for k in ("scan_id", "status", "started_at", "finished_at", "progress", "result", "error")}
    view["project_id"] = job.get("project_id") or _project_id(job["target"])
    view["config"] = job.get("config") or {}
    view["cancel_requested"] = job["scan_id"] in _CANCELLED and view["status"] in ("queued", "running")
    return view


def _saved_jobs() -> list[dict]:
    jobs = []
    for path in _store().glob("*/job.json"):
        job = _load(path)
        if isinstance(job, dict) and isinstance(job.get("target"), str):
            job.setdefault("scan_id", path.parent.name)
            jobs.append(job)
    return jobs


_INDEX_VERSION = 1
_ROWS_CACHE: dict[str, tuple[int, list[dict]]] = {}


def _rows_of(job: dict) -> list[dict] | None:
    """Bản rút gọn các finding của một lượt quét. Đọc report.json một lần rồi lưu index.json cạnh báo cáo.

    Trả về None khi lượt quét chưa có báo cáo."""
    path = _dir(job["scan_id"]) / "report.json"
    try:
        stamp = path.stat().st_mtime_ns
    except OSError:
        return None
    cached = _ROWS_CACHE.get(str(path))
    if cached and cached[0] == stamp:
        return cached[1]
    index = path.with_name("index.json")
    rows = None
    try:
        saved = json.loads(index.read_text(encoding="utf-8"))
        if saved.get("version") == _INDEX_VERSION and saved.get("stamp") == stamp:
            rows = saved["rows"]
    except (OSError, ValueError, KeyError, AttributeError):
        pass
    if rows is None:
        try:
            findings = json.loads(path.read_text(encoding="utf-8")).get("findings") or []
        except (OSError, ValueError):
            return None
        _assign_fingerprints(job.get("project_id") or _project_id(job["target"]), findings)
        for finding in findings:
            _normalize_status(finding)
        rows = lifecycle.compact(findings)
        try:
            index.write_text(json.dumps({"version": _INDEX_VERSION, "stamp": stamp, "rows": rows}, ensure_ascii=False),
                             encoding="utf-8")
        except OSError:
            pass
    _ROWS_CACHE[str(path)] = (stamp, rows)
    return rows


def _scan_facts(job: dict) -> dict:
    """Điều kiện chạy của lượt quét, để biết hai lượt có so sánh được không."""
    result = job.get("result") or {}
    return {"engine": job.get("engine"), "ai": bool((result.get("ai") or {}).get("enabled", job.get("enable_ai"))),
            "language": job.get("language"), "depth": (job.get("config") or {}).get("max_analysis_depth"),
            "health": (result.get("health") or {}).get("status", "complete")}


def _missed_a_detector(job: dict) -> bool:
    return bool((((job.get("result") or {}).get("health") or {}).get("detectors") or {}).get("failed"))


def _baseline_of(job: dict, jobs: list[dict]) -> dict | None:
    """Lượt hoàn tất gần nhất trước đó của cùng dự án, cùng nhánh và cùng phạm vi ngôn ngữ.

    Bỏ qua lượt có bộ dò bị lỗi: lỗi mà bộ dò đó không kịp báo sẽ hiện thành "mới" ở lượt sau và làm hỏng quality gate."""
    pid = job.get("project_id") or _project_id(job["target"])
    order = (job.get("started_at") or "", job["scan_id"])
    older = [j for j in jobs if j.get("status") == "completed" and j["scan_id"] != job["scan_id"]
             and (j.get("project_id") or _project_id(j["target"])) == pid
             and (j.get("git_branch"), j.get("language")) == (job.get("git_branch"), job.get("language"))
             and (j.get("started_at") or "", j["scan_id"]) < order and not _missed_a_detector(j)]
    for candidate in sorted(older, key=lambda j: (j.get("started_at") or "", j["scan_id"]), reverse=True):
        if _rows_of(candidate) is not None:
            return candidate
    return None


def _dispositions() -> dict[str, dict]:
    try:
        return _db().all_dispositions()
    except SQLAlchemyError:
        return {}


def _policy_of(project_id: str, policies: dict[str, dict] | None = None) -> dict:
    if policies is None:
        try:
            policies = _db().gate_policies()
        except SQLAlchemyError:
            policies = {}
    return {**lifecycle.DEFAULT_POLICY, **policies.get(project_id, {})}


def _assessment(job: dict, jobs: list[dict], dispositions: dict[str, dict], policies: dict[str, dict] | None = None) -> dict | None:
    """Số liệu, so sánh và gate của một lượt quét: nguồn duy nhất cho tổng quan, danh sách finding, gate và SARIF."""
    if job.get("status") != "completed":
        return None
    rows = _rows_of(job)
    if rows is None:
        return None
    today = _now()
    base = _baseline_of(job, jobs)
    diff = lifecycle.compare(rows, _rows_of(base) if base else None, dispositions, today)
    facts = _scan_facts(job)
    diff.update(baseline_scan_id=base["scan_id"] if base else None, baseline_at=base.get("started_at") if base else None,
                comparable=bool(base) and lifecycle.comparable(facts, _scan_facts(base)))
    gate = lifecycle.evaluate_gate(_policy_of(job.get("project_id") or _project_id(job["target"]), policies), rows,
                                   diff["state"], base is not None, dispositions, today, facts["health"] == "partial")
    return {"posture": lifecycle.posture(rows, dispositions, today), "comparison": diff, "gate": gate}


def _scan_history_item(job: dict, assessment: dict | None = None) -> dict:
    result = job.get("result") or {}
    summary = result.get("summary") or {}
    counts = result.get("counts") or {}
    last_event = (job.get("progress") or [{}])[-1]
    status = job.get("status", "failed")
    posture = (assessment or {}).get("posture") or {}
    comparison = {k: v for k, v in ((assessment or {}).get("comparison") or {}).items() if k != "state"}
    gate = {k: v for k, v in ((assessment or {}).get("gate") or {}).items() if k != "blocking_ids"}
    return {
        "by_triage": posture.get("by_triage") or (result.get("workflow_metadata") or {}).get("triage_summary") or {},
        "insights": posture.get("insights"),
        "hotspots": posture.get("hotspots"),
        "actionable": posture.get("actionable"),
        "undecided": posture.get("undecided"),
        "resolved": posture.get("resolved"),
        "reviewed": posture.get("reviewed"),
        "comparison": comparison or None,
        "gate": gate or None,
        "started_by": job.get("started_by"),
        "scan_id": job["scan_id"],
        "project_id": job.get("project_id") or _project_id(job["target"]),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "status": status,
        "phase": last_event.get("stage"),
        "last_event_at": last_event.get("timestamp"),
        "cancel_requested": job["scan_id"] in _CANCELLED and status in ("queued", "running"),
        "warning_count": len(summary.get("errors") or []) + int(bool((result.get("ai") or {}).get("error"))),
        "language": job.get("language"),
        "git_branch": job.get("git_branch"),
        "max_analysis_depth": (job.get("config") or {}).get("max_analysis_depth"),
        "ai_requested": job.get("enable_ai"),
        "files_scanned": summary.get("files_scanned"),
        "total_findings": posture.get("open", summary.get("total_vulnerabilities", counts.get("kept"))),
        "by_severity": posture.get("by_severity", summary.get("by_severity", {})),
        "error": job.get("error"),
        "engine": job.get("engine"),
    }


def _project_history() -> list[dict]:
    projects: dict[str, dict] = {}
    jobs, dispositions = _saved_jobs(), _dispositions()
    try:
        policies = _db().gate_policies()
    except SQLAlchemyError:
        policies = {}
    for job in jobs:
        project_id = job.get("project_id") or _project_id(job["target"])
        target = Path(job["target"])
        project = projects.setdefault(project_id, {
            "id": project_id,
            "name": job.get("project_name") or target.name or str(target),
            "path": job.get("source") or str(target),
            "created_at": job.get("started_at"),
            "last_scanned_at": job.get("started_at"),
            "languages": [],
            "gate_policy": _policy_of(project_id, policies),
            "scans": [],
        })
        started_at = job.get("started_at")
        if started_at and (not project["created_at"] or started_at < project["created_at"]):
            project["created_at"] = started_at
        if started_at and (not project["last_scanned_at"] or started_at > project["last_scanned_at"]):
            project["last_scanned_at"] = started_at
        scan = _scan_history_item(job, _assessment(job, jobs, dispositions, policies))
        project["scans"].append(scan)
        result = job.get("result") or {}
        languages = result.get("languages") or (scan["insights"] or {}).get("languages", {})
        project["languages"] = sorted(set(project["languages"]).union(languages))

    for project in projects.values():
        project["scans"].sort(key=lambda scan: scan.get("started_at") or "", reverse=True)
        project["languages"].sort()
    return sorted(projects.values(), key=lambda project: project.get("last_scanned_at") or "", reverse=True)


def _ai_status() -> dict:
    """Mô hình lọc đã được cấu hình chưa. Chỉ trả tên mô hình, không bao giờ trả khóa hay địa chỉ máy chủ."""
    from ..llm.client import load_env

    env = load_env(".env", ".env.local")
    ready = bool(env.get("OPENAI_COMPATIBLE_MODEL") and env.get("OPENAI_COMPATIBLE_BASE_URL"))
    return {"configured": ready, "model": env.get("OPENAI_COMPATIBLE_MODEL") if ready else None}


@app.get("/api/v1/status")
def status():
    return {"status": "ok", "engine": "aegis-v3", "languages": _CONCRETE_LANGUAGES, "ai": _ai_status()}


@app.post("/api/v1/scan")
def start_scan(req: ScanRequest):
    if req.strategy is not None and req.strategy not in STRATEGIES:
        raise HTTPException(400, "Invalid strategy")
    enable_ai = req.strategy == "S1" if req.strategy else bool(req.config and req.config.enable_ai_verification)
    language = _requested_language(req)
    depth = req.config.max_analysis_depth if req.config else DEFAULT_MAX_HOPS
    return JSONResponse(_job_view(_start(_target(req), enable_ai, language, max_analysis_depth=depth)))


_UPLOADS = "_uploads"


@app.post("/api/v1/scan/upload")
def start_upload_scan(file: UploadFile = File(...), strategy: str | None = Form(None),
                      language: str | None = Form(None),
                      max_analysis_depth: int = Form(DEFAULT_MAX_HOPS, ge=1, le=20)):
    """Quét mã nguồn tải lên dưới dạng zip: lưu, giải nén an toàn rồi xếp hàng như một lượt quét thường."""
    from .upload import UploadError, extract_zip, max_zip_bytes, zip_too_large_message

    if strategy is not None and strategy not in STRATEGIES:
        raise HTTPException(400, "Invalid strategy")
    lang = _normalize_language(language)
    name = Path(file.filename or "upload.zip").name
    if not name.lower().endswith(".zip"):
        raise HTTPException(400, "Upload a .zip archive of the source code")
    stem = name[:-4] or "upload"
    work = _store() / _UPLOADS / uuid.uuid4().hex
    work.mkdir(parents=True, exist_ok=True)
    archive, started = work / "upload.zip", time.time()
    try:
        size, limit = 0, max_zip_bytes()
        with open(archive, "wb") as out:
            while chunk := file.file.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise UploadError(zip_too_large_message())
                out.write(chunk)
        res = extract_zip(archive, work / "src")
    except UploadError as e:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(400, str(e)) from e
    finally:
        archive.unlink(missing_ok=True)
    note = f"; skipped {res.skipped} (links, .git, node_modules, caches)" if res.skipped else ""
    events = [
        {"stage": "upload", "node": "intake", "message": f"Received {name} ({size / 2**20:.1f} MB).", "level": "info", "timestamp": _now()},
        {"stage": "upload", "node": "intake", "message": f"Unpacked {res.files} file(s), {res.bytes / 2**20:.1f} MB in "
                                       f"{time.time() - started:.1f}s{note}.", "level": "success", "timestamp": _now()},
    ]
    enable_ai = strategy == "S1"
    job = _start(res.root, enable_ai, lang, name=stem,
                 project_key=f"upload:{stem.lower()}", source=f"Uploaded: {name}", events=events,
                 max_analysis_depth=max_analysis_depth)
    return JSONResponse(_job_view(job))


MAX_SNIPPET_BYTES = 512 * 1024


class SnippetScanRequest(BaseModel):
    code: str
    filename: str = "snippet.py"
    project_name: str | None = None
    language: str | None = None
    strategy: str | None = None
    enable_ai_verification: bool | None = None
    max_analysis_depth: AnalysisDepth = DEFAULT_MAX_HOPS


@app.post("/api/v1/scan/snippet")
def start_snippet_scan(req: SnippetScanRequest):
    """Quét nhanh một đoạn mã dán trực tiếp (Python hoặc Java) mà không cần đóng gói zip."""
    if req.strategy is not None and req.strategy not in STRATEGIES:
        raise HTTPException(400, "Invalid strategy")
    raw_code = req.code or ""
    if not raw_code.strip():
        raise HTTPException(400, "Source code snippet cannot be empty.")
    encoded = raw_code.encode("utf-8")
    if len(encoded) > MAX_SNIPPET_BYTES:
        raise HTTPException(400, f"Code snippet is too large (limit {MAX_SNIPPET_BYTES // 1024} KB).")

    lang = _normalize_language(req.language)

    raw_name = Path(req.filename or "snippet.py").name
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", raw_name)
    default_ext = _LANG_DEFAULT_EXT.get(lang or "python", ".py")
    if not safe_name or safe_name in {".", ".."}:
        safe_name = f"Snippet{default_ext}" if lang == "java" else f"snippet{default_ext}"

    lower_name = safe_name.lower()
    ext = Path(lower_name).suffix
    is_dockerfile = lower_name == "dockerfile" or lower_name.startswith("dockerfile.")
    if not is_dockerfile and ext not in EXT_TO_LANG:
        safe_name = f"{safe_name}{default_ext}"
        ext = default_ext

    inferred_lang = "iac" if is_dockerfile else EXT_TO_LANG.get(ext, "python")
    effective_lang = lang or inferred_lang
    project_label = (req.project_name or "").strip() or Path(safe_name).stem or "quick-snippet"
    work = _store() / _UPLOADS / uuid.uuid4().hex / "src"
    work.mkdir(parents=True, exist_ok=True)
    (work / safe_name).write_bytes(encoded)

    enable_ai = req.strategy == "S1" if req.strategy else bool(req.enable_ai_verification)
    events = [
        {
            "stage": "upload",
            "node": "intake",
            "message": f"Prepared code snippet {safe_name} ({len(encoded)} bytes, {len(raw_code.splitlines())} lines).",
            "level": "success",
            "timestamp": _now(),
        }
    ]
    job = _start(
        work,
        enable_ai,
        effective_lang,
        name=project_label,
        project_key=f"snippet:{project_label.lower()}",
        source=f"Snippet: {safe_name}",
        events=events,
        max_analysis_depth=req.max_analysis_depth,
    )
    return JSONResponse(_job_view(job))


class GitScanRequest(BaseModel):
    repo_url: str
    branch: str | None = None
    language: str | None = None
    strategy: str | None = None
    enable_ai_verification: bool | None = None
    max_analysis_depth: AnalysisDepth = DEFAULT_MAX_HOPS


def _validate_git_url(raw_url: str) -> tuple[str, str]:
    url = raw_url.strip()
    if not url:
        raise HTTPException(400, "Repository URL is required.")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise HTTPException(400, "Only public https:// Git repository URLs without embedded credentials are allowed.")
    host = (parsed.hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"} or host.endswith(".local"):
        raise HTTPException(400, "Local or loopback Git URLs are not allowed.")
    if any(ch in url for ch in ("\r", "\n", " ", "\t")):
        raise HTTPException(400, "Invalid characters in repository URL.")
    repo_name = Path(parsed.path.rstrip("/")).name
    if repo_name.endswith(".git"):
        repo_name = repo_name[:-4]
    repo_name = re.sub(r"[^A-Za-z0-9._-]", "_", repo_name) or "git-repo"
    return url, repo_name


@app.post("/api/v1/scan/git")
def start_git_scan(req: GitScanRequest):
    """Clone nông một kho Git công khai (https://, --depth 1, không chạy hook) rồi xếp hàng quét."""
    if req.strategy is not None and req.strategy not in STRATEGIES:
        raise HTTPException(400, "Invalid strategy")
    lang = _normalize_language(req.language)
    url, repo_name = _validate_git_url(req.repo_url)
    branch = (req.branch or "").strip()
    if branch and not re.fullmatch(r"[A-Za-z0-9._/-]{1,120}", branch):
        raise HTTPException(400, "Invalid branch name.")

    work = _store() / _UPLOADS / uuid.uuid4().hex
    dest = work / "src"
    work.mkdir(parents=True, exist_ok=True)
    started = time.time()
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1", "--single-branch", "--no-tags"]
    if branch:
        cmd.extend(["--branch", branch])
    cmd.extend(["--", url, str(dest)])
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env, check=False)
    except FileNotFoundError as e:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(500, "Git is not installed on the scan service host.") from e
    except subprocess.TimeoutExpired as e:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(408, "Git clone timed out after 60 seconds.") from e

    if proc.returncode != 0 or not dest.is_dir():
        err = (proc.stderr or proc.stdout or "Git clone failed.").strip().splitlines()[-1:]
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(400, f"Git clone failed: {err[0] if err else 'unknown error'}")

    shutil.rmtree(dest / ".git", ignore_errors=True)
    enable_ai = req.strategy == "S1" if req.strategy else bool(req.enable_ai_verification)
    events = [
        {
            "stage": "upload",
            "node": "intake",
            "message": f"Cloned {url}" + (f" (branch {branch})" if branch else "") + f" in {time.time() - started:.1f}s.",
            "level": "success",
            "timestamp": _now(),
        }
    ]
    job = _start(
        dest,
        enable_ai,
        lang,
        name=repo_name,
        project_key=f"git:{url.lower()}",
        source=url,
        events=events,
        max_analysis_depth=req.max_analysis_depth,
        git_branch=branch or None,
    )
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
            report = _reviewed_report(job)[0]
            for finding in report["findings"]:      # Copilot nói về đúng danh sách người dùng đang thấy
                if finding["resolution"] != "open":
                    finding["triage_status"] = "suppressed"
    history = [{"role": "assistant" if t.role == "assistant" else "user", "content": t.content[:copilot.MAX_MESSAGE]}
               for t in req.history[-8:]]
    try:
        return copilot.answer(req.message, report, history, req.finding_id, _chat_llm, req.mode)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@app.get("/api/v1/projects")
def list_projects():
    return {"projects": _project_history()}


@app.get("/api/v1/projects/{project_id}")
def get_project(project_id: str):
    if not project_id.startswith("project_") or len(project_id) != 32 or any(
        char not in "0123456789abcdef" for char in project_id[8:]
    ):
        raise HTTPException(404, "project not found")
    project = next((item for item in _project_history() if item["id"] == project_id), None)
    if project is None:
        raise HTTPException(404, "project not found")
    return project


@app.get("/api/v1/projects/{project_id}/scans")
def list_project_scans(project_id: str):
    project = get_project(project_id)
    return {"project_id": project_id, "scans": project["scans"]}


@app.delete("/api/v1/scan/{sid}")
def delete_scan(sid: str):
    job = _read(sid)
    if sid in _ACTIVE or job.get("status") in ("queued", "running"):
        raise HTTPException(409, "Cannot delete a scan while it is running.")
    scan_dir = _dir(sid)
    with _LOCK:
        shutil.rmtree(scan_dir, ignore_errors=True)
    _db().delete_scan(sid)
    _audit("scan.delete", sid, f"Deleted a saved scan of {job.get('project_name') or job.get('target')}")
    return {"ok": True, "deleted_scan_id": sid}


@app.delete("/api/v1/projects/{project_id}")
def delete_project(project_id: str):
    project = get_project(project_id)
    scan_ids = [s["scan_id"] for s in project.get("scans", [])]
    for sid in scan_ids:
        if sid in _ACTIVE:
            raise HTTPException(409, "Cannot delete a project while one of its scans is running.")
    deleted = 0
    with _LOCK:
        for sid in scan_ids:
            scan_dir = _dir(sid)
            if scan_dir.exists():
                shutil.rmtree(scan_dir, ignore_errors=True)
                deleted += 1
    _db().delete_project(project_id)
    _audit("project.delete", project["name"], f"Deleted the project and {deleted} saved scan(s)")
    return {"ok": True, "project_id": project_id, "deleted_scans": deleted}


@app.post("/api/v1/scan/{sid}/cancel")
def cancel_scan(sid: str):
    with _LOCK:
        job = _read(sid)
        if job.get("status") not in ("queued", "running"):
            return JSONResponse(_job_view(job))
        if sid in _ACTIVE:
            _CANCELLED.add(sid)
        else:
            job["status"] = "cancelled"
            job["error"] = "Scan cancelled by user."
            job["finished_at"] = _now()
            _write(sid, job)
        return JSONResponse(_job_view(job))


@app.get("/api/v1/scan/{sid}/stream")
def stream_scan(sid: str):
    """Server-Sent Events (SSE) stream for live scan progress."""
    _read(sid)

    def event_stream():
        last_len = -1
        last_status = None
        last_cancel_requested = False
        while True:
            job = _read(sid)
            status = job.get("status")
            progress = job.get("progress") or []
            view = _job_view(job)
            cancel_requested = view["cancel_requested"]
            if len(progress) != last_len or status != last_status or cancel_requested != last_cancel_requested:
                last_len = len(progress)
                last_status = status
                last_cancel_requested = cancel_requested
                payload = json.dumps(view, ensure_ascii=False)
                yield f"event: status\ndata: {payload}\n\n"
            if status in ("completed", "failed", "cancelled"):
                break
            time.sleep(0.5)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/v1/scan/{sid}/status")
def scan_status(sid: str):
    return JSONResponse(_job_view(_read(sid)))


@app.get("/api/v1/scan/{sid}/results")
def scan_results(sid: str):
    job = _read(sid)
    if job["status"] != "completed":
        raise HTTPException(409, "Scan has not finished")
    report, comparison, gate, posture = _reviewed_report(job)
    pid = job.get("project_id") or _project_id(job["target"])
    return {"scan_id": sid, "project_id": pid,
            "project_name": job.get("project_name") or Path(job["target"]).name,
            "started_at": job.get("started_at"), "finished_at": job.get("finished_at"),
            "summary": report["summary"], "findings": report["findings"], "evidence_bundles": [],
            "posture": posture, "comparison": comparison, "gate": gate,
            "triage_records": [], "repo_profile": {"target": job["target"], "timestamp": job["finished_at"]},
            "workflow_metadata": report["workflow_summary"],
            "ai": (job.get("result") or {}).get("ai",
                   {"requested": job["enable_ai"], "enabled": job["enable_ai"], "error": None})}


def _reviewed_report(job: dict) -> tuple[dict, dict, dict, dict]:
    """Báo cáo đã áp quyết định của reviewer: mỗi finding có resolution, lifecycle và ngày thấy lần đầu."""
    try:
        report = json.loads((_dir(job["scan_id"]) / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise HTTPException(404, "The report of this scan is missing or unreadable.") from e
    pid = job.get("project_id") or _project_id(job["target"])
    findings, summary = report["findings"], report.setdefault("summary", {})
    report.setdefault("workflow_summary", {})
    _assign_fingerprints(pid, findings)
    for finding in findings:
        _normalize_status(finding)
    try:
        dispositions = _db().all_dispositions()
    except SQLAlchemyError:
        dispositions = {}
        summary.setdefault("errors", []).append("Reviewer feedback is temporarily unavailable.")
    jobs, today = _saved_jobs(), _now()
    result = _assessment(job, jobs, dispositions)
    if result is None:
        raise HTTPException(404, "report not available yet")
    comparison, posture, gate = result["comparison"], result["posture"], result["gate"]
    state = comparison.pop("state")
    first_seen: dict[str, str] = {}
    for other in sorted((j for j in jobs if j.get("status") == "completed" and (j.get("project_id") or _project_id(j["target"])) == pid
                         and (j.get("started_at") or "") <= (job.get("started_at") or "")), key=lambda j: j.get("started_at") or ""):
        for row in _rows_of(other) or []:
            first_seen.setdefault(row["fp"], other.get("started_at"))
    present = set()
    for finding in findings:
        key = {"fp": finding["fingerprint"], "fp1": finding.get("fingerprint_v1")}
        present.add(key["fp"])
        feedback = lifecycle.feedback_for(key, dispositions)
        if feedback:
            finding["reviewer_feedback"] = {**feedback, "expired": lifecycle.expired(feedback, today)}
        finding["resolution"] = lifecycle.resolution(finding.get("triage_status"), feedback, today)
        finding["lifecycle"] = state.get(key["fp"])
        finding["first_seen"] = first_seen.get(key["fp"])
        if (feedback or {}).get("disposition") == "confirmed":
            # Người xác nhận là lỗi: trả về mức gốc và chuyển khỏi nhóm hotspot, đúng như cách đếm ở posture.
            original = str((finding.get("metadata") or {}).get("original_severity") or "")
            finding["severity"], finding["tier"] = original or finding.get("severity"), "vulnerability"
    base = next((j for j in jobs if j["scan_id"] == comparison["baseline_scan_id"]), None)
    comparison["gone_findings"] = [
        {k: r[k] for k in ("fp", "sev", "cwe", "file", "line", "rule")} for r in (_rows_of(base) or [] if base else [])
        if r["fp"] not in present and lifecycle.resolution(r["status"], lifecycle.feedback_for(r, dispositions), today) == "open"][:200]
    summary["by_triage"] = posture["by_triage"]
    summary["total_vulnerabilities"], summary["by_severity"] = posture["open"], posture["by_severity"]
    return report, comparison, gate, posture


class EvaluationCreate(BaseModel):
    dismissed_size: int = Field(100, ge=0, le=2000)
    seed: int = 0
    reset: bool = False


class EvaluationLabel(BaseModel):
    annotator: str
    fingerprint: str
    label: str | None = None     # tp | fp | unsure; None xóa nhãn


def _evaluation_path(sid: str) -> Path:
    return _dir(sid) / "evaluation.json"


def _evaluation_view(sid: str, annotator: str | None) -> dict:
    from .evaluation import ANNOTATORS, metrics

    p = _evaluation_path(sid)
    if not p.is_file():
        return {"scan_id": sid, "sample": None}
    data = json.loads(p.read_text(encoding="utf-8"))
    labels = {a: data["labels"].get(a, {}) for a in ANNOTATORS}
    m = metrics(data["sample"], labels, data.get("dismissed_total", 0))
    sizes = m["sizes"]
    done = all(m["progress"][a][st] == sizes[st] for a in ANNOTATORS for st in sizes)
    if not done:   # mỗi người gán nhãn độc lập: chưa xong thì không lộ ca nào người kia gán khác
        m["disagreements"] = len(m["disagreements"])
    return {"scan_id": sid, "created_at": data["created_at"], "seed": data["seed"],
            "dismissed_size": data["dismissed_size"], "sample": data["sample"],
            "labels": labels.get(annotator, {}) if annotator in ANNOTATORS else {},
            "both_finished": done, "metrics": m,
            # Sau khi cả hai xong, hiện nhãn của cả hai để thảo luận các ca bất đồng.
            "all_labels": labels if done else None}


@app.get("/api/v1/scan/{sid}/evaluation")
def get_evaluation(sid: str, annotator: str | None = None):
    _read(sid)
    return _evaluation_view(sid, annotator)


@app.post("/api/v1/scan/{sid}/evaluation")
def create_evaluation(sid: str, req: EvaluationCreate):
    from .evaluation import build_sample

    findings = scan_results(sid)["findings"]
    p = _evaluation_path(sid)
    with _LOCK:
        if p.is_file() and not req.reset:
            raise HTTPException(409, "This scan already has an evaluation sample; pass reset to draw a new one")
        sample = build_sample(findings, req.dismissed_size, req.seed)
        data = {"created_at": _now(), "seed": req.seed, "dismissed_size": req.dismissed_size, "sample": sample,
                "dismissed_total": sum(1 for f in findings if f.get("triage_status") == "suppressed"),
                "labels": {"A": {}, "B": {}}}
        p.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return _evaluation_view(sid, None)


@app.post("/api/v1/scan/{sid}/evaluation/labels")
def label_evaluation(sid: str, req: EvaluationLabel):
    from .evaluation import ANNOTATORS, LABELS

    if req.annotator not in ANNOTATORS:
        raise HTTPException(400, "annotator must be A or B")
    if req.label is not None and req.label not in LABELS:
        raise HTTPException(400, "label must be tp, fp or unsure")
    p = _evaluation_path(sid)
    with _LOCK:
        if not p.is_file():
            raise HTTPException(404, "No evaluation sample for this scan")
        data = json.loads(p.read_text(encoding="utf-8"))
        if req.fingerprint not in {s["fingerprint"] for s in data["sample"]}:
            raise HTTPException(400, "This finding is not in the evaluation sample")
        mine = data["labels"].setdefault(req.annotator, {})
        if req.label is None:
            mine.pop(req.fingerprint, None)
        else:
            mine[req.fingerprint] = req.label
        p.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return _evaluation_view(sid, req.annotator)


def _file(sid: str, name: str, media: str):
    if _read(sid)["status"] != "completed":
        raise HTTPException(409, "Scan has not completed")
    p = _dir(sid) / name
    if not p.is_file():
        raise HTTPException(404, "report not available yet")
    return FileResponse(p, filename=name, media_type=media)


@app.get("/api/v1/scan/{sid}/export/sarif")
def export_sarif(sid: str):
    """SARIF dựng lúc tải, để quyết định của reviewer có mặt trong tệp gửi cho GitHub hay IDE."""
    from .sarif_export import build_sarif

    job = _read(sid)
    if job["status"] != "completed":
        raise HTTPException(409, "Scan has not completed")
    report, comparison, gate, _ = _reviewed_report(job)
    return JSONResponse(build_sarif(report, comparison, gate, job.get("engine")), media_type="application/sarif+json",
                        headers={"Content-Disposition": 'attachment; filename="aegis.sarif"'})


@app.get("/api/v1/scan/{sid}/gate")
def scan_gate(sid: str):
    """Kết quả quality gate cho pipeline CI: failed thì chặn, review và incomplete là chưa đủ căn cứ để coi là đạt."""
    job = _read(sid)
    if job["status"] != "completed":
        raise HTTPException(409, "Scan has not finished")
    result = _assessment(job, _saved_jobs(), _dispositions())
    if result is None:
        raise HTTPException(404, "report not available yet")
    return {"scan_id": sid, **result["gate"],
            "comparison": {k: v for k, v in result["comparison"].items() if k != "state"}}


class GatePolicyRequest(BaseModel):
    enabled: bool = True
    min_severity: Literal["critical", "high", "medium", "low"] = "high"
    scope: Literal["new", "all"] = "new"
    max_findings: int = Field(0, ge=0, le=10000)
    block_undecided: bool = False


@app.put("/api/v1/projects/{project_id}/gate")
def save_gate_policy(project_id: str, req: GatePolicyRequest):
    project = get_project(project_id)
    _db().save_gate_policy(project_id, req.model_dump(), auth.actor(), _now())
    _audit("gate.update", project["name"], ", ".join(f"{k}={v}" for k, v in req.model_dump().items()))
    return get_project(project_id)


@app.get("/api/v1/scan/{sid}/export/markdown")
def export_markdown(sid: str):
    return _file(sid, "aegis-report.md", "text/markdown")


@app.get("/api/v1/scan/{sid}/export/json")
def export_json(sid: str):
    return _file(sid, "report.json", "application/json")


@app.get("/api/v1/scan/{sid}/export/patch")
def export_patch(sid: str):
    _read(sid)
    patches = _db().list_patches(sid)
    if not patches:
        return PlainTextResponse(
            "# No verified remediation patches generated for this scan yet. "
            "Use 'Generate AI Fix' on any finding to produce a verified unified diff.\n",
            media_type="text/x-diff",
        )
    blocks = []
    for p in patches:
        blocks.append(
            f"# Patch {p['id']} | {p['cwe_id'] or p['title']} | Verification: {p['verification_status']}\n"
            f"# Explanation: {p['explanation']}\n"
            f"{p['unified_diff']}"
        )
    return PlainTextResponse("\n\n".join(blocks) + "\n", media_type="text/x-diff")


@app.post("/api/v1/scan/{sid}/findings/{finding_id}/fix")
def generate_finding_fix(sid: str, finding_id: str):
    """Run AI Remediation Agent + Patch Verification Gate for a specific finding."""
    from ..remediate import generate_and_verify_fix

    job = _read(sid)
    if job.get("status") != "completed":
        raise HTTPException(409, "Scan must complete before generating fixes.")
    report_path = _dir(sid) / "report.json"
    if not report_path.is_file():
        raise HTTPException(404, "Scan report not found.")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    finding = next(
        (
            f
            for f in report.get("findings", [])
            if str(f.get("id")) == finding_id or str(f.get("fingerprint")) == finding_id
        ),
        None,
    )
    if finding is None:
        raise HTTPException(404, f"Finding not found: {finding_id}")

    root = Path(job["target"])
    try:
        proposal = generate_and_verify_fix(root, finding, llm=_chat_llm())
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

    cwe_list = (finding.get("metadata") or {}).get("cwe") or []
    cwe_id = str(cwe_list[0]).split(":")[0] if cwe_list else str(finding.get("type") or "")
    now = _now()
    saved = _db().save_patch(
        {
            "id": f"patch_{uuid.uuid4().hex[:12]}",
            "scan_id": sid,
            "finding_id": str(finding.get("id") or finding_id),
            "fingerprint": str(finding.get("fingerprint") or ""),
            "file_path": proposal.file_path,
            "cwe_id": cwe_id,
            "title": str(finding.get("message") or finding.get("type") or "Security Fix"),
            "unified_diff": proposal.unified_diff,
            "fixed_content": proposal.fixed_content,
            "explanation": proposal.explanation,
            "generator": proposal.generator,
            "verification_status": "passed" if proposal.verification.passed else "failed",
            "verification_log": proposal.verification.to_dict(),
            "status": "verified" if proposal.verification.passed else "draft",
            "created_at": now,
            "updated_at": now,
        }
    )
    return JSONResponse(saved)


@app.get("/api/v1/scan/{sid}/patches")
def list_scan_patches(sid: str):
    _read(sid)
    return {"scan_id": sid, "patches": _db().list_patches(sid)}


class ApplyPatchRequest(BaseModel):
    branch_name: str | None = None
    commit_message: str | None = None
    push: bool = False
    open_pr: bool = False


def _is_managed_workspace(path: Path) -> bool:
    """Đúng khi thư mục là bản sao do Aegis giải nén từ ZIP, nơi được phép tạo kho Git cục bộ; thư mục của người dùng thì không."""
    try:
        path.resolve().relative_to((_store() / _UPLOADS).resolve())
        return True
    except ValueError:
        return False


@app.post("/api/v1/patches/{patch_id}/apply")
def apply_patch(patch_id: str, req: ApplyPatchRequest):
    """Apply a verified patch onto a dedicated aegis-fix/* Git branch, commit, and optionally push & open a PR."""
    from ..ci import apply_patch_and_commit

    patch = _db().get_patch(patch_id)
    if patch is None:
        raise HTTPException(404, "Patch not found.")
    if patch.get("verification_status") != "passed":
        raise HTTPException(400, "Refusing to commit a patch that did not pass the Verification Gate.")
    job = _read(patch["scan_id"])
    repo_dir = Path(job["target"])
    cwe_slug = re.sub(r"[^A-Za-z0-9_-]", "", (patch.get("cwe_id") or "fix").lower()) or "fix"
    branch = req.branch_name or f"aegis-fix/{cwe_slug}-{patch_id[-6:]}"
    commit_msg = req.commit_message or (
        f"fix(security): remediate {patch.get('cwe_id') or 'vulnerability'} in {patch['file_path']}\n\n"
        f"{patch.get('explanation') or ''}\n\n"
        f"Verified-by: Aegis-SAST Patch Verification Gate ({patch_id})"
    )
    try:
        git_res = apply_patch_and_commit(
            repo_dir,
            patch["file_path"],
            patch["fixed_content"],
            branch,
            commit_msg,
            push=req.push,
            open_pr=req.open_pr,
            init_if_missing=_is_managed_workspace(repo_dir),
            pr_title=f"[Aegis-SAST] Fix {patch.get('cwe_id') or 'security issue'} in {patch['file_path']}",
            pr_body=(
                f"### Automated Security Remediation\n\n"
                f"- **Finding:** `{patch['finding_id']}` ({patch.get('cwe_id') or 'N/A'})\n"
                f"- **File:** `{patch['file_path']}`\n"
                f"- **Verification Gate:** `PASSED` (Syntax + Security Pattern Check)\n\n"
                f"#### Explanation\n{patch.get('explanation') or ''}\n"
            ),
        )
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    except RuntimeError as e:
        raise HTTPException(500, str(e)) from e

    patch["git_branch"] = git_res["branch"]
    patch["commit_sha"] = git_res["commit_sha"]
    patch["pr_url"] = git_res.get("pr_url")
    patch["status"] = "pr_opened" if git_res.get("pr_url") else "committed"
    patch["updated_at"] = _now()
    saved = _db().save_patch(patch)
    _audit(
        "patch.apply",
        f"{patch.get('file_path', '')} ({saved.get('git_branch') or 'branch'})",
        f"Applied patch {patch_id}: status={saved.get('status')}",
    )
    return JSONResponse({**saved, "git": git_res})


@app.get("/api/v1/patches")
def list_all_remediation_patches(limit: int = 50):
    """List recent AI-generated remediation patches across all scans for the CI/CD Approval Queue."""
    return {"patches": _db().list_all_patches(limit=min(max(1, limit), 100))}


class BatchFixRequest(BaseModel):
    limit: int | None = None          # None or 0 = fix ALL matching actionable findings
    min_severity: str = "all"         # all | medium | high | critical
    only_confirmed: bool = False


def _run_fix_job(job_id: str, sid: str, target_root: Path, candidates: list[dict]) -> None:
    from concurrent.futures import ThreadPoolExecutor, as_completed

    from ..remediate import generate_and_verify_fix

    state = _FIX_JOBS[job_id]
    state["status"] = "running"
    llm = _chat_llm()

    def _fix_one(finding: dict) -> tuple[str, dict]:
        try:
            proposal = generate_and_verify_fix(target_root, finding, llm=llm)
            now = _now()
            cwe_list = finding.get("metadata", {}).get("cwe") or []
            saved = _db().save_patch(
                {
                    "id": f"patch_{uuid.uuid4().hex[:10]}",
                    "scan_id": sid,
                    "finding_id": str(finding.get("id") or ""),
                    "fingerprint": str(finding.get("fingerprint") or ""),
                    "file_path": proposal.file_path,
                    "cwe_id": cwe_list[0] if cwe_list else str(finding.get("type") or ""),
                    "title": str(finding.get("message") or finding.get("type") or "Security Fix")[:180],
                    "unified_diff": proposal.unified_diff,
                    "fixed_content": proposal.fixed_content,
                    "explanation": proposal.explanation,
                    "generator": proposal.generator,
                    "verification_status": "passed" if proposal.verification.passed else "failed",
                    "verification_log": proposal.verification.to_dict(),
                    "status": "generated",
                    "created_at": now,
                    "updated_at": now,
                }
            )
            return ("ok", saved)
        except Exception as exc:  # noqa: BLE001
            return ("skip", {"finding_id": finding.get("id"), "file": finding.get("file"), "reason": str(exc)[:200]})

    try:
        workers = min(4, max(1, len(candidates)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {pool.submit(_fix_one, f): f for f in candidates}
            for fut in as_completed(futs):
                finding = futs[fut]
                kind, payload = fut.result()
                with _LOCK:
                    state["processed"] += 1
                    state["current_file"] = str(finding.get("file") or "")
                    if kind == "ok":
                        state["generated"].append(payload)
                    else:
                        state["skipped"].append(payload)
        state["status"] = "completed"
    except Exception as exc:  # noqa: BLE001
        state["status"] = "failed"
        state["error"] = str(exc)[:400]
    finally:
        state["finished_at"] = _now()
        _audit(
            "patch.batch_generate",
            sid,
            f"AI Auto-Fix finished: {len(state['generated'])} patch(es) generated, {len(state['skipped'])} skipped out of {state['total']}",
            actor=state.get("started_by"),
        )


@app.post("/api/v1/scan/{sid}/auto-fix-batch")
def generate_batch_fixes(sid: str, req: BatchFixRequest | None = None):
    """Launch a parallel background AI Remediation job to fix ALL matching actionable findings in a scan."""
    opts = req or BatchFixRequest()
    job = _read(sid)
    if job.get("status") != "completed":
        raise HTTPException(409, "Scan must be completed before generating fixes.")
    report_path = _dir(sid) / "report.json"
    if not report_path.is_file():
        raise HTTPException(404, "Report not found for this scan.")
    report = _reviewed_report(job)[0]
    target_root = Path(job["target"]).resolve()
    if not target_root.is_dir():
        raise HTTPException(400, "Original scan source directory is no longer available on disk.")

    min_sev = (opts.min_severity or "all").strip().lower()
    if min_sev == "critical":
        allowed_sevs = {"CRITICAL"}
    elif min_sev == "high":
        allowed_sevs = {"CRITICAL", "HIGH"}
    elif min_sev == "medium":
        allowed_sevs = {"CRITICAL", "HIGH", "MEDIUM"}
    else:
        allowed_sevs = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    existing_ids = {p.get("finding_id") for p in _db().list_patches(sid)}

    candidates: list[dict] = []
    seen_locs: set[tuple[str, int]] = set()
    for f in report.get("findings", []):
        # Không sửa finding đã bị loại (bởi máy hay bởi người) và hotspot chưa ai xác nhận là lỗi.
        if f["resolution"] != "open" or f.get("tier") == "hotspot":
            continue
        if opts.only_confirmed and lifecycle.verdict_of(f.get("triage_status"), f.get("reviewer_feedback")) != "actionable":
            continue
        if str(f.get("severity") or "MEDIUM").upper() not in allowed_sevs:
            continue
        if str(f.get("id") or "") in existing_ids:
            continue
        loc = (str(f.get("file") or ""), int(f.get("line") or 0))
        if loc in seen_locs:
            continue
        seen_locs.add(loc)
        candidates.append(f)

    candidates.sort(
        key=lambda f: (
            0 if f.get("triage_status") == "confirmed" else 1 if f.get("triage_status") == "likely" else 2,
            sev_order.get(str(f.get("severity") or "MEDIUM").upper(), 3),
        )
    )
    if opts.limit and opts.limit > 0:
        candidates = candidates[: opts.limit]

    job_id = f"fixjob_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    state = {
        "job_id": job_id,
        "scan_id": sid,
        "status": "completed" if not candidates else "queued",
        "total": len(candidates),
        "processed": 0,
        "current_file": "",
        "generated": [],
        "skipped": [],
        "started_at": _now(),
        "started_by": auth.actor(),
        "finished_at": _now() if not candidates else None,
        "error": None,
    }
    _FIX_JOBS[job_id] = state
    if candidates:
        threading.Thread(target=_run_fix_job, args=(job_id, sid, target_root, candidates), daemon=True).start()
    return JSONResponse(state)


@app.get("/api/v1/fix-jobs/{job_id}")
def get_fix_job(job_id: str):
    state = _FIX_JOBS.get(job_id)
    if state is None:
        raise HTTPException(404, "Fix job not found.")
    return JSONResponse(state)


@app.get("/api/v1/ci/workflow-template")
def ci_workflow_template():
    from ..ci import github_actions_workflow

    return {"provider": "github-actions", "filename": ".github/workflows/aegis-sast.yml", "content": github_actions_workflow()}


class CiIntegrationRequest(BaseModel):
    project_id: str
    provider: str = "github"
    repo_full_name: str
    auto_fix_enabled: bool = True
    auto_fix_min_severity: str = "high"
    auto_open_pr: bool = True


@app.get("/api/v1/ci/integrations")
def list_ci_integrations():
    return {
        "integrations": _db().list_ci_integrations(),
        "webhook_secret_configured": bool(os.environ.get("AEGIS_WEBHOOK_SECRET")),
        "github_token_configured": bool(os.environ.get("GITHUB_TOKEN") or os.environ.get("AEGIS_GITHUB_TOKEN")),
    }


@app.post("/api/v1/ci/integrations")
def upsert_ci_integration(req: CiIntegrationRequest):
    repo = req.repo_full_name.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise HTTPException(400, "Repository must be in 'owner/repo' format (e.g. acme/backend).")
    if req.provider not in {"github", "gitlab"}:
        raise HTTPException(400, "Provider must be 'github' or 'gitlab'.")
    if req.auto_fix_min_severity not in {"critical", "high", "medium"}:
        raise HTTPException(400, "Severity threshold must be critical, high, or medium.")
    saved = _db().upsert_ci_integration(
        {
            "id": f"ci_{uuid.uuid4().hex[:10]}",
            "project_id": req.project_id.strip() or f"repo_{hashlib.sha256(repo.encode()).hexdigest()[:16]}",
            "provider": req.provider,
            "repo_full_name": repo,
            "auto_fix_enabled": req.auto_fix_enabled,
            "auto_fix_min_severity": req.auto_fix_min_severity,
            "auto_open_pr": req.auto_open_pr,
            "created_at": _now(),
        }
    )
    return JSONResponse(saved)


class CiIntegrationPatchRequest(BaseModel):
    auto_fix_enabled: bool | None = None
    auto_open_pr: bool | None = None
    auto_fix_min_severity: str | None = None


@app.patch("/api/v1/ci/integrations/{integration_id}")
def patch_ci_integration(integration_id: str, req: CiIntegrationPatchRequest):
    if req.auto_fix_min_severity is not None and req.auto_fix_min_severity not in {"critical", "high", "medium"}:
        raise HTTPException(400, "Severity threshold must be critical, high, or medium.")
    updated = _db().update_ci_integration(
        integration_id,
        auto_fix_enabled=req.auto_fix_enabled,
        auto_open_pr=req.auto_open_pr,
        auto_fix_min_severity=req.auto_fix_min_severity,
    )
    if updated is None:
        raise HTTPException(404, "CI integration not found.")
    _audit(
        "ci.update",
        updated["repo_full_name"],
        f"auto_fix={updated['auto_fix_enabled']}, auto_pr={updated['auto_open_pr']}, min_sev={updated['auto_fix_min_severity']}",
    )
    return JSONResponse(updated)


@app.post("/api/v1/ci/integrations/{integration_id}/test")
def test_ci_integration(integration_id: str):
    item = _db().get_ci_integration(integration_id)
    if item is None:
        raise HTTPException(404, "CI integration not found.")
    checks = {
        "policy_persisted": True,
        "repo_format_valid": "/" in item["repo_full_name"],
        "webhook_hmac_enforced": bool(os.environ.get("AEGIS_WEBHOOK_SECRET")),
        "github_token_ready": bool(os.environ.get("GITHUB_TOKEN") or os.environ.get("AEGIS_GITHUB_TOKEN")),
        "ai_remediation_ready": _ai_status()["configured"],
    }
    _audit("ci.test_webhook", item["repo_full_name"], "Executed CI/CD webhook & policy readiness check")
    return JSONResponse(
        {
            "ok": True,
            "repo": item["repo_full_name"],
            "provider": item["provider"],
            "checks": checks,
            "message": f"Pipeline policy active for {item['repo_full_name']}. "
            + ("Ready for automated PR creation." if checks["github_token_ready"] else "Ready for local branch commits & .patch export (set GITHUB_TOKEN to open GitHub PRs automatically)."),
        }
    )


@app.post("/api/v1/ci/integrations/{integration_id}/scan")
def trigger_ci_integration_scan(integration_id: str):
    item = _db().get_ci_integration(integration_id)
    if item is None:
        raise HTTPException(404, "CI integration not found.")
    host = "gitlab.com" if item["provider"] == "gitlab" else "github.com"
    repo_url = f"https://{host}/{item['repo_full_name']}.git"
    return start_git_scan(GitScanRequest(repo_url=repo_url, strategy="S1" if _ai_status()["configured"] else "S0"))


@app.delete("/api/v1/ci/integrations/{integration_id}")
def delete_ci_integration(integration_id: str):
    if not _db().delete_ci_integration(integration_id):
        raise HTTPException(404, "CI integration not found.")
    _audit("ci.disconnect", integration_id, "Disconnected CI repository")
    return {"ok": True, "deleted_id": integration_id}


# ---- Team, RBAC, API Tokens & Activity Audit Logs --------------------------------------------------
class CreateUserRequest(BaseModel):
    name: str
    email: str
    role: str = "analyst"


class UpdateUserRequest(BaseModel):
    role: str | None = None
    status: str | None = None


class CreateTokenRequest(BaseModel):
    name: str
    scopes: str = "scan:write,ci:webhook"


@app.get("/api/v1/admin/users")
def list_admin_users():
    return {"users": _db().list_users(_now())}


@app.post("/api/v1/admin/users")
def create_admin_user(req: CreateUserRequest):
    name = req.name.strip()
    email = req.email.strip().lower()
    if not name or "@" not in email:
        raise HTTPException(400, "Valid name and email are required.")
    if req.role not in {"admin", "analyst", "developer", "viewer"}:
        raise HTTPException(400, "Role must be admin, analyst, developer, or viewer.")
    now = _now()
    try:
        user = _db().create_user(
            {
                "id": f"usr_{uuid.uuid4().hex[:10]}",
                "name": name,
                "email": email,
                "role": req.role,
                "status": "active",
                "created_at": now,
                "last_active_at": now,
            }
        )
    except ValueError as e:
        raise HTTPException(409, str(e)) from e
    _audit("user.create", email, f"Added member with role {req.role}")
    return JSONResponse(user)


@app.patch("/api/v1/admin/users/{user_id}")
def update_admin_user(user_id: str, req: UpdateUserRequest):
    if req.role is not None and req.role not in {"admin", "analyst", "developer", "viewer"}:
        raise HTTPException(400, "Invalid role.")
    if req.status is not None and req.status not in {"active", "suspended"}:
        raise HTTPException(400, "Invalid status.")
    _keep_one_admin(user_id, losing=(req.role not in (None, "admin")) or req.status == "suspended")
    updated = _db().update_user(user_id, role=req.role, status=req.status)
    if updated is None:
        raise HTTPException(404, "User not found.")
    _audit("user.update", updated["email"], f"Updated role={updated['role']}, status={updated['status']}")
    return JSONResponse(updated)


@app.delete("/api/v1/admin/users/{user_id}")
def delete_admin_user(user_id: str):
    if user_id == "usr_admin_default":
        raise HTTPException(400, "Cannot delete the default primary administrator.")
    _keep_one_admin(user_id, losing=True)
    if not _db().delete_user(user_id):
        raise HTTPException(404, "User not found.")
    _audit("user.delete", user_id, "Removed workspace member")
    return {"ok": True, "deleted_id": user_id}


def _keep_one_admin(user_id: str, losing: bool) -> None:
    user = _db().get_user(user_id)
    if losing and user and user["role"] == "admin" and user["status"] == "active" and _db().active_admins() <= 1:
        raise HTTPException(400, "The workspace needs at least one active administrator.")


def _issue_user_key(user: dict, by: str) -> str:
    """Cấp access key mới cho một người và thu hồi key cũ. Bản rõ chỉ trả về đúng một lần."""
    scope = f"user:{user['id']}"
    for token in _db().list_api_tokens():
        if token["scopes"] == scope and not token["revoked"]:
            _db().revoke_api_token(token["id"])
    raw = auth.new_key()
    _db().create_api_token({"id": f"tok_{uuid.uuid4().hex[:10]}", "name": f"Sign-in key: {user['email']}", "prefix": raw[:14] + "...",
                            "token_hash": auth.hash_key(raw), "scopes": scope, "created_by": by, "created_at": _now(),
                            "revoked": False})
    return raw


@app.post("/api/v1/admin/users/{user_id}/access-key")
def create_access_key(user_id: str):
    user = _db().get_user(user_id)
    if user is None:
        raise HTTPException(404, "User not found.")
    raw = _issue_user_key(user, auth.actor())
    _audit("user.access_key", user["email"], "Issued a new sign-in key; earlier keys stop working")
    return {"user_id": user_id, "secret": raw}


class LoginRequest(BaseModel):
    key: str = Field(max_length=200)


@app.post("/api/v1/auth/login")
def login(req: LoginRequest, request: Request):
    who = auth.identify(_db(), req.key.strip())
    if who is None or who["kind"] != "user":
        raise HTTPException(401, "This access key is not valid. Ask an administrator for a new one.")
    _db().touch_user(who["id"], _now())
    _audit("auth.login", who["email"], "Signed in to the dashboard", who["email"])
    response = JSONResponse({"auth_required": auth.required(), "user": who})
    response.set_cookie(auth.COOKIE, req.key.strip(), httponly=True, samesite="strict", max_age=12 * 3600,
                        secure=request.url.scheme == "https")
    return response


@app.post("/api/v1/auth/logout")
def logout():
    response = JSONResponse({"ok": True})
    response.delete_cookie(auth.COOKIE)
    return response


@app.get("/api/v1/auth/me")
def whoami(request: Request):
    return {"auth_required": auth.required(), "user": auth.identify(_db(), auth.key_from(request.headers, request.cookies))}


@app.get("/api/v1/admin/tokens")
def list_admin_tokens():
    return {"tokens": _db().list_api_tokens()}


@app.post("/api/v1/admin/tokens")
def create_admin_token(req: CreateTokenRequest):
    name = req.name.strip()
    if not name:
        raise HTTPException(400, "Token name is required.")
    scopes = {x.strip() for x in req.scopes.split(",") if x.strip()} or {"scan:write"}
    if not scopes <= {"scan:write", "scan:read", "ci:webhook"}:
        raise HTTPException(400, "Scopes must be scan:write, scan:read or ci:webhook.")
    raw_secret = auth.new_key()
    token_hash = auth.hash_key(raw_secret)
    now = _now()
    saved = _db().create_api_token(
        {
            "id": f"tok_{uuid.uuid4().hex[:10]}",
            "name": name,
            "prefix": raw_secret[:14] + "...",
            "token_hash": token_hash,
            "scopes": ",".join(sorted(scopes)),
            "created_by": auth.actor(),
            "created_at": now,
            "revoked": False,
        }
    )
    _audit("token.create", name, f"Issued API token ({saved['prefix']})")
    return JSONResponse({**saved, "secret": raw_secret})


@app.delete("/api/v1/admin/tokens/{token_id}")
def revoke_admin_token(token_id: str):
    if not _db().revoke_api_token(token_id):
        raise HTTPException(404, "API token not found.")
    _audit("token.revoke", token_id, "Revoked API token")
    return {"ok": True, "revoked_id": token_id}


@app.get("/api/v1/admin/audit-logs")
def list_admin_audit_logs(limit: int = 50):
    return {"logs": _db().list_audit_logs(min(max(limit, 1), 200))}


# ---- Skill Registry & Autonomous Multi-Agent -------------------------------------------------------
@app.get("/api/v1/skills")
def list_skills(pack: str | None = None):
    from ..skills.registry import discover_skills, summarize_packs

    all_skills = discover_skills()
    packs = summarize_packs(all_skills)
    filtered = [s for s in all_skills if not pack or s.pack == pack]
    return {
        "total": len(all_skills),
        "packs": packs,
        "skills": [s.to_dict() for s in filtered[:300]],
    }


class AutonomousRunRequest(BaseModel):
    prompt: str
    path: str | None = None
    project_id: str | None = None
    enable_ai: bool = True
    auto_fix: bool = False
    skill_packs: list[str] | None = None


def _resolve_autonomous_target(req: AutonomousRunRequest) -> Path:
    if req.path and req.path.strip():
        _guard_local_path()
        p = Path(req.path.strip()).expanduser()
        p = (p if p.is_absolute() else ROOT / p).resolve()
        if p.is_dir():
            return p
        raise HTTPException(400, f"Target directory not found: {req.path}")
    if req.project_id:
        for job in sorted(_saved_jobs(), key=lambda j: j.get("started_at") or "", reverse=True):
            pid = job.get("project_id") or _project_id(job["target"])
            if pid == req.project_id and Path(job["target"]).is_dir():
                return Path(job["target"]).resolve()
    # Fallback to most recently scanned existing directory or examples/cross_file_rce
    for job in sorted(_saved_jobs(), key=lambda j: j.get("started_at") or "", reverse=True):
        if Path(job["target"]).is_dir():
            return Path(job["target"]).resolve()
    ex = ROOT / "examples" / "cross_file_rce"
    if ex.is_dir():
        return ex.resolve()
    raise HTTPException(400, "Specify a valid target directory path or select an existing project.")


def _persist_autonomous_run_as_scan(state: dict, target: Path) -> None:
    """Persist a completed Autonomous Agent run into the unified scan store & SQL DB."""
    from collections import Counter

    from .legacy_report import _language_of

    rep = state.get("report") or {}
    findings = rep.get("findings") or []
    summary_in = rep.get("summary") or {}
    run_id = state["run_id"]
    target_name = state.get("target_name") or target.name
    d = _dir(run_id)
    d.mkdir(parents=True, exist_ok=True)

    normalized_findings: list[dict] = []
    by_sev: Counter[str] = Counter()
    triage_counts: Counter[str] = Counter()
    for f in findings:
        item = dict(f)
        item.setdefault("language", _language_of(item.get("file", "")))
        item.setdefault("triage_status", "needs-review")
        sev = str(item.get("severity") or "MEDIUM").upper()
        item["severity"] = sev
        triage_counts[item["triage_status"]] += 1
        if item["triage_status"] != "suppressed":
            by_sev[sev.lower()] += 1
        normalized_findings.append(item)

    actionable = sum(1 for f in normalized_findings if f.get("triage_status") != "suppressed")
    suppressed = len(normalized_findings) - actionable
    files_scanned = (state.get("graph") or {}).get("counts", {}).get("assets", 0)

    unified_report = {
        "tool": "Aegis-SAST Autonomous Agent",
        "version": "3.0",
        "timestamp": _now(),
        "summary": {
            "target": str(target),
            "duration_seconds": summary_in.get("duration_seconds", 0.0),
            "files_scanned": files_scanned,
            "total_vulnerabilities": actionable,
            "by_severity": {
                "critical": by_sev.get("critical", 0),
                "high": by_sev.get("high", 0),
                "medium": by_sev.get("medium", 0),
                "low": by_sev.get("low", 0),
            },
            "errors": [],
        },
        "workflow_summary": {
            "engine": "aegis-v3-autonomous",
            "prompt": state.get("prompt", ""),
            "triage_summary": dict(triage_counts),
        },
        "findings": normalized_findings,
    }
    _attach_source_contexts(unified_report, target)

    # Write unified report.json, aegis-report.md, and SARIF 2.1.0
    (d / "report.json").write_text(json.dumps(unified_report, ensure_ascii=False, indent=1), encoding="utf-8")
    (d / "aegis-report.md").write_text(rep.get("markdown") or "", encoding="utf-8")
    sarif_results = []
    for f in normalized_findings:
        if f.get("triage_status") == "suppressed":
            continue
        sarif_results.append({
            "ruleId": f.get("rule_id") or f.get("cwe") or "aegis-autonomous",
            "level": "error" if f.get("severity") in ("CRITICAL", "HIGH") else "warning",
            "message": {"text": f.get("message") or f.get("type") or "Security finding"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f.get("file") or "").replace("\\", "/")},
                    "region": {"startLine": max(1, int(f.get("line") or 1))},
                }
            }],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Aegis-SAST Autonomous Agent", "version": "3.0"}},
            "results": sarif_results,
        }],
    }
    (d / "aegis.sarif").write_text(json.dumps(sarif, ensure_ascii=False, indent=1), encoding="utf-8")

    # Save any verified patches to DB
    for p in rep.get("patches") or []:
        try:
            ver = p.get("verification") or {}
            _db().save_patch(
                scan_id=run_id,
                finding_id=str(p.get("finding_id") or ""),
                file_path=str(p.get("file_path") or ""),
                unified_diff=str(p.get("unified_diff") or ""),
                explanation=str(p.get("explanation") or ""),
                verification_status="passed" if ver.get("passed") else "failed",
                verification_log=ver,
            )
        except Exception:  # noqa: BLE001
            pass

    pid = _project_id(target)
    job = {
        "scan_id": run_id,
        "status": "completed",
        "started_at": state.get("started_at") or _now(),
        "finished_at": _now(),
        "target": str(target),
        "project_id": pid,
        "project_name": target_name,
        "source": f"Autonomous Agent: {target_name}",
        "enable_ai": bool(state.get("enable_ai")),
        "language": "auto",
        "progress": [
            {
                "stage": "complete",
                "message": f"Autonomous Agent completed: {actionable} actionable finding(s), {suppressed} suppressed.",
                "level": "success",
                "timestamp": _now(),
            }
        ],
        "result": {
            "summary": unified_report["summary"],
            "ai": {"requested": bool(state.get("enable_ai")), "enabled": bool(state.get("enable_ai")), "error": None},
            "workflow_metadata": unified_report["workflow_summary"],
            "counts": {"total": len(normalized_findings), "kept": actionable, "dropped": suppressed, "traditional_alerts": 0},
        },
        "error": None,
    }
    _write(run_id, job)


def _run_autonomous_worker(
    run_id: str,
    target: Path,
    prompt: str,
    enable_ai: bool,
    auto_fix: bool,
    skill_packs: list[str] | None = None,
    resume_directive: str | None = None,
) -> None:
    from ..autonomous import AutonomousOrchestrator

    state = _AUTO_RUNS[run_id]
    state["status"] = "running"
    state["error"] = None
    state["finished_at"] = None

    def on_step(step, graph) -> None:
        with _LOCK:
            state["steps"].append(step.to_dict())
            state["graph"] = graph.to_dict()

    outcome = "failed"
    try:
        orch = _AUTO_ORCH.get(run_id) if resume_directive else None
        if orch is None:
            orch = AutonomousOrchestrator(
                target=target,
                prompt=prompt,
                enable_ai=enable_ai and _ai_status()["configured"],
                auto_fix=auto_fix,
                skill_packs=skill_packs,
                on_step=on_step,
                should_stop=lambda: run_id in _AUTO_STOP,
            )
        orch.on_step = on_step
        orch.should_stop = lambda: run_id in _AUTO_STOP
        _AUTO_ORCH[run_id] = orch
        out = orch.resume(resume_directive) if resume_directive else orch.run()
        if resume_directive:
            lr = orch.last_resume
            note = f" Explorer notes: {lr['explorer']}" if lr.get("explorer") else ""
            state.setdefault("chat", []).append({
                "role": "assistant", "ts": _now(),
                "content": (f"Finished the follow-up run you asked for: {lr['new_findings']} new finding(s) "
                            f"({lr['confirmed']} confirmed or likely), {lr['unresolved']} still without a verdict.{note} "
                            "Ask for details or tell me where to look next."),
            })
        with _LOCK:
            state["graph"] = out["graph"]
            state["report"] = out["report"]
        outcome = "stopped" if run_id in _AUTO_STOP else "completed"
        if outcome == "completed":
            try:
                _persist_autonomous_run_as_scan(state, target)
            except Exception:  # noqa: BLE001 - persistence failure must not fail the UI run
                pass
    except Exception as e:  # noqa: BLE001
        outcome = "failed"
        with _LOCK:
            state["error"] = str(e)[:500]
    finally:
        # Ghi hết ra đĩa rồi mới báo xong: ai thấy "completed" cũng phải mở được báo cáo.
        finished_at = _now()
        _save_autonomous_session(run_id, status=outcome, finished_at=finished_at)
        _AUTO_STOP.discard(run_id)
        with _LOCK:
            state["finished_at"] = finished_at
            state["status"] = outcome


def _save_autonomous_session(run_id: str, **final) -> None:
    """Ghi trạng thái hiển thị (autonomous_run.json) và toàn bộ phiên (autonomous_session.json) để lần sau chạy tiếp được."""
    state = _AUTO_RUNS.get(run_id)
    if state is None:
        return
    try:
        d = _dir(run_id)
        d.mkdir(parents=True, exist_ok=True)
        with _LOCK:
            snapshot = {**state, **final}
        (d / "autonomous_run.json").write_text(json.dumps(snapshot, ensure_ascii=False, indent=1), encoding="utf-8")
        orch = _AUTO_ORCH.get(run_id)
        if orch is not None:
            (d / "autonomous_session.json").write_text(json.dumps(orch.export_session(), ensure_ascii=False), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass


@app.post("/api/v1/autonomous/runs")
def start_autonomous_run(req: AutonomousRunRequest):
    if not (req.prompt or "").strip():
        raise HTTPException(400, "Prompt cannot be empty.")
    target = _resolve_autonomous_target(req)
    run_id = f"auto_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    state = {
        "run_id": run_id,
        "status": "queued",
        "prompt": req.prompt.strip(),
        "target": str(target),
        "target_name": target.name,
        "enable_ai": req.enable_ai,
        "auto_fix": req.auto_fix,
        "started_at": _now(),
        "finished_at": None,
        "steps": [],
        "graph": None,
        "report": None,
        "error": None,
    }
    _AUTO_RUNS[run_id] = state
    threading.Thread(
        target=_run_autonomous_worker,
        args=(run_id, target, req.prompt.strip(), req.enable_ai, req.auto_fix, req.skill_packs),
        daemon=True,
    ).start()
    return JSONResponse(state)


@app.post("/api/v1/autonomous/runs/upload")
def start_autonomous_upload_run(
    file: UploadFile = File(...),
    prompt: str = Form("Perform a full security audit and verify all exploitable vulnerabilities."),
    enable_ai: bool = Form(True),
    auto_fix: bool = Form(True),
    skill_packs: str | None = Form(None),
):
    """Upload a .zip directly in the Autonomous Agent chat and launch the multi-agent run."""
    from .upload import UploadError, extract_zip, max_zip_bytes, zip_too_large_message

    name = Path(file.filename or "upload.zip").name
    if not name.lower().endswith(".zip"):
        raise HTTPException(400, "Upload a .zip archive of the source code.")
    stem = name[:-4] or "upload"
    work = _store() / _UPLOADS / uuid.uuid4().hex
    work.mkdir(parents=True, exist_ok=True)
    archive = work / "upload.zip"
    try:
        size, limit = 0, max_zip_bytes()
        with open(archive, "wb") as out:
            while chunk := file.file.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise UploadError(zip_too_large_message())
                out.write(chunk)
        res = extract_zip(archive, work / "src")
    except UploadError as e:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(400, str(e)) from e
    finally:
        archive.unlink(missing_ok=True)

    run_id = f"auto_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    clean_prompt = prompt.strip() or "Perform a full security audit."
    state = {
        "run_id": run_id,
        "status": "queued",
        "prompt": clean_prompt,
        "target": str(res.root),
        "target_name": stem,
        "enable_ai": enable_ai,
        "auto_fix": auto_fix,
        "started_at": _now(),
        "finished_at": None,
        "steps": [
            {
                "seq": 0,
                "agent": "worker",
                "action": "tool_call",
                "message": f"Extracted {name} ({res.files} files, {res.bytes / 2**20:.1f} MB).",
                "level": "success",
                "timestamp": _now(),
                "data": {
                    "tool": {
                        "name": "ingest.extract_zip",
                        "skill": "aegis-sast-agent",
                        "args": {"archive": name, "files": res.files},
                        "output": f"Safely unpacked {res.files} source file(s) with zip-slip protection.",
                        "duration_ms": 0,
                    }
                },
            }
        ],
        "graph": None,
        "report": None,
        "error": None,
    }
    parsed_packs = [p.strip() for p in (skill_packs or "").split(",") if p.strip()] or None
    _AUTO_RUNS[run_id] = state
    threading.Thread(
        target=_run_autonomous_worker,
        args=(run_id, res.root, clean_prompt, enable_ai, auto_fix, parsed_packs),
        daemon=True,
    ).start()
    return JSONResponse(state)


def _load_autonomous_run(run_id: str) -> dict | None:
    if run_id in _AUTO_RUNS:
        return _AUTO_RUNS[run_id]
    try:
        p = _dir(run_id) / "autonomous_run.json"
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        pass
    return None


@app.get("/api/v1/autonomous/runs")
def list_autonomous_runs():
    merged: dict[str, dict] = {}
    for p in _store().glob("*/autonomous_run.json"):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("run_id"):
                merged[data["run_id"]] = data
        except Exception:  # noqa: BLE001
            continue
    merged.update(_AUTO_RUNS)
    runs = sorted(merged.values(), key=lambda r: r.get("started_at") or "", reverse=True)[:25]
    return {
        "runs": [
            {
                "run_id": r["run_id"],
                "status": r["status"],
                "prompt": r["prompt"],
                "target_name": r["target_name"],
                "started_at": r["started_at"],
                "finished_at": r["finished_at"],
                "findings": ((r.get("report") or {}).get("summary") or {}).get("actionable"),
            }
            for r in runs
        ]
    }


@app.get("/api/v1/autonomous/runs/{run_id}")
def get_autonomous_run(run_id: str):
    state = _load_autonomous_run(run_id)
    if state is None:
        raise HTTPException(404, "Autonomous run not found.")
    return JSONResponse(state)


@app.post("/api/v1/autonomous/runs/{run_id}/stop")
def stop_autonomous_run(run_id: str):
    state = _AUTO_RUNS.get(run_id)
    if state is None:
        raise HTTPException(404, "Autonomous run not found.")
    _AUTO_STOP.add(run_id)
    return JSONResponse({"ok": True, "run_id": run_id})


class AutonomousMessage(BaseModel):
    message: str


def _get_orchestrator(run_id: str, state: dict):
    """Lấy bộ điều phối của phiên: trong bộ nhớ, hoặc nạp lại từ tệp đã lưu. None nếu phiên không có dữ liệu để chạy tiếp."""
    orch = _AUTO_ORCH.get(run_id)
    if orch is not None:
        return orch
    p = _dir(run_id) / "autonomous_session.json"
    if not p.is_file():
        return None
    from ..autonomous import AutonomousOrchestrator

    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        orch = AutonomousOrchestrator.from_session(data, enable_ai=bool(state.get("enable_ai")) and _ai_status()["configured"])
    except Exception:  # noqa: BLE001
        return None
    _AUTO_ORCH[run_id] = orch
    return orch


@app.get("/api/v1/autonomous/runs/{run_id}/messages")
def get_autonomous_messages(run_id: str):
    state = _load_autonomous_run(run_id)
    if state is None:
        raise HTTPException(404, "Autonomous run not found.")
    return {"chat": state.get("chat") or [], "can_continue": run_id in _AUTO_ORCH or (_dir(run_id) / "autonomous_session.json").is_file()}


@app.post("/api/v1/autonomous/runs/{run_id}/messages")
def post_autonomous_message(run_id: str, req: AutonomousMessage):
    """Chat với một lượt chạy đã có. Mô hình đọc đồ thị để trả lời; nếu người dùng muốn tìm tiếp thì chạy tiếp CHÍNH lượt này."""
    from ..autonomous.run_chat import RunChat

    text = (req.message or "").strip()[:2000]
    if not text:
        raise HTTPException(400, "Message cannot be empty.")
    state = _AUTO_RUNS.get(run_id) or _load_autonomous_run(run_id)
    if state is None:
        raise HTTPException(404, "Autonomous run not found.")
    orch = _get_orchestrator(run_id, state)
    if orch is None:
        raise HTTPException(409, "This run has no saved session (it was created before sessions were saved). Start a new run.")
    _AUTO_RUNS[run_id] = state
    busy = state.get("status") in ("queued", "running")
    llm = orch._get_llm() if _ai_status()["configured"] else None
    chat = state.setdefault("chat", [])
    ts = _now()
    out = RunChat(llm, orch.target, orch.graph).reply(text, chat, busy=busy)
    chat.append({"role": "user", "content": text, "ts": ts})
    resumed = False
    if out["resume"] and llm is not None:
        resumed = True
        _AUTO_STOP.discard(run_id)
        state["status"] = "running"
        threading.Thread(
            target=_run_autonomous_worker,
            args=(run_id, orch.target, state["prompt"], bool(state.get("enable_ai")), bool(state.get("auto_fix")), None, out["resume"]),
            daemon=True,
        ).start()
    chat.append({"role": "assistant", "content": out["reply"], "ts": _now(), "resumed": resumed, "directive": out["resume"] if resumed else None})
    if not resumed:
        _save_autonomous_session(run_id)
    return {"reply": out["reply"], "resumed": resumed, "directive": out["resume"] if resumed else None, "tools_used": out["tools_used"],
            "chat": chat, "status": state["status"]}


@app.get("/api/v1/autonomous/runs/{run_id}/stream")
def stream_autonomous_run(run_id: str):
    if run_id not in _AUTO_RUNS:
        raise HTTPException(404, "Autonomous run not found.")

    def event_stream():
        last_seq = -1
        last_status = None
        while True:
            state = _AUTO_RUNS.get(run_id)
            if state is None:
                break
            seq = len(state["steps"])
            st = state["status"]
            if seq != last_seq or st != last_status:
                last_seq = seq
                last_status = st
                yield f"event: update\ndata: {json.dumps(state, ensure_ascii=False)}\n\n"
            if st in ("completed", "failed", "stopped"):
                break
            time.sleep(0.35)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/v1/ci/webhook/github")
async def github_webhook(request: Request):
    """Nhận webhook push và pull_request của GitHub. Từ chối mọi yêu cầu khi máy chủ chưa đặt AEGIS_WEBHOOK_SECRET."""
    from ..ci import verify_github_signature

    raw_body = await request.body()
    secret = os.environ.get("AEGIS_WEBHOOK_SECRET")
    if not secret:
        raise HTTPException(403, "Webhooks are disabled until AEGIS_WEBHOOK_SECRET is set on the server.")
    if not verify_github_signature(raw_body, request.headers.get("X-Hub-Signature-256"), secret):
        raise HTTPException(401, "Invalid webhook signature.")
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, "Invalid JSON payload.") from e

    def ignored(reason: str) -> dict:
        return {"ok": True, "ignored": True, "reason": reason}

    repo = payload.get("repository") or {}
    clone_url = repo.get("clone_url") or ""
    if not clone_url:
        return ignored("No repository.clone_url in webhook payload.")
    pull = payload.get("pull_request")
    if pull:
        if payload.get("action") not in ("opened", "synchronize", "reopened"):
            return ignored("The pull request has no new code to scan.")
        head = pull.get("head") or {}
        if (head.get("repo") or {}).get("full_name") != repo.get("full_name"):
            return ignored("Pull requests from forks are not scanned automatically.")
        branch = head.get("ref")
    else:
        ref = str(payload.get("ref") or "")
        if not ref.startswith("refs/heads/") or payload.get("deleted"):
            return ignored("Only pushes to a branch are scanned.")
        branch = ref.removeprefix("refs/heads/")
    enable_ai = _ai_status()["configured"]
    req_obj = GitScanRequest(
        repo_url=clone_url,
        branch=branch or None,
        strategy="S1" if enable_ai else "S0",
        enable_ai_verification=enable_ai,
    )
    return await run_in_threadpool(start_git_scan, req_obj)


class Disposition(BaseModel):
    disposition: str
    reason: str | None = Field(None, max_length=64)
    note: str | None = Field(None, max_length=4000)
    expires_at: str | None = None     # YYYY-MM-DD, bắt buộc khi chấp nhận rủi ro
    reviewer: str | None = Field(None, max_length=128)


class BulkDisposition(Disposition):
    fingerprints: list[str] = Field(min_length=1, max_length=500)


def _record_disposition(fingerprints: list[str], req: Disposition) -> dict:
    """Kiểm tra và ghi quyết định. Loại một finding phải có lý do; chấp nhận rủi ro phải có ghi chú và thời hạn."""
    kind = "accepted_risk" if req.disposition == "suppressed" else req.disposition
    if kind not in lifecycle.DISPOSITIONS:
        raise HTTPException(400, "Invalid feedback")
    note, reason, expires = (req.note or "").strip() or None, req.reason or None, None
    if kind == "false_positive":
        if reason is not None and reason not in lifecycle.FP_REASONS:
            raise HTTPException(400, f"Reason must be one of: {', '.join(sorted(lifecycle.FP_REASONS))}.")
        if not note and reason in (None, "other"):
            raise HTTPException(400, "Marking a finding as a false positive needs a reason or a note.")
    elif kind == "accepted_risk":
        if not note:
            raise HTTPException(400, "Accepting a risk needs a note that explains why.")
        try:
            until = datetime.strptime((req.expires_at or "")[:10], "%Y-%m-%d").date()
        except ValueError as e:
            raise HTTPException(400, "Accepting a risk needs an expiry date (YYYY-MM-DD).") from e
        if until <= date.today() or until > date.today() + timedelta(days=366):
            raise HTTPException(400, "The expiry date must be within the next 12 months.")
        reason, expires = None, until.isoformat()
    else:
        reason = None
    keys = [f[:200] for f in fingerprints]
    who = auth.actor() if auth.required() else (req.reviewer or "").strip() or auth.actor()
    _db().save_dispositions(keys, kind, note, who, _now(), reason, expires)
    _audit(f"finding.{kind}", keys[0][:16] if len(keys) == 1 else f"{len(keys)} findings",
           " · ".join(x for x in (reason, note and note[:300], expires and f"until {expires}") if x) or "Decision recorded", who)
    return {"ok": True, "updated": len(set(keys)), "disposition": kind}


@app.post("/api/v1/findings/bulk-disposition")
def save_bulk_disposition(req: BulkDisposition):
    return _record_disposition(req.fingerprints, req)


@app.post("/api/v1/findings/{fingerprint}/disposition")
def save_disposition(fingerprint: str, req: Disposition):
    return _record_disposition([fingerprint], req)


@app.get("/api/v1/findings/{fingerprint}/history")
def finding_history(fingerprint: str):
    return {"events": _db().review_history([fingerprint[:200]])}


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
        result = j.get("result") or {}
        ai = result.get("ai") or {}
        jobs.append({"id": j["scan_id"], "name": j.get("project_name") or Path(j["target"]).name, "path": j["target"], "created": j["started_at"],
                     "strategy": "S1" if ai.get("enabled", j["enable_ai"]) else "S0",
                     "status": {"completed": "done", "failed": "error", "cancelled": "error"}.get(j["status"], "running"),
                     **result.get("counts", {})})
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
    result = job.get("result") or {}
    ai = result.get("ai") or {}
    meta = {"id": sid, "name": Path(job["target"]).name, "path": job["target"],
            "strategy": "S1" if ai.get("enabled", job["enable_ai"]) else "S0",
            "status": {"completed": "done", "failed": "error", "cancelled": "error"}.get(job["status"], "running"),
            "error": job.get("error"), "ai": ai,
            "skipped": (result.get("workflow_metadata") or {}).get("skipped", {}),
            "seconds": result.get("summary", {}).get("duration_seconds"), "tokens": None, **result.get("counts", {})}
    if job["status"] != "completed":
        return {"meta": meta, "findings": []}
    report = json.loads((_dir(sid) / "report.json").read_text(encoding="utf-8"))
    root = Path(job["target"])
    label = {"confirmed": "true_positive", "likely": "true_positive", "needs-review": "abstain", "untriaged": "abstain",
             "suppressed": "false_positive"}
    def row(f: dict) -> dict:
        # Two report shapes reach this endpoint: the scan pipeline (cwe under metadata, tool, triage_decision) and the
        # Autonomous Agent (cwe, engine at the top level). Read both instead of assuming one.
        meta_cwe = (f.get("metadata") or {}).get("cwe") or []
        cwe = str(meta_cwe[0]).split(":")[0] if meta_cwe else str(f.get("cwe") or "-")
        codes = (f.get("triage_decision") or {}).get("reason_codes") or []
        return {"file": f.get("file", ""), "line": f.get("line") or 0, "cwe": cwe,
                "engine": str(f.get("tool") or f.get("engine") or "").replace("aegis-v3-", ""),
                "severity": f.get("severity"), "message": f.get("message", ""),
                "label": label.get(f.get("triage_status", ""), "abstain"), "confidence": f.get("confidence"),
                "reasoning": f.get("explanation", ""), "refs": [r[5:] for r in codes if r.startswith("cite:")],
                "poc_status": f.get("poc_status"), "exploitability_evidence": f.get("exploitability_evidence") or [],
                "snippet": _snippet(root, f.get("file", ""), f.get("line") or 1)}

    out = [row(f) for f in report["findings"]]
    order = {"true_positive": 0, "abstain": 1, "false_positive": 2}
    out.sort(key=lambda r: (order.get(r["label"], 1), -(r["confidence"] or 0)))
    return {"meta": meta, "findings": out}


@app.get("/api/scans/{sid}/download/{fmt}")
def download(sid: str, fmt: str):
    names = {"json": ("report.json", "application/json"), "sarif": ("aegis.sarif", "application/sarif+json"),
             "md": ("aegis-report.md", "text/markdown")}
    if fmt not in names:
        raise HTTPException(404, "unsupported format")
    if fmt == "sarif":
        return export_sarif(sid)
    return _file(sid, *names[fmt])


@app.get("/api/evaluation")
def evaluation():
    return JSONResponse(json.loads((DATA / "evaluation.json").read_text(encoding="utf-8")))


def _bootstrap_admin(reset: bool) -> None:
    """Lần đầu bật xác thực thì chưa ai có key: cấp một key cho admin mặc định và in ra màn hình một lần."""
    admins = {u["id"]: u for u in _db().list_users(_now()) if u["role"] == "admin" and u["status"] == "active"}
    has_key = any(not t["revoked"] and t["scopes"].removeprefix("user:") in admins for t in _db().list_api_tokens())
    if admins and (reset or not has_key):
        user = admins.get("usr_admin_default") or next(iter(admins.values()))
        print(f"Aegis-SAST: administrator access key for {user['email']} (shown once): {_issue_user_key(user, 'system')}", flush=True)


def serve(host: str = "127.0.0.1", port: int = 8000, new_admin_key: bool = False) -> None:
    import uvicorn

    # The dashboard is English, so model-written reasoning shown in it should be too (benchmarks leave this unset).
    os.environ.setdefault("AEGIS_OUTPUT_LANGUAGE", "English")
    if host not in ("127.0.0.1", "localhost", "::1"):
        os.environ.setdefault("AEGIS_AUTH", "required")     # máy khác truy cập được thì phải đăng nhập
    if auth.required():
        _bootstrap_admin(new_admin_key)
    print(f"Aegis-SAST: open http://{host}:{port} (dashboard API on the same port)")
    uvicorn.run(app, host=host, port=port, log_level="warning")
