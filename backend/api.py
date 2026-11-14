"""Aegis-SAST Enterprise API — Unified FastAPI Backend.

Orchestrates Aegis Core, AgentGG, Shannon, and Semgrep engines
with asynchronous job execution, real-time status tracking,
normalized findings, SARIF/Markdown/Patch exports, and reviewer memory.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel, Field

# Ensure repo root and backend directory are in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from orchestrator.pipeline import EnterpriseOptions, run_enterprise_scan
from orchestrator.engines import EngineRunner
from orchestrator import merge as merge_mod

app = FastAPI(
    title="Aegis-SAST Enterprise API",
    version="2.1",
    description="Unified multi-agent SAST and dynamic verification control plane.",
)

# CORS configuration
_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "AEGIS_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,"
        "http://localhost:8000,http://127.0.0.1:8000,"
        "http://localhost:8400,http://127.0.0.1:8400",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

OUTPUT_DIR = PROJECT_ROOT / "scratch" / "api_scans"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
REVIEW_FEEDBACK_FILE = PROJECT_ROOT / "scratch" / "reviewer_feedback.json"
REVIEW_FEEDBACK_FILE.parent.mkdir(parents=True, exist_ok=True)

# Serve legacy UI if present
UI_DIR = PROJECT_ROOT / "ui"
if UI_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(UI_DIR)), name="static")

# ---------------------------------------------------------------------------
# In-memory Job Management
# ---------------------------------------------------------------------------

class ScanJob:
    def __init__(self, scan_id: str, target: str, engines: list[str]):
        self.scan_id = scan_id
        self.target = target
        self.engines = engines
        self.status = "queued"  # queued, running, completed, failed
        self.started_at = time.strftime("%Y-%m-%d %H:%M:%S")
        self.finished_at: Optional[str] = None
        self.progress: list[dict[str, Any]] = [
            {"stage": "queued", "message": "Scan queued in enterprise orchestrator.", "timestamp": self.started_at}
        ]
        self.result: Optional[dict[str, Any]] = None
        self.error: Optional[str] = None

    def add_progress(self, stage: str, message: str, **kwargs):
        event = {
            "stage": stage,
            "message": message,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            **kwargs,
        }
        self.progress.append(event)

    def to_job_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "progress": self.progress,
            "result": self.result,
            "error": self.error,
        }


JOBS: dict[str, ScanJob] = {}
_JOB_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------

class BackendScanConfig(BaseModel):
    enable_ai_verification: Optional[bool] = False
    max_analysis_depth: Optional[int] = 5
    rules_path: Optional[str] = None
    append_rules_paths: Optional[list[str]] = None
    exclude_dir_names: Optional[list[str]] = None
    exclude_globs: Optional[list[str]] = None
    scan_engine: Optional[str] = "semgrep"
    rule_profile: Optional[str] = "auto"


class ScanRequest(BaseModel):
    # Support both "target" (FastAPI standard) and "path" / "repo_path" (dashboard standard)
    target: Optional[str] = None
    path: Optional[str] = None
    repo_path: Optional[str] = None
    engines: list[str] = ["aegis", "semgrep"]
    config: Optional[BackendScanConfig] = None
    ai_triage: bool = False
    ai_triage_limit: int = Field(default=20, ge=1, le=10000)
    discovery: bool = False
    top_k: int = 5
    fail_on: str = "none"
    max_depth: int = 5
    use_snapshot: bool = False
    shannon_target: str = ""
    agentgg_local_sast_only: bool = False
    agentgg_full_coverage: bool = False
    agentgg_timeout_sec: int = Field(default=900, ge=1)
    parallel_engines: bool = False
    base_url: str = ""
    api_key: str = ""
    model: str = ""


class ReviewerDispositionRequest(BaseModel):
    disposition: str  # confirmed, false_positive, needs_review, suppressed
    note: Optional[str] = None
    reviewer: Optional[str] = "workbench-reviewer"

# ---------------------------------------------------------------------------
# Background Execution Worker
# ---------------------------------------------------------------------------

def _execute_scan_job(
    scan_id: str,
    target_path: Path,
    engines: list[str],
    options: EnterpriseOptions,
    base_url: str,
    api_key: str,
    model: str,
    out_dir: Path,
):
    with _JOB_LOCK:
        job = JOBS.get(scan_id)
    if not job:
        return

    job.status = "running"
    t0 = time.time()
    job.add_progress("init", f"Initiating multi-engine scan on {target_path.name}", engines=engines)

    try:
        job.add_progress("engines", f"Executing engines: {', '.join(engines)}...")
        raw_result = run_enterprise_scan(
            target=str(target_path.resolve()),
            output_dir=str(out_dir),
            engines=engines,
            options=options,
            base_url=base_url,
            api_key=api_key,
            model=model,
            progress_callback=lambda event: job.add_progress(
                "engine", f"{event['engine']}: {event['status']}", **event),
            allowed_roots=[
                os.environ.get("AEGIS_ALLOWED_SCAN_ROOTS", str(PROJECT_ROOT))
            ],
        )

        job.add_progress("merge", "Normalizing and merging findings across all engines...")

        duration = round(time.time() - t0, 2)
        total_vulns = len(raw_result.get("findings", []))
        by_sev = raw_result.get("summary", {}).get("by_severity", {})
        gate_result = raw_result.get("gate", {})
        incomplete = str(gate_result.get("gate", "")).startswith("INCOMPLETE")
        scan_status = "failed" if incomplete else "completed"
        scan_error = str(gate_result.get("gate")) if incomplete else None

        summary = {
            "target": str(target_path),
            "files_scanned": raw_result.get("summary", {}).get("files_scanned"),
            "total_vulnerabilities": total_vulns,
            "by_severity": by_sev,
            "errors": raw_result.get("summary", {}).get("errors", []),
            "duration_seconds": duration,
        }

        triage_data = raw_result.get("triage", {})
        triage_summary = {k: v for k, v in triage_data.items() if k != "results"}
        triage_summary["llm_failed_count"] = sum(
            1 for row in (triage_data.get("results") or {}).values()
            if row.get("llm_failed")
        )

        job.result = {
            "scan_id": scan_id,
            "summary": summary,
            "ai": {
                "requested": options.ai_triage or options.discovery,
                "enabled": options.ai_triage,
                "error": None,
            },
            "workflow_metadata": {
                "engines": engines,
                "options": {
                    "discovery": options.discovery,
                    "ai_triage": options.ai_triage,
                    "max_depth": options.max_depth,
                },
            },
            "engine_metadata": {"engine_results": raw_result.get("engines", [])},
            "triage_summary": triage_summary,
            "gate": gate_result,
            "execution": raw_result.get("execution", {}),
            "snapshot": raw_result.get("snapshot", {"status": "disabled"}),
            "source_version": raw_result.get("source_version", {}),
        }

        full_record = {
            "scan_id": scan_id,
            "scan_status": scan_status,
            "scan_error": scan_error,
            "gate": gate_result,
            "execution": raw_result.get("execution", {}),
            "snapshot": raw_result.get("snapshot", {"status": "disabled"}),
            "source_version": raw_result.get("source_version", {}),
            "summary": summary,
            "findings": raw_result.get("findings", []),
            "raw_findings": raw_result.get("raw_findings", []),
            "triage": raw_result.get("triage", {}),
            "evidence_bundles": [],
            "triage_records": [],
            "repo_profile": {
                "target": str(target_path),
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "engines_used": engines,
            },
            "workflow_metadata": {
                "engines": engines,
                "duration_seconds": duration,
            },
            "engine_metadata": {
                "engine_results": raw_result.get("engines", []),
            },
            "ai": {
                "requested": options.ai_triage,
                "enabled": options.ai_triage,
                "error": None,
            },
        }

        # Save to disk
        out_dir.mkdir(parents=True, exist_ok=True)
        report_file = out_dir / "scan_result.json"
        report_file.write_text(json.dumps(full_record, indent=2, default=str), encoding="utf-8")

        job.status = scan_status
        job.error = scan_error
        job.finished_at = time.strftime("%Y-%m-%d %H:%M:%S")
        if incomplete:
            job.add_progress("error", scan_error, total=total_vulns)
        else:
            job.add_progress("complete", f"Scan finished with {total_vulns} findings in {duration}s.", total=total_vulns)

    except Exception as exc:
        job.status = "failed"
        job.finished_at = time.strftime("%Y-%m-%d %H:%M:%S")
        job.error = str(exc)
        job.add_progress("error", f"Scan execution failed: {exc}")

# ---------------------------------------------------------------------------
# API Endpoints
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    """Redirect to the main product UI (Next.js dashboard on :3000)."""
    return RedirectResponse(url="http://localhost:3000/")


@app.get("/legacy-ui", include_in_schema=False)
def legacy_ui():
    """Old minimal UI."""
    ui = UI_DIR / "index.html"
    if ui.exists():
        return FileResponse(str(ui))
    return {"error": "ui/index.html not found"}


@app.get("/api/info", include_in_schema=False)
def api_info():
    return {
        "name": "Aegis-SAST Enterprise API",
        "version": "2.1",
        "ui": "http://localhost:3000/",
        "capabilities": ["multi_engine", "agentgg", "shannon", "semgrep", "consensus_merge", "sarif_export"],
    }


@app.get("/api/status")
@app.get("/api/v1/status")
def status():
    """Check availability of detection engines and system tooling."""
    aegis_ok = True
    try:
        import aegis_sast  # noqa: F401
    except Exception:
        aegis_ok = False

    agentgg_dir = PROJECT_ROOT / "integrations" / "agentgg"
    agentgg_available = (agentgg_dir / "package.json").exists() or shutil.which("agentgg") is not None

    shannon_dir = PROJECT_ROOT / "integrations" / "shannon"
    shannon_available = shannon_dir.exists() or shutil.which("shannon") is not None

    return {
        "aegis": aegis_ok,
        "semgrep": shutil.which("semgrep") is not None,
        "agentgg": agentgg_available,
        "shannon": shannon_available,
        "node": shutil.which("node") is not None,
        "pnpm": shutil.which("pnpm") is not None,
        "npx": shutil.which("npx") is not None,
        "skillspector": shutil.which("skillspector") is not None,
        "docker": shutil.which("docker") is not None,
        "engines": ["aegis", "semgrep", "agentgg", "shannon", "skillspector"],
    }


def _resolve_scan_request(req: ScanRequest) -> tuple[str, list[str], EnterpriseOptions, str, str, str]:
    raw_target = req.target or req.path or req.repo_path
    if not raw_target:
        raise HTTPException(400, "Missing target path in request")

    target_path = Path(raw_target).resolve()
    if not target_path.exists():
        raise HTTPException(400, f"Target path '{raw_target}' not found")

    engines = list(req.engines) if req.engines else ["aegis", "semgrep"]

    # Adapt from config if provided
    max_depth = req.max_depth
    ai_triage = req.ai_triage
    exclude_dirs = ()
    exclude_globs = ()
    if req.config:
        if req.config.max_analysis_depth is not None:
            max_depth = req.config.max_analysis_depth
        if req.config.enable_ai_verification is not None:
            ai_triage = req.config.enable_ai_verification
        if req.config.exclude_dir_names:
            exclude_dirs = tuple(req.config.exclude_dir_names)
        if req.config.exclude_globs:
            exclude_globs = tuple(req.config.exclude_globs)

    options = EnterpriseOptions(
        ai_triage=ai_triage,
        ai_triage_limit=req.ai_triage_limit,
        discovery=req.discovery,
        top_k=req.top_k,
        fail_on=req.fail_on,
        max_depth=max_depth,
        exclude_dir_names=exclude_dirs,
        exclude_globs=exclude_globs,
        use_snapshot=req.use_snapshot,
        shannon_target=req.shannon_target,
        agentgg_local_sast_only=req.agentgg_local_sast_only,
        agentgg_full_coverage=req.agentgg_full_coverage,
        agentgg_timeout_sec=req.agentgg_timeout_sec,
        parallel_engines=req.parallel_engines,
    )

    base_url = req.base_url or os.environ.get("AEGIS_LLM_BASE_URL", "")
    api_key = req.api_key or os.environ.get("AEGIS_LLM_API_KEY", "")
    model = req.model or os.environ.get("AEGIS_LLM_MODEL", "")

    # Reuse explicitly configured local AI settings when external engines need
    # a provider and their dedicated AEGIS_LLM_* values were not supplied.
    if any(engine in {"agentgg", "shannon"} for engine in engines) and not any((base_url, api_key, model)):
        try:
            from ai.config import get_settings
            settings = get_settings()
            base_url, api_key, model = settings.base_url, settings.api_key, settings.model_auditor
        except Exception:
            pass  # Engine preflight reports a missing provider without exposing credentials.

    return str(target_path), engines, options, base_url, api_key, model


@app.post("/api/scan")
def start_scan_sync(req: ScanRequest):
    """Synchronous enterprise scan endpoint (returns scan result JSON directly)."""
    target, engines, options, base_url, api_key, model = _resolve_scan_request(req)
    scan_id = f"{Path(target).name}_{int(time.time())}"
    out_dir = OUTPUT_DIR / scan_id

    result = run_enterprise_scan(
        target=target,
        output_dir=str(out_dir),
        engines=engines,
        options=options,
        base_url=base_url,
        api_key=api_key,
        model=model,
        allowed_roots=[os.environ.get("AEGIS_ALLOWED_SCAN_ROOTS", str(PROJECT_ROOT))],
    )

    report_path = out_dir / "scan_result.json"
    report_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return JSONResponse(result)


@app.post("/api/v1/scan")
def start_scan_async(req: ScanRequest):
    """Asynchronous scan endpoint conforming to the Dashboard API contract."""
    target, engines, options, base_url, api_key, model = _resolve_scan_request(req)
    scan_id = f"{Path(target).name}_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    out_dir = OUTPUT_DIR / scan_id

    job = ScanJob(scan_id=scan_id, target=target, engines=engines)
    with _JOB_LOCK:
        JOBS[scan_id] = job

    # Spawn asynchronous worker thread
    thread = threading.Thread(
        target=_execute_scan_job,
        args=(scan_id, Path(target), engines, options, base_url, api_key, model, out_dir),
        daemon=True,
    )
    thread.start()

    return JSONResponse(job.to_job_dict())


@app.get("/api/v1/scan/{scan_id}/status")
def get_scan_status(scan_id: str):
    """Poll the status and progress events of a background scan job."""
    with _JOB_LOCK:
        job = JOBS.get(scan_id)

    if job:
        return JSONResponse(job.to_job_dict())

    # Fallback: check persisted scan on disk
    rpt_path = OUTPUT_DIR / scan_id / "scan_result.json"
    if rpt_path.exists():
        try:
            data = json.loads(rpt_path.read_text(encoding="utf-8"))
            return JSONResponse({
                "scan_id": scan_id,
                "status": data.get("scan_status", "completed"),
                "started_at": data.get("repo_profile", {}).get("timestamp", ""),
                "finished_at": data.get("repo_profile", {}).get("timestamp", ""),
                "progress": [{"stage": "error" if data.get("scan_status") == "failed" else "complete", "message": "Loaded scan from disk."}],
                "result": {
                    "summary": data.get("summary", {}),
                    "ai": data.get("ai", {"enabled": False}),
                    "workflow_metadata": data.get("workflow_metadata", {}),
                    "engine_metadata": data.get("engine_metadata", {}),
                    "triage_summary": {**{k: v for k, v in data.get("triage", {}).items() if k != "results"}, "llm_failed_count": sum(1 for row in (data.get("triage", {}).get("results") or {}).values() if row.get("llm_failed"))},
                    "gate": data.get("gate", {}),
                    "execution": data.get("execution", {}),
                },
                "error": data.get("scan_error"),
            })
        except Exception:
            pass

    raise HTTPException(404, f"Scan job '{scan_id}' not found")


@app.get("/api/v1/scan/{scan_id}/results")
def get_scan_results(scan_id: str):
    """Retrieve full completed findings, triage records, and summary."""
    rpt_path = OUTPUT_DIR / scan_id / "scan_result.json"
    if not rpt_path.exists():
        raise HTTPException(404, f"Scan results for '{scan_id}' not found")

    try:
        data = json.loads(rpt_path.read_text(encoding="utf-8"))
        return JSONResponse(data)
    except Exception as exc:
        raise HTTPException(500, f"Failed to read scan results: {exc}")


@app.get("/api/scans")
def list_scans():
    """List all completed scans on disk."""
    scans = []
    if OUTPUT_DIR.exists():
        for d in sorted(OUTPUT_DIR.iterdir(), reverse=True):
            rpt = d / "scan_result.json"
            if rpt.exists():
                try:
                    data = json.loads(rpt.read_text(encoding="utf-8"))
                    scans.append({
                        "id": d.name,
                        "target": data.get("summary", {}).get("target", d.name),
                        "total": data.get("summary", {}).get("total_vulnerabilities", 0),
                        "timestamp": data.get("repo_profile", {}).get("timestamp", ""),
                        "duration": data.get("summary", {}).get("duration_seconds", 0),
                    })
                except Exception:
                    pass
    return {"scans": scans}


@app.get("/api/scans/{scan_id}")
def get_scan_legacy(scan_id: str):
    """Legacy get scan endpoint."""
    return get_scan_results(scan_id)


# ---------------------------------------------------------------------------
# Report Exports (SARIF, Markdown, Unified Diff Patch)
# ---------------------------------------------------------------------------

@app.get("/api/export/{scan_id}/sarif")
@app.get("/api/v1/scan/{scan_id}/export/sarif")
def export_sarif(scan_id: str):
    """Export scan findings as standard SARIF v2.1.0."""
    rpt_path = OUTPUT_DIR / scan_id / "scan_result.json"
    if not rpt_path.exists():
        raise HTTPException(404, f"Scan '{scan_id}' not found")

    data = json.loads(rpt_path.read_text(encoding="utf-8"))
    findings = data.get("findings", [])

    results = []
    for f in findings:
        sev = str(f.get("severity", "medium")).lower()
        level = "error" if sev in ("critical", "high") else "warning" if sev == "medium" else "note"
        file_path = f.get("file", "")
        line_num = int(f.get("line") or 1)
        if line_num <= 0:
            line_num = 1

        results.append({
            "ruleId": f.get("family", "OTHER"),
            "level": level,
            "message": {"text": f.get("title", f.get("description", ""))},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": file_path},
                    "region": {"startLine": line_num},
                }
            }],
            "properties": {
                "engines": f.get("engines", []),
                "agreement": f.get("agreement", 1),
                "confidence": f.get("confidence", 0.5),
                "triage_status": f.get("triage_status", ""),
            },
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Aegis-SAST Enterprise",
                    "version": "2.1",
                    "informationUri": "https://github.com/PhucQuan/MultiAgent-SAST",
                }
            },
            "results": results,
        }],
    }
    return JSONResponse(sarif)


@app.get("/api/v1/scan/{scan_id}/export/markdown")
def export_markdown(scan_id: str):
    """Export scan findings as a structured Markdown security report."""
    rpt_path = OUTPUT_DIR / scan_id / "scan_result.json"
    if not rpt_path.exists():
        raise HTTPException(404, f"Scan '{scan_id}' not found")

    data = json.loads(rpt_path.read_text(encoding="utf-8"))
    summary = data.get("summary", {})
    findings = data.get("findings", [])

    lines = [
        f"# Aegis-SAST Security Scan Report: {summary.get('target', scan_id)}",
        f"**Generated:** {time.strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"**Total Findings:** {summary.get('total_vulnerabilities', len(findings))}  ",
        f"**Scan Duration:** {summary.get('duration_seconds', 0)}s  ",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    for sev, count in summary.get("by_severity", {}).items():
        lines.append(f"| {sev.upper()} | {count} |")

    lines.extend([
        "",
        "## Detailed Findings",
        "",
    ])

    for i, f in enumerate(findings, 1):
        lines.extend([
            f"### {i}. [{f.get('severity', 'MEDIUM').upper()}] {f.get('title', 'Vulnerability')}",
            f"- **Family:** `{f.get('family', 'OTHER')}`",
            f"- **Location:** `{f.get('file', '')}:{f.get('line', '-')}`",
            f"- **Confidence:** {int(float(f.get('confidence', 0.5)) * 100)}%",
            f"- **Engines:** {', '.join(f.get('engines', []))}",
            f"- **Triage Status:** `{f.get('triage_status', 'needs-review')}`",
            "",
            f"**Description:**",
            f"{f.get('description', 'No description provided.')}",
            "",
        ])
        if f.get("exploit"):
            lines.extend([
                "**PoC / Exploit Trace:**",
                "```",
                f"{f.get('exploit')}",
                "```",
                "",
            ])

    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


@app.get("/api/v1/scan/{scan_id}/export/patch")
def export_patch(scan_id: str):
    """Export remediation suggestions as a unified diff patch document."""
    rpt_path = OUTPUT_DIR / scan_id / "scan_result.json"
    if not rpt_path.exists():
        raise HTTPException(404, f"Scan '{scan_id}' not found")

    data = json.loads(rpt_path.read_text(encoding="utf-8"))
    findings = data.get("findings", [])

    patch_lines = [
        f"# Aegis-SAST Remediation Patch Bundle",
        f"# Target Scan: {scan_id}",
        f"# Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
    ]
    for f in findings:
        file_path = f.get("file", "")
        line_num = int(f.get("line") or 1)
        patch_lines.extend([
            f"--- a/{file_path}",
            f"+++ b/{file_path}",
            f"@@ -{line_num},3 +{line_num},3 @@",
            f"# Remediation required for {f.get('family', 'VULNERABILITY')}: {f.get('title', '')}",
            f"# Reviewer guidance: sanitize user input before passing to sink.",
            "",
        ])

    return PlainTextResponse("\n".join(patch_lines), media_type="text/x-diff")


# ---------------------------------------------------------------------------
# Reviewer Disposition Memory
# ---------------------------------------------------------------------------

@app.post("/api/v1/findings/{fingerprint}/disposition")
def save_reviewer_disposition(fingerprint: str, req: ReviewerDispositionRequest):
    """Save reviewer triage disposition into persistent memory."""
    store = {}
    if REVIEW_FEEDBACK_FILE.exists():
        try:
            store = json.loads(REVIEW_FEEDBACK_FILE.read_text(encoding="utf-8"))
        except Exception:
            store = {}

    store[fingerprint] = {
        "disposition": req.disposition,
        "note": req.note,
        "reviewer": req.reviewer,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    REVIEW_FEEDBACK_FILE.write_text(json.dumps(store, indent=2), encoding="utf-8")
    return {"status": "ok", "fingerprint": fingerprint, "disposition": req.disposition}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.api:app", host="127.0.0.1", port=8000, reload=False)
