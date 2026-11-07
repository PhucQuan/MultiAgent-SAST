"""Aegis-SAST Enterprise API — FastAPI backend.

Orchestrates Shannon, AgentGG, SkillSpector + Semgrep
and serves results to the Web UI.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Add parent to path for orchestrator import
sys.path.insert(0, str(Path(__file__).parent))

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
from typing import Optional

from orchestrator.pipeline import EnterpriseOptions, run_enterprise_scan

app = FastAPI(title="Aegis-SAST Enterprise", version="2.0")

# CORS: never wildcard. Default to localhost dev origins; production
# deployments must set AEGIS_ALLOWED_ORIGINS (comma-separated list).
_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "AEGIS_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,"
        "http://localhost:8000,http://127.0.0.1:8000",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)

PROJECT_ROOT = Path(__file__).parent.parent
OUTPUT_DIR = PROJECT_ROOT / "scratch" / "api_scans"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Serve UI
UI_DIR = PROJECT_ROOT / "ui"
if UI_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(UI_DIR)), name="static")


class ScanRequest(BaseModel):
    target: str
    engines: list[str] = ["aegis", "semgrep"]
    ai_triage: bool = False
    discovery: bool = False
    top_k: int = 5
    fail_on: str = "none"
    max_depth: int = 5
    base_url: str = ""
    api_key: str = ""
    model: str = ""


@app.get("/")
def index():
    """Redirect to the main product UI (Next.js dashboard on :3000)."""
    return RedirectResponse(url="http://localhost:3000/")


@app.get("/legacy-ui", include_in_schema=False)
def legacy_ui():
    """Old minimal UI (kept for reference; the main UI is on :3000)."""
    ui = UI_DIR / "index.html"
    if ui.exists():
        return FileResponse(str(ui))
    return {"error": "ui/index.html not found"}


@app.get("/api/info", include_in_schema=False)
def api_info():
    return {
        "name": "Aegis-SAST Enterprise API",
        "version": "2.0",
        "ui": "http://localhost:3000/",
        "legacy_ui": "/legacy-ui",
    }


@app.get("/api/status")
def status():
    """Check which engines are available."""
    import shutil
    aegis_ok = True
    try:
        if str(PROJECT_ROOT) not in sys.path:
            sys.path.insert(0, str(PROJECT_ROOT))
        import aegis_sast  # noqa: F401
    except Exception:
        aegis_ok = False
    return {
        "aegis": aegis_ok,
        "semgrep": shutil.which("semgrep") is not None,
        "node": shutil.which("node") is not None,
        "npx": shutil.which("npx") is not None,
        "skillspector": shutil.which("skillspector") is not None,
        "engines": ["aegis", "semgrep", "agentgg", "shannon",
                    "skillspector"],
    }


@app.post("/api/scan")
def start_scan(req: ScanRequest):
    """Run the full enterprise pipeline (multi-engine + optional AI layers)."""
    target = req.target
    if not Path(target).exists():
        raise HTTPException(400, f"Target '{target}' not found")

    # LLM config comes only from the request or environment — never hardcoded.
    base_url = req.base_url or os.environ.get("AEGIS_LLM_BASE_URL", "")
    api_key = req.api_key or os.environ.get("AEGIS_LLM_API_KEY", "")
    model = req.model or os.environ.get("AEGIS_LLM_MODEL", "")

    scan_id = Path(target).name
    out = str(OUTPUT_DIR / scan_id)

    options = EnterpriseOptions(
        ai_triage=req.ai_triage,
        discovery=req.discovery,
        top_k=req.top_k,
        fail_on=req.fail_on,
        max_depth=req.max_depth,
    )
    result = run_enterprise_scan(
        target=str(Path(target).resolve()),
        output_dir=out,
        engines=req.engines,
        options=options,
        base_url=base_url,
        api_key=api_key,
        model=model,
        # API scans are confined to trusted roots (default: project root)
        # so an HTTP client cannot point the engines at arbitrary paths.
        allowed_roots=[
            os.environ.get("AEGIS_ALLOWED_SCAN_ROOTS", str(PROJECT_ROOT))
        ],
    )

    # Save result
    import json
    report_path = Path(out) / "scan_result.json"
    report_path.write_text(
        json.dumps(result, indent=2, default=str),
        encoding="utf-8")

    return JSONResponse(result)


@app.get("/api/scans")
def list_scans():
    """List available scan results."""
    scans = []
    if OUTPUT_DIR.exists():
        for d in sorted(OUTPUT_DIR.iterdir(), reverse=True):
            rpt = d / "scan_result.json"
            if rpt.exists():
                import json
                try:
                    data = json.loads(rpt.read_text())
                    scans.append({
                        "id": d.name,
                        "target": data.get("target", d.name),
                        "total": data.get("summary", {}).get("total", 0),
                        "timestamp": data.get("started_at", ""),
                    })
                except Exception:
                    pass
    return {"scans": scans}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    """Get a specific scan result."""
    rpt = OUTPUT_DIR / scan_id / "scan_result.json"
    if not rpt.exists():
        raise HTTPException(404, f"Scan '{scan_id}' not found")
    import json
    return json.loads(rpt.read_text())


@app.get("/api/export/{scan_id}/sarif")
def export_sarif(scan_id: str):
    """Export scan as SARIF."""
    rpt = OUTPUT_DIR / scan_id / "scan_result.json"
    if not rpt.exists():
        raise HTTPException(404, "Scan not found")
    import json
    data = json.loads(rpt.read_text())
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Aegis-SAST Enterprise",
                "version": "2.0",
                "informationUri": "https://github.com",
            }},
            "results": [
                {
                    "ruleId": f.get("family", "OTHER"),
                    "level": (
                        "error" if f.get("severity") in ("critical", "high")
                        else "warning" if f.get("severity") == "medium"
                        else "note"),
                    "message": {"text": f.get("title", "")},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.get("file", "")},
                            "region": {"startLine": f.get("line", 1)},
                        }}],
                    "properties": {
                        "engines": f.get("engines", []),
                        "agreement": f.get("agreement", 1),
                        "triage_status": f.get("triage_status", ""),
                        "ai_triage_state": (f.get("triage") or {}).get(
                            "ai_triage_state", ""),
                    },
                }
                for f in data.get("findings", [])
            ],
        }],
    }
    return JSONResponse(sarif)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8400)