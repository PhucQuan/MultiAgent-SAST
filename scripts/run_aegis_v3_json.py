"""Cầu nối giữa bảng điều khiển Next.js và Aegis v3: nhận JSON, chạy quét, in tiến trình NDJSON rồi kết quả cuối.

Giữ nguyên hợp đồng của cầu nối cũ (--stdin, --stream-progress, trường targetPath/enableAi) nên bảng điều khiển không phải đổi.
enableAi=true dùng bộ lọc có bằng chứng bằng mô hình (S1); false thì chạy không cần mô hình (S0).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
REPORTS = ROOT / "reports"


def emit(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def progress(stream: bool, stage: str, message: str, **extra) -> None:
    if stream:
        emit({"type": "progress", "payload": {"event": "stage", "stage": stage, "message": message, **extra}})


def run(payload: dict, stream: bool) -> dict:
    from aegis.web.scan_service import run_scan

    target = Path(str(payload.get("targetPath", "")).strip()).expanduser()
    if not target.is_absolute():
        target = ROOT / target
    target = target.resolve()
    enable_ai = bool(payload.get("enableAi", False))
    res = run_scan(target, enable_ai, lambda stage, message: progress(stream, stage, message))
    report, files = res["report"], res["files"]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in target.name) or "scan_target"
    out_dir = REPORTS / "dashboard_runs" / f"{safe}_{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"aegis_sast_report_{stamp}.json"
    md_path = out_dir / f"aegis_sast_report_{stamp}.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    md_path.write_text(res["markdown"], encoding="utf-8")
    rel = json_path.resolve().relative_to(REPORTS.resolve()).as_posix()
    return {
        "request": {"targetPath": str(target), "enableAi": enable_ai, "maxDepth": payload.get("maxDepth", 5),
                    "scanEngine": "semgrep", "ruleProfile": "semgrep-oss-full", "outputDir": str(out_dir),
                    "outputFormats": ["json", "markdown"]},
        "repoProfile": {"targetPath": str(target), "scanProfile": "aegis-v3", "detectedLanguages": ["python"],
                        "frameworkHints": [], "filesScanned": files, "metadata": {}},
        "summary": report["summary"], "workflowSummary": report["workflow_summary"], "supportedLanguages": ["python"],
        "importFailures": {}, "reports": {"json": {"path": str(json_path), "sourcePath": rel},
                                          "markdown": {"path": str(md_path), "sourcePath": None}},
        "selectedReportPath": rel, "ai": {"requested": enable_ai, "enabled": enable_ai, "error": None}, "exitCode": 0,
    }


def main(argv=None) -> int:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--stdin", action="store_true")
    ap.add_argument("--payload")
    ap.add_argument("--stream-progress", action="store_true")
    ap.add_argument("--progress-every", type=int, default=100)
    a = ap.parse_args(argv)
    try:
        payload = json.loads((sys.stdin.read() if a.stdin else a.payload) or "{}")
        result = {"ok": True, "scan": run(payload, a.stream_progress)}
        code = 0
    except Exception as e:  # noqa: BLE001 - mọi lỗi phải thành thông báo cho bảng điều khiển
        result, code = {"ok": False, "error": str(e)}, 1
    if a.stream_progress:
        emit({"type": "result", **result})
    else:
        print(json.dumps(result, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
