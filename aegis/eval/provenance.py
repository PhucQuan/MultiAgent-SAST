"""Thông tin tái lập đi kèm mỗi tệp kết quả thực nghiệm: commit, trạng thái cây làm việc, phiên bản công cụ, thời điểm.

Không có các trường này thì không biết một con số trong bài được sinh ra từ mã nào.
"""
from __future__ import annotations

import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _run(args: list[str]) -> str:
    try:
        p = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=30, check=False)
        return (p.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def provenance(**extra) -> dict:
    semgrep = shutil.which("semgrep")
    return {
        "commit": _run(["git", "rev-parse", "HEAD"]) or None,
        "dirty": bool(_run(["git", "status", "--porcelain", "--untracked-files=no"])),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "semgrep": (_run([semgrep, "--version"]) if semgrep else None) or None,
        "argv": sys.argv[1:],
        **extra,
    }
