"""Thư mục làm việc của Aegis.

Đặt AEGIS_WORK (biến môi trường, hoặc dòng AEGIS_WORK=... trong .env / .env.local) để chuyển bộ nhớ đệm LLM và file tạm
của Semgrep/CodeQL sang ổ khác, ví dụ AEGIS_WORK=D:/aegis_work. Không đặt thì giữ hành vi cũ (.aegis_cache trong thư mục chạy).
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path


def _from_env_files() -> str | None:
    val = None
    for fn in (".env", ".env.local"):
        p = Path(fn)
        if p.is_file():
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("AEGIS_WORK="):
                    val = line.split("=", 1)[1].strip().strip("\"'")
    return val or None


def configured() -> Path | None:
    val = os.environ.get("AEGIS_WORK") or _from_env_files()
    return Path(val) if val else None


def cache_dir() -> Path:
    wd = configured()
    return (wd / "llm_cache") if wd else Path(".aegis_cache/llm")


def apply() -> Path | None:
    """Nếu có cấu hình, đổi thư mục tạm của tiến trình này (và tiến trình con như Semgrep) sang thư mục làm việc."""
    wd = configured()
    if not wd:
        return None
    tmp = wd / "tmp"
    try:
        tmp.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    for k in ("TMP", "TEMP", "TMPDIR"):
        os.environ[k] = str(tmp)
    tempfile.tempdir = str(tmp)
    return wd
