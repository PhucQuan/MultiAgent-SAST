"""Report sizes of top-level untracked directories (excluding node_modules)."""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".next", "dist", "build", ".venv", ".venv-cpython"}


def dir_size(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file():
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total


def mb(n: int) -> str:
    return f"{n / 1024 / 1024:.1f} MB"


targets = ["integrations", "oss-scanner", "backend", "ui", "selfscan", "templates", "rules", "docs", "scripts"]
for name in targets:
    p = ROOT / name
    if p.exists():
        print(f"{name}: {mb(dir_size(p))}")

# per-integration breakdown
if (ROOT / "integrations").exists():
    for p in sorted((ROOT / "integrations").iterdir()):
        if p.is_dir():
            print(f"  integrations/{p.name}: {mb(dir_size(p))}")
