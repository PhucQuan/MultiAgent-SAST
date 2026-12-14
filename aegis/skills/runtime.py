"""Nạp hướng dẫn kỹ năng có ngân sách, lưu dấu vân tay để tái lập phép đo."""
from __future__ import annotations

import hashlib
from pathlib import Path

from .registry import ROOT, select_skills_for_objective


def skill_context(objective: str, packs: list[str] | None = None, *, root: Path = ROOT,
                  limit: int = 3, max_chars: int = 6000) -> tuple[str, list[dict]]:
    base = root.resolve()
    blocks, manifest = [], []
    remaining = max(0, max_chars)
    for entry in select_skills_for_objective(objective, packs=packs, root=base, limit=limit):
        path = (base / entry.path).resolve()
        if base not in path.parents or remaining == 0:
            continue
        try:
            raw = path.read_bytes()
            content = raw.decode("utf-8", errors="replace")
        except OSError:
            continue
        header = f"\n[Kỹ năng {entry.id}]\n"
        block = (header + content)[:remaining]
        blocks.append(block)
        remaining -= len(block)
        manifest.append({"id": entry.id, "sha256": hashlib.sha256(raw).hexdigest(),
                         "included_chars": len(block), "truncated": len(block) < len(header + content)})
    return "".join(blocks), manifest
