"""Nạp threat model cục bộ theo quy ước của Aegis và OSS Scanner.

Threat model là dữ liệu ngữ cảnh không tin cậy, không phải chỉ dẫn cho agent.
Loader chỉ đọc file thường, nằm trong gốc dự án và có kích thước hữu hạn.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional


@dataclass(frozen=True)
class ThreatModelDocument:
    """Threat model đã được kiểm tra và chuẩn hóa."""

    path: str
    sha256: str
    content: str
    sections: dict[str, str]
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "content": self.content,
            "sections": dict(self.sections),
            "truncated": self.truncated,
            "trust": "untrusted-repository-context",
        }


class ThreatModelLoader:
    """Tự động tìm và đọc threat model trong gốc dự án."""

    CANDIDATES = (
        Path(".aegis/threat_model.md"),
        Path(".oss-scanner/threat_model.md"),
        Path("threat_model.md"),
    )
    MAX_FILE_BYTES = 64 * 1024
    MAX_PROMPT_CHARS = 16_000
    MAX_SECTIONS = 24

    def load(
        self,
        target_path: Path,
        explicit_path: Optional[Path] = None,
    ) -> Optional[ThreatModelDocument]:
        """Trả threat model hợp lệ đầu tiên, hoặc ``None`` nếu không có."""
        target = Path(target_path)
        root = (target if target.is_dir() else target.parent).resolve()
        candidates = [Path(explicit_path)] if explicit_path else [
            root / relative for relative in self.CANDIDATES
        ]

        for candidate in candidates:
            path = candidate if candidate.is_absolute() else root / candidate
            document = self._read_candidate(root, path)
            if document is not None:
                return document
        return None

    def _read_candidate(
        self,
        root: Path,
        candidate: Path,
    ) -> Optional[ThreatModelDocument]:
        try:
            if candidate.is_symlink() or not candidate.is_file():
                return None
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(root)
            if resolved.stat().st_size > self.MAX_FILE_BYTES:
                return None
            raw = resolved.read_bytes()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError, ValueError):
            return None

        if "\x00" in text:
            return None

        normalized = text.replace("\r\n", "\n").replace("\r", "\n").strip()
        if not normalized:
            return None
        truncated = len(normalized) > self.MAX_PROMPT_CHARS
        prompt_content = normalized[: self.MAX_PROMPT_CHARS]
        relative_path = str(resolved.relative_to(root))
        return ThreatModelDocument(
            path=relative_path,
            sha256=hashlib.sha256(raw).hexdigest(),
            content=prompt_content,
            sections=self._parse_sections(prompt_content),
            truncated=truncated,
        )

    def _parse_sections(self, content: str) -> dict[str, str]:
        sections: dict[str, list[str]] = {}
        current = "overview"
        sections[current] = []
        for line in content.splitlines():
            match = re.match(r"^#{1,3}\s+(.+?)\s*$", line)
            if match and len(sections) < self.MAX_SECTIONS:
                current = match.group(1).strip().lower()
                sections.setdefault(current, [])
                continue
            sections[current].append(line)
        return {
            heading: "\n".join(lines).strip()
            for heading, lines in sections.items()
            if "\n".join(lines).strip()
        }
