"""CodeQL qua QueryBackend. Giấy phép CodeQL: nghiên cứu/OSS; Semgrep là đường dự phòng."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Protocol

from ..ir.models import Finding
from .sarif import parse_sarif
from .semgrep import BackendUnavailable


class QueryBackend(Protocol):
    name: str

    def compile(self, query_src: str, language: str) -> tuple[bool, str]:
        """Trả (ok, thông báo lỗi)."""

    def run(self, query_src: str, language: str, target: str) -> list[Finding]: ...


class CodeQLBackend:
    name = "codeql"

    def __init__(self, search_path: str | None = None, timeout: int = 900):
        self.exe = shutil.which("codeql")
        self.search_path, self.timeout = search_path, timeout

    def _need(self) -> str:
        if not self.exe:
            raise BackendUnavailable("codeql không có trong PATH")
        return self.exe

    @staticmethod
    def _write(tmp: Path, src: str, language: str) -> Path:
        (tmp / "qlpack.yml").write_text(
            f"name: aegis/hunt\nversion: 0.0.1\ndependencies:\n  codeql/{language}-all: \"*\"\n",
            encoding="utf-8")
        q = tmp / "hunt.ql"
        q.write_text(src, encoding="utf-8")
        return q

    def compile(self, query_src: str, language: str) -> tuple[bool, str]:
        exe = self._need()
        with tempfile.TemporaryDirectory() as d:
            q = self._write(Path(d), query_src, language)
            cmd = [exe, "query", "compile", str(q)]
            if self.search_path:
                cmd += ["--search-path", self.search_path]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, encoding="utf-8")
            return p.returncode == 0, (p.stderr or p.stdout)[-2000:]

    def run(self, query_src: str, language: str, target: str) -> list[Finding]:
        exe = self._need()
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            q = self._write(tmp, query_src, language)
            db, out = tmp / "db", tmp / "out.sarif"
            subprocess.run([exe, "database", "create", str(db), f"--language={language}",
                            f"--source-root={target}", "--overwrite"],
                           check=True, capture_output=True, timeout=self.timeout)
            subprocess.run([exe, "database", "analyze", str(db), str(q), "--format=sarif-latest",
                            f"--output={out}"], check=True, capture_output=True, timeout=self.timeout)
            return parse_sarif(json.loads(out.read_text(encoding="utf-8")), self.name)
