from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from ..ir.models import Finding
from .sarif import parse_sarif


class BackendUnavailable(RuntimeError):
    pass


def run_to_sarif(target: str | Path, config: str, out_file: str | Path, rule_timeout: int = 20, jobs: int = 4,
                 timeout: int = 1800) -> Path:
    """Chạy Semgrep và ghi SARIF ra file (dùng cho benchmark: quét một lần, dùng lại nhiều lần)."""
    exe = shutil.which("semgrep")
    if not exe:
        raise BackendUnavailable("semgrep is not on PATH (install it with: pip install semgrep)")
    out_file = Path(out_file)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    cmd = [exe, "--config", str(config), "--sarif", "--metrics=off", "--quiet", "--disable-version-check",
           "--timeout", str(rule_timeout), "--jobs", str(jobs), "-o", str(out_file), str(target)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8")
    if not out_file.exists():
        raise BackendUnavailable(f"semgrep exited with code {p.returncode} and did not write {out_file}: {(p.stderr or '').strip()[:300]}")
    return out_file


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(os.environ.get(name, default)))
    except ValueError:
        return default


def _resource_flags(jobs: int | None) -> list[str]:
    """Số luồng và trần bộ nhớ cho mỗi tệp. Mặc định 2 luồng, 1.5 GB/tệp để quét kho lớn trên máy 16 GB không bị OOM;
    máy chủ CI có nhiều RAM đặt AEGIS_SEMGREP_JOBS / AEGIS_SEMGREP_MAX_MEMORY lớn hơn (0 = không giới hạn bộ nhớ)."""
    j = jobs if jobs is not None else _env_int("AEGIS_SEMGREP_JOBS", 2)
    flags = ["--jobs", str(max(1, j))]
    mem = _env_int("AEGIS_SEMGREP_MAX_MEMORY", 1500)
    if mem:
        flags += ["--max-memory", str(mem)]
    return flags


class SemgrepDetector:
    name = "semgrep"

    def __init__(self, config: str = "auto", extra_rules: list[str] | None = None, timeout: int | None = None,
                 rule_timeout: int = 20, jobs: int | None = None):
        # thời gian chờ cả lượt Semgrep; kho lớn có thể cần lâu hơn 10 phút (đặt AEGIS_SEMGREP_TIMEOUT, tính bằng giây)
        if timeout is None:
            timeout = _env_int("AEGIS_SEMGREP_TIMEOUT", 600) or 600
        self.config, self.extra_rules, self.timeout = config, extra_rules or [], timeout
        self.rule_timeout, self.jobs = rule_timeout, jobs

    def run(self, target: str) -> list[Finding]:
        exe = shutil.which("semgrep")
        if not exe:
            raise BackendUnavailable("semgrep is not on PATH")
        # giới hạn thời gian mỗi luật/file và số tiến trình: không có hai tham số này một số luật có thể treo rất lâu
        cmd = [exe, "--sarif", "--quiet", "--metrics=off", "--disable-version-check",
               "--timeout", str(self.rule_timeout), *_resource_flags(self.jobs)]
        for c in [self.config, *self.extra_rules]:
            cmd += ["--config", c]
        cmd.append(target)
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, encoding="utf-8")
        except subprocess.TimeoutExpired as e:
            raise BackendUnavailable(f"Semgrep timed out after {self.timeout} seconds") from e
        if p.returncode not in (0, 1) or not p.stdout.strip():
            detail = (p.stderr or "").strip()[:500] or "no output; check the target path and rule configuration"
            raise BackendUnavailable(f"semgrep exited with code {p.returncode}: {detail}")
        try:
            sarif = json.loads(p.stdout)
        except json.JSONDecodeError as e:
            raise BackendUnavailable("Semgrep returned SARIF that could not be parsed") from e
        return parse_sarif(sarif, self.name)
