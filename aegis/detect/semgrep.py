from __future__ import annotations

import json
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
        raise BackendUnavailable("semgrep không có trong PATH (cài bằng: pip install semgrep)")
    out_file = Path(out_file)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    cmd = [exe, "--config", str(config), "--sarif", "--metrics=off", "--quiet", "--disable-version-check",
           "--timeout", str(rule_timeout), "--jobs", str(jobs), "-o", str(out_file), str(target)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8")
    if not out_file.exists():
        raise BackendUnavailable(f"semgrep thoát với mã {p.returncode}, không tạo được {out_file}: {(p.stderr or '').strip()[:300]}")
    return out_file


class SemgrepDetector:
    name = "semgrep"

    def __init__(self, config: str = "auto", extra_rules: list[str] | None = None, timeout: int = 600,
                 rule_timeout: int = 20, jobs: int = 4):
        self.config, self.extra_rules, self.timeout = config, extra_rules or [], timeout
        self.rule_timeout, self.jobs = rule_timeout, jobs

    def run(self, target: str) -> list[Finding]:
        exe = shutil.which("semgrep")
        if not exe:
            raise BackendUnavailable("semgrep không có trong PATH")
        # giới hạn thời gian mỗi luật/file và số tiến trình: không có hai tham số này một số luật có thể treo rất lâu
        cmd = [exe, "--sarif", "--quiet", "--metrics=off", "--timeout", str(self.rule_timeout), "--jobs", str(self.jobs)]
        for c in [self.config, *self.extra_rules]:
            cmd += ["--config", c]
        cmd.append(target)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, encoding="utf-8")
        if not p.stdout.strip():
            detail = (p.stderr or "").strip()[:500] or "không có thông báo; kiểm tra đường dẫn đích và cấu hình luật"
            raise BackendUnavailable(f"semgrep thoát với mã {p.returncode}: {detail}")
        return parse_sarif(json.loads(p.stdout), self.name)
