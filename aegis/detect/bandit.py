"""Bandit as a second Python SAST engine, run in sequence after Semgrep.

Bandit (Apache-2.0) finds Python-specific weaknesses from the AST. It overlaps with Semgrep on some rules but also
catches things Semgrep's packs miss (weak hashes, assert in production, bind-all-interfaces, subprocess with shell).
Its findings go through the same normalisation and the same triage/verification as every other engine; the merge step
de-duplicates when two engines report the same (file, line, CWE), so running both widens coverage without inflating
the count. Missing Bandit simply drops this engine (BackendUnavailable), like any other backend.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

from ..ir.models import Finding
from .semgrep import BackendUnavailable

# Bandit severities -> our scale (Bandit has no "critical").
_SEV = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}


class BanditDetector:
    name = "bandit"

    def __init__(self, timeout: int = 600, confidence: str = "low"):
        # confidence is Bandit's minimum reported confidence (low reports everything; triage filters afterwards).
        self.timeout, self.confidence = timeout, confidence

    def run(self, target: str) -> list[Finding]:
        exe = shutil.which("bandit")
        args = ["-r", target, "-f", "json", "-q", "--confidence-level", self.confidence]
        cmd = [exe, *args] if exe else [sys.executable, "-m", "bandit", *args]
        if not exe and not _module_available():
            raise BackendUnavailable("bandit is not installed (pip install bandit)")
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, encoding="utf-8",
                               errors="replace")
        except subprocess.TimeoutExpired as e:
            raise BackendUnavailable(f"Bandit timed out after {self.timeout} seconds") from e
        except OSError as e:
            raise BackendUnavailable(f"could not start bandit: {e}") from e
        # Bandit exits 1 when it reports issues; stdout still holds the JSON report.
        if p.returncode not in (0, 1) or not p.stdout.strip():
            detail = (p.stderr or "").strip()[:500] or f"exit code {p.returncode}"
            raise BackendUnavailable(f"bandit failed: {detail}")
        try:
            report = json.loads(p.stdout)
        except json.JSONDecodeError as e:
            raise BackendUnavailable("Bandit returned JSON that could not be parsed") from e
        return parse_bandit(report, target, self.name)


def parse_bandit(report: dict, target: str, engine: str = "bandit") -> list[Finding]:
    out: list[Finding] = []
    for r in report.get("results", []):
        cwe = ""
        cwe_obj = r.get("issue_cwe") or {}
        if isinstance(cwe_obj, dict) and cwe_obj.get("id"):
            cwe = f"CWE-{cwe_obj['id']}"
        line = r.get("line_number") or 0
        fname = str(r.get("filename") or "")
        try:   # match Semgrep's convention: paths relative to the scanned target
            rel = os.path.relpath(fname, target)
            if not rel.startswith(".."):
                fname = rel.replace("\\", "/")
        except (ValueError, OSError):
            pass
        out.append(Finding(
            engine=engine,
            rule_id=str(r.get("test_id") or "bandit"),
            cwe=cwe,
            severity=_SEV.get(str(r.get("issue_severity", "")).upper(), "medium"),
            file=fname,
            line=int(line) if line else 1,
            end_line=r.get("line_range", [None])[-1] if isinstance(r.get("line_range"), list) else None,
            message=str(r.get("issue_text") or r.get("test_name") or "").strip(),
            origin="detector",
        ))
    return out


def _module_available() -> bool:
    import importlib.util
    return importlib.util.find_spec("bandit") is not None
