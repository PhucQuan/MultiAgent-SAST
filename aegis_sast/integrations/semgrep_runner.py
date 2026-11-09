"""
Runs semgrep CLI and parses JSON output.

Rule resolution priority (first match wins):
1. ``rules_path`` kwarg passed explicitly (e.g. from CLI --rules flag).
2. ``append_rules_paths`` list (e.g. from reviewed rule profile in benchmark).
3. Repo-local offline baseline YAML at
   ``rules/reviewed/semgrep_oss_python_baseline.legacy.yaml``.
4. Semgrep registry shorthand ``p/python`` as last-resort fallback
   (requires internet; results are non-reproducible across machines).
"""
from __future__ import annotations

import json
import hashlib
import os
import shutil
import subprocess
import sys
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from aegis_sast.core.models import Severity

# Absolute path to the repo-local offline rule file.
# This is the single source of truth that guarantees reproducible results
# on any machine that has git-pulled the repo, without needing network access.
_REPO_ROOT = Path(__file__).resolve().parents[2]
_OFFLINE_BASELINE_DIR = _REPO_ROOT / "rules" / "semgrep-oss-full"
_OFFLINE_SECURITY_YAML = _REPO_ROOT / "rules" / "semgrep" / "python_security.yaml"
_OFFLINE_BASELINE_YAML = (
    _REPO_ROOT / "rules" / "reviewed" / "semgrep_oss_python_baseline.legacy.yaml"
)


@dataclass
class SemgrepMatch:
    """One raw finding produced by the Semgrep CLI."""

    check_id: str
    file_path: str
    line: int
    col: int
    end_line: int
    end_col: int
    message: str
    severity: Severity
    metadata: Dict[str, Any] = field(default_factory=dict)
    metavars: Dict[str, Any] = field(default_factory=dict)
    code_snippet: str = ""
    fingerprint: str = ""
    language: str = ""


class SemgrepExecutionError(RuntimeError):
    """A failed invocation, with diagnostics retained for API provenance."""

    def __init__(self, message: str, metadata: dict) -> None:
        super().__init__(message)
        self.metadata = metadata


class SemgrepRunner:
    """Execute the Semgrep CLI and parse its JSON output into SemgrepMatch objects."""

    def __init__(
        self,
        rules_path: Optional[str] = None,
        append_rules_paths: Optional[List[str]] = None,
        rule_profile: str = "auto",
        languages: Optional[List[str]] = None,
        timeout_seconds: float = 300,
    ) -> None:
        self._explicit_rules_path = rules_path
        self._append_rules_paths: List[str] = [str(p) for p in (append_rules_paths or [])]
        self._rule_profile = rule_profile
        self._languages = languages or []
        self.semgrep_executable = self._find_executable()
        self.last_error: Optional[str] = None
        self.last_command: List[str] = []
        self.last_match_count = 0
        self.scanned_files: List[str] = []
        self.config_description = ""
        if timeout_seconds <= 0:
            raise ValueError("Semgrep timeout must be positive.")
        self.timeout_seconds = timeout_seconds
        self.last_status = "FAILED"
        self.return_code: int | None = None
        self.diagnostics: list[dict] = []
        self.raw_output: dict = {}
        self.stderr = ""

    def execution_metadata(self) -> dict:
        return {
            "scan_completeness": self.last_status,
            "semgrep_command": list(self.last_command),
            "semgrep_config": self.config_description,
            "semgrep_exit_code": self.return_code,
            "semgrep_errors": list(self.diagnostics),
            "semgrep_stderr": self.stderr,
            "semgrep_version": self.raw_output.get("version"),
            "semgrep_paths": self.raw_output.get("paths", {}),
            # Keep the original results, including rule metadata and entries that
            # could not be normalized, so partial scans remain auditable.
            "semgrep_results": self.raw_output.get("results", []),
            "semgrep_match_count": self.last_match_count,
        }

    def _fail(self, message: str) -> None:
        self.last_status = "FAILED"
        self.last_error = message
        raise SemgrepExecutionError(message, self.execution_metadata())

    @staticmethod
    def _find_executable() -> str:
        """Prefer the Semgrep executable installed beside the active Python."""
        candidates = []
        scripts_dir = Path(sys.executable).resolve().parent
        candidates.append(scripts_dir / ("semgrep.exe" if os.name == "nt" else "semgrep"))
        found = shutil.which("semgrep")
        if found:
            candidates.append(Path(found))
        for candidate in candidates:
            if candidate.exists():
                return str(candidate)
        return "semgrep"

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _resolve_config_args(self) -> List[str]:
        """Return the ordered list of ``--config <path>`` CLI flags.

        All sources are collected, deduplicated in priority order, and validated
        so that file-backed paths actually exist before being passed to Semgrep.
        """
        config_paths: List[str] = []

        # Priority 1 – explicit override from CLI ``--rules`` flag
        if self._explicit_rules_path:
            config_paths.append(str(self._explicit_rules_path))

        # Priority 2 – reviewed profile append_rules_paths (benchmark reproducibility)
        for p in self._append_rules_paths:
            if p not in config_paths:
                config_paths.append(p)

        if config_paths:
            # Validate that every file-backed path actually exists
            for path in list(config_paths):
                p_obj = Path(path)
                if path not in ("p/python", "p/security-audit") and not p_obj.exists():
                    raise FileNotFoundError(
                        f"[SemgrepRunner] Rule file/dir not found: {path}\n"
                        f"  Run `git pull` to ensure the rules/ directory is present."
                    )
            args: List[str] = []
            for path in config_paths:
                args += ["--config", path]
            return args

        if self._rule_profile == "auto" and self._languages:
            return ["--config", f"p/{self._languages[0]}"]

        # Priority 3 – repo-local offline baseline (no network needed)
        # Check full official rules directory first (371 rules)
        if _OFFLINE_BASELINE_DIR.exists() and _OFFLINE_BASELINE_DIR.is_dir():
            return ["--config", str(_OFFLINE_BASELINE_DIR)]

        # Check compiled security rules yaml
        if _OFFLINE_SECURITY_YAML.exists():
            return ["--config", str(_OFFLINE_SECURITY_YAML)]

        # Priority 4 – last-resort online registry (non-reproducible)
        warnings.warn(
            f"[SemgrepRunner] Offline rule directory not found at "
            f"'{_OFFLINE_BASELINE_DIR}'.\n"
            f"  Falling back to 'p/python' from Semgrep registry "
            f"(requires internet; results may differ across machines).\n"
            f"  Fix: run `git pull` to restore the rules/ directory.",
            RuntimeWarning,
            stacklevel=3,
        )
        return ["--config", "p/python"]

    def _map_severity(self, semgrep_severity: str) -> Severity:
        semgrep_severity = semgrep_severity.upper()
        mapping = {
            "ERROR": Severity.HIGH,
            "WARNING": Severity.MEDIUM,
            "INFO": Severity.LOW,
        }
        return mapping.get(semgrep_severity, Severity.UNKNOWN)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(
        self,
        target_path: str,
        *,
        exclude_dir_names: Optional[List[str]] = None,
        exclude_globs: Optional[List[str]] = None,
    ) -> List[SemgrepMatch]:
        """Execute Semgrep on ``target_path`` and return parsed matches.

        Raises
        ------
        RuntimeError
            If the ``semgrep`` binary is not found in PATH (helps diagnose
            silent fallback issues on machines where semgrep is not installed).
        """
        self.last_error = None
        self.last_status = "FAILED"
        self.last_match_count = 0
        self.scanned_files = []
        self.diagnostics = []
        self.raw_output = {}
        self.return_code = None
        self.stderr = ""
        self.last_command = []
        self.config_description = ""
        try:
            config_args = self._resolve_config_args()
        except Exception as exc:
            self.diagnostics.append({"type": "CONFIG_ERROR", "message": str(exc)})
            self._fail(str(exc))
        self.config_description = ", ".join(
            config_args[i + 1] for i, value in enumerate(config_args[:-1])
            if value == "--config"
        )
        cmd = [self.semgrep_executable, "scan", "--json", *config_args,
               "--no-rewrite-rule-ids"]
        for directory in exclude_dir_names or []:
            cmd.extend(["--exclude", directory])
        for pattern in exclude_globs or []:
            cmd.extend(["--exclude", pattern])
        cmd.append(target_path)
        self.last_command = cmd
        try:
            result = subprocess.run(cmd, capture_output=True, text=True,
                                    encoding="utf-8", timeout=self.timeout_seconds)
            self.return_code = result.returncode
            self.stderr = result.stderr or ""
            stdout = result.stdout
        except FileNotFoundError:
            self.diagnostics.append({"type": "ENGINE_UNAVAILABLE", "message": "Semgrep binary unavailable."})
            self._fail("ENGINE_UNAVAILABLE: Semgrep binary not found.")
        except subprocess.TimeoutExpired as exc:
            # Some runners emit a complete JSON result before timing out. Retain it
            # if usable, but never classify a timed-out invocation as complete.
            self.diagnostics.append({"type": "ENGINE_TIMEOUT", "message": f"Semgrep exceeded {self.timeout_seconds}s."})
            stdout = exc.stdout or ""
            self.stderr = exc.stderr or ""
        except OSError as exc:
            self.diagnostics.append({"type": "ENGINE_UNAVAILABLE", "message": str(exc)})
            self._fail(f"ENGINE_UNAVAILABLE: {exc}")
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(self.stderr, bytes):
            self.stderr = self.stderr.decode("utf-8", errors="replace")
        if self.return_code not in (None, 0):
            self.diagnostics.append({"type": "EXIT_CODE", "message": f"Semgrep exited with code {self.return_code}."})
        try:
            output = json.loads(stdout)
        except (ValueError, TypeError):
            self.diagnostics.append({"type": "INVALID_JSON", "message": "Semgrep returned invalid or empty JSON."})
            self._fail("; ".join(item["message"] for item in self.diagnostics))
        if not isinstance(output, dict) or not isinstance(output.get("results"), list):
            self.diagnostics.append({"type": "INVALID_STRUCTURE", "message": "Semgrep JSON must contain a results array."})
            self._fail("Invalid Semgrep JSON structure.")
        self.raw_output = output
        errors = output.get("errors", [])
        if not isinstance(errors, list):
            self.diagnostics.append({"type": "INVALID_STRUCTURE", "message": "Semgrep errors must be an array."})
        else:
            for error in errors:
                self.diagnostics.append(error if isinstance(error, dict) else
                                        {"type": "SEMGREP_ERROR", "message": str(error)})
        paths = output.get("paths", {})
        scanned = paths.get("scanned", []) if isinstance(paths, dict) else None
        if not isinstance(scanned, list) or any(not isinstance(p, str) for p in scanned):
            self.diagnostics.append({"type": "INVALID_STRUCTURE", "message": "Invalid Semgrep scanned paths."})
        else:
            self.scanned_files = scanned
        matches: List[SemgrepMatch] = []
        for index, r in enumerate(output["results"]):
            try:
                if not isinstance(r, dict):
                    raise ValueError("result must be an object")
                extra, start, end = r.get("extra"), r.get("start"), r.get("end")
                if not all(isinstance(v, dict) for v in (extra, start, end)):
                    raise ValueError("missing extra/start/end object")
                if not all(isinstance(r.get(k), str) and r[k] for k in ("check_id", "path")):
                    raise ValueError("missing check_id/path")
                if any(type(loc.get("line")) is not int or loc["line"] < 1 for loc in (start, end)):
                    raise ValueError("invalid source line")
                if any(type(loc.get("col", 1)) is not int or loc.get("col", 1) < 1 for loc in (start, end)):
                    raise ValueError("invalid source column")
                metadata = extra.get("metadata", {})
                if not isinstance(metadata, dict) or not isinstance(extra.get("metavars", {}), dict):
                    raise ValueError("invalid metadata/metavars")
                if not isinstance(extra.get("severity"), str) or not isinstance(extra.get("message"), str):
                    raise ValueError("invalid severity/message")
                fingerprint = str(r.get("fingerprint") or hashlib.sha256(
                    "|".join([r["check_id"], r["path"], str(start["line"]), extra["message"]]).encode("utf-8")
                ).hexdigest())
                matches.append(SemgrepMatch(
                    check_id=r["check_id"], file_path=r["path"], line=start["line"],
                    col=start.get("col", 1), end_line=end["line"], end_col=end.get("col", 1),
                    message=extra["message"], severity=self._map_severity(extra["severity"]),
                    metadata={**metadata, "fingerprint": fingerprint},
                    metavars=extra.get("metavars", {}), code_snippet=extra.get("lines", ""),
                    fingerprint=fingerprint,
                    language=str(metadata.get("technology", "") or ""),
                ))
            except (ValueError, TypeError, KeyError) as exc:
                self.diagnostics.append({"type": "INVALID_RESULT", "message": f"Result {index}: {exc}"})
        self.last_match_count = len(matches)
        if self.diagnostics:
            message = "; ".join(str(e.get("message") or e.get("type") or e) for e in self.diagnostics)
            if not matches and not self.scanned_files:
                self._fail(message)
            self.last_status = "PARTIAL"
            self.last_error = message
        else:
            self.last_status = "COMPLETE"
        return matches
