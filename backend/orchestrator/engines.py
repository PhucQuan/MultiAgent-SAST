"""Unified security tool orchestrator.

Runs Shannon, AgentGG, and SkillSpector as subprocesses,
parses their outputs into a unified finding format.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence


@dataclass
class EngineResult:
    engine: str
    status: str = "pending"
    findings: list = field(default_factory=list)
    raw_output: str = ""
    error: str = ""
    duration_sec: float = 0.0
    metadata: dict = field(default_factory=dict)


@dataclass
class ScanResult:
    target: str
    started_at: str = ""
    finished_at: str = ""
    engines: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    @property
    def total_findings(self) -> int:
        return sum(len(e.findings) for e in self.engines)

    def all_findings(self) -> list:
        out = []
        for eng in self.engines:
            for f in eng.findings:
                f = {**f, "engine": eng.engine}
                out.append(f)
        return out

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": self.summary,
            "engines": [
                {"engine": e.engine, "status": e.status,
                 "findings_count": len(e.findings),
                 "duration_sec": e.duration_sec,
                 "error": e.error}
                for e in self.engines
            ],
            "findings": self.all_findings(),
        }

class EngineRunner:
    """Runs security scanning engines as subprocesses."""

    def __init__(self, project_root: Path):
        self.project_root = project_root

    def run_semgrep(self, target: str, output_dir: str,
                    timeout: int = 300,
        exclude_dirs: Sequence[str] = (),
        exclude_globs: Sequence[str] = (),
    ) -> EngineResult:
        result = EngineResult(engine="semgrep")
        t0 = time.time()
        cmd = ["semgrep", "scan", "--json", "--quiet",
               "--config", "auto", "--output",
               str(Path(output_dir) / "semgrep.json")]
        for pattern in (*exclude_dirs, *exclude_globs):
            pattern = str(pattern).strip()
            if pattern:
                cmd += ["--exclude", pattern]
        cmd.append(target)
        try:
            proc = subprocess.run(cmd, capture_output=True,
                                  text=True, timeout=timeout)
            out_file = Path(output_dir) / "semgrep.json"
            ok_file = out_file.exists() and out_file.stat().st_size > 0
            # semgrep exits 0 (clean) or 1 (findings present); anything
            # else, or an empty output file, is a real failure.
            if proc.returncode in (0, 1) and ok_file:
                result.status = "completed"
            else:
                result.status = "error"
                result.error = (
                    f"semgrep exit={proc.returncode}, "
                    f"output={'missing' if not ok_file else 'ok'}: "
                    f"{(proc.stderr or proc.stdout or '').strip()[:500]}")
        except subprocess.TimeoutExpired:
            result.status = "timeout"
            result.error = f"Timed out after {timeout}s"
        except FileNotFoundError:
            result.status = "error"
            result.error = "semgrep not found"
        result.duration_sec = round(time.time() - t0, 2)
        result.findings = self._parse_semgrep(output_dir)
        return result

    def run_agentgg(self, target: str, output_dir: str,
                    base_url: str = "", api_key: str = "",
                    model: str = "", timeout: int = 900) -> EngineResult:
        result = EngineResult(engine="agentgg")
        t0 = time.time()
        cmd = ["npx", "agentgg", "scan", target, "--output", output_dir]
        if base_url:
            cmd += ["--base-url", base_url]
        if api_key:
            cmd += ["--api-key", api_key]
        if model:
            cmd += ["--model", model]
        try:
            proc = subprocess.run(cmd, capture_output=True,
                                  text=True, timeout=timeout,
                                  cwd=str(self.project_root))
            result.raw_output = proc.stdout[-3000:]
            result.status = "completed" if proc.returncode == 0 else "error"
            if proc.returncode != 0:
                result.error = proc.stderr[-1000:]
        except subprocess.TimeoutExpired:
            result.status = "timeout"
            result.error = f"Timed out after {timeout}s"
        except FileNotFoundError:
            result.status = "error"
            result.error = "npx not found. Install Node.js 18+"
        result.duration_sec = round(time.time() - t0, 2)
        result.findings = self._parse_agentgg(output_dir)
        return result

    def run_shannon(self, target: str, output_dir: str,
                    base_url: str = "", api_key: str = "",
                    model: str = "", timeout: int = 600) -> EngineResult:
        result = EngineResult(engine="shannon")
        t0 = time.time()
        cmd = ["npx", "@keygraph/shannon", target,
               "--output-dir", output_dir, "--format", "json"]
        if base_url:
            cmd += ["--base-url", base_url]
        if api_key:
            cmd += ["--api-key", api_key]
        if model:
            cmd += ["--model", model]
        try:
            proc = subprocess.run(cmd, capture_output=True,
                                  text=True, timeout=timeout,
                                  cwd=str(self.project_root))
            result.raw_output = proc.stdout[-3000:]
            result.status = "completed" if proc.returncode == 0 else "error"
            if proc.returncode != 0:
                result.error = proc.stderr[-1000:]
        except subprocess.TimeoutExpired:
            result.status = "timeout"
            result.error = f"Timed out after {timeout}s"
        except FileNotFoundError:
            result.status = "error"
            result.error = "npx not found. Install Node.js 18+"
        result.duration_sec = round(time.time() - t0, 2)
        result.findings = self._parse_shannon(output_dir)
        return result

    def _parse_semgrep(self, output_dir: str) -> list:
        findings = []
        p = Path(output_dir) / "semgrep.json"
        if p.exists():
            try:
                data = json.loads(p.read_text())
                for r in data.get("results", []):
                    sev = r.get("extra", {}).get("severity", "INFO").lower()
                    findings.append({
                        "id": r.get("check_id", ""),
                        "title": r.get("extra", {}).get("message", "")[:120],
                        "severity": sev,
                        "file": r.get("path", ""),
                        "line": r.get("start", {}).get("line", 0),
                        "description": r.get("extra", {}).get("message", ""),
                        "code": r.get("extra", {}).get("lines", "")[:200],
                    })
            except (json.JSONDecodeError, KeyError):
                pass
        return findings

    def _parse_agentgg(self, output_dir: str) -> list:
        findings = []
        out = Path(output_dir)
        fdir = out / "findings"
        if fdir.exists():
            for f in fdir.glob("*.md"):
                findings.append({
                    "id": f.stem, "title": f.stem.replace("-", " ").title(),
                    "severity": "medium", "file": "", "line": 0,
                    "description": f.read_text(encoding="utf-8",
                                               errors="replace")[:500],
                })
        return findings

    def _parse_shannon(self, output_dir: str) -> list:
        findings = []
        out = Path(output_dir)
        for name in ["report.json", "shannon-report.json", "findings.json"]:
            p = out / name
            if p.exists():
                try:
                    data = json.loads(p.read_text())
                    for v in data.get("vulnerabilities",
                                      data.get("findings", [])):
                        findings.append({
                            "id": v.get("id", ""),
                            "title": v.get("title", v.get("name", "")),
                            "severity": v.get("severity", "medium"),
                            "file": v.get("file", ""),
                            "line": v.get("line", 0),
                            "description": v.get("description", ""),
                            "exploit": v.get("poc", ""),
                        })
                except (json.JSONDecodeError, KeyError):
                    pass
                break
        return findings

    def _parse_skillspector(self, output_dir: str) -> list:
        findings = []
        out = Path(output_dir)
        for name in ["report.json", "skillspector.json", "output.json"]:
            p = out / name
            if p.exists():
                try:
                    data = json.loads(p.read_text())
                    for item in data.get("findings",
                                         data.get("results", [])):
                        findings.append({
                            "id": item.get("id", ""),
                            "title": item.get("title",
                                              item.get("rule", "")),
                            "severity": item.get("severity", "medium"),
                            "file": item.get("file", ""),
                            "line": item.get("line", 0),
                            "description": item.get("description",
                                                    item.get("message", "")),
                        })
                except (json.JSONDecodeError, KeyError):
                    pass
                break
        return findings

    def run_aegis(self, target: str, output_dir: str,
                  max_depth: int = 5,
                  exclude_dir_names: Sequence[str] = (),
                  exclude_globs: Sequence[str] = ()) -> EngineResult:
        """Run the Aegis core engine in-process (tree-sitter + DFG + triage)."""
        result = EngineResult(engine="aegis")
        t0 = time.time()
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            if str(self.project_root) not in sys.path:
                sys.path.insert(0, str(self.project_root))
            from aegis_sast.orchestration import (
                ScanPipelineRequest, ScanPipelineService)
            request = ScanPipelineRequest(
                target_path=Path(target),
                enable_ai_verification=False,
                max_analysis_depth=max_depth,
                exclude_dir_names=list(exclude_dir_names),
                exclude_globs=list(exclude_globs),
                output_formats=["json"],
                output_dir=out_dir,
                scan_engine="semgrep",
            )
            ScanPipelineService().run(request)
            reports = sorted(out_dir.glob("aegis_sast_report_*.json"))
            if not reports:
                result.status = "error"
                result.error = "core scan produced no report"
            else:
                data = json.loads(reports[-1].read_text(encoding="utf-8"))
                result.metadata["report_path"] = str(reports[-1])
                result.findings = self._parse_aegis(data)
                result.status = "completed"
        except Exception as exc:
            result.status = "error"
            result.error = f"{type(exc).__name__}: {exc}"
        result.duration_sec = round(time.time() - t0, 2)
        return result

    @staticmethod
    def _parse_aegis(data: dict) -> list:
        """Parse a core JSON report into unified findings."""
        findings = []
        for f in data.get("findings", []):
            findings.append({
                "id": f.get("id", ""),
                "title": f.get("message") or f.get("type", ""),
                "severity": f.get("severity", "medium"),
                "file": f.get("file", ""),
                "line": f.get("line", 0),
                "description": f.get("explanation") or f.get("message") or "",
                "rule_id": f.get("rule_id", ""),
                "type": f.get("type", ""),
                "triage_status": f.get("triage_status", ""),
                "confidence": f.get("confidence", 0.5),
            })
        return findings


def run_scan(target: str, output_dir: str, engines: list,
             base_url: str = "", api_key: str = "",
             model: str = "") -> ScanResult:
    """Run selected engines and return unified result."""
    project_root = Path(__file__).parent.parent.parent
    runner = EngineRunner(project_root)
    scan = ScanResult(target=target)
    scan.started_at = time.strftime("%Y-%m-%d %H:%M:%S")
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    for engine in engines:
        if engine == "shannon":
            scan.engines.append(runner.run_shannon(
                target, str(Path(output_dir) / "shannon"),
                base_url, api_key, model))
        elif engine == "agentgg":
            scan.engines.append(runner.run_agentgg(
                target, str(Path(output_dir) / "agentgg"),
                base_url, api_key, model))
        elif engine == "skillspector":
            scan.engines.append(runner.run_skillspector(
                target, str(Path(output_dir) / "skillspector"),
                base_url, api_key))
        elif engine == "semgrep":
            scan.engines.append(runner.run_semgrep(target, output_dir))

    scan.finished_at = time.strftime("%Y-%m-%d %H:%M:%S")
    all_f = scan.all_findings()
    sev = {}
    for f in all_f:
        s = f.get("severity", "unknown").lower()
        sev[s] = sev.get(s, 0) + 1
    scan.summary = {
        "total": len(all_f), "by_severity": sev,
        "by_engine": {e.engine: len(e.findings) for e in scan.engines},
    }
    return scan