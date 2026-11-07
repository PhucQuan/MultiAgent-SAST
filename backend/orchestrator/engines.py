"""Unified security tool orchestrator.

Runs Shannon, AgentGG, and SkillSpector as subprocesses,
parses their outputs into a unified finding format.
"""
from __future__ import annotations

import json
import os
import re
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
        agentgg_dir = self.project_root / "integrations" / "agentgg"
        agentgg_home = agentgg_dir / "agentgg-home"
        env = dict(os.environ)
        env["AGENTGG_HOME"] = str(agentgg_home)
        env["AGENTGG_DISABLE_THINKING"] = "1"
        if base_url:
            env["OPENROUTER_BASE_URL"] = base_url
            env["OPENAI_BASE_URL"] = base_url
        if api_key:
            env["OPENROUTER_API_KEY"] = api_key
            env["OPENAI_API_KEY"] = api_key
        if model:
            env["OPENROUTER_MODEL"] = model

        # Prefer local pnpm workspace if available, else npx agentgg
        if (agentgg_dir / "package.json").exists():
            cmd = ["pnpm", "--prefix", str(agentgg_dir), "agentgg", "scan",
                   target, "-o", output_dir, "--concurrency", "3"]
        else:
            cmd = ["npx", "agentgg", "scan", target, "--output", output_dir, "--concurrency", "3"]
        if base_url:
            cmd += ["--base-url", base_url]
        if api_key:
            cmd += ["--api-key", api_key]
        if model:
            cmd += ["--model", model]

        try:
            proc = subprocess.run(cmd, capture_output=True,
                                  text=True, timeout=timeout,
                                  cwd=str(self.project_root), env=env)
            result.raw_output = proc.stdout[-3000:]
            result.status = "completed" if proc.returncode == 0 else "error"
            if proc.returncode != 0:
                result.error = (proc.stderr or proc.stdout or "")[-1000:]
        except subprocess.TimeoutExpired:
            result.status = "timeout"
            result.error = f"Timed out after {timeout}s"
        except FileNotFoundError:
            result.status = "error"
            result.error = "pnpm or npx not found. Install Node.js 18+"
        result.duration_sec = round(time.time() - t0, 2)
        result.findings = self._parse_agentgg(output_dir)
        return result

    def run_shannon(self, target: str, output_dir: str,
                    base_url: str = "", api_key: str = "",
                    model: str = "", timeout: int = 600) -> EngineResult:
        result = EngineResult(engine="shannon")
        t0 = time.time()
        is_url = str(target).startswith("http://") or str(target).startswith("https://")
        cmd = ["npx", "@keygraph/shannon"]
        if is_url:
            cmd += ["start", "-u", target, "-r", output_dir, "--format", "json"]
        else:
            cmd += [target, "--output-dir", output_dir, "--format", "json"]
        if base_url:
            cmd += ["--base-url", base_url]
        if api_key:
            cmd += ["--api-key", api_key]
        if model:
            cmd += ["--model", model]

        env = dict(os.environ)
        if base_url:
            env["SHANNON_AI_BASE_URL"] = base_url
            env["OPENAI_BASE_URL"] = base_url
        if api_key:
            env["SHANNON_AI_API_KEY"] = api_key
            env["OPENAI_API_KEY"] = api_key
        if model:
            env["SHANNON_AI_MODEL"] = model

        try:
            proc = subprocess.run(cmd, capture_output=True,
                                  text=True, timeout=timeout,
                                  cwd=str(self.project_root), env=env)
            result.raw_output = proc.stdout[-3000:]
            result.status = "completed" if proc.returncode == 0 else "error"
            if proc.returncode != 0:
                result.error = (proc.stderr or proc.stdout or "")[-1000:]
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
        if not fdir.exists():
            return findings

        for f in fdir.glob("*.md"):
            try:
                text = f.read_text(encoding="utf-8", errors="replace")

                def get_field(pat: str, default: str = "") -> str:
                    m = re.search(pat, text, re.MULTILINE)
                    return m.group(1).strip() if m else default

                agent = get_field(r"^\*\*Agent:\*\*\s*`?([^`\n]+?)`?\s*$", f.stem)
                vuln_class = get_field(r"^\*\*Vuln class:\*\*\s*`?([^`\n]+?)`?\s*$", "")
                file_path = get_field(r"^\*\*File:\*\*\s*`?([^`\n]+?)`?\s*$", "")
                line_str = get_field(r"^\*\*Lines?:\*\*\s*([0-9]+)", "0")
                confidence_str = get_field(r"^\*\*Confidence:\*\*\s*([0-9]+)\s*%", "50")
                severity = get_field(r"^\*\*Severity:\*\*\s*([A-Za-z]+)", "medium").lower()
                validation = get_field(r"^\*\*Validation:\*\*\s*`?([^`\n]+?)`?\s*$", "").lower()

                title_match = re.search(r"^#\s+(.+?)\s*$", text, re.MULTILINE)
                title = title_match.group(1).strip() if title_match else f.stem.replace("-", " ").title()

                findings.append({
                    "id": f.stem,
                    "rule_id": agent,
                    "title": title,
                    "severity": severity or "medium",
                    "file": file_path,
                    "line": int(line_str) if line_str.isdigit() else 0,
                    "confidence": float(confidence_str) / 100.0 if confidence_str.isdigit() else 0.5,
                    "vuln_type": vuln_class or agent,
                    "triage_status": validation,
                    "description": text[:800],
                })
            except Exception:
                pass
        return findings

    def _parse_shannon(self, output_dir: str) -> list:
        findings = []
        out = Path(output_dir)
        for name in ["report.json", "shannon-report.json", "findings.json"]:
            p = out / name
            if p.exists():
                try:
                    data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                    for v in data.get("vulnerabilities",
                                      data.get("findings", [])):
                        poc = v.get("poc", "") or v.get("exploit", "") or ""
                        findings.append({
                            "id": v.get("id", ""),
                            "rule_id": v.get("cwe") or v.get("type") or "SHANNON_EXPLOIT",
                            "title": v.get("title", v.get("name", "")),
                            "severity": v.get("severity", "medium").lower(),
                            "file": v.get("file", ""),
                            "line": v.get("line", 0),
                            "confidence": 0.95 if poc else 0.70,
                            "triage_status": "confirmed" if poc else "likely",
                            "vuln_type": v.get("type") or v.get("cwe") or "DYNAMIC_PENTEST",
                            "description": v.get("description", ""),
                            "exploit": poc,
                            "request": v.get("request", ""),
                            "response": v.get("response", ""),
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