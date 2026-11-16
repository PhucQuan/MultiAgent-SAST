"""Unified security tool orchestrator.

Runs Shannon, AgentGG, and SkillSpector as subprocesses,
parses their outputs into a unified finding format.
"""
from __future__ import annotations

import json
import hashlib
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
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
        no_git_ignore: bool = False,
    ) -> EngineResult:
        result = EngineResult(engine="semgrep")
        t0 = time.time()
        cmd = ["semgrep", "scan", "--json", "--quiet",
               "--config", "auto", "--output",
               str(Path(output_dir) / "semgrep.json")]
        if no_git_ignore:
            cmd.append("--no-git-ignore")
        for pattern in (*exclude_dirs, *exclude_globs):
            pattern = str(pattern).strip()
            if pattern:
                cmd += ["--exclude", pattern]
        cmd.append(target)
        try:
            # Semgrep trên Windows có thể ghi thông báo theo bảng mã của hệ
            # thống. Không để lỗi giải mã stderr che mất trạng thái quét;
            # báo cáo JSON vẫn được kiểm tra riêng và nghiêm ngặt bên dưới.
            proc = subprocess.run(cmd, capture_output=True,
                                  text=True, errors="replace", timeout=timeout)
            out_file = Path(output_dir) / "semgrep.json"
            ok_file = out_file.exists() and out_file.stat().st_size > 0
            # semgrep exits 0 (clean) or 1 (findings present); anything
            # else, or an empty output file, is a real failure.
            if proc.returncode in (0, 1) and ok_file:
                try:
                    data = json.loads(out_file.read_text(encoding="utf-8"))
                    scanned = (data.get("paths") or {}).get("scanned")
                    if data.get("errors") or not isinstance(data.get("results"), list):
                        raise ValueError("Semgrep JSON có lỗi hoặc không có danh sách kết quả")
                    if isinstance(scanned, list) and not scanned:
                        raise ValueError("Semgrep không phân tích tệp nào")
                    result.status = "completed"
                    result.metadata.update(report_path=str(out_file),
                                           files_scanned=len(scanned) if isinstance(scanned, list) else None)
                except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
                    result.status = "error"
                    result.error = str(exc)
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
                    model: str = "", timeout: int = 900,
                    local_sast_only: bool = False, max_batches: int | None = None,
                    max_turns: int = 6, concurrency: int = 3,
                    full_coverage: bool = False) -> EngineResult:
        result = EngineResult(engine="agentgg")
        t0 = time.time()
        if not Path(target).is_dir():
            result.status = "error"
            result.error = "AgentGG cần thư mục mã nguồn; mục tiêu là tệp không được quét tin cậy"
            return result
        agentgg_dir = self.project_root / "integrations" / "agentgg"
        agentgg_home = agentgg_dir / "agentgg-home"
        result.metadata["skill_selection"] = {
            "requested_templates": [], "local_skill_hashes": {},
            "loaded_by_agent_verified": False,
        }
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
            local_tsx = agentgg_dir / "node_modules" / "tsx" / "dist" / "cli.mjs"
            if local_tsx.is_file():
                cmd = ["node", str(local_tsx), str(agentgg_dir / "packages" / "cli" / "src" / "cli.ts"),
                       "scan", target, "-o", output_dir, "--concurrency", str(concurrency)]
            else:
                cmd = ["pnpm", "--prefix", str(agentgg_dir), "agentgg", "scan",
                       target, "-o", output_dir, "--concurrency", str(concurrency)]
            # AgentGG's default selection excludes its custom catalog. Select
            # the same official categories explicitly, then add our static
            # review agents. Relative paths avoid the CLI splitting spaces in
            # absolute workspace paths. Do not select the opt-in deep tier.
            catalog = agentgg_home / "agentgg-agents" / "agents"
            local_agents = agentgg_dir / "aegis-sast-agents"
            if local_sast_only and not local_agents.is_dir():
                result.status = "error"
                result.error = "Không tìm thấy bộ tác tử SAST cục bộ"
                return result
            if local_agents.is_dir() and (catalog.is_dir() or local_sast_only):
                categories = [] if local_sast_only else sorted(p.name for p in catalog.iterdir()
                                                               if p.is_dir() and p.name != "deep")
                if categories or local_sast_only:
                    for category in categories:
                        cmd += ["-t", f"agents/{category}/"]
                        result.metadata["skill_selection"]["requested_templates"].append(f"agents/{category}/")
                    local_template = "integrations/agentgg/aegis-sast-agents/"
                    cmd += ["-t", local_template]
                    result.metadata["skill_selection"]["requested_templates"].append(local_template)
                    for skill in sorted(local_agents.glob("*.md")):
                        if skill.is_file() and not skill.is_symlink():
                            try:
                                digest = hashlib.sha256(skill.read_bytes()).hexdigest()
                                result.metadata["skill_selection"]["local_skill_hashes"][skill.name] = "sha256:" + digest
                            except OSError:
                                result.metadata["skill_selection"].setdefault("unreadable", []).append(skill.name)
        else:
            cmd = ["npx", "agentgg", "scan", target, "--output", output_dir, "--concurrency", str(concurrency)]
        # Gateway OpenAI-compatible được truyền qua biến môi trường;
        # --base-url là tùy chọn riêng cho Ollama trong CLI AgentGG hiện tại.
        if base_url and api_key:
            cmd += ["--provider", "openrouter"]
        cmd += ["--no-auto-exclude"]
        if local_sast_only:
            # Giới hạn chi phí khi chạy bốn tác tử SAST; vẫn giữ bước validate.
            cmd += ["--no-recon", "--max-turns", str(max_turns)]
            result.metadata["skill_selection"]["max_turns"] = max_turns
            result.metadata["skill_selection"]["recon_enabled"] = False
        if full_coverage:
            if max_batches is not None:
                result.status = "error"
                result.error = "Không thể yêu cầu quét đầy đủ và đồng thời giới hạn số batch"
                return result
            cmd += ["--no-max-files-per-agent", "--no-max-batches"]
            result.metadata["coverage_request"] = "all_candidates"
        elif max_batches is not None:
            cmd += ["--max-batches", str(max_batches)]
            result.metadata["batch_limit"] = max_batches
        else:
            result.metadata["coverage_request"] = "agentgg_defaults_limited"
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
            elif re.search(r"\b[1-9]\d* batch\(es\) failed\b", proc.stdout):
                result.status = "partial"
                result.error = "AgentGG báo có batch thất bại; cần chạy tiếp trước khi coi là hoàn tất"
        except subprocess.TimeoutExpired:
            result.status = "timeout"
            result.error = f"Timed out after {timeout}s"
        except FileNotFoundError:
            result.status = "error"
            result.error = "pnpm or npx not found. Install Node.js 18+"
        result.duration_sec = round(time.time() - t0, 2)
        result.findings = self._parse_agentgg(output_dir)
        if result.status == "completed":
            summary_path = Path(output_dir) / "summary.md"
            try:
                summary = summary_path.read_text(encoding="utf-8")
                count = re.search(r"\*\*Files scanned:\*\*\s*(\d+)", summary)
                if not count or int(count.group(1)) == 0:
                    result.status = "partial"
                    result.error = "AgentGG không xác nhận đã quét tệp nào trong báo cáo"
                else:
                    result.metadata["files_scanned"] = int(count.group(1))
            except OSError:
                result.status = "partial"
                result.error = "AgentGG chưa tạo báo cáo tổng hợp để xác nhận phạm vi quét"
        if result.status == "completed" and max_batches is not None:
            result.status = "partial"
            result.error = "AgentGG chạy giới hạn số batch; chưa xác minh độ phủ toàn bộ mã"
        return result

    def run_shannon(self, target: str, output_dir: str,
                    base_url: str = "", api_key: str = "",
                    model: str = "", timeout: int = 600,
                    repo_path: str = "") -> EngineResult:
        result = EngineResult(engine="shannon")
        t0 = time.time()
        is_url = str(target).startswith("http://") or str(target).startswith("https://")
        if not is_url or not repo_path or not Path(repo_path).exists():
            result.status = "error"
            result.error = "Shannon cần URL ứng dụng và đường dẫn mã nguồn tương ứng"
            return result
        cmd = ["npx", "--yes", "@keygraph/shannon", "start", "-u", target,
               "-r", repo_path, "-o", output_dir, "--follow"]
        if os.name == "nt":
            import shutil
            node = shutil.which("node")
            npm_cli = Path(node).parent / "node_modules" / "npm" / "bin" / "npx-cli.js" if node else None
            if npm_cli and npm_cli.is_file():
                cmd = [node, str(npm_cli), *cmd[1:]]

        env = dict(os.environ)
        if base_url:
            env["SHANNON_AI_BASE_URL"] = base_url
            env["OPENAI_BASE_URL"] = base_url
        if api_key:
            env["SHANNON_AI_API_KEY"] = api_key
            env["OPENAI_API_KEY"] = api_key
        if model:
            env["SHANNON_AI_MODEL"] = model

        # Shannon 3.x không chạy trực tiếp trên Windows. Người vận hành có
        # thể chọn WSL và một models.json riêng cho mô hình ngoài danh mục.
        distro = env.get("AEGIS_SHANNON_WSL_DISTRO", "").strip()
        models_config = env.get("AEGIS_SHANNON_MODELS_CONFIG", "").strip()
        custom_model = env.get("AEGIS_SHANNON_MODEL", "").strip()
        if custom_model:
            env["SHANNON_AI_MODEL"] = custom_model
        if models_config and not Path(models_config).is_file():
            result.status = "error"
            result.error = "Không tìm thấy tệp cấu hình mô hình Shannon"
            return result
        if distro:
            if os.name != "nt":
                result.status = "error"
                result.error = "Tùy chọn WSL chỉ hỗ trợ máy chủ Windows"
                return result

            def wsl_path(value: str) -> str:
                path = PureWindowsPath(str(Path(value).resolve()))
                if not path.drive or not path.drive.endswith(":"):
                    raise ValueError("WSL cần đường dẫn thuộc ổ đĩa Windows")
                return "/mnt/" + path.drive[0].lower() + "/" + "/".join(path.parts[1:])

            try:
                Path(output_dir).mkdir(parents=True, exist_ok=True)
                cmd = ["wsl", "-d", distro]
                wsl_user = env.get("AEGIS_SHANNON_WSL_USER", "").strip()
                if wsl_user:
                    cmd += ["-u", wsl_user]
                cmd += ["--", "npx", "--yes",
                       "--package=node@22", "--package=@keygraph/shannon",
                       "shannon", "start", "-u", target, "-r", wsl_path(repo_path),
                       "-o", wsl_path(output_dir), "--follow"]
                if models_config:
                    cmd += ["--models-config", wsl_path(models_config)]
            except (OSError, ValueError) as exc:
                result.status = "error"
                result.error = str(exc)
                return result
            # Các biến chứa khóa không xuất hiện trong dòng lệnh.
            names = ("SHANNON_AI_BASE_URL", "SHANNON_AI_API_KEY", "SHANNON_AI_MODEL")
            existing = [part for part in env.get("WSLENV", "").split(":") if part]
            existing_names = {part.split("/", 1)[0] for part in existing}
            env["WSLENV"] = ":".join(existing + [name for name in names if name not in existing_names])
            if "SHANNON_AI_BASE_URL" in env:
                env["SHANNON_AI_BASE_URL"] = re.sub(
                    r"^(https?://)(?:localhost|127\.0\.0\.1)(?=[:/]|$)",
                    r"\1host.docker.internal", env["SHANNON_AI_BASE_URL"], flags=re.I,
                )
            result.metadata["runtime"] = "wsl"
        elif models_config:
            cmd += ["--models-config", models_config]

        try:
            proc = subprocess.run(cmd, capture_output=True,
                                  text=True, timeout=timeout,
                                  cwd=str(self.project_root), env=env)
            result.raw_output = proc.stdout[-3000:].replace(api_key, "[REDACTED]") if api_key else proc.stdout[-3000:]
            result.status = "completed" if proc.returncode == 0 else "error"
            if proc.returncode != 0:
                error = (proc.stderr or proc.stdout or "")[-1000:]
                result.error = error.replace(api_key, "[REDACTED]") if api_key else error
        except subprocess.TimeoutExpired:
            result.status = "timeout"
            result.error = f"Timed out after {timeout}s"
        except FileNotFoundError:
            result.status = "error"
            result.error = "npx not found. Install Node.js 18+"
        result.duration_sec = round(time.time() - t0, 2)
        result.findings = self._parse_shannon(output_dir)
        # Báo cáo không đọc được hoặc không có finding vẫn cần kiểm tra thủ công.
        if result.status == "completed":
            markdown = next(Path(output_dir).rglob("Security-Assessment-Report.md"), None)
            if markdown is not None:
                result.metadata["report_path"] = str(markdown)
            if not result.findings:
                result.status = "partial"
                result.error = "Chưa chuẩn hóa được báo cáo Shannon; không thể khẳng định không có cảnh báo"
        return result

    def _parse_semgrep(self, output_dir: str) -> list:
        findings = []
        p = Path(output_dir) / "semgrep.json"
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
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
            except (OSError, UnicodeError, json.JSONDecodeError, KeyError):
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
                            # A described PoC is not evidence of successful execution.
                            "confidence": 0.5,
                            "triage_status": "needs-review",
                            "vuln_type": v.get("type") or v.get("cwe") or "DYNAMIC_PENTEST",
                            "description": v.get("description", ""),
                            "exploit": poc,
                            "request": v.get("request", ""),
                            "response": v.get("response", ""),
                        })
                except (json.JSONDecodeError, KeyError):
                    pass
                break
        if findings:
            return findings
        for report in out.rglob("Security-Assessment-Report.md"):
            try:
                text = report.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
            # Chỉ đọc mục báo thành công; mục thất bại và phần tóm tắt không
            # chứng minh khai thác. Vẫn cần người xem đối chiếu nguồn báo cáo.
            for section in re.split(r"(?m)^##\s+", text)[1:]:
                heading, _, body = section.partition("\n")
                if heading.strip().lower() != "successfully exploited vulnerabilities":
                    continue
                for entry in re.split(r"(?m)^###\s+", body)[1:]:
                    title_line, _, detail = entry.partition("\n")
                    match = re.match(r"([A-Z]+-VULN-\d+)\s*:\s*(.+)", title_line.strip())
                    if not match:
                        continue
                    location = re.search(r"(?im)^\s*[-*]?\s*\*\*Vulnerable location:\*\*\s*(.+)$", detail)
                    severity = re.search(r"(?im)^\s*[-*]?\s*\*\*Severity:\*\*\s*(\w+)", detail)
                    findings.append({
                        "id": match.group(1), "rule_id": match.group(1),
                        "title": match.group(2).strip(),
                        "severity": severity.group(1).lower() if severity else "medium",
                        "file": "", "line": 0, "confidence": 0.5,
                        "triage_status": "needs-review", "vuln_type": "DYNAMIC_PENTEST",
                        "description": detail.strip(),
                        "dynamic_location": location.group(1).strip() if location else "",
                        "report_path": str(report),
                    })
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
                  exclude_globs: Sequence[str] = (),
                  no_git_ignore: bool = False) -> EngineResult:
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
                semgrep_no_git_ignore=no_git_ignore,
            )
            scan_result = ScanPipelineService().run(request)
            result.metadata["files_scanned"] = scan_result.scan_result.files_scanned
            result.metadata["engine_details"] = scan_result.workflow_metadata
            reports = sorted(out_dir.glob("aegis_sast_report_*.json"))
            if not reports:
                result.status = "error"
                result.error = "core scan produced no report"
            else:
                data = json.loads(reports[-1].read_text(encoding="utf-8"))
                result.metadata["report_path"] = str(reports[-1])
                result.findings = self._parse_aegis(data)
                if scan_result.workflow_metadata.get("scan_fallback"):
                    result.status = "partial"
                    result.error = "Semgrep không hoàn tất; đã chạy fallback, cần xem engine_details"
                elif scan_result.workflow_metadata.get("cross_file_error"):
                    result.status = "partial"
                    result.error = "Phân tích liên tệp lỗi; cần xem engine_details"
                else:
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
