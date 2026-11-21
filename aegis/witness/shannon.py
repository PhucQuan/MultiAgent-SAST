"""Witness lane: tích hợp Shannon (AGPL-3.0) CHỈ qua tiến trình con + đọc report.

Shannon là pentester động ("không exploit, không report"). Vì giấy phép AGPL, Aegis không chép
code/prompt của Shannon mà chạy nó như chương trình độc lập, rồi đọc báo cáo Markdown mà nó xuất.
Exploit đã được xác nhận => bằng chứng `poc` mạnh nhất, dùng để nâng finding tĩnh lên TRUE_POSITIVE.
Lane này cần ứng dụng đang chạy (URL) + Docker + Node 22; không chạy được trong benchmark tĩnh.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..detect.semgrep import BackendUnavailable
from ..ir.models import Evidence, EvidencePack, Finding, Label, Verdict

_FAMILY_CWE = {"INJ": {"CWE-89", "CWE-78", "CWE-22", "CWE-94", "CWE-502", "CWE-98"}, "XSS": {"CWE-79"},
               "SSRF": {"CWE-918"}, "AUTH": {"CWE-287", "CWE-306"}, "AUTHZ": {"CWE-639", "CWE-862"}}


@dataclass
class ConfirmedExploit:
    vuln_id: str
    family: str
    title: str
    location: str
    severity: str
    body: str


def parse_report(md: str) -> list[ConfirmedExploit]:
    """Đọc mục 'Successfully Exploited Vulnerabilities' của báo cáo Shannon."""
    out: list[ConfirmedExploit] = []
    sections = re.split(r"(?m)^###\s+", md)
    for sec in sections[1:]:
        head, _, body = sec.partition("\n")
        m = re.match(r"([A-Z]+)-VULN-(\d+):\s*(.+)", head.strip())
        if not m:
            continue
        loc = re.search(r"\*\*Vulnerable location:\*\*\s*(.+)", body)
        sev = re.search(r"\*\*Severity:\*\*\s*(\w+)", body)
        out.append(ConfirmedExploit(vuln_id=f"{m.group(1)}-VULN-{m.group(2)}", family=m.group(1),
                                    title=m.group(3).strip(), location=(loc.group(1).strip() if loc else ""),
                                    severity=(sev.group(1).lower() if sev else "high"), body=body[:1500]))
    return out


def _tokens(s: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9_]{4,}", s.lower())} - {"api", "endpoint", "parameter", "param"}


def match_findings(findings: list[Finding], exploits: list[ConfirmedExploit]) -> dict[str, ConfirmedExploit]:
    """Ghép finding tĩnh với exploit đã xác nhận: cùng họ CWE và trùng token (đường dẫn/tham số)."""
    out: dict[str, ConfirmedExploit] = {}
    for f in findings:
        ftok = _tokens(f"{f.file} {f.message} {f.rule_id}")
        for ex in exploits:
            if f.cwe and f.cwe not in _FAMILY_CWE.get(ex.family, set()):
                continue
            if ftok & _tokens(f"{ex.location} {ex.title}"):
                out[f.id] = ex
                break
    return out


def promote(verdict: Verdict, ex: ConfirmedExploit) -> Verdict:
    v = verdict.model_copy(deep=True)
    v.label, v.confidence = Label.TP, 1.0
    v.policy_events.append(f"shannon_confirmed:{ex.vuln_id}")
    v.cited_refs = list({*v.cited_refs, f"shannon:{ex.vuln_id}"})
    return v


def poc_evidence(ex: ConfirmedExploit) -> Evidence:
    return Evidence(kind="poc", ref=f"shannon:{ex.vuln_id}", content=f"{ex.title}\n{ex.location}\n{ex.body}")


class ShannonWitness:
    def __init__(self, shannon_dir: str | Path | None = None, timeout: int = 3600 * 2):
        self.dir = Path(shannon_dir) if shannon_dir else None
        self.timeout = timeout

    def available(self) -> bool:
        return bool(shutil.which("npx") and shutil.which("docker"))

    def run(self, url: str, repo: str) -> subprocess.CompletedProcess:
        if not self.available():
            raise BackendUnavailable("Shannon cần npx (Node 22+) và docker")
        cmd = ["npx", "@keygraph/shannon@latest", "start", "--url", url, "--repo", repo]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, encoding="utf-8")

    @staticmethod
    def enrich(packs: dict[str, EvidencePack], findings: list[Finding], report_md: str) -> dict[str, ConfirmedExploit]:
        matched = match_findings(findings, parse_report(report_md))
        for fid, ex in matched.items():
            packs[fid].items.append(poc_evidence(ex))
        return matched
