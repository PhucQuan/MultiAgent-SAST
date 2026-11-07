"""Convert an AgentGG scan output directory into an Aegis-compatible JSON report.

AgentGG (the agentic detection core in core-v2) writes:
  <out>/summary.md          - run metadata + per-finding one-liners
  <out>/findings/*.md       - one markdown file per finding with structured
                              header fields (Agent, File, Lines, Severity,
                              CVSS, Validation) and sections (Validation,
                              Summary, Details, PoC, Impact, Suggested fix).

This adapter parses the finding files, maps each AgentGG agent slug to an
Aegis family, extracts the benchmark case id from the benchmark file name
(BenchmarkTestXXXXX_*.py), and emits a report in the shape consumed by
score_owasp_benchmark.py: {"findings": [{"type": FAMILY, "file": ..., ...}]}.

AgentGG's validation verdict is carried as `triage_status` so the scorer's
`visible` / `high-confidence` modes work on the agentic pipeline:
    confirmed -> confirmed | false-positive/out-of-scope -> suppressed
    uncertain -> needs-review | unvalidated -> untriaged
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

AGENT_TO_FAMILY: dict[str, str] = {
    # COMMAND_INJECTION
    "command-injection": "COMMAND_INJECTION",
    "python-command-injection": "COMMAND_INJECTION",
    "bash-code-injection": "COMMAND_INJECTION",
    "perl-code-injection": "COMMAND_INJECTION",
    "jndi-injection": "COMMAND_INJECTION",
    "jvm-expression-injection": "COMMAND_INJECTION",
    "rce": "COMMAND_INJECTION",
    # PATH_TRAVERSAL
    "path-traversal": "PATH_TRAVERSAL",
    "zip-slip": "PATH_TRAVERSAL",
    "fs-write-symlink-boundary": "PATH_TRAVERSAL",
    "jvm-file-write-path": "PATH_TRAVERSAL",
    # INSECURE_DESERIALIZATION
    "python-unsafe-deserialization": "INSECURE_DESERIALIZATION",
    "unsafe-deserialization": "INSECURE_DESERIALIZATION",
    "php-magic-methods-pop": "INSECURE_DESERIALIZATION",
    # SQL_INJECTION
    "py-sql-raw": "SQL_INJECTION",
    "js-sql-raw": "SQL_INJECTION",
    "php-sql-raw": "SQL_INJECTION",
    "rb-sql-raw": "SQL_INJECTION",
    "rs-sql-raw": "SQL_INJECTION",
    "jvm-sql-raw": "SQL_INJECTION",
    "go-sql-raw": "SQL_INJECTION",
    "dotnet-sql-raw": "SQL_INJECTION",
    "second-order-sql": "SQL_INJECTION",
    # XPATH_INJECTION
    "xpath-injection": "XPATH_INJECTION",
    # XSS
    "xss": "XSS",
    "dom-xss": "XSS",
    "jvm-server-xss": "XSS",
    "cpp-server-xss": "XSS",
    "py-jinja-xss": "XSS",
    "js-react-unsafe-json-in-html": "XSS",
    "js-vue-unsafe-html": "XSS",
    "nodejs-mustache-xss": "XSS",
    "dangerous-html": "XSS",
    # OPEN_REDIRECT
    "open-redirect": "OPEN_REDIRECT",
    "nodejs-express-lfr": "OPEN_REDIRECT",
    # XXE
    "xxe": "XXE",
}

# Validation verdict -> Aegis triage status (drives scorer modes).
VERDICT_TO_TRIAGE: dict[str, str] = {
    "confirmed": "confirmed",
    "likely": "likely",
    "false-positive": "suppressed",
    "out-of-scope": "suppressed",
    "uncertain": "needs-review",
    "needs-review": "needs-review",
}

FIELD_RE = {
    "agent": re.compile(r"^\*\*Agent:\*\*\s*`?([^`\n]+?)`?\s*$", re.MULTILINE),
    "vuln_class": re.compile(r"^\*\*Vuln class:\*\*\s*`?([^`\n]+?)`?\s*$", re.MULTILINE),
    "file": re.compile(r"^\*\*File:\*\*\s*`?([^`\n]+?)`?\s*$", re.MULTILINE),
    "lines": re.compile(r"^\*\*Lines?:\*\*\s*([0-9]+)", re.MULTILINE),
    "confidence": re.compile(r"^\*\*Confidence:\*\*\s*([0-9]+)\s*%", re.MULTILINE),
    "severity": re.compile(r"^\*\*Severity:\*\*\s*([A-Z]+)", re.MULTILINE),
    "score": re.compile(r"^\*\*CVSS:\*\*\s*([0-9.]+)", re.MULTILINE),
    "validation": re.compile(r"^\*\*Validation:\*\*\s*`?([^`\n]+?)`?\s*$", re.MULTILINE),
}
TITLE_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
SECTION_RE = re.compile(r"^###\s+(.+?)\s*$", re.MULTILINE)
CASE_ID_RE = re.compile(r"BenchmarkTest(\d+)", re.IGNORECASE)


def canonicalize_case_id(name: str) -> str | None:
    """BenchmarkTest00001_TRUE.py -> BenchmarkTest00001."""
    match = CASE_ID_RE.search(name or "")
    if not match:
        return None
    return f"BenchmarkTest{int(match.group(1))}"


def split_sections(text: str) -> dict[str, str]:
    """Split a finding body into its ### sections (lower-cased keys)."""
    sections: dict[str, str] = {}
    matches = list(SECTION_RE.finditer(text))
    for i, match in enumerate(matches):
        start = match.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        sections[match.group(1).strip().lower()] = text[start:end].strip()
    return sections


def parse_finding(path: Path) -> dict[str, Any] | None:
    """Parse one AgentGG finding markdown file into a flat dict."""
    text = path.read_text(encoding="utf-8", errors="replace")
    fields: dict[str, str] = {}
    for key, pattern in FIELD_RE.items():
        match = pattern.search(text)
        if match:
            fields[key] = match.group(1).strip()
    if not fields.get("file"):
        return None

    title_match = TITLE_RE.search(text)
    title = title_match.group(1).strip() if title_match else path.stem

    sections = split_sections(text)
    validation = fields.get("validation", "").strip().lower()
    verdict = validation or sections.get("validation", "")[:80]
    verdict_match = re.search(
        r"\b(confirmed|false-positive|out-of-scope|uncertain|likely|needs-review)\b",
        verdict,
        re.IGNORECASE,
    )
    verdict = verdict_match.group(1).lower() if verdict_match else ""

    return {
        "title": title,
        "agent": fields.get("agent", "").strip(),
        "vuln_class": fields.get("vuln_class", "").strip(),
        "file": fields.get("file").strip(),
        "line": int(fields["lines"]) if fields.get("lines") else None,
        "confidence": int(fields["confidence"]) if fields.get("confidence") else None,
        "severity": (fields.get("severity", "").upper() or None),
        "score": float(fields["score"]) if fields.get("score") else None,
        "validation": verdict or None,
        "summary": sections.get("summary", ""),
        "details": sections.get("details", ""),
        "poc": sections.get("poc", ""),
        "impact": sections.get("impact", ""),
        "suggested_fix": sections.get("suggested fix", ""),
    }


def convert(agentgg_out: Path, families: set[str] | None) -> dict[str, Any]:
    """Convert one AgentGG output directory into an Aegis report dict."""
    findings_dir = agentgg_out / "findings"
    if not findings_dir.is_dir():
        raise FileNotFoundError(f"No findings/ directory under {agentgg_out}")

    findings: list[dict[str, Any]] = []
    skipped_unmapped: list[str] = []
    for path in sorted(findings_dir.glob("*.md")):
        parsed = parse_finding(path)
        if parsed is None:
            continue
        family = AGENT_TO_FAMILY.get(parsed["agent"])
        if family is None:
            if families is not None:
                # Curated family filter active (e.g. 4-family benchmark)
                skipped_unmapped.append(f"{parsed['agent']} -> {parsed['file']}")
                continue
            # Universal mode: keep any vulnerability using vuln_class or agent slug
            raw = parsed.get("vuln_class") or parsed.get("agent") or "OTHER"
            family = raw.strip().replace("-", "_").upper()
        elif families and family not in families:
            continue

        verdict = parsed["validation"] or ""
        findings.append(
            {
                "id": path.stem,
                "type": family,
                "rule": parsed["agent"],
                "file": parsed["file"],
                "case_id": canonicalize_case_id(parsed["file"]),
                "line": parsed["line"],
                "severity": parsed["severity"],
                "score": parsed["score"],
                "confidence": parsed["confidence"],
                "triage_status": VERDICT_TO_TRIAGE.get(verdict, "untriaged"),
                "validation": verdict or None,
                "message": parsed["title"],
                "evidence": {
                    "summary": parsed["summary"],
                    "details": parsed["details"],
                    "poc": parsed["poc"],
                    "impact": parsed["impact"],
                    "suggested_fix": parsed["suggested_fix"],
                },
            }
        )

    return {
        "report": "aegis-sast",
        "source": "agentgg",
        "source_dir": str(agentgg_out),
        "agentgg_summary": (
            (agentgg_out / "summary.md").read_text(encoding="utf-8", errors="replace")
            if (agentgg_out / "summary.md").exists()
            else ""
        ),
        "skipped_unmapped_agents": skipped_unmapped,
        "findings": findings,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Convert an AgentGG scan output directory into an Aegis JSON report.",
    )
    parser.add_argument(
        "--agentgg-out",
        type=Path,
        required=True,
        help="AgentGG output directory containing findings/.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output JSON path. Defaults to <agentgg-out>.parent/<stem>_aegis_report.json.",
    )
    parser.add_argument(
        "--families",
        type=str,
        default="COMMAND_INJECTION,PATH_TRAVERSAL,INSECURE_DESERIALIZATION,SQL_INJECTION",
        help="Comma-separated Aegis families to keep (default: the 4 core families).",
    )
    parser.add_argument(
        "--all-families",
        action="store_true",
        help="Keep every agent that has a family mapping, not just the 4 core.",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    families = None
    if not args.all_families:
        families = {
            f.strip().upper().replace("-", "_")
            for f in args.families.split(",")
            if f.strip()
        }

    report = convert(args.agentgg_out, families)

    output = args.output
    if output is None:
        output = args.agentgg_out.parent / f"{args.agentgg_out.stem}_aegis_report.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    by_family: dict[str, int] = {}
    for finding in report["findings"]:
        by_family[finding["type"]] = by_family.get(finding["type"], 0) + 1
    print(f"Wrote {output} ({len(report['findings'])} findings)")
    for family in sorted(by_family):
        print(f"  {family}: {by_family[family]}")
    print(f"Skipped (unmapped agent): {len(report['skipped_unmapped_agents'])}")
    for item in report["skipped_unmapped_agents"]:
        print(f"  - {item}")


if __name__ == "__main__":
    main()


