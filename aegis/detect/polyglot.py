"""Polyglot repository profiler and multi-language static security detector.

Extends Aegis-SAST beyond Python and Java to cover JS/TS/React, Go, PHP, C/C++, C#, Ruby, Rust,
Dockerfile, Kubernetes YAML, Terraform, and hardcoded secrets across all file types.
"""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from ..ir.models import Finding

SUPPORTED_LANGUAGES = {
    "auto",
    "all",
    "python",
    "java",
    "javascript",
    "typescript",
    "go",
    "php",
    "c",
    "cpp",
    "csharp",
    "ruby",
    "rust",
    "iac",
}

_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    "build",
    "dist",
    ".next",
    ".pytest_cache",
    "vendor",
}

EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".java": "java",
    ".kt": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".php": "php",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".rs": "rust",
    ".yaml": "iac",
    ".yml": "iac",
    ".tf": "iac",
}

_TEST_DIR_PARTS = {"tests", "test", "__tests__", "spec", "specs", "mocks", "fixtures", "testdata"}
_TEST_FILE_RE = re.compile(r"(?:^test_.*|_test\.[^.]+|\.test\.[^.]+|\.spec\.[^.]+|mock_.*)$", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"(?:example|dummy|sample|changeme|placeholder|your[_-]|test[_-]?key|xxxx|12345)", re.IGNORECASE)


_AUX_DIR_PARTS = {"docs", "doc", "documentation", "examples", "example", "samples", "sample", "demo", "demos",
                  "benchmarks", "benchmark", "tutorials", "cookbook"}


def is_auxiliary_path(rel_path: str) -> bool:
    """Docs, examples, demos and benchmarks: still reported, but ranked after product code for the AI budget."""
    parts = Path(rel_path.replace("\\", "/")).parts
    return any(p.lower() in _AUX_DIR_PARTS for p in parts[:-1])


def is_test_path(rel_path: str) -> bool:
    parts = Path(rel_path.replace("\\", "/")).parts
    if any(p.lower() in _TEST_DIR_PARTS for p in parts[:-1]):
        return True
    return bool(parts and _TEST_FILE_RE.search(parts[-1]))


def _file_language(path: Path) -> str | None:
    name_low = path.name.lower()
    if name_low == "dockerfile" or name_low.startswith("dockerfile."):
        return "iac"
    return EXT_TO_LANG.get(path.suffix.lower())


def profile_repository(target: Path) -> dict[str, int]:
    """Return file counts per detected programming/IaC language."""
    counts: Counter[str] = Counter()
    for p in Path(target).rglob("*"):
        if not p.is_file() or (set(p.parts) & _SKIP_DIRS):
            continue
        lang = _file_language(p)
        if lang:
            counts[lang] += 1
    return dict(counts.most_common())


# Rule definitions: (langs, rule_id, cwe, severity, regex, message)
_POLYGLOT_RULES: list[tuple[set[str], str, str, str, re.Pattern[str], str]] = [
    # JavaScript / TypeScript / React / Node.js
    (
        {"javascript", "typescript"},
        "aegis-poly-js-xss-innerhtml",
        "CWE-79",
        "HIGH",
        re.compile(r"\b(?:dangerouslySetInnerHTML|innerHTML\s*=|outerHTML\s*=|document\.write\s*\()"),
        "Unescaped HTML injection sink (XSS risk in JS/TS/React).",
    ),
    (
        {"javascript", "typescript"},
        "aegis-poly-js-cmdi",
        "CWE-78",
        "CRITICAL",
        re.compile(r"\b(?:child_process\.exec|execSync|spawnSync)\s*\([^)]*(?:\$\{|\+|req\.|params\.|query\.)"),
        "OS command execution with dynamic input in Node.js (Command Injection).",
    ),
    (
        {"javascript", "typescript"},
        "aegis-poly-js-eval",
        "CWE-94",
        "CRITICAL",
        re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runInNewContext\s*\()"),
        "Dynamic JavaScript code execution via eval()/Function().",
    ),
    (
        {"javascript", "typescript"},
        "aegis-poly-js-sqli",
        "CWE-89",
        "CRITICAL",
        re.compile(r"(?:query|execute)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{", re.IGNORECASE),
        "SQL query constructed with template literal interpolation (SQL Injection).",
    ),
    (
        {"javascript", "typescript"},
        "aegis-poly-js-tls-disabled",
        "CWE-295",
        "MEDIUM",
        re.compile(r"rejectUnauthorized\s*:\s*false"),
        "TLS certificate verification disabled (rejectUnauthorized: false).",
    ),
    # Go
    (
        {"go"},
        "aegis-poly-go-cmdi",
        "CWE-78",
        "CRITICAL",
        re.compile(r'exec\.Command\s*\(\s*"(?:sh|bash|cmd)"\s*,\s*"(?:-c|/C)"'),
        "Shell invocation via exec.Command (verify arguments are not attacker-controlled).",
    ),
    (
        {"go"},
        "aegis-poly-go-sqli",
        "CWE-89",
        "CRITICAL",
        re.compile(r"""fmt\.Sprintf\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)[^"]*%[sv]""", re.IGNORECASE),
        "SQL query formatted via fmt.Sprintf instead of parameterized placeholders.",
    ),
    (
        {"go"},
        "aegis-poly-go-tls-skip",
        "CWE-295",
        "MEDIUM",
        re.compile(r"InsecureSkipVerify\s*:\s*true"),
        "TLS certificate validation bypassed (InsecureSkipVerify: true).",
    ),
    # PHP
    (
        {"php"},
        "aegis-poly-php-rce",
        "CWE-78",
        "CRITICAL",
        re.compile(r"\b(?:system|shell_exec|exec|passthru|eval)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)"),
        "Direct OS/code execution from PHP superglobal input.",
    ),
    (
        {"php"},
        "aegis-poly-php-deser",
        "CWE-502",
        "HIGH",
        re.compile(r"\bunserialize\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)"),
        "Unsafe PHP unserialize() on untrusted request data.",
    ),
    # C / C++
    (
        {"c", "cpp"},
        "aegis-poly-c-buffer-overflow",
        "CWE-120",
        "HIGH",
        re.compile(r"\b(?:gets|strcpy|strcat|sprintf)\s*\("),
        "Unbounded C string/buffer operation (Buffer Overflow risk).",
    ),
    (
        {"c", "cpp"},
        "aegis-poly-c-system",
        "CWE-78",
        "HIGH",
        re.compile(r"\bsystem\s*\("),
        "OS command execution via C system().",
    ),
    # Rust / C# / Ruby
    (
        {"rust"},
        "aegis-poly-rust-cmdi",
        "CWE-78",
        "HIGH",
        re.compile(r"""Command::new\s*\(\s*"(?:sh|bash)"\s*\)"""),
        "Shell invocation via Rust std::process::Command.",
    ),
    (
        {"csharp"},
        "aegis-poly-cs-sqli",
        "CWE-89",
        "CRITICAL",
        re.compile(r"""SqlCommand\s*\([^)]*(?:SELECT|INSERT|UPDATE|DELETE)[^)]*\+""", re.IGNORECASE),
        "Concatenated SQL query in C# SqlCommand.",
    ),
    (
        {"ruby"},
        "aegis-poly-rb-rce",
        "CWE-78",
        "CRITICAL",
        re.compile(r"\b(?:system|eval)\s*\([^)]*params\["),
        "Command or code execution from Ruby params[].",
    ),
    # IaC (Dockerfile, Kubernetes YAML, Terraform)
    (
        {"iac"},
        "aegis-poly-iac-privileged",
        "CWE-250",
        "HIGH",
        re.compile(r"^\s*privileged\s*:\s*true\b"),
        "Container configured with privileged: true (root host escalation risk).",
    ),
    (
        {"iac"},
        "aegis-poly-iac-host-network",
        "CWE-284",
        "MEDIUM",
        re.compile(r"^\s*(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b"),
        "Kubernetes workload shares host namespace (hostNetwork/hostPID/hostIPC).",
    ),
    (
        {"iac"},
        "aegis-poly-iac-docker-root",
        "CWE-250",
        "MEDIUM",
        re.compile(r"^\s*USER\s+(?:root|0)\s*$", re.IGNORECASE),
        "Dockerfile explicitly runs container process as root.",
    ),
    (
        {"iac"},
        "aegis-poly-iac-open-cidr",
        "CWE-284",
        "MEDIUM",
        re.compile(r"""cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]"""),
        "Terraform security group allows unrestricted 0.0.0.0/0 access.",
    ),
]

_SECRET_RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "aegis-secret-aws-key",
        "CWE-798",
        "CRITICAL",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Hardcoded AWS Access Key ID detected.",
    ),
    (
        "aegis-secret-github-token",
        "CWE-798",
        "CRITICAL",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
        "Hardcoded GitHub Personal Access Token detected.",
    ),
    (
        "aegis-secret-private-key",
        "CWE-798",
        "CRITICAL",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Private cryptographic key material committed to source code.",
    ),
    (
        "aegis-secret-generic-assignment",
        "CWE-798",
        "HIGH",
        re.compile(
            r"""\b(?:api_key|secret_key|jwt_secret|client_secret|access_token)\s*[:=]\s*["'][A-Za-z0-9_\-\/+=]{16,}["']""",
            re.IGNORECASE,
        ),
        "Hardcoded API secret or credential literal detected.",
    ),
]


def scan_polyglot(
    target: Path,
    *,
    requested_language: str | None = None,
    include_tests: bool = False,
    max_findings: int = 250,
) -> list[Finding]:
    """Run multi-language pattern, IaC, and secret checks across all supported files."""
    root = Path(target).resolve()
    only_lang = (
        None
        if not requested_language or requested_language in {"auto", "all"}
        else requested_language.lower()
    )
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    for p in root.rglob("*"):
        if len(findings) >= max_findings:
            break
        if not p.is_file() or (set(p.parts) & _SKIP_DIRS):
            continue
        if p.name.endswith(".min.js") or p.stat().st_size > 1_000_000:
            continue
        lang = _file_language(p)
        if not lang:
            continue
        if only_lang and lang != only_lang:
            continue
        rel = str(p.relative_to(root)).replace("\\", "/")
        if not include_tests and is_test_path(rel):
            continue

        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        lang_rules = [r for r in _POLYGLOT_RULES if lang in r[0]]
        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "/*", "*", "<!--")):
                continue
            if lang != "iac" and stripped.startswith("#"):
                continue

            for _, rule_id, cwe, sev, regex, msg in lang_rules:
                if regex.search(line):
                    key = (rel, idx, cwe)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        Finding(
                            file=rel,
                            line=idx,
                            cwe=cwe,
                            rule_id=rule_id,
                            engine=f"polyglot-{lang}",
                            message=msg,
                            severity=sev.lower(),
                            origin="detector",
                        )
                    )
                    if len(findings) >= max_findings:
                        break

            if len(findings) >= max_findings:
                break

            # Secret detection across all supported languages & configs
            for rule_id, cwe, sev, regex, msg in _SECRET_RULES:
                if regex.search(line) and not _PLACEHOLDER_RE.search(line):
                    key = (rel, idx, cwe)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        Finding(
                            file=rel,
                            line=idx,
                            cwe=cwe,
                            rule_id=rule_id,
                            engine="polyglot-secrets",
                            message=msg,
                            severity=sev.lower(),
                            origin="detector",
                        )
                    )
                    break

    return findings
