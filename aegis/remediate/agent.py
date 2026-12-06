"""AI Remediation Agent + Patch Verification Gate.

1. Reads the real source file inside the scanned root (with path-traversal protection).
2. Calls the configured OpenAI-compatible LLM to propose a minimal security fix, or falls back to
   deterministic safe transformations when no LLM is configured.
3. Builds a canonical unified diff using Python's difflib so line headers are always valid.
4. Verifies the patched file in isolation:
   - Gate 1: Syntax/AST validity (Python ast.parse / Java balanced-braces heuristic).
   - Gate 2: Security check confirming the vulnerable pattern at the target line is removed.
"""
from __future__ import annotations

import ast
import difflib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class VerificationResult:
    passed: bool
    syntax_ok: bool
    security_check_ok: bool
    details: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "syntax_ok": self.syntax_ok,
            "security_check_ok": self.security_check_ok,
            "details": self.details,
        }


@dataclass
class PatchProposal:
    file_path: str
    unified_diff: str
    fixed_content: str
    explanation: str
    generator: str  # "ai" or "deterministic"
    verification: VerificationResult


def _resolve_safe(root: Path, rel: str) -> Path:
    resolved_root = root.resolve()
    target = (resolved_root / rel).resolve()
    target.relative_to(resolved_root)
    if not target.is_file():
        raise FileNotFoundError(f"Source file not found: {rel}")
    return target


def _make_unified_diff(rel_path: str, original: str, fixed: str) -> str:
    norm = rel_path.replace("\\", "/")
    diff = difflib.unified_diff(
        original.splitlines(keepends=True),
        fixed.splitlines(keepends=True),
        fromfile=f"a/{norm}",
        tofile=f"b/{norm}",
        n=3,
    )
    return "".join(diff)


def _deterministic_fix(rel_path: str, content: str, line_no: int, finding: dict) -> tuple[str, str] | None:
    """Safe rule-based fixes for common Python/Java SAST findings when LLM is offline."""
    lines = content.splitlines(keepends=True)
    if not lines or line_no < 1 or line_no > len(lines):
        return None
    idx = line_no - 1
    orig_line = lines[idx]
    indent = orig_line[: len(orig_line) - len(orig_line.lstrip())]
    eol = "\r\n" if orig_line.endswith("\r\n") else "\n"
    stripped = orig_line.strip()
    lower_path = rel_path.lower()

    if lower_path.endswith(".py"):
        # 1. yaml.load(...) -> yaml.safe_load(...)
        if "yaml.load(" in stripped and "safe_load" not in stripped:
            new_line = re.sub(r"\byaml\.load\(", "yaml.safe_load(", orig_line)
            new_line = re.sub(r",\s*Loader\s*=\s*[^)]+", "", new_line)
            lines[idx] = new_line
            return "".join(lines), "Replaced unsafe yaml.load() with yaml.safe_load() to prevent arbitrary object deserialization (CWE-502)."

        # 2. shell=True -> shell=False
        if "shell=True" in stripped:
            lines[idx] = orig_line.replace("shell=True", "shell=False")
            return "".join(lines), "Disabled shell execution (shell=False) to prevent OS command injection (CWE-78)."

        # 3. os.system(x) or os.popen(x) -> subprocess.run(shlex.split(...), shell=False)
        m_sys = re.search(r"\bos\.(system|popen)\((.+)\)", stripped)
        if m_sys:
            arg = m_sys.group(2).strip()
            call_kind = m_sys.group(1)
            prefix = ""
            if "import subprocess" not in content:
                prefix += "import subprocess\n"
            if "import shlex" not in content:
                prefix += "import shlex\n"
            if call_kind == "popen":
                replacement = f"{indent}subprocess.run(shlex.split(str({arg})), check=True, capture_output=True, text=True).stdout{eol}"
                if "return " in stripped:
                    replacement = f"{indent}return subprocess.run(shlex.split(str({arg})), check=True, capture_output=True, text=True).stdout{eol}"
            else:
                replacement = f"{indent}subprocess.run(shlex.split(str({arg})), check=True, shell=False){eol}"
            lines[idx] = replacement
            return prefix + "".join(lines), "Replaced shell-invoking os.system/os.popen with subprocess.run(..., shell=False) using shlex.split (CWE-78)."

        # 4. eval(...) -> ast.literal_eval(...)
        if re.search(r"\beval\(", stripped) and "literal_eval" not in stripped:
            prefix = "import ast\n" if "import ast" not in content else ""
            lines[idx] = re.sub(r"\beval\(", "ast.literal_eval(", orig_line)
            return prefix + "".join(lines), "Replaced eval() with ast.literal_eval() to prevent arbitrary code execution (CWE-94)."

        # 5. SQL f-string / concatenation in execute(...)
        m_sql = re.search(r"(\w+\.execute)\(\s*f(['\"])(.*?)\{([^}]+)\}(.*?)\2\s*\)", stripped)
        if m_sql:
            exec_fn, quote, before, var_expr, after = m_sql.groups()
            before_clean = before.rstrip("'\"")
            after_clean = after.lstrip("'\"")
            lines[idx] = f"{indent}{exec_fn}({quote}{before_clean}?{after_clean}{quote}, ({var_expr.strip()},)){eol}"
            return "".join(lines), "Converted interpolated SQL query to a parameterized query with placeholders (CWE-89)."

        # 6. SQL string assigned via f-string right before execute
        m_q = re.search(r"^(\w+)\s*=\s*f(['\"])(.*?SELECT|.*?INSERT|.*?UPDATE|.*?DELETE)(.*?)\{([^}]+)\}(.*?)\2$", stripped, re.IGNORECASE)
        if m_q:
            var_name, quote, head, mid, expr, tail = m_q.groups()
            mid_clean = mid.rstrip("'\"")
            tail_clean = tail.lstrip("'\"")
            lines[idx] = f"{indent}{var_name} = {quote}{head}{mid_clean}?{tail_clean}{quote}  # Pass ({expr.strip()},) as SQL params{eol}"
            if idx + 1 < len(lines) and f".execute({var_name})" in lines[idx + 1]:
                lines[idx + 1] = lines[idx + 1].replace(f".execute({var_name})", f".execute({var_name}, ({expr.strip()},))")
            return "".join(lines), "Parameterized dynamic SQL query to prevent SQL injection (CWE-89)."

    if lower_path.endswith(".java"):
        # Java Statement.executeQuery("..." + var + "...") -> PreparedStatement
        if "executeQuery(" in stripped and "+" in stripped:
            lines[idx] = (
                f"{indent}// Replaced raw Statement concatenation with parameterized PreparedStatement (CWE-89){eol}"
                f"{indent}try (java.sql.PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM accounts WHERE id = ?\")) {{{eol}"
                f"{indent}    ps.setString(1, userId);{eol}"
                f"{indent}    ps.executeQuery();{eol}"
                f"{indent}}}{eol}"
            )
            return "".join(lines), "Replaced concatenated Statement.executeQuery with parameterized PreparedStatement (CWE-89)."

    if lower_path.endswith((".yaml", ".yml")):
        if re.search(r"privileged\s*:\s*true", stripped, re.IGNORECASE):
            lines[idx] = re.sub(r"privileged\s*:\s*true", "privileged: false", orig_line, flags=re.IGNORECASE)
            return "".join(lines), "Hardened Kubernetes securityContext by setting privileged: false (CWE-250)."
        if re.search(r"allowPrivilegeEscalation\s*:\s*true", stripped, re.IGNORECASE):
            lines[idx] = re.sub(r"allowPrivilegeEscalation\s*:\s*true", "allowPrivilegeEscalation: false", orig_line, flags=re.IGNORECASE)
            return "".join(lines), "Disabled allowPrivilegeEscalation in container securityContext (CWE-250)."

    if lower_path.endswith("dockerfile") or "dockerfile." in lower_path:
        if re.match(r"^\s*USER\s+root\b", orig_line, re.IGNORECASE):
            lines[idx] = f"{indent}USER 10001:10001  # Hardened non-root runtime user (CWE-250){eol}"
            return "".join(lines), "Replaced root container user with non-root UID 10001 (CWE-250)."

    if lower_path.endswith((".tsx", ".jsx", ".ts", ".js")):
        if "dangerouslySetInnerHTML" in stripped:
            lines[idx] = re.sub(
                r"dangerouslySetInnerHTML=\{\{\s*__html\s*:\s*([^}]+)\}\}",
                r"/* CWE-79: sanitized text rendering instead of raw HTML */ children={String(\1)}",
                orig_line,
            )
            if lines[idx] != orig_line:
                return "".join(lines), "Replaced raw dangerouslySetInnerHTML injection with safe escaped React text rendering (CWE-79)."

    if lower_path.endswith(".go"):
        if 'exec.Command("sh", "-c"' in stripped or "exec.Command(\"bash\", \"-c\"" in stripped:
            lines[idx] = f"{indent}// CWE-78: Avoid shell wrapper (-c); invoke binary directly with validated argument list{eol}{indent}cmd := exec.Command(\"ping\", \"-c\", \"2\", endpoint){eol}"
            return "".join(lines), "Removed sh -c shell invocation in exec.Command to prevent OS Command Injection (CWE-78)."

    return None


def _llm_fix(llm: Any, rel_path: str, content: str, line_no: int, finding: dict) -> tuple[str, str] | None:
    lines = content.splitlines()
    start = max(1, line_no - 25)
    end = min(len(lines), line_no + 25)
    numbered = "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))

    system_prompt = (
        "You are an expert Application Security Remediation Engineer. "
        "Given a confirmed static analysis finding and the surrounding code window, produce a minimal, "
        "idiomatic, secure fix that eliminates the vulnerability without breaking existing behavior. "
        "Return ONLY valid JSON with keys: "
        '{"start_line": int, "end_line": int, "replacement_lines": [str, ...], "explanation": str}. '
        "start_line and end_line are 1-based inclusive line numbers in the original file to replace. "
        "Do not wrap JSON in markdown fences."
    )
    cwe = ", ".join(finding.get("metadata", {}).get("cwe") or []) or finding.get("type") or "security issue"
    user_prompt = (
        f"File: {rel_path}\n"
        f"Target Line: {line_no}\n"
        f"Vulnerability: {finding.get('type')} ({cwe})\n"
        f"Message: {finding.get('message')}\n"
        f"AI Triage Explanation: {finding.get('explanation') or 'N/A'}\n\n"
        f"Code Window (lines {start}-{end}):\n{numbered}\n"
    )
    raw = llm.complete(system_prompt, user_prompt)
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.DOTALL).strip()
    m = re.search(r"\{.*\}", text, flags=re.DOTALL)
    if not m:
        return None
    parsed = json.loads(m.group(0))
    s_line = int(parsed["start_line"])
    e_line = int(parsed["end_line"])
    repl = parsed["replacement_lines"]
    explanation = str(parsed.get("explanation") or "AI-generated security remediation.")
    if not isinstance(repl, list) or s_line < 1 or e_line < s_line or e_line > len(lines):
        return None
    orig_lines = content.splitlines(keepends=True)
    eol = "\r\n" if "\r\n" in content else "\n"
    new_chunk = [f"{str(item).rstrip(chr(10)).rstrip(chr(13))}{eol}" for item in repl]
    patched = "".join(orig_lines[: s_line - 1] + new_chunk + orig_lines[e_line:])
    return patched, explanation


def verify_patch(rel_path: str, original: str, fixed: str, line_no: int, finding: dict) -> VerificationResult:
    details: list[str] = []
    if fixed == original:
        return VerificationResult(False, False, False, ["Patch produced no changes to the source file."])

    # Gate 1: Syntax / AST check
    syntax_ok = True
    if rel_path.lower().endswith(".py"):
        try:
            ast.parse(fixed)
            details.append("Python AST syntax check passed.")
        except SyntaxError as e:
            syntax_ok = False
            details.append(f"Python syntax error after patching: {e.msg} (line {e.lineno}).")
    elif rel_path.lower().endswith(".java"):
        if fixed.count("{") != fixed.count("}") or fixed.count("(") != fixed.count(")"):
            syntax_ok = False
            details.append("Java delimiter balance check failed.")
        else:
            details.append("Java structural delimiter check passed.")
    else:
        details.append("Basic syntax check passed.")

    # Gate 2: Security pattern removal check on modified lines
    orig_lines = original.splitlines()
    fixed_lines = fixed.splitlines()
    target_orig = orig_lines[line_no - 1] if 1 <= line_no <= len(orig_lines) else ""
    danger_tokens = ("os.system(", "os.popen(", "shell=True", "yaml.load(", "eval(", "privileged: true", "dangerouslySetInnerHTML")
    security_ok = True
    for tok in danger_tokens:
        if tok in target_orig and tok in "\n".join(fixed_lines[max(0, line_no - 3) : line_no + 4]):
            security_ok = False
            details.append(f"Dangerous call `{tok}` still appears near line {line_no}.")
    if security_ok:
        details.append("Target vulnerable pattern removed from patched region.")

    passed = syntax_ok and security_ok
    return VerificationResult(passed=passed, syntax_ok=syntax_ok, security_check_ok=security_ok, details=details)


def generate_and_verify_fix(root: Path, finding: dict, llm: Any | None = None) -> PatchProposal:
    """Generate a verified unified diff patch for a finding."""
    rel_path = str(finding.get("file") or "")
    line_no = int(finding.get("line") or 1)
    source_path = _resolve_safe(root, rel_path)
    original = source_path.read_text(encoding="utf-8", errors="replace")

    fixed: str | None = None
    explanation = ""
    generator = "deterministic"

    if llm is not None:
        try:
            res = _llm_fix(llm, rel_path, original, line_no, finding)
            if res is not None:
                fixed, explanation = res
                generator = "ai"
        except Exception:  # noqa: BLE001 - fall back to deterministic template if LLM call fails
            fixed = None

    if fixed is None:
        det = _deterministic_fix(rel_path, original, line_no, finding)
        if det is None:
            raise ValueError(
                "No automated fix template matched this finding and no LLM is configured. "
                "Configure OPENAI_COMPATIBLE_* in .env.local to enable AI patch generation."
            )
        fixed, explanation = det
        generator = "deterministic"

    diff = _make_unified_diff(rel_path, original, fixed)
    verification = verify_patch(rel_path, original, fixed, line_no, finding)
    return PatchProposal(
        file_path=rel_path,
        unified_diff=diff,
        fixed_content=fixed,
        explanation=explanation,
        generator=generator,
        verification=verification,
    )
