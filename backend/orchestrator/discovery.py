"""Entropy-guided active discovery layer (optional, LLM-backed).

Uses the deterministic Shannon-entropy scorer
(``aegis_sast.analysis.entropy_scoring``) to rank the highest-uncertainty
code regions that the deterministic engines did NOT flag, then asks an LLM
to hunt for logic flaws / auth bypasses / IDOR patterns in exactly those
regions.

Design rules:
- The entropy ranking is LLM-free and deterministic (reproducible).
- Regions already covered by an existing finding are skipped (no wasted
  tokens re-asking about known issues).
- The LLM call is lazy-imported through the shared OpenAI-compatible client
  (``ai.llm.openai_compatible_client``); if no LLM is configured the layer
  reports ``skipped`` instead of failing the whole scan.
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DISCOVERY_PROMPT = """\
You are a security vulnerability discovery agent. You are given a code region
that deterministic tools (Semgrep/Aegis rules) did NOT flag. Identify potential
security vulnerabilities that pattern-based tools might have MISSED.

Focus on:
1. Logic vulnerabilities: race conditions, missing auth checks, IDOR patterns
2. Business logic flaws: unauthorized state transitions, missing validation
3. Subtle injection: indirect taint, template injection via config
4. Insecure defaults: hardcoded credentials, debug endpoints

Return ONLY valid JSON:
{
  "vulnerabilities": [
    {
      "type": "VULN_TYPE",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "confidence": 0.0,
      "description": "What it is",
      "evidence": "Specific code pattern",
      "cwe": "CWE-XXX",
      "recommendation": "How to fix"
    }
  ],
  "is_likely_secure": false
}
"""


def _read_code_region(file_path: str, line_start: int, line_end: int,
                      context_lines: int = 6) -> str:
    path = Path(file_path)
    if not path.exists():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(0, line_start - 1 - context_lines)
    end = min(len(lines), max(line_end, line_start) + context_lines)
    code = "\n".join(lines[start:end])
    if len(code) > 6000:
        code = code[:6000] + "\n# ..."
    return code


def _parse_json_response(response: str) -> Optional[Dict[str, Any]]:
    text = (response or "").strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    if fence:
        text = fence.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(0))
            except json.JSONDecodeError:
                return None
    return None


def _is_covered(target: Dict[str, Any],
                covered: Sequence[Tuple[str, int, int]]) -> bool:
    """True when an existing finding already covers this region."""
    try:
        t_file = str(target.get("file_path") or "").replace("\\", "/")
        t_start = int(target.get("line_start") or 0)
        t_end = int(target.get("line_end") or t_start)
    except (TypeError, ValueError):
        return False
    for file, line, _line_end in covered:
        f = str(file or "").replace("\\", "/")
        if not f or not t_file:
            continue
        if f == t_file or f.endswith(t_file) or t_file.endswith(f):
            if line and (line <= t_end + 5 and (t_start - 5) <= max(line, 0)):
                return True
    return False


def run_entropy_discovery(
    target: str,
    top_k: int = 5,
    covered: Sequence[Tuple[str, int, int]] = (),
    model: str = "",
    base_url: str = "",
    api_key: str = "",
    timeout_sec: int = 240,
) -> Dict[str, Any]:
    """Score the codebase with Shannon entropy and ask the LLM about the top
    uncovered regions. Never raises: problems are reported in the result."""
    result: Dict[str, Any] = {
        "enabled": True,
        "skipped": False,
        "reason": "",
        "files_scored": 0,
        "functions_scored": 0,
        "targets_considered": 0,
        "findings": [],
        "tokens": 0,
        "errors": [],
        "elapsed_sec": 0.0,
    }
    t0 = time.time()
    try:
        from aegis_sast.analysis.entropy_scoring import (
            compute_codebase_entropy)
    except Exception as exc:  # core not importable in this environment
        result.update(skipped=True,
                      reason=f"entropy scorer unavailable: {exc}")
        result["elapsed_sec"] = round(time.time() - t0, 2)
        return result

    try:
        report, targets = compute_codebase_entropy(Path(target),
                                                   top_k=top_k)
    except Exception as exc:
        result.update(skipped=True, reason=f"entropy scoring failed: {exc}")
        result["elapsed_sec"] = round(time.time() - t0, 2)
        return result

    result["files_scored"] = report.metadata.get("total_files_scored", 0)
    result["functions_scored"] = report.metadata.get("total_functions", 0)

    pending = [t for t in targets if not _is_covered(t, covered)][:top_k]
    if not pending:
        result.update(skipped=True,
                      reason="all entropy targets already covered by findings")
        result["elapsed_sec"] = round(time.time() - t0, 2)
        return result

    # Lazy LLM import: discovery is optional and must not require the AI
    # package when the layer is disabled elsewhere.
    try:
        from ai.config import get_settings
        from ai.llm.openai_compatible_client import llm_client
        settings = get_settings()
        if not model:
            model = settings.model_auditor
    except Exception as exc:
        result.update(skipped=True, reason=f"LLM not configured: {exc}")
        result["elapsed_sec"] = round(time.time() - t0, 2)
        return result

    for t in pending:
        file_path = str(t.get("file_path") or "")
        func = str(t.get("function") or "unknown")
        line_start = int(t.get("line_start") or 0)
        line_end = int(t.get("line_end") or line_start)
        risk = t.get("risk_score", 0.0)
        code = _read_code_region(file_path, line_start, line_end)
        if not code.strip():
            continue
        result["targets_considered"] += 1
        prompt = (
            f"## Code to Analyze\nFile: {file_path}\nFunction: {func}\n"
            f"Entropy Risk Score: {risk}\n\n```python\n{code}\n```\n\n"
            f"{DISCOVERY_PROMPT}"
        )
        try:
            out = llm_client.call_with_fallback(
                model=model,
                messages=[
                    {"role": "system", "content":
                     "You are an expert security researcher finding "
                     "vulnerabilities that pattern-based tools miss."},
                    {"role": "user", "content": prompt},
                ],
                temperature=0.2,
                max_tokens=2048,
            )
            usage = out.get("usage") or {}
            result["tokens"] += int(
                (usage.get("input_tokens") or 0)
                + (usage.get("output_tokens") or 0))
            if out.get("llm_failed"):
                result["errors"].append(f"{func}: {out.get('error')}")
                continue
            response = out.get("content") or ""
        except Exception as exc:
            result["errors"].append(f"{func}: {exc}")
            continue
        parsed = _parse_json_response(response)
        if not parsed:
            result["errors"].append(f"{func}: unparsable LLM response")
            continue
        for vuln in parsed.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vuln.update({
                "discovered_by": "entropy_agent",
                "source_function": func,
                "source_file": file_path,
                "entropy_score": risk,
            })
            result["findings"].append(vuln)

    result["elapsed_sec"] = round(time.time() - t0, 2)
    return result
