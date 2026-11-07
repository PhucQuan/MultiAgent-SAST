"""Discovery Agent — Actively searches for vulnerabilities in high-entropy
code regions NOT flagged by the deterministic rule engine.

Inspired by Code-Augur (arXiv:2606.18619): agent reads code, infers
security invariants, identifies violations pattern-based tools miss.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..schemas.state import GraphState

DISCOVERY_PROMPT = """\
You are a security vulnerability discovery agent. You are given a code snippet
from a Python application. Identify potential security vulnerabilities that
pattern-based tools (like Semgrep) might have MISSED.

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
      "sink_function": "dangerous function",
      "recommendation": "How to fix"
    }
  ],
  "security_invariants": ["invariant 1", "invariant 2"],
  "is_likely_secure": false
}
"""


def discovery_node(state: GraphState) -> GraphState:
    """LangGraph node: run Discovery Agent on entropy-ranked targets."""
    new_state = state.model_copy(deep=True)
    targets: List[Dict[str, Any]] = state.discovery_targets

    if not targets:
        new_state.discovery_metadata["skipped"] = True
        new_state.discovery_metadata["reason"] = "No entropy targets available"
        return new_state

    findings_found: List[Dict[str, Any]] = []
    files_analyzed = 0
    total_tokens_used = 0

    try:
        from ..llm.openai_compatible_client import chat_completion
        from ..config import get_settings
        settings = get_settings()
    except ImportError:
        new_state.discovery_metadata["skipped"] = True
        new_state.discovery_metadata["reason"] = "LLM client not available"
        return new_state

    for target in targets[:5]:
        file_path = target.get("file_path", "")
        line_start = int(target.get("line_start", 0))
        line_end = int(target.get("line_end", 0))
        func_name = target.get("function", "unknown")
        risk_score = target.get("risk_score", 0.0)

        try:
            code = _read_code_region(file_path, line_start, line_end)
        except (OSError, ValueError):
            continue
        if not code.strip():
            continue
        files_analyzed += 1

        prompt = (
            f"## Code to Analyze\n"
            f"File: {file_path}\n"
            f"Function: {func_name}\n"
            f"Entropy Risk Score: {risk_score}\n\n"
            f"```python\n{code}\n```\n\n"
            f"{DISCOVERY_PROMPT}"
        )

        try:
            response, tokens = chat_completion(
                messages=[
                    {"role": "system", "content":
                     "You are an expert security researcher finding "
                     "vulnerabilities that pattern-based tools miss."},
                    {"role": "user", "content": prompt},
                ],
                model=settings.model_auditor,
                temperature=0.2,
                max_tokens=2048,
            )
            total_tokens_used += tokens
        except Exception as e:
            new_state.discovery_metadata.setdefault("errors", []).append(
                f"{func_name}: {e}"
            )
            continue

        parsed = _parse_discovery_response(response)
        if parsed:
            for vuln in parsed.get("vulnerabilities", []):
                vuln["discovered_by"] = "entropy_guided_agent"
                vuln["source_function"] = func_name
                vuln["source_file"] = file_path
                vuln["entropy_score"] = risk_score
                findings_found.append(vuln)

    new_state.discovery_findings = findings_found
    new_state.discovery_metadata.update({
        "skipped": False,
        "files_analyzed": files_analyzed,
        "findings_found": len(findings_found),
        "total_tokens_used": total_tokens_used,
        "targets_considered": len(targets),
    })
    new_state.record_policy(
        f"discovery:files={files_analyzed},"
        f"findings={len(findings_found)},tokens={total_tokens_used}"
    )
    return new_state


def _read_code_region(
    file_path: str, line_start: int, line_end: int, context_lines: int = 5
) -> str:
    """Read a code region with context lines."""
    path = Path(file_path)
    if not path.exists():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(0, line_start - 1 - context_lines)
    end = min(len(lines), line_end + context_lines)
    return "\n".join(lines[start:end])


def _parse_discovery_response(response: str) -> Optional[Dict[str, Any]]:
    """Parse JSON from LLM response, handling markdown fences."""
    text = response.strip()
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
                pass
    return None