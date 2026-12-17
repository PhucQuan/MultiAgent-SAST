from __future__ import annotations

import re

from ..ir.models import Finding

_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "low"}
# Semgrep marks some code-quality rules as ERROR; they are not security findings, so they never rank above low.
_NON_SECURITY = re.compile(r"(^|[./-])(best-practice|correctness|maintainability|performance|portability|compatibility)([./-]|$)", re.I)


def _severity(level: str, rid: str, props: dict, cwe: str) -> str:
    tags = " ".join(str(t) for t in props.get("tags", []) or [])
    if not cwe and "security" not in tags.lower() and (_NON_SECURITY.search(rid) or _NON_SECURITY.search(tags)):
        return "low"
    return _SEV.get(level, "medium")


def _cwe(props: dict, tags: list[str]) -> str:
    for t in list(tags) + [str(c) for c in props.get("cwe", []) or []]:
        m = re.search(r"CWE[-_ ]?(\d+)", str(t), re.I)
        if m:
            return f"CWE-{m.group(1)}"
    return ""


def parse_sarif(doc: dict, engine: str) -> list[Finding]:
    out: list[Finding] = []
    for run in doc.get("runs", []):
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rid = res.get("ruleId", "")
            rule = rules.get(rid, {})
            props = rule.get("properties", {})
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            region = loc.get("region", {})
            level = res.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
            cwe = _cwe(props, props.get("tags", []))
            out.append(Finding(
                engine=engine, rule_id=rid, cwe=cwe,
                severity=_severity(level, rid, props, cwe),
                file=loc.get("artifactLocation", {}).get("uri", ""),
                line=int(region.get("startLine", 1)), end_line=region.get("endLine"),
                message=res.get("message", {}).get("text", ""),
            ))
    return out
