from __future__ import annotations

import re

from ..ir.models import Finding

_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "low"}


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
            out.append(Finding(
                engine=engine, rule_id=rid, cwe=_cwe(props, props.get("tags", [])),
                severity=_SEV.get(level, "medium"),
                file=loc.get("artifactLocation", {}).get("uri", ""),
                line=int(region.get("startLine", 1)), end_line=region.get("endLine"),
                message=res.get("message", {}).get("text", ""),
            ))
    return out
