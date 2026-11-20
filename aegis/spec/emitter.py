"""TaintSpec -> rule Semgrep (taint mode) và CodeQL model-as-data."""
from __future__ import annotations

import yaml

from ..ir.models import TaintSpec


def _pat(sym: str) -> str:
    return f"{sym}(...)"


def to_semgrep_rule(spec: TaintSpec, rule_id: str | None = None) -> str:
    rid = rule_id or f"aegis-spec-{spec.cwe.lower().replace('-', '')}"
    rule = {
        "id": rid, "languages": [spec.language], "severity": "ERROR",
        "message": f"Dữ liệu không tin cậy chảy tới sink ({spec.cwe}) theo spec do LLM sinh và đã kiểm chứng",
        "metadata": {"cwe": [spec.cwe], "origin": "aegis-spec"},
        "mode": "taint",
        "pattern-sources": [{"pattern": _pat(s)} for s in spec.sources],
        "pattern-sinks": [{"pattern": _pat(s)} for s in spec.sinks],
    }
    if spec.sanitizers:
        rule["pattern-sanitizers"] = [{"pattern": _pat(s)} for s in spec.sanitizers]
    return yaml.safe_dump({"rules": [rule]}, sort_keys=False, allow_unicode=True)


def to_codeql_mad(spec: TaintSpec) -> str:
    """Data extension (Models-as-Data) tối giản cho sink. Cần chỉnh theo ngôn ngữ khi dùng thật."""
    rows = [[s.rsplit(".", 1)[0], True, s.rsplit(".", 1)[-1], "", "", "Argument[0]", spec.cwe.lower(), "manual"]
            for s in spec.sinks]
    ext = {"extensions": [{"addsTo": {"pack": f"codeql/{spec.language}-all", "extensible": "sinkModel"},
                           "data": rows}]}
    return yaml.safe_dump(ext, sort_keys=False)
