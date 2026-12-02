"""Xuất kết quả: JSON đầy đủ (kèm biên bản tranh tụng), SARIF 2.1.0 (suppression cho FP), Markdown."""
from __future__ import annotations

import json
from pathlib import Path

from .ir.models import Finding, Label, Verdict

_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def to_sarif(items: list[tuple[Finding, Verdict]]) -> dict:
    rules, results = {}, []
    for f, v in items:
        rules.setdefault(f.rule_id or f.engine, {"id": f.rule_id or f.engine, "properties": {"tags": [f.cwe] if f.cwe else []}})
        res = {
            "ruleId": f.rule_id or f.engine, "level": _LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message or f.rule_id},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": f.line}}}],
            "properties": {"aegis": {"verdict": v.label.value, "confidence": v.confidence, "strategy": v.strategy,
                                     "reasoning": v.reasoning, "policy": v.policy_events, "engine": f.engine,
                                     "origin": f.origin}},
        }
        if v.label is Label.FP:  # SARIF-native: finding bị loại vẫn còn dấu vết, có lý do
            res["suppressions"] = [{"kind": "external", "status": "accepted", "justification": v.reasoning[:500]}]
        results.append(res)
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "Veritrace", "version": "3.0.0", "rules": list(rules.values())}},
                      "results": results}]}


def to_markdown(items: list[tuple[Finding, Verdict]], title: str = "Aegis scan") -> str:
    kept = [(f, v) for f, v in items if v.label is not Label.FP]
    dropped = [(f, v) for f, v in items if v.label is Label.FP]
    ab = sum(1 for _, v in items if v.label is Label.ABSTAIN)
    toks = sum(v.prompt_tokens + v.completion_tokens for _, v in items)
    lines = [f"# {title}", "", f"- Tổng finding: **{len(items)}** · giữ **{len(kept)}** · loại (FP) **{len(dropped)}** · "
             f"cần người review (abstain) **{ab}**", f"- Token LLM: {toks:,}", "", "## Finding được giữ", "",
             "| # | File:Dòng | CWE | Engine | Verdict | Conf |", "|---|---|---|---|---|---|"]
    for i, (f, v) in enumerate(kept, 1):
        lines.append(f"| {i} | `{f.file}:{f.line}` | {f.cwe or '-'} | {f.engine} | {v.label.value} | {v.confidence:.2f} |")
    if dropped:
        lines += ["", "## Finding bị loại (kiểm tra được lý do)", ""]
        for f, v in dropped:
            lines.append(f"- `{f.file}:{f.line}` {f.cwe} — {v.reasoning[:200]} (refs: {', '.join(v.cited_refs)})")
    return "\n".join(lines)


def write_all(items: list[tuple[Finding, Verdict]], out_dir: str | Path, title: str = "Aegis scan") -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / "aegis-report.json", "sarif": out / "aegis.sarif", "md": out / "aegis-report.md"}
    paths["json"].write_text(json.dumps([{"finding": f.model_dump(), "verdict": v.model_dump(mode="json")}
                                         for f, v in items], ensure_ascii=False, indent=1), encoding="utf-8")
    paths["sarif"].write_text(json.dumps(to_sarif(items), ensure_ascii=False, indent=1), encoding="utf-8")
    paths["md"].write_text(to_markdown(items, title), encoding="utf-8")
    return {k: str(v) for k, v in paths.items()}
