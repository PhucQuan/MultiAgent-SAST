"""Xuất kết quả: JSON đầy đủ (kèm biên bản tranh tụng), SARIF 2.1.0 (suppression cho FP), Markdown."""
from __future__ import annotations

import json
from pathlib import Path

from .ir.models import Finding, Label, Verdict

_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def _unreviewed(v: Verdict) -> bool:
    return v.strategy == "S0_none" and not any(event.startswith("shannon_confirmed:") for event in v.policy_events)


def _report_verdict(v: Verdict) -> dict:
    data = v.model_dump(mode="json")
    if _unreviewed(v):
        data.update(label=Label.ABSTAIN.value, confidence=None)
    return data


def to_sarif(items: list[tuple[Finding, Verdict]], health: dict | None = None) -> dict:
    rules, results = {}, []
    for f, v in items:
        verdict = _report_verdict(v)
        rules.setdefault(f.rule_id or f.engine, {"id": f.rule_id or f.engine, "properties": {"tags": [f.cwe] if f.cwe else []}})
        res = {
            "ruleId": f.rule_id or f.engine, "level": _LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message or f.rule_id},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": f.line}}}],
            "properties": {"aegis": {"verdict": verdict["label"], "confidence": verdict["confidence"], "strategy": v.strategy,
                                     "reasoning": v.reasoning, "policy": v.policy_events, "engine": f.engine,
                                     "origin": f.origin}},
        }
        if v.label is Label.FP:  # SARIF-native: finding bị loại vẫn còn dấu vết, có lý do
            res["suppressions"] = [{"kind": "external", "status": "accepted", "justification": v.reasoning[:500]}]
        results.append(res)
    run: dict = {"tool": {"driver": {"name": "Aegis-SAST", "version": "3.0.0", "rules": list(rules.values())}}, "results": results}
    if health is not None:
        # Lượt quét thiếu phải lộ ra cho trình đọc SARIF (GitHub Code Scanning, IDE), không chỉ nằm trong log
        run["invocations"] = [{
            "executionSuccessful": health.get("status") != "partial",
            "toolExecutionNotifications": [{"level": "warning", "message": {"text": r}} for r in health.get("reasons", [])],
        }]
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [run]}


def to_markdown(items: list[tuple[Finding, Verdict]], title: str = "Aegis scan") -> str:
    kept = [(f, v) for f, v in items if v.label is not Label.FP]
    dropped = [(f, v) for f, v in items if v.label is Label.FP]
    ab = sum(1 for _, v in items if v.label is Label.ABSTAIN or _unreviewed(v))
    toks = sum(v.prompt_tokens + v.completion_tokens for _, v in items)
    lines = [f"# {title}", "", f"- Total findings: **{len(items)}** · kept **{len(kept)}** · dropped (FP) **{len(dropped)}** · "
             f"needs human review (abstain) **{ab}**", f"- LLM tokens: {toks:,}", "", "## Kept findings", "",
             "| # | File:Line | CWE | Engine | Verdict | Conf |", "|---|---|---|---|---|---|"]
    for i, (f, v) in enumerate(kept, 1):
        verdict = _report_verdict(v)
        confidence = "-" if verdict["confidence"] is None else f"{verdict['confidence']:.2f}"
        lines.append(f"| {i} | `{f.file}:{f.line}` | {f.cwe or '-'} | {f.engine} | {verdict['label']} | {confidence} |")
    if dropped:
        lines += ["", "## Dropped findings (with auditable reasons)", ""]
        for f, v in dropped:
            lines.append(f"- `{f.file}:{f.line}` {f.cwe} — {v.reasoning[:200]} (refs: {', '.join(v.cited_refs)})")
    return "\n".join(lines)


def write_all(items: list[tuple[Finding, Verdict]], out_dir: str | Path, title: str = "Aegis scan",
              health: dict | None = None) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / "aegis-report.json", "sarif": out / "aegis.sarif", "md": out / "aegis-report.md"}
    paths["json"].write_text(json.dumps([{"finding": f.model_dump(), "verdict": _report_verdict(v)}
                                         for f, v in items], ensure_ascii=False, indent=1), encoding="utf-8")
    paths["sarif"].write_text(json.dumps(to_sarif(items, health), ensure_ascii=False, indent=1), encoding="utf-8")
    paths["md"].write_text(to_markdown(items, title), encoding="utf-8")
    return {k: str(v) for k, v in paths.items()}
