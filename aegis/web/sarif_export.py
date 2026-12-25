"""SARIF 2.1.0 từ báo cáo đã áp quyết định của reviewer.

Finding bị loại vẫn có trong tệp, kèm suppressions và lý do. partialFingerprints giúp GitHub theo dõi finding qua các lượt
quét; baselineState cho biết finding là mới hay đã có từ lượt trước.
"""
from __future__ import annotations

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_BASELINE = {"new": "new", "recurring": "unchanged", "reopened": "updated"}
_WHO = {"false_positive": "Reviewer: false positive", "accepted_risk": "Reviewer: accepted risk"}


def _cwe(finding: dict) -> str:
    labels = (finding.get("metadata") or {}).get("cwe") or [finding.get("cwe") or ""]
    return str(labels[0]).split(":")[0].strip()


def _suppression(finding: dict) -> dict | None:
    resolution = finding.get("resolution")
    if resolution in (None, "open"):
        return None
    if resolution in _WHO:
        fb = finding.get("reviewer_feedback") or {}
        text = ". ".join(str(x) for x in (_WHO[resolution], fb.get("reason"), fb.get("note"),
                                          fb.get("expires_at") and f"until {fb['expires_at']}") if x)
    else:
        text = f"Dismissed by {finding.get('decision_source') or 'triage'}: {finding.get('explanation') or ''}"
    return {"kind": "external", "status": "accepted", "justification": text[:1000]}


def build_sarif(report: dict, comparison: dict, gate: dict, engine: dict | None = None) -> dict:
    rules, results = {}, []
    for f in report.get("findings") or []:
        rule, cwe = str(f.get("rule_id") or f.get("type") or "aegis"), _cwe(f)
        rules.setdefault(rule, {"id": rule, "properties": {"tags": ["security", *([cwe] if cwe else [])]}})
        result = {
            "ruleId": rule, "level": _LEVEL.get(str(f.get("severity") or "").lower(), "warning"),
            "message": {"text": f.get("message") or f.get("type") or rule},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": str(f.get("file") or "").replace("\\", "/")},
                "region": {"startLine": max(1, int(f.get("line") or 1))}}}],
            "partialFingerprints": {"aegisFingerprint/v2": f.get("fingerprint") or ""},
            "properties": {"aegis": {"status": f.get("triage_status"), "decidedBy": f.get("decision_source"),
                                     "confidence": f.get("confidence"), "tier": f.get("tier") or "vulnerability",
                                     "engine": f.get("tool"), "reasoning": f.get("explanation"),
                                     "firstSeen": f.get("first_seen")}},
        }
        suppression = _suppression(f)
        if suppression:
            result["suppressions"] = [suppression]
        if comparison.get("baseline_scan_id") and f.get("lifecycle") in _BASELINE:
            result["baselineState"] = _BASELINE[f["lifecycle"]]
        results.append(result)
    health = (report.get("workflow_summary") or {}).get("scan_health") or {}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{
        "tool": {"driver": {"name": "Aegis-SAST", "version": "3.0.0", "rules": list(rules.values()),
                            "properties": {"commit": (engine or {}).get("loaded_commit")}}},
        "invocations": [{"executionSuccessful": health.get("status") != "partial", "toolExecutionNotifications": [
            {"level": "warning", "message": {"text": r}} for r in health.get("reasons") or []]}],
        "results": results, "properties": {"qualityGate": {"status": gate["status"], "reasons": gate["reasons"]}}}]}
