"""Chuyển kết quả Aegis v3 sang định dạng báo cáo mà bảng điều khiển Next.js (apps/findings-dashboard) đã đọc được."""
from __future__ import annotations

import re
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path

from ..detect.polyglot import EXT_TO_LANG
from ..ir.models import Finding, Label, Verdict
from ..knowledge.cwe import CWE
from ..triage.verify import HOTSPOT, tier_of

TYPE_OF_CWE = {
    "CWE-78": "COMMAND_INJECTION", "CWE-94": "CODE_INJECTION", "CWE-95": "CODE_INJECTION", "CWE-502": "INSECURE_DESERIALIZATION",
    "CWE-327": "WEAK_CRYPTO", "CWE-328": "WEAK_CRYPTO", "CWE-90": "LDAP_INJECTION", "CWE-22": "PATH_TRAVERSAL",
    "CWE-601": "OPEN_REDIRECT", "CWE-614": "SECURE_COOKIE", "CWE-89": "SQL_INJECTION", "CWE-501": "TRUST_BOUNDARY",
    "CWE-330": "WEAK_RANDOM", "CWE-643": "XPATH_INJECTION", "CWE-79": "XSS", "CWE-611": "XXE", "CWE-918": "SSRF",
    "CWE-798": "HARDCODED_SECRET", "CWE-250": "PRIVILEGE_MISCONFIG", "CWE-295": "TLS_MISCONFIG",
    "CWE-120": "BUFFER_OVERFLOW", "CWE-242": "UNSAFE_CODE", "CWE-284": "ACCESS_CONTROL", "CWE-98": "FILE_INCLUSION",
}
OWASP_OF_CWE = {"CWE-78": "A03:2021 - Injection", "CWE-89": "A03:2021 - Injection", "CWE-94": "A03:2021 - Injection",
                "CWE-79": "A03:2021 - Injection", "CWE-90": "A03:2021 - Injection", "CWE-643": "A03:2021 - Injection",
                "CWE-22": "A01:2021 - Broken Access Control", "CWE-601": "A01:2021 - Broken Access Control",
                "CWE-502": "A08:2021 - Software and Data Integrity Failures", "CWE-327": "A02:2021 - Cryptographic Failures",
                "CWE-328": "A02:2021 - Cryptographic Failures", "CWE-330": "A02:2021 - Cryptographic Failures",
                "CWE-614": "A05:2021 - Security Misconfiguration", "CWE-611": "A05:2021 - Security Misconfiguration",
                "CWE-918": "A10:2021 - Server-Side Request Forgery"}
SEVERITY_OF_CWE = {"CWE-78": "CRITICAL", "CWE-94": "CRITICAL", "CWE-95": "CRITICAL", "CWE-502": "CRITICAL", "CWE-89": "CRITICAL",
                   "CWE-22": "HIGH", "CWE-79": "HIGH", "CWE-611": "HIGH", "CWE-90": "HIGH", "CWE-643": "HIGH", "CWE-918": "HIGH",
                   "CWE-601": "MEDIUM", "CWE-501": "MEDIUM", "CWE-614": "LOW", "CWE-327": "MEDIUM", "CWE-328": "MEDIUM", "CWE-330": "LOW"}
ADVICE = {
    "CWE-78": "Do not build shell commands from user input. Pass an argument list, keep shell mode off and validate against an allow-list.",
    "CWE-89": "Use parameterized queries instead of string concatenation.",
    "CWE-94": "Never eval or exec user-supplied strings. Use a safe parser or map inputs to an allow-list of values.",
    "CWE-22": "Normalize the path and check it stays inside the allowed directory. Take only the file name from user input.",
    "CWE-79": "Escape output for its HTML context and use a template engine with auto-escaping.",
    "CWE-502": "Do not deserialize untrusted data. Use a plain data format such as JSON.",
    "CWE-327": "Use modern hash and encryption algorithms (SHA-256 or stronger, AES-GCM).",
    "CWE-328": "Do not use MD5 or SHA-1 to protect sensitive data. Use a salted password hash.",
    "CWE-330": "Use a cryptographic random generator (the secrets module) for security-relevant values.",
    "CWE-601": "Redirect only to addresses on an allow-list.",
    "CWE-614": "Set the secure and httponly flags on sensitive cookies.",
    "CWE-611": "Disable external entity processing in the XML parser.",
    "CWE-90": "Escape LDAP special characters and use parameterized filters.",
    "CWE-643": "Use parameterized XPath queries or escape the input value.",
}


def _cwe_label(cwe: str) -> str:
    hit = CWE.get((cwe or "").strip().upper())
    return f"{cwe}: {hit[0]}" if hit else (cwe or "")


# Verdict chưa qua bước lọc nào: AI tắt (S0_none) hoặc vượt ngân sách AI của lượt quét (budget_defer).
_NOT_TRIAGED = {"S0_none", "budget_defer"}
# Kết luận theo luật xác định, không dùng mô hình: bằng chứng tham số hằng, sink không cần luồng dữ liệu.
_RULE_STRATEGIES = ("S0_constant_args", "rule_nonflow_sink", "rule_no_source")
_EXECUTION_EVENTS = {"dismissal_overturned_by_execution", "poc:confirmed"}


def decision_source(v: Verdict) -> str:
    """Nguồn của kết luận hiển thị: not_triaged | rule | execution | ai."""
    if v.strategy in _NOT_TRIAGED:
        return "not_triaged"
    if any(e in _EXECUTION_EVENTS or e.startswith("shannon_confirmed:") for e in v.policy_events):
        return "execution"
    if v.strategy.startswith(_RULE_STRATEGIES):
        return "rule"
    return "ai"


def _explain(v: Verdict, f: Finding) -> str:
    """Lời giải thích hiển thị trên web (tiếng Anh, khớp giao diện)."""
    if v.strategy == "S0_none":
        return "Not triaged. AI triage was off for this scan, so no model or rule has judged this finding yet."
    if v.strategy == "budget_defer":
        return "Not triaged. This finding was past the AI budget of the scan, so no model has judged it yet."
    if v.reasoning:
        return v.reasoning
    if f.engine == "trace":
        return f"A route from user-controlled input to a {f.cwe} sink was found."
    return f.message


def _message(f: Finding, route) -> str:
    if f.engine == "trace" and route is not None:
        where = f"through {route.hops} call(s)" if route.hops else "in the same function"
        sink = "the HTTP response (returned value)" if route.api == "return" else f"{route.api}()"
        if route.tainted:
            return f"User-controlled data can reach {sink} {where}."
        return f"Dangerous sink {sink}; no user-controlled data was proven to reach it."
    return f.message or f.rule_id


def _status(v: Verdict) -> str:
    """confirmed chỉ dành cho kết luận được thực thi xác nhận; kết luận của mô hình hay luật cao nhất là likely."""
    source = decision_source(v)
    if source == "not_triaged":
        return "untriaged"
    if v.label is Label.FP:
        return "suppressed"
    if v.label is Label.TP:
        return "confirmed" if source == "execution" else "likely"
    return "needs-review"


def _language_of(path: str) -> str:
    p = Path(path)
    name = p.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "iac"
    return EXT_TO_LANG.get(p.suffix.lower(), "python")


def _line_text(root: Path, rel: str, line: int) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()[line - 1].strip()
    except (OSError, IndexError):
        return ""


def _step(root: Path, rel: str, line: int, note: str = "") -> dict:
    return {"file": rel, "line": line, "column": 0, "snippet": note or _line_text(root, rel, line)}


def _evidence(root: Path, f: Finding, route, surface=None) -> dict:
    sink = _step(root, f.file, f.line)
    if route is None or not route.source_lines:
        # Không truy vết được nguồn (luật mẫu Semgrep, ngôn ngữ chưa có phân tích taint): không bịa nguồn, chỉ báo vị trí khớp
        return {"source": None, "sink": sink, "intermediate_steps": [], "sanitizers": [], "metadata": {}}
    # dòng nguồn thuộc tệp của hàm điểm vào, không phải tệp của điểm nguy hiểm (luồng liên tệp)
    entry = surface.funcs.get(route.entry) if (surface is not None and route.entry) else None
    src_file = (entry.file if entry is not None else route.file).replace("\\", "/")
    try:
        src_file = Path(src_file).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        pass
    source = _step(root, src_file, route.source_lines[0])
    return {"source": source, "sink": sink, "intermediate_steps": [], "sanitizers": [], "metadata": {}}


def _poc_of(v: Verdict, pack) -> tuple[str | None, list[str]]:
    """Kết quả chạy thử (PoC/kiểm chứng bác bỏ) của một cảnh báo: trạng thái cuối cùng và văn bản bằng chứng."""
    status = None
    for ev in v.policy_events:
        if ev.startswith("poc:"):
            status = ev[4:]
        elif ev == "dismissal_overturned_by_execution":
            status = "confirmed"
    texts = [e.content for e in (getattr(pack, "items", None) or []) if e.kind == "poc" and e.content]
    if texts and status is None:
        # The dismissal audit records its outcome only in the evidence text ("Result: raised. ...").
        hit = re.search(r"Result: ([a-z_]+)", texts[-1])
        status = hit.group(1) if hit else "executed"
    return status, texts


def build_report(items: list[tuple[Finding, Verdict]], root: Path, routes: dict | None, surface, duration: float,
                 files_scanned: int, stats: dict, packs: dict | None = None) -> dict:
    root = Path(root).resolve()
    poc_stats = Counter()
    out, by_sev, triage, hotspots = [], Counter(), Counter(), 0
    for f, v in items:
        route = (routes or {}).get((f.file, f.line, f.cwe))
        evidence = _evidence(root, f, route, surface)
        steps, files_involved = [], {f.file}
        if route is not None and surface is not None:
            for fid in route.path:
                fn = surface.funcs.get(fid)
                if fn is not None:
                    steps.append(_step(root, fn.file, fn.line, f"Calls {fn.qual}()"))
                    files_involved.add(fn.file)
        evidence["intermediate_steps"] = steps
        status = _status(v)
        source = decision_source(v)
        confidence = None if source == "not_triaged" else round(v.confidence, 3)   # chưa qua lọc thì không có độ tin cậy
        sev = SEVERITY_OF_CWE.get((f.cwe or "").upper(), (f.severity or "medium").upper())
        if route is not None and not route.tainted and sev in ("CRITICAL", "HIGH"):
            sev = "MEDIUM"   # dangerous call, but no user-controlled data was shown to reach it
        tier = tier_of(f, route, v)
        original_sev = sev
        explanation = _explain(v, f)
        message = _message(f, route)
        if tier == HOTSPOT:
            # A sink matched but no source was traced: a place to review, not a vulnerability.
            sev = "LOW"
            if f.engine != "trace":
                message = f"{message} (pattern match at the sink; no attacker-controlled source was traced)"
        advice = ADVICE.get((f.cwe or "").upper(), "Validate and sanitize data before it reaches the dangerous call.")
        reasons = [f"strategy:{v.strategy}", f"engine:{f.engine}", *v.policy_events] + [f"cite:{r}" for r in v.cited_refs[:5]]
        poc_status, poc_texts = _poc_of(v, (packs or {}).get(f.id))
        if poc_status:
            poc_stats[poc_status] += 1
        out.append({
            "id": str(uuid.uuid4()), "tool": f"aegis-v3-{f.engine}", "language": _language_of(f.file), "rule_id": f.rule_id or f.engine,
            "type": TYPE_OF_CWE.get((f.cwe or "").upper(), (f.cwe or "UNKNOWN")), "severity": sev, "triage_status": status,
            "tier": tier, "decision_source": source,
            "confidence": confidence, "file": f.file, "line": f.line, "message": message,
            "evidence": evidence, "triage_input": {"schema_version": "aegis-triage-input-v1"},
            "explanation": explanation, "recommendation": advice,
            "metadata": {"tier": tier, "original_severity": original_sev,
                         "also_reported_by": (stats.get("also_reported_by") or {}).get(f.id, []),
                         "sink_function": route.api if route is not None else None, "cross_file": len(files_involved) > 1, "files_involved": sorted(files_involved),
                         "cwe": [_cwe_label(f.cwe)] if f.cwe else [], "owasp": [OWASP_OF_CWE[f.cwe.upper()]] if f.cwe and f.cwe.upper() in OWASP_OF_CWE else [],
                         "triage": {"reviewer": v.strategy, "reason_codes": reasons,
                                    "evidence_summary": {"path_length": len(steps) + (2 if evidence["source"] else 1), "intermediate_step_count": len(steps),
                                                         "sanitizer_count": 0, "has_sanitizers": False, "path_summary": []}}},
            "detected_at": datetime.now().isoformat(),
            "triage_decision": {"status": status, "confidence": confidence, "source": source, "explanation": explanation,
                                "recommendation": advice, "reviewer": v.strategy, "reason_codes": reasons,
                                "evidence_summary": {"path_length": len(steps) + (2 if evidence["source"] else 1), "intermediate_step_count": len(steps),
                                                     "sanitizer_count": 0, "has_sanitizers": False, "path_summary": []}},
            "agent_reviews": {},
            "poc_status": poc_status, "exploitability_evidence": poc_texts,
        })
        triage[status] += 1
        if status != "suppressed":
            if tier == HOTSPOT:
                hotspots += 1
            else:
                by_sev[sev.lower()] += 1
    skipped = stats.get("skipped", {})
    errors = [f"{engine}: {reason}" for engine, reason in skipped.items()]
    engines = stats.get("engines", [])
    summary = {"target": str(root), "duration_seconds": round(duration, 2), "files_scanned": files_scanned,
               "total_vulnerabilities": sum(by_sev.values()), "hotspots": hotspots,
               "by_severity": {k: by_sev.get(k, 0) for k in ("critical", "high", "medium", "low")}, "errors": errors}
    tri = {k: triage.get(k, 0) for k in ("confirmed", "likely", "needs-review", "untriaged", "suppressed")}
    return {"scan_metadata": {"tool": "aegis-sast", "version": "3.0.0", "timestamp": datetime.now().isoformat(),
                              "target": str(root), "duration_seconds": round(duration, 2), "files_scanned": files_scanned},
            "findings": out, "summary": summary, "errors": errors, "triage_summary": tri,
            "workflow_summary": {"scan_profile": "aegis-v3", "framework_hints": [], "triage_summary": tri,
                                 "route_summary": {"evidence-grounded-triage": len(items)},
                                 "scan_engine_requested": "semgrep",
                                 "scan_engine_used": "+".join(engines) if engines else None,
                                 "scan_fallback": "semgrep" in skipped, "rule_profile": stats.get("rule_profile"),
                                 "max_analysis_depth": stats.get("trace_routes", {}).get("max_hops"),
                                 "second_opinion": stats.get("second_opinion"),
                                 "poc": {"runner": stats.get("poc_runner"), "skipped_reason": stats.get("poc_skipped"),
                                         "by_status": dict(poc_stats)},
                                 "skipped": skipped}}
