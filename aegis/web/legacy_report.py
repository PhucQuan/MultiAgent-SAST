"""Chuyển kết quả Aegis v3 sang định dạng báo cáo mà bảng điều khiển Next.js (apps/findings-dashboard) đã đọc được."""
from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path

from ..ir.models import Finding, Label, Verdict
from ..knowledge.cwe import CWE

TYPE_OF_CWE = {
    "CWE-78": "COMMAND_INJECTION", "CWE-94": "CODE_INJECTION", "CWE-95": "CODE_INJECTION", "CWE-502": "INSECURE_DESERIALIZATION",
    "CWE-327": "WEAK_CRYPTO", "CWE-328": "WEAK_CRYPTO", "CWE-90": "LDAP_INJECTION", "CWE-22": "PATH_TRAVERSAL",
    "CWE-601": "OPEN_REDIRECT", "CWE-614": "SECURE_COOKIE", "CWE-89": "SQL_INJECTION", "CWE-501": "TRUST_BOUNDARY",
    "CWE-330": "WEAK_RANDOM", "CWE-643": "XPATH_INJECTION", "CWE-79": "XSS", "CWE-611": "XXE", "CWE-918": "SSRF",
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
    "CWE-78": "Không ghép dữ liệu người dùng vào lệnh hệ thống; dùng danh sách tham số, không bật shell, và kiểm tra theo danh sách cho phép.",
    "CWE-89": "Dùng truy vấn có tham số thay vì nối chuỗi.",
    "CWE-94": "Không thực thi chuỗi do người dùng cung cấp bằng eval hoặc exec; dùng bộ phân tích an toàn hoặc ánh xạ giá trị cho phép.",
    "CWE-22": "Chuẩn hóa đường dẫn rồi kiểm tra còn nằm trong thư mục cho phép; chỉ lấy tên tệp từ dữ liệu người dùng.",
    "CWE-79": "Thoát ký tự đặc biệt theo ngữ cảnh khi xuất ra trang; dùng khung mẫu có tự động thoát.",
    "CWE-502": "Không giải tuần tự hóa dữ liệu không tin cậy; dùng định dạng dữ liệu thuần như JSON.",
    "CWE-327": "Dùng thuật toán băm và mã hóa hiện đại (SHA-256 trở lên, AES-GCM).",
    "CWE-328": "Không dùng MD5 hoặc SHA-1 để bảo vệ dữ liệu nhạy cảm; dùng băm có muối chuyên cho mật khẩu.",
    "CWE-330": "Dùng bộ sinh số ngẫu nhiên mật mã (module secrets) cho giá trị liên quan bảo mật.",
    "CWE-601": "Chỉ chuyển hướng tới địa chỉ nằm trong danh sách cho phép.",
    "CWE-614": "Đặt cờ secure và httponly cho cookie nhạy cảm.",
    "CWE-611": "Tắt xử lý thực thể ngoài trong bộ phân tích XML.",
    "CWE-90": "Thoát ký tự đặc biệt của LDAP và dùng bộ lọc có tham số.",
    "CWE-643": "Dùng truy vấn XPath có tham số hoặc thoát giá trị đầu vào.",
}


def _cwe_label(cwe: str) -> str:
    hit = CWE.get((cwe or "").strip().upper())
    return f"{cwe}: {hit[0]}" if hit else (cwe or "")


def _status(v: Verdict) -> str:
    if v.label is Label.FP:
        return "suppressed"
    if v.strategy == "S0_none":     # chưa qua bước lọc nào: không được gọi là đã xác nhận
        return "needs-review"
    if v.label is Label.TP:
        return "confirmed" if v.confidence >= 0.8 else "likely"
    return "needs-review"


def _language_of(path: str) -> str:
    suffix = Path(path).suffix.lower()
    return {".java": "java", ".py": "python"}.get(suffix, "python")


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
        return {"source": dict(sink), "sink": sink, "intermediate_steps": [], "sanitizers": [], "metadata": {}}
    # dòng nguồn thuộc tệp của hàm điểm vào, không phải tệp của điểm nguy hiểm (luồng liên tệp)
    entry = surface.funcs.get(route.entry) if (surface is not None and route.entry) else None
    src_file = (entry.file if entry is not None else route.file).replace("\\", "/")
    try:
        src_file = Path(src_file).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        pass
    source = _step(root, src_file, route.source_lines[0])
    return {"source": source, "sink": sink, "intermediate_steps": [], "sanitizers": [], "metadata": {}}


def build_report(items: list[tuple[Finding, Verdict]], root: Path, routes: dict | None, surface, duration: float,
                 files_scanned: int, stats: dict) -> dict:
    root = Path(root).resolve()
    out, by_sev, triage = [], Counter(), Counter()
    for f, v in items:
        route = (routes or {}).get((f.file, f.line, f.cwe))
        evidence = _evidence(root, f, route, surface)
        steps, files_involved = [], {f.file}
        if route is not None and surface is not None:
            for fid in route.path:
                fn = surface.funcs.get(fid)
                if fn is not None:
                    steps.append(_step(root, fn.file, fn.line, f"Gọi hàm {fn.qual}"))
                    files_involved.add(fn.file)
        evidence["intermediate_steps"] = steps
        status = _status(v)
        confidence = None if v.strategy == "S0_none" else round(v.confidence, 3)   # chưa qua lọc thì không có độ tin cậy
        sev = SEVERITY_OF_CWE.get((f.cwe or "").upper(), (f.severity or "medium").upper())
        explanation = v.reasoning or (f"Tuyến dữ liệu từ nguồn người dùng tới điểm nguy hiểm {f.cwe}." if f.engine == "trace" else f.message)
        advice = ADVICE.get((f.cwe or "").upper(), "Kiểm tra và làm sạch dữ liệu trước khi đưa vào điểm nguy hiểm.")
        reasons = [f"strategy:{v.strategy}", f"engine:{f.engine}", *v.policy_events] + [f"cite:{r}" for r in v.cited_refs[:5]]
        out.append({
            "id": str(uuid.uuid4()), "tool": f"aegis-v3-{f.engine}", "language": _language_of(f.file), "rule_id": f.rule_id or f.engine,
            "type": TYPE_OF_CWE.get((f.cwe or "").upper(), (f.cwe or "UNKNOWN")), "severity": sev, "triage_status": status,
            "confidence": confidence, "file": f.file, "line": f.line, "message": f.message or f.rule_id,
            "evidence": evidence, "triage_input": {"schema_version": "aegis-triage-input-v1"},
            "explanation": explanation, "recommendation": advice,
            "metadata": {"cross_file": len(files_involved) > 1, "files_involved": sorted(files_involved),
                         "cwe": [_cwe_label(f.cwe)] if f.cwe else [], "owasp": [OWASP_OF_CWE[f.cwe.upper()]] if f.cwe and f.cwe.upper() in OWASP_OF_CWE else [],
                         "triage": {"reviewer": v.strategy, "reason_codes": reasons,
                                    "evidence_summary": {"path_length": len(steps) + 2, "intermediate_step_count": len(steps),
                                                         "sanitizer_count": 0, "has_sanitizers": False, "path_summary": []}}},
            "detected_at": datetime.now().isoformat(),
            "triage_decision": {"status": status, "confidence": confidence, "explanation": explanation,
                                "recommendation": advice, "reviewer": v.strategy, "reason_codes": reasons,
                                "evidence_summary": {"path_length": len(steps) + 2, "intermediate_step_count": len(steps),
                                                     "sanitizer_count": 0, "has_sanitizers": False, "path_summary": []}},
            "agent_reviews": {},
        })
        triage[status] += 1
        if status != "suppressed":
            by_sev[sev.lower()] += 1
    summary = {"target": str(root), "duration_seconds": round(duration, 2), "files_scanned": files_scanned,
               "total_vulnerabilities": sum(by_sev.values()),
               "by_severity": {k: by_sev.get(k, 0) for k in ("critical", "high", "medium", "low")}, "errors": []}
    tri = {k: triage.get(k, 0) for k in ("confirmed", "needs-review", "likely", "suppressed")}
    return {"scan_metadata": {"tool": "aegis-sast", "version": "3.0.0", "timestamp": datetime.now().isoformat(),
                              "target": str(root), "duration_seconds": round(duration, 2), "files_scanned": files_scanned},
            "findings": out, "summary": summary, "errors": [], "triage_summary": tri,
            "workflow_summary": {"scan_profile": "aegis-v3", "framework_hints": [], "triage_summary": tri,
                                 "route_summary": {"evidence-grounded-triage": len(items)},
                                 "scan_engine_requested": "semgrep", "scan_engine_used": "semgrep+trace-routes",
                                 "scan_fallback": False, "rule_profile": "semgrep-oss-full",
                                 "skipped": stats.get("skipped", {})}}
