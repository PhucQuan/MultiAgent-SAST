"""Gộp các cảnh báo của nhiều engine cùng chỉ vào một điểm nguy hiểm.

Một dòng ``exec(code)`` bị Bandit (B102), Semgrep (exec-detected) và phân tích tuyến (CWE-94) báo thành ba finding vì mỗi
engine gán CWE khác nhau. Với người xem đó là một việc cần xử lý, nên giữ một bản và ghi lại các luật còn lại.
Chỉ gộp khi cùng tệp, cùng dòng và cùng họ lỗi; hai lỗi khác họ trên một dòng vẫn là hai finding.
"""
from __future__ import annotations

from collections.abc import Callable

from ..ir.models import Finding

_CWE_FAMILY = {
    "CWE-94": "code", "CWE-95": "code", "CWE-96": "code", "CWE-470": "code", "CWE-706": "code",
    "CWE-77": "command", "CWE-78": "command",
    "CWE-89": "sql", "CWE-943": "sql",
    "CWE-22": "path", "CWE-23": "path", "CWE-36": "path", "CWE-73": "path",
    "CWE-79": "xss", "CWE-80": "xss",
    "CWE-326": "crypto", "CWE-327": "crypto", "CWE-328": "crypto",
    "CWE-330": "random", "CWE-338": "random",
}
# Bandit gán CWE-78 cho exec/eval; về bản chất đó là thực thi mã Python.
_RULE_FAMILY = {"B102": "code", "B307": "code"}
_SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def family_of(f: Finding) -> str:
    return _RULE_FAMILY.get(f.rule_id) or _CWE_FAMILY.get((f.cwe or "").upper()) or (f.cwe or f.rule_id or f.engine).upper()


def merge_same_sink(findings: list[Finding], rank: Callable[[Finding], int]) -> tuple[list[Finding], dict[str, list[str]]]:
    """Trả về (finding giữ lại theo thứ tự ban đầu, {id giữ lại: luật khác cùng báo điểm đó}).

    ``rank`` càng nhỏ càng được ưu tiên giữ. Bản giữ lại nhận mức nghiêm trọng cao nhất của nhóm để không hạ thấp rủi ro."""
    groups: dict[tuple[str, int, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.file.replace("\\", "/"), f.line, family_of(f)), []).append(f)
    kept, also = [], {}
    for group in groups.values():
        best = min(group, key=rank)
        worst = min(group, key=lambda f: _SEVERITY.get(f.severity, 2)).severity
        if worst != best.severity:
            best = best.model_copy(update={"severity": worst})
        kept.append(best)
        others = sorted({f.rule_id or f.engine for f in group} - {best.rule_id or best.engine})
        if others:
            also[best.id] = others
    return kept, also
