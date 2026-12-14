"""Decision Policy (L5). Bằng code, không bằng lời dặn trong prompt.

research : thí nghiệm - cho phép suppress cả High/Critical để đo đóng góp thật + recall loss.
product  : triển khai - High/Critical không bao giờ bị suppress.
"""
from __future__ import annotations

import re
from typing import Literal

from ..ir.models import EvidencePack, Finding, Label, Verdict

PROTECTED = {"high", "critical"}

_RANGE = re.compile(r"^(?:\w+\s*@\s*)?(?P<file>.+?):(?P<a>\d+)(?:-(?P<b>\d+))?$")


def _parse_ref(ref: str):
    m = _RANGE.match(ref.strip())
    if not m:
        return None
    a = int(m["a"])
    return m["file"].strip(), a, int(m["b"] or a)


def ref_grounded(ref: str, valid: set[str]) -> bool:
    """Ref hợp lệ nếu trùng một ref của evidence, hoặc là khoảng dòng NẰM TRONG một khoảng của evidence
    (LLM thường trích dòng cụ thể trong slice; trích dòng ngoài slice hoặc file lạ thì không hợp lệ)."""
    ref = ref.strip()
    if not ref:
        return False
    p = _parse_ref(ref)
    if p and not (1 <= p[1] <= p[2]):
        return False
    if ref in valid:
        return True
    if not p:
        return False
    for v in valid:
        q = _parse_ref(v)
        if q and q[0] == p[0] and q[1] <= p[1] and p[2] <= q[2]:
            return True
    return False


def apply_policy(v: Verdict, f: Finding, pack: EvidencePack, mode: Literal["research", "product"] = "research",
                 min_fp_confidence: float = 0.0) -> Verdict:
    v = v.model_copy(deep=True)
    if v.label is Label.FP:
        # 1. Lập luận FP phải trích evidence thật, nếu không thì không được tin.
        # Chỉ bằng chứng do hệ thống thu thập mới có thể xác thực trích dẫn.
        # extra_refs là dữ liệu trong verdict, nên không được tự xác thực chính nó.
        refs = pack.refs()
        if not v.cited_refs or not all(ref_grounded(r, refs) for r in v.cited_refs):
            v.label = Label.ABSTAIN
            v.policy_events.append("ungrounded_fp_downgraded")
        # 2. Ngưỡng tin cậy (abstain).
        elif v.confidence < min_fp_confidence:
            v.label = Label.ABSTAIN
            v.policy_events.append(f"low_confidence_fp<{min_fp_confidence}")
        # 3. Recall guard của chế độ product.
        elif mode == "product" and f.severity in PROTECTED:
            v.label = Label.ABSTAIN
            v.policy_events.append("protected_severity_not_suppressed")
    return v
