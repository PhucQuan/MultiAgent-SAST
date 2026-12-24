"""Chế độ Evaluate: reviewer gán nhãn một mẫu finding để đo chất lượng của một lượt quét trên dự án thật.

Mẫu phân tầng gồm hai tầng:
- open: mọi finding còn mở (không bị loại), gán nhãn hết để đo precision của danh sách người dùng thấy;
- dismissed: một mẫu ngẫu nhiên cố định trong các finding bị loại, để ước lượng số lỗ hổng thật bị loại nhầm.

Hai người gán nhãn độc lập (A và B). Mỗi người chỉ thấy nhãn của mình; độ đồng thuận đo bằng Cohen's kappa. Chỉ số
chất lượng dùng nhãn đồng thuận (hai người cùng nhãn), hoặc nhãn của một người khi mới có một người gán.
"""
from __future__ import annotations

import math
import random

LABELS = ("tp", "fp", "unsure")
ANNOTATORS = ("A", "B")
OPEN, DISMISSED = "open", "dismissed"


def build_sample(findings: list[dict], dismissed_size: int = 100, seed: int = 0) -> list[dict]:
    """Chọn mẫu theo fingerprint. Cùng danh sách finding và seed luôn cho cùng mẫu."""
    opened = sorted(f["fingerprint"] for f in findings if f.get("triage_status") != "suppressed")
    dismissed = sorted(f["fingerprint"] for f in findings if f.get("triage_status") == "suppressed")
    rng = random.Random(seed)
    picked = rng.sample(dismissed, min(dismissed_size, len(dismissed)))
    return [{"fingerprint": fp, "stratum": OPEN} for fp in opened] + \
           [{"fingerprint": fp, "stratum": DISMISSED} for fp in sorted(picked)]


def cohen_kappa(a: list[str], b: list[str]) -> float | None:
    """Kappa của hai dãy nhãn cùng độ dài; None khi chưa có cặp nào hoặc cả hai chỉ dùng một nhãn giống nhau."""
    n = len(a)
    if n == 0 or n != len(b):
        return None
    observed = sum(x == y for x, y in zip(a, b, strict=True)) / n
    cats = set(a) | set(b)
    expected = sum((a.count(c) / n) * (b.count(c) / n) for c in cats)
    if expected >= 1.0:
        return 1.0 if observed == 1.0 else None
    return (observed - expected) / (1 - expected)


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float] | None:
    """Khoảng tin cậy Wilson 95% cho tỷ lệ k/n."""
    if n == 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def _final(labels: dict[str, dict[str, str]], fp: str) -> str | None:
    """Nhãn dùng để tính chỉ số: đồng thuận nếu có hai người; một người thì dùng nhãn đó; bất đồng thì None."""
    got = [labels.get(a, {}).get(fp) for a in ANNOTATORS]
    got = [x for x in got if x]
    if not got:
        return None
    if len(got) == 2 and got[0] != got[1]:
        return None
    return got[0]


def metrics(sample: list[dict], labels: dict[str, dict[str, str]], dismissed_total: int) -> dict:
    """labels[annotator][fingerprint] = tp | fp | unsure."""
    strata = {s["fingerprint"]: s["stratum"] for s in sample}
    progress = {a: {st: sum(1 for fp, s in strata.items() if s == st and fp in labels.get(a, {}))
                    for st in (OPEN, DISMISSED)} for a in ANNOTATORS}
    sizes = {st: sum(1 for s in strata.values() if s == st) for st in (OPEN, DISMISSED)}

    both = [fp for fp in strata if all(fp in labels.get(a, {}) for a in ANNOTATORS)]
    kappa = cohen_kappa([labels["A"][fp] for fp in both], [labels["B"][fp] for fp in both]) if both else None
    disagreements = [fp for fp in both if labels["A"][fp] != labels["B"][fp]]

    def rate(stratum: str) -> dict:
        finals = [_final(labels, fp) for fp, s in strata.items() if s == stratum]
        decided = [x for x in finals if x in ("tp", "fp")]
        tp = sum(x == "tp" for x in decided)
        ci = wilson(tp, len(decided))
        return {"labelled": sum(x is not None for x in finals), "decided": len(decided), "tp": tp,
                "unsure": sum(x == "unsure" for x in finals), "rate": tp / len(decided) if decided else None,
                "ci": list(ci) if ci else None}

    opened, missed = rate(OPEN), rate(DISMISSED)
    est = None
    if missed["rate"] is not None:
        est = {"point": round(missed["rate"] * dismissed_total),
               "ci": [round(missed["ci"][0] * dismissed_total), round(missed["ci"][1] * dismissed_total)]}
    return {"sizes": sizes, "progress": progress, "pairs": len(both), "kappa": kappa,
            "disagreements": disagreements, "open_precision": opened, "dismissed_tp_rate": missed,
            "dismissed_total": dismissed_total, "estimated_real_bugs_dismissed": est}
