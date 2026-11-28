"""Metric đánh giá. Quy ước: ABSTAIN = giữ finding lại (không suppress)."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass

from ..ir.models import Label, Verdict


@dataclass
class Scores:
    n: int
    tp: int          # finding thật còn lại sau triage
    fp: int          # finding giả còn lại sau triage
    fn: int          # finding thật bị suppress (recall loss)
    tn: int          # finding giả bị suppress
    precision: float
    recall: float
    f1: float
    fp_reduction: float   # tỉ lệ FP gốc bị loại
    recall_loss: float    # tỉ lệ TP gốc bị loại nhầm
    abstain_rate: float
    prompt_tokens: int
    completion_tokens: int
    llm_calls: int
    tokens_per_finding: float

    def as_dict(self):
        return asdict(self)


def _div(a: float, b: float) -> float:
    return a / b if b else 0.0


def score(truth: dict[str, bool], verdicts: dict[str, Verdict], baseline_missed: int = 0) -> Scores:
    """truth[id]=True nếu finding là lỗ hổng thật. baseline_missed: lỗ hổng thật mà detector không bắt (FN gốc)."""
    tp = fp = fn = tn = ab = 0
    for fid, real in truth.items():
        v = verdicts.get(fid)
        kept = v is None or v.label is not Label.FP
        ab += int(v is not None and v.label is Label.ABSTAIN)
        if real:
            tp, fn = (tp + 1, fn) if kept else (tp, fn + 1)
        else:
            fp, tn = (fp + 1, tn) if kept else (fp, tn + 1)
    real_total = tp + fn
    fake_total = fp + tn
    prec = _div(tp, tp + fp)
    rec = _div(tp, real_total + baseline_missed)
    ptok = sum(v.prompt_tokens for v in verdicts.values())
    ctok = sum(v.completion_tokens for v in verdicts.values())
    return Scores(n=len(truth), tp=tp, fp=fp, fn=fn, tn=tn, precision=prec, recall=rec,
                  f1=_div(2 * prec * rec, prec + rec), fp_reduction=_div(tn, fake_total),
                  recall_loss=_div(fn, real_total), abstain_rate=_div(ab, len(truth)),
                  prompt_tokens=ptok, completion_tokens=ctok,
                  llm_calls=sum(v.llm_calls for v in verdicts.values()),
                  tokens_per_finding=_div(ptok + ctok, len(truth)))


def split(ids: list[str], dev_ratio: float = 0.3, seed: str = "aegis-v3") -> tuple[list[str], list[str]]:
    """Chia dev/test xác định theo hash(id) -> ổn định, không cần commit danh sách; vẫn nên commit file kết quả."""
    dev, test = [], []
    for i in sorted(ids):
        h = int(hashlib.sha256(f"{seed}:{i}".encode()).hexdigest(), 16) % 1000 / 1000
        (dev if h < dev_ratio else test).append(i)
    return dev, test
