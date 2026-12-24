"""Khoảng tin cậy bootstrap và McNemar cho bảng so sánh strategy."""
import random

import pytest

from aegis.eval.metrics import score
from aegis.eval.stats import _metrics, mcnemar_exact, paired_bootstrap
from aegis.ir.models import Label, Verdict


def test_mcnemar_exact_known_values():
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(3, 3) == 1.0
    assert mcnemar_exact(0, 5) == pytest.approx(2 / 32)          # 2 * 0.5^5
    assert mcnemar_exact(1, 9) == mcnemar_exact(9, 1) == pytest.approx(2 * 11 / 1024)


def _data(seed=1, n=120, missed=30):
    rng = random.Random(seed)
    truth = {f"t{i}": rng.random() < 0.5 for i in range(n)}
    a = {i: True for i in truth}
    b = {i: (r or rng.random() < 0.6) for i, r in truth.items()}       # chỉ loại finding giả
    return truth, {"A": a, "B": b}, missed


def test_point_estimates_match_the_scorer_used_for_the_table():
    truth, kept, missed = _data()
    for s in kept:
        verdicts = {i: Verdict(finding_id=i, label=Label.TP if k else Label.FP, confidence=1.0, reasoning="")
                    for i, k in kept[s].items()}
        ref = score(truth, verdicts, baseline_missed=missed)
        got = _metrics([(truth[i], kept[s][i]) for i in truth] + [(True, None)] * missed)
        assert got["precision"] == pytest.approx(ref.precision)
        assert got["recall"] == pytest.approx(ref.recall)
        assert got["f1"] == pytest.approx(ref.f1)
        assert got["fp_reduction"] == pytest.approx(ref.fp_reduction)


def test_bootstrap_is_deterministic_and_brackets_the_point():
    truth, kept, missed = _data()
    r1 = paired_bootstrap(truth, kept, missed, n_boot=300, seed=7)
    r2 = paired_bootstrap(truth, kept, missed, n_boot=300, seed=7)
    assert r1 == r2
    for s in kept:
        for m in ("precision", "recall", "f1"):
            d = r1["strategies"][s][m]
            assert d["lo"] <= d["point"] <= d["hi"]
    diff = r1["differences"]["B-A"]
    assert diff["precision"]["lo"] > 0 and diff["recall"]["point"] == 0      # B chỉ bỏ FP: precision tăng, recall giữ
    assert diff["mcnemar"]["only_first_correct"] == 0 and diff["mcnemar"]["p"] < 0.05


def test_identical_strategies_have_a_zero_width_difference():
    truth, kept, missed = _data()
    res = paired_bootstrap(truth, {"A": kept["B"], "B": dict(kept["B"])}, missed, n_boot=200, seed=3)
    d = res["differences"]["B-A"]
    assert d["f1"]["lo"] == d["f1"]["hi"] == 0 and d["mcnemar"]["p"] == 1.0
