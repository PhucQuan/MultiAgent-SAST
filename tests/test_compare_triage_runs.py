import pytest

from scripts.compare_triage_runs import compare


def test_compare_counts_hidden_true_and_retained_false_without_inventing_cost():
    labels = [{"finding_id": "a", "is_vulnerable": True},
              {"finding_id": "b", "is_vulnerable": False}]
    runs = {"baseline": {"a": {"ai_triage_state": "suppressed", "elapsed_sec": 1},
                         "b": {"ai_triage_state": "needs-review", "elapsed_sec": 2}},
            "candidate": {"a": {"ai_triage_state": "confirmed", "elapsed_sec": 1},
                          "b": {"ai_triage_state": "suppressed", "elapsed_sec": 2}}}
    result = compare(labels, runs)["ket_qua"]
    assert result["baseline"]["loi_that_bi_an"] == 1
    assert result["baseline"]["canh_bao_sai_con_hien"] == 1
    assert result["candidate"]["canh_bao_sai_da_an"] == 1
    assert result["candidate"]["tong_chi_phi_usd"] is None
    assert result["candidate"]["tong_thoi_gian_xu_ly_giay"] == 3


def test_compare_rejects_different_finding_sets():
    with pytest.raises(ValueError, match="không trùng"):
        compare([{"finding_id": "a", "is_vulnerable": True}], {"a": {}, "b": {}})
