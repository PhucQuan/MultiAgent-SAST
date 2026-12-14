"""Đảm bảo phép đối chứng dùng cùng kết luận mô hình trước và sau chính sách."""

import pytest

from aegis.ir.models import Evidence, EvidencePack, Finding, Label, Verdict
from aegis.triage.policy import apply_policy
from scripts.run_cve_eval import loss_stage
from scripts.run_trace_e2e import CaptureRawTriage


def test_raw_verdict_remains_available_after_policy_downgrade():
    finding = Finding(file="app.py", line=10)
    pack = EvidencePack(finding_id=finding.id, items=[Evidence(kind="code_slice", ref="app.py:1-20", content="x")])

    class FixedStrategy:
        def triage(self, finding, pack):
            return Verdict(finding_id=finding.id, label=Label.FP, cited_refs=["other.py:99"])

    capture = CaptureRawTriage(FixedStrategy())
    processed = apply_policy(capture.triage(finding, pack), finding, pack)

    assert capture.raw[finding.id].label is Label.FP
    assert processed.label is Label.ABSTAIN
    assert "ungrounded_fp_downgraded" in processed.policy_events


@pytest.mark.parametrize(
    ("strategies", "expected"),
    [([], "no_candidate"),
     ([("untriaged_budget", Label.TP)], "outside_triage_budget"),
     ([("S1_single", Label.FP)], "suppressed_by_triage"),
     ([("S1_single", Label.ABSTAIN)], "found_after_triage")],
)
def test_cve_loss_stage(strategies, expected):
    items = []
    for index, (strategy, label) in enumerate(strategies):
        finding = Finding(file="app.py", line=index + 1, cwe="CWE-89")
        items.append((finding, Verdict(finding_id=finding.id, strategy=strategy, label=label)))
    assert loss_stage(items, "sql", {"app.py": {"old": {1}, "new": {1}}}) == expected
