from aegis.autonomous.obligations import ObligationLedger
from aegis.ir.models import Evidence, EvidencePack


def test_investigator_skips_duplicate_tools_and_exports_ledger(tmp_path, monkeypatch):
    import json

    from aegis.autonomous.graph import KnowledgeGraph
    from aegis.autonomous.investigator import Investigator
    from aegis.llm.client import ScriptedLLM

    (tmp_path / "app.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    calls = []
    def tool(self, action, data, finding):
        calls.append(action)
        return []
    monkeypatch.setattr(Investigator, "_run_tool", tool)
    llm = ScriptedLLM(lambda s, u: json.dumps({"action": "grep", "pattern": "request"}))
    agent = Investigator(llm, tmp_path, KnowledgeGraph(target=str(tmp_path), objective="test"),
                         max_steps=3, evidence_guided=True)
    out = agent.investigate({"file": "app.py", "line": 2, "severity": "MEDIUM"})["investigation"]
    assert calls == ["grep"]
    assert out["redundant_calls_avoided"] == 2
    assert out["label"] == "abstain"
    assert out["obligations"]["pending"]


def test_ledger_rejects_forged_refs_and_keeps_pending():
    pack = EvidencePack(finding_id="f", items=[Evidence(kind="code_slice", ref="a.py:1-10", content="code")])
    ledger = ObligationLedger()
    assert ledger.update([{"id": "source", "reason": "request", "refs": ["elsewhere.py:1-2"]}], pack) == 0
    assert "source" in ledger.pending()
    assert ledger.update([{"id": "source", "reason": "request", "refs": ["a.py:2-3"]}], pack) == 1
    assert "source" not in ledger.pending()
    assert ledger.export()["validation"] == "citation_only_not_semantic_proof"


def test_focus_rotates_after_unproductive_attempt_and_tracks_revisions():
    ledger = ObligationLedger()
    ledger.record_attempt(ledger.next_focus())
    assert ledger.next_focus() == "reachability"
    pack = EvidencePack(finding_id="f", items=[Evidence(kind="code_slice", ref="a.py:1-10", content="code")])
    for reason in ("guard exists", "guard has bypass"):
        ledger.update([{"id": "mitigation", "reason": reason, "refs": ["a.py:2-3"]}], pack)
    assert len(ledger.history) == 2
    assert ledger.claims["mitigation"]["reason"] == "guard has bypass"
