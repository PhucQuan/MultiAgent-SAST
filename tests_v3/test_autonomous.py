"""Chế độ tác tử tự trị: đồ thị tri thức, sổ độ phủ, planner, tác tử điều tra và vòng điều phối (LLM giả, không gọi mạng)."""
import json
import shutil
from pathlib import Path

import pytest

from aegis.autonomous import AutonomousOrchestrator, KnowledgeGraph
from aegis.autonomous.coverage import CoverageLedger
from aegis.autonomous.investigator import Investigator
from aegis.autonomous.kg_build import build_graph
from aegis.autonomous.planner import Planner
from aegis.llm.client import ScriptedLLM

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "cross_file_rce"


@pytest.fixture()
def project(tmp_path):
    dst = tmp_path / "proj"
    shutil.copytree(EXAMPLE, dst)
    return dst


def _graph(project):
    g = KnowledgeGraph(target=str(project), objective="test")
    stats = build_graph(g, project)
    return g, stats


def test_graph_has_cross_file_route_and_paths(project):
    g, stats = _graph(project)
    assert stats["entries"] >= 1 and stats["sinks"] >= 1 and stats["reaches"] >= 1
    reach = next(e for e in g.edges if e.kind == "reaches" and e.attrs.get("cwe") == "CWE-78")
    assert reach.attrs["hops"] == 2 and reach.attrs["tainted"]
    sink_func = g.function_at("executor.py", 5)
    assert sink_func is not None and sink_func.attrs["name"] == "execute_shell"
    paths = g.entries_reaching(sink_func.id)
    assert paths and [g.nodes[i].attrs["name"] for i in paths[0]] == ["backup_route", "process_backup", "execute_shell"]
    assert g.call_path(paths[0][0], sink_func.id) == paths[0]
    assert [n.attrs["name"] for n in g.callers(sink_func.id)] == ["process_backup"]


def test_exposure_ranks_reachable_code_first(project):
    g, _ = _graph(project)
    reachable = {"id": "a", "file": "executor.py", "line": 5, "cwe": "CWE-78"}
    unknown = {"id": "b", "file": "nowhere.py", "line": 1, "cwe": "CWE-78"}
    assert g.exposure(reachable) == 1 and g.exposure(unknown) == 0


def test_merge_finding_links_to_function_and_dedups(project):
    g, _ = _graph(project)
    f = {"id": "F1", "file": "executor.py", "line": 5, "cwe": "CWE-78", "severity": "HIGH"}
    assert g.merge_finding(dict(f)) is True
    assert g.merge_finding(dict(f)) is False
    assert any(e.kind == "flags" for e in g.edges)
    assert len(g.to_dict()["graph"]["nodes"]) > 0


def test_coverage_requires_evidence_and_never_downgrades():
    led = CoverageLedger()
    with pytest.raises(ValueError):
        led.record("app.py::h", "CWE-78", "ruled_out", "", "investigator")
    with pytest.raises(ValueError):
        led.record("app.py::h", "CWE-78", "maybe", "x", "investigator")
    led.record("app.py::h", "CWE-78", "reported", "cảnh báo F1", "static_trace")
    kept = led.record("app.py::h", "cwe-78", "needs_follow_up", "chưa rõ", "static_trace")
    assert kept.outcome == "reported" and led.counts()["total"] == 1


def test_planner_falls_back_to_rules_on_bad_llm_answer():
    bad = ScriptedLLM(lambda s, u: json.dumps({"action": "delete_everything"}))
    d = Planner(bad).decide(["static_scan", "sca_scan"], {}, "audit")
    assert d.kind == "static_scan" and d.decided_by == "rules"
    good = ScriptedLLM(lambda s, u: json.dumps({"thought": "SCA trước vì dự án nhỏ", "action": "sca_scan"}))
    d = Planner(good).decide(["static_scan", "sca_scan"], {}, "audit")
    assert d.kind == "sca_scan" and d.decided_by == "llm"

    def boom(s, u):
        raise RuntimeError("mạng lỗi")

    assert Planner(ScriptedLLM(boom)).decide(["static_scan", "sca_scan"], {}, "audit").decided_by == "rules"


def _script(final: dict, tool: dict | None = None):
    calls = {"n": 0}

    def handler(system, user):
        calls["n"] += 1
        if tool and calls["n"] == 1:
            return json.dumps(tool)
        return json.dumps(final)

    return ScriptedLLM(handler)


def _item(sev="MEDIUM"):
    return {"id": "F1", "file": "executor.py", "line": 5, "cwe": "CWE-78", "type": "os-system", "severity": sev,
            "message": "os.system", "engine": "semgrep", "triage_status": "needs-review"}


def test_investigator_can_dismiss_with_grounded_citation(project):
    g, _ = _graph(project)
    llm = _script({"action": "final", "label": "false_positive", "confidence": 0.9, "reasoning": "hằng số",
                   "cited_refs": ["executor.py:3-5"]}, tool={"action": "read_file", "file": "executor.py", "start": 1, "end": 5})
    out = Investigator(llm, project, g).investigate(_item("MEDIUM"))
    assert out["triage_status"] == "suppressed" and out["investigation"]["tools_used"] == 1
    assert "đường gọi" in out["investigation"]["graph_context"]


def test_investigator_ungrounded_or_high_severity_is_kept(project):
    g, _ = _graph(project)
    ungrounded = _script({"action": "final", "label": "false_positive", "confidence": 0.99, "reasoning": "x", "cited_refs": ["other.py:1-9"]})
    out = Investigator(ungrounded, project, g).investigate(_item("MEDIUM"))
    assert out["triage_status"] == "needs-review" and "ungrounded_fp_downgraded" in out["investigation"]["policy_events"]
    grounded = _script({"action": "final", "label": "false_positive", "confidence": 0.99, "reasoning": "x", "cited_refs": ["executor.py:3-5"]})
    out = Investigator(grounded, project, g).investigate(_item("HIGH"))
    assert out["triage_status"] == "needs-review" and "protected_severity_not_suppressed" in out["investigation"]["policy_events"]


def test_investigator_fail_open_on_garbage(project):
    g, _ = _graph(project)
    out = Investigator(ScriptedLLM(lambda s, u: "không phải json"), project, g).investigate(_item("LOW"))
    assert out["triage_status"] == "needs-review"


def test_orchestrator_end_to_end_with_fake_scan(project, monkeypatch):
    fake = {"report": {"findings": [{"id": "F1", "file": "executor.py", "line": 5, "type": "os-system", "severity": "MEDIUM",
                                     "message": "os.system", "triage_status": "needs-review", "metadata": {"cwe": ["CWE-78"]}}]}, "files": 3}
    monkeypatch.setattr("aegis.web.scan_service.run_scan", lambda *a, **k: fake)

    def handler(system, user):
        if "tác tử lập kế hoạch" in system:
            return json.dumps({"thought": "ok", "action": "investigate" if "investigate" in user.split("Hành động được phép:")[1] else "finish"})
        return json.dumps({"action": "final", "label": "true_positive", "confidence": 0.9, "reasoning": "dữ liệu nhiễm tới os.system",
                           "cited_refs": ["executor.py:3-5"]})

    out = AutonomousOrchestrator(project, "audit CWE-78", enable_ai=True, llm=ScriptedLLM(handler), investigate_budget=3).run()
    kinds = [i["kind"] for i in out["graph"]["intents"]]
    assert kinds[:3] == ["recon", "build_graph", "static_scan"] and "investigate" in kinds
    f = next(x for x in out["report"]["findings"] if x["id"] == "F1")
    assert f["triage_status"] == "confirmed" and f["investigation"]["tools_used"] == 0
    cov = out["report"]["coverage"]["counts"]
    assert cov["reported"] >= 1 and cov["total"] >= 1
    assert out["graph"]["counts"]["nodes"] > 5 and "## Limits" in out["report"]["markdown"]
    assert any(s["agent"] == "investigator" for s in out["steps"])


def test_orchestrator_without_ai_never_calls_llm(project, monkeypatch):
    monkeypatch.setattr("aegis.web.scan_service.run_scan", lambda *a, **k: {"report": {"findings": []}, "files": 3})
    out = AutonomousOrchestrator(project, "audit", enable_ai=False).run()
    intents = out["graph"]["intents"]
    assert all(i["decided_by"] == "rules" for i in intents) and "investigate" not in [i["kind"] for i in intents]


def test_exploration_graph_lineage_and_todo(project, monkeypatch):
    fake = {"report": {"findings": [{"id": "F1", "file": "executor.py", "line": 5, "type": "os-system", "severity": "MEDIUM",
                                     "message": "os.system", "triage_status": "needs-review", "metadata": {"cwe": ["CWE-78"]}}]}, "files": 3}
    monkeypatch.setattr("aegis.web.scan_service.run_scan", lambda *a, **k: fake)

    def handler(system, user):
        if "tác tử lập kế hoạch" in system:
            act = "investigate" if "investigate" in user.split("Hành động được phép:")[1] else "finish"
            return json.dumps({"thought": "ok", "action": act, "todo": [{"text": "điều tra cảnh báo", "status": "pending"}]})
        return json.dumps({"action": "final", "label": "true_positive", "confidence": 0.9, "reasoning": "nhiễm", "cited_refs": ["executor.py:3-5"]})

    orch = AutonomousOrchestrator(project, "audit", enable_ai=True, llm=ScriptedLLM(handler), investigate_budget=3)
    out = orch.run()
    kinds = {e["kind"] for e in out["graph"]["lineage"]["edges"]}
    assert {"spawns", "yields", "derived_from", "proves"} <= kinds
    assert any(e.kind == "anchors" for e in orch.graph.edges)  # sự kiện neo vào hàm để tính độ phủ
    assert out["graph"]["todo"] and out["graph"]["todo"][0]["text"] == "điều tra cảnh báo"


def test_planner_todo_is_kept_and_sanitised():
    llm = ScriptedLLM(lambda s, u: json.dumps({"action": "sca_scan", "todo": [{"text": "x" * 500, "status": "done"}, "", {"text": "b"}] + [{"text": str(i)} for i in range(9)]}))
    p = Planner(llm)
    p.decide(["static_scan", "sca_scan"], {}, "audit")
    assert len(p.todo) <= 6 and len(p.todo[0]["text"]) == 120 and p.todo[0]["status"] == "done"


def test_search_traces_shares_evidence_but_excludes_own(project):
    from aegis.autonomous.investigator import TraceStore
    from aegis.ir.models import Evidence

    store = TraceStore()
    store.add("F1", "false_positive", "đã làm sạch bằng shlex_quote", [Evidence(kind="code_slice", ref="executor.py:3-5", content="cmd = shlex_quote(x)")])
    assert store.search("shlex_quote", exclude="F2")[0].ref == "executor.py:3-5"
    assert store.search("shlex_quote", exclude="F1") == []
    g, _ = _graph(project)
    llm = _script({"action": "final", "label": "abstain", "confidence": 0.3, "reasoning": "chưa rõ", "cited_refs": []},
                  tool={"action": "search_traces", "query": "shlex_quote"})
    out = Investigator(llm, project, g, traces=store).investigate(_item("MEDIUM"))
    assert out["investigation"]["tools_used"] == 1
