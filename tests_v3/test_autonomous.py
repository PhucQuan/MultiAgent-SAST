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
    assert "without returning a verdict" in out["explanation"]       # honest reason, not "could not be parsed"


def test_investigator_asks_for_verdict_when_model_keeps_calling_tools(project):
    """Budget spent but the model still wants a tool: one extra verdict-only call keeps the gathered evidence useful."""
    from aegis.autonomous.investigator import _FINAL_ONLY

    g, _ = _graph(project)

    def handler(system, user):
        if _FINAL_ONLY in user:
            return json.dumps({"action": "final", "label": "true_positive", "confidence": 0.85,
                               "reasoning": "db reaches os.system", "cited_refs": ["executor.py:3-5"]})
        return json.dumps({"action": "read_file", "file": "executor.py", "start": 1, "end": 5})

    out = Investigator(ScriptedLLM(handler), project, g).investigate(_item("MEDIUM"))
    assert out["investigation"]["label"] == "true_positive" and out["explanation"] == "db reaches os.system"
    assert any("budget_exhausted_without_final" in str(t) for t in out["investigation"]["trace"])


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
    assert kinds[:4] == ["recon", "build_graph", "trust_boundary", "static_scan"] and "investigate" in kinds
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


# ---- phiên, chạy tiếp theo chỉ dẫn và chat -------------------------------------------------------------------
def _menu(user: str) -> list[str]:
    return [ln[2:].split(":")[0] for ln in user.split("Hành động được phép:")[1].splitlines() if ln.startswith("- ")]


def _session_handler():
    st = {"explore_calls": 0}

    def handler(system, user):
        if "tác tử lập kế hoạch" in system:
            allowed = _menu(user)
            pick = next((k for k in ("recon", "build_graph", "static_scan", "explore", "investigate", "finish") if k in allowed), allowed[0])
            return json.dumps({"thought": "ok", "action": pick, "todo": [{"text": "giữ kế hoạch", "status": "pending"}]})
        if "tác tử khám phá" in system:
            st["explore_calls"] += 1
            if st["explore_calls"] == 1:
                return json.dumps({"action": "read_file", "file": "app.py", "start": 1, "end": 14})
            return json.dumps({"action": "final", "summary": "đã xem app.py", "candidates": [
                {"file": "app.py", "line": 8, "cwe": "CWE-20", "severity": "MEDIUM", "reason": "tham số db lấy thẳng từ request"},
                {"file": "service.py", "line": 2, "cwe": "CWE-78", "severity": "HIGH", "reason": "chưa đọc tệp này"},
                {"file": "app.py", "line": 999, "cwe": "CWE-20", "severity": "LOW", "reason": "dòng không tồn tại"}]})
        return json.dumps({"action": "final", "label": "true_positive", "confidence": 0.9, "reasoning": "dữ liệu nhiễm", "cited_refs": []})

    return handler


def _first_run(project, monkeypatch):
    fake = {"report": {"findings": [{"id": "F1", "file": "executor.py", "line": 5, "type": "os-system", "severity": "MEDIUM",
                                     "message": "os.system", "triage_status": "needs-review", "metadata": {"cwe": ["CWE-78"]}}]}, "files": 3}
    monkeypatch.setattr("aegis.web.scan_service.run_scan", lambda *a, **k: fake)
    orch = AutonomousOrchestrator(project, "audit", enable_ai=True, llm=ScriptedLLM(_session_handler()), investigate_budget=3)
    orch.run()
    return orch


def test_graph_state_roundtrip(project, monkeypatch):
    orch = _first_run(project, monkeypatch)
    state = json.loads(json.dumps(orch.graph.state()))  # phải ghi được ra JSON
    g2 = KnowledgeGraph.from_state(state)
    assert set(g2.nodes) == set(orch.graph.nodes) and len(g2.edges) == len(orch.graph.edges)
    assert g2.coverage.counts() == orch.graph.coverage.counts() and g2.todo == orch.graph.todo
    assert [f["id"] for f in g2.findings] == [f["id"] for f in orch.graph.findings]
    fn = g2.function_at("executor.py", 5)
    assert fn is not None and g2.entries_reaching(fn.id)  # truy vấn đồ thị vẫn chạy sau khi nạp lại


def test_resume_continues_same_run_without_rescanning(project, monkeypatch):
    orch = _first_run(project, monkeypatch)
    before = len(orch.graph.intents)
    session = json.loads(json.dumps(orch.export_session()))
    orch2 = AutonomousOrchestrator.from_session(session, llm=ScriptedLLM(_session_handler()))
    assert orch2.graph.todo and orch2._seq == orch._seq
    out = orch2.resume("tìm thêm lỗi nhận tham số từ request trong app.py")
    new_kinds = [i["kind"] for i in out["graph"]["intents"][before:]]
    assert "explore" in new_kinds and not {"recon", "build_graph", "static_scan"} & set(new_kinds)
    exp = [f for f in out["report"]["findings"] if f["engine"].startswith("explorer")]
    assert len(exp) == 1 and exp[0]["file"] == "app.py" and exp[0]["line"] == 8  # chỉ ứng viên có căn cứ được giữ
    assert exp[0]["triage_status"] in ("confirmed", "likely")  # rồi được tác tử điều tra xét tiếp
    assert any(g["id"] == "D1" for g in out["graph"]["goals"]) and orch2._directive is None
    assert out["report"]["summary"]["investigated"] >= 2  # ca cũ giữ nguyên, ca mới được thêm


def test_explorer_drops_ungrounded_and_bad_locations(project):
    from aegis.autonomous.explorer import Explorer

    g, _ = _graph(project)
    h = _session_handler()
    out = Explorer(ScriptedLLM(h), project, g).explore("tìm tiếp")
    assert [(c["file"], c["line"]) for c in out["candidates"]] == [("app.py", 8)]
    assert out["dropped"]["ungrounded"] == 1 and out["dropped"]["bad_location"] == 1


def test_read_file_without_end_reads_a_window_not_one_line(project):
    # Mô hình hay gọi read_file chỉ với tên tệp; trước đây end mặc định là 1 nên chỉ đọc được dòng 1.
    from aegis.autonomous.investigator import Investigator, to_finding

    g, _ = _graph(project)
    inv = Investigator(None, project, g)
    ev = inv._run_tool("read_file", {"action": "read_file", "file": "app.py"}, to_finding({"id": "x", "file": "", "line": 1}))
    n = len((project / "app.py").read_text(encoding="utf-8").splitlines())
    assert ev is not None and ev.ref == f"app.py:1-{n}"


def test_run_chat_reads_graph_and_can_request_resume(project, monkeypatch):
    from aegis.autonomous.run_chat import RunChat

    orch = _first_run(project, monkeypatch)
    seen = {}

    def handler(system, user):
        seen["user"] = user
        if "Kết quả công cụ" in user and "> findings" not in user:
            return json.dumps({"action": "findings", "status": "confirmed"})
        return json.dumps({"action": "final", "reply": "Có 1 cảnh báo đã xác nhận.", "resume": "tìm thêm SSRF trong app.py"})

    chat = RunChat(ScriptedLLM(handler), project, orch.graph)
    out = chat.reply("còn gì nữa không, tìm tiếp SSRF đi", [], busy=False)
    assert out["tools_used"] == 1 and out["resume"] == "tìm thêm SSRF trong app.py" and "F1" in seen["user"]
    assert chat.reply("tìm tiếp", [], busy=True)["resume"] is None  # đang chạy thì không giao thêm việc
    assert RunChat(None, project, orch.graph).reply("hi", [])["resume"] is None  # không có AI thì chỉ tóm tắt
