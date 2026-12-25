"""G1: trạng thái trung thực, nhãn reviewer xuyên lượt quét, chế độ Evaluate."""
import pytest
from fastapi.testclient import TestClient

from aegis.ir.models import Label, Verdict
from aegis.web import server
from aegis.web.evaluation import build_sample, cohen_kappa, metrics, wilson
from aegis.web.legacy_report import decision_source


# ---- nguồn kết luận --------------------------------------------------------------------------------
@pytest.mark.parametrize("strategy,label,events,source", [
    ("S0_none", Label.TP, [], "not_triaged"),
    ("budget_defer", Label.ABSTAIN, [], "not_triaged"),
    ("S0_constant_args", Label.FP, [], "rule"),
    ("rule_nonflow_sink", Label.TP, [], "rule"),
    ("S1_batch", Label.FP, [], "ai"),
    ("S1_single+exec_audit", Label.TP, ["dismissal_overturned_by_execution"], "execution"),
    ("S6_poc_docker", Label.TP, ["poc:confirmed"], "execution"),
])
def test_decision_source(strategy, label, events, source):
    v = Verdict(finding_id="x", label=label, confidence=0.7, strategy=strategy, policy_events=events)
    assert decision_source(v) == source


def _old(status, confidence, strategy, events=()):
    codes = [f"strategy:{strategy}", "engine:trace", *events]
    return {"triage_status": status, "confidence": confidence,
            "triage_decision": {"status": status, "confidence": confidence, "reason_codes": codes}}


def test_saved_reports_are_read_with_the_new_status_rules():
    deferred = _old("needs-review", 0.5, "budget_defer")
    server._normalize_status(deferred)
    assert deferred["triage_status"] == "untriaged" and deferred["confidence"] is None
    assert deferred["decision_source"] == "not_triaged" and deferred["triage_decision"]["confidence"] is None

    ai_confirmed = _old("confirmed", 0.93, "S2_route_verifier")
    server._normalize_status(ai_confirmed)
    assert ai_confirmed["triage_status"] == "likely" and ai_confirmed["decision_source"] == "ai"

    executed = _old("confirmed", 0.95, "S1_single+exec_audit", ["dismissal_overturned_by_execution"])
    server._normalize_status(executed)
    assert executed["triage_status"] == "confirmed" and executed["decision_source"] == "execution"

    dismissed = _old("suppressed", 1.0, "S0_constant_args")
    server._normalize_status(dismissed)
    assert dismissed["triage_status"] == "suppressed" and dismissed["decision_source"] == "rule"


# ---- fingerprint v2 ----------------------------------------------------------------------------------
def _finding(line, text, rule="trace.CWE-78", file="app.py"):
    return {"file": file, "line": line, "rule_id": rule, "evidence": {"sink": {"line": line, "snippet": text}}}


def test_fingerprint_survives_line_shifts_and_separates_identical_lines():
    before = [_finding(10, "os.system(cmd)"), _finding(30, "os.system(cmd)"), _finding(20, "eval(x)", "trace.CWE-94")]
    after = [_finding(14, "os.system(cmd)"), _finding(34, "os.system(cmd)"), _finding(24, "eval(x)", "trace.CWE-94")]
    server._assign_fingerprints("p", before)
    server._assign_fingerprints("p", after)
    assert [f["fingerprint"] for f in before] == [f["fingerprint"] for f in after]
    assert before[0]["fingerprint"] != before[1]["fingerprint"]          # cùng nội dung, hai vị trí: hai finding
    assert before[0]["fingerprint_v1"] != after[0]["fingerprint_v1"]     # v1 theo số dòng thì lệch
    fp = before[0]["fingerprint"]
    server._assign_fingerprints("p", before)                              # gọi lại không đổi gì
    assert before[0]["fingerprint"] == fp


def test_reviewer_label_saved_under_v1_still_applies(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_WORK", str(tmp_path / "work"))
    c = TestClient(server.app)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("import os\nfrom flask import request\n\ndef init(app):\n    @app.route('/')\n"
                                 "    def h():\n        q = request.args.get('q')\n        os.system('ls ' + q)\n"
                                 "        return ''\n", encoding="utf-8")
    sid = c.post("/api/v1/scan", json={"path": str(proj), "config": {"enable_ai_verification": False}}).json()["scan_id"]
    for _ in range(180):
        if c.get(f"/api/v1/scan/{sid}/status").json()["status"] in ("completed", "failed"):
            break
        import time
        time.sleep(1)
    (f,) = [x for x in c.get(f"/api/v1/scan/{sid}/results").json()["findings"] if x["type"] == "COMMAND_INJECTION"]
    before = c.get(f"/api/v1/scan/{sid}/results").json()["summary"]["by_triage"]
    assert before["untriaged"] >= 1 and before["confirmed"] == 0          # chưa ai đọc thì không được gọi là đã xác nhận
    assert c.post(f"/api/v1/findings/{f['fingerprint_v1']}/disposition", json={"disposition": "false_positive", "reason": "sanitized"}).json()["ok"]
    (g,) = [x for x in c.get(f"/api/v1/scan/{sid}/results").json()["findings"] if x["type"] == "COMMAND_INJECTION"]
    assert g["reviewer_feedback"]["disposition"] == "false_positive"
    after = c.get(f"/api/v1/scan/{sid}/results").json()["summary"]["by_triage"]
    assert after["untriaged"] == before["untriaged"] - 1 and after["suppressed"] == before["suppressed"] + 1

    # Evaluate: mẫu, nhãn độc lập của hai người, lộ bất đồng chỉ khi cả hai xong
    assert c.get(f"/api/v1/scan/{sid}/evaluation").json()["sample"] is None
    ev = c.post(f"/api/v1/scan/{sid}/evaluation", json={"dismissed_size": 10}).json()
    fps = [s["fingerprint"] for s in ev["sample"]]
    assert f["fingerprint"] in fps
    assert c.post(f"/api/v1/scan/{sid}/evaluation", json={}).status_code == 409
    for fp in fps:
        c.post(f"/api/v1/scan/{sid}/evaluation/labels", json={"annotator": "A", "fingerprint": fp, "label": "tp"})
    mid = c.get(f"/api/v1/scan/{sid}/evaluation", params={"annotator": "B"}).json()
    assert mid["labels"] == {} and mid["all_labels"] is None and isinstance(mid["metrics"]["disagreements"], int)
    for i, fp in enumerate(fps):
        c.post(f"/api/v1/scan/{sid}/evaluation/labels",
               json={"annotator": "B", "fingerprint": fp, "label": "fp" if i == 0 else "tp"})
    end = c.get(f"/api/v1/scan/{sid}/evaluation", params={"annotator": "A"}).json()
    assert end["both_finished"] and end["metrics"]["disagreements"] == [fps[0]]
    assert end["all_labels"]["B"][fps[0]] == "fp"
    bad = c.post(f"/api/v1/scan/{sid}/evaluation/labels", json={"annotator": "C", "fingerprint": fps[0], "label": "tp"})
    assert bad.status_code == 400
    assert c.post(f"/api/v1/scan/{sid}/evaluation/labels",
                  json={"annotator": "A", "fingerprint": "not-in-sample", "label": "tp"}).status_code == 400


# ---- thống kê của Evaluate ---------------------------------------------------------------------------
def test_sample_is_deterministic_and_stratified():
    findings = [{"fingerprint": f"o{i}", "triage_status": "likely"} for i in range(5)] + \
               [{"fingerprint": f"d{i}", "triage_status": "suppressed"} for i in range(50)]
    a, b = build_sample(findings, 10, seed=3), build_sample(findings, 10, seed=3)
    assert a == b
    assert sum(s["stratum"] == "open" for s in a) == 5 and sum(s["stratum"] == "dismissed" for s in a) == 10
    assert len(build_sample(findings, 500)) == 55


def test_cohen_kappa_and_wilson_known_values():
    assert cohen_kappa(["tp", "fp", "tp", "fp"], ["tp", "fp", "tp", "fp"]) == 1.0
    assert cohen_kappa(["tp", "tp", "fp", "fp"], ["tp", "fp", "tp", "fp"]) == pytest.approx(0.0)
    # 20 ca: đồng ý 15 (10 tp, 5 fp); A: 12 tp, B: 13 tp -> po=0.75, pe=0.6*0.65+0.4*0.35=0.53
    a = ["tp"] * 10 + ["fp"] * 5 + ["tp"] * 2 + ["fp"] * 3
    b = ["tp"] * 10 + ["fp"] * 5 + ["fp"] * 2 + ["tp"] * 3
    assert cohen_kappa(a, b) == pytest.approx((0.75 - 0.53) / (1 - 0.53))
    assert cohen_kappa([], []) is None
    lo, hi = wilson(8, 10)
    assert lo == pytest.approx(0.4902, abs=1e-3) and hi == pytest.approx(0.9433, abs=1e-3)
    assert wilson(0, 0) is None


def test_metrics_use_consensus_and_extrapolate_missed_bugs():
    sample = [{"fingerprint": f"o{i}", "stratum": "open"} for i in range(4)] + \
             [{"fingerprint": f"d{i}", "stratum": "dismissed"} for i in range(5)]
    labels = {"A": {"o0": "tp", "o1": "tp", "o2": "fp", "o3": "tp", "d0": "tp", "d1": "fp", "d2": "fp", "d3": "fp", "d4": "fp"},
              "B": {"o0": "tp", "o1": "fp", "o2": "fp", "o3": "unsure"}}
    m = metrics(sample, labels, dismissed_total=100)
    # o1 bất đồng -> bỏ; o3 đồng thuận chưa có (B unsure khác A tp) -> bỏ; còn o0 tp, o2 fp
    assert m["open_precision"]["decided"] == 2 and m["open_precision"]["rate"] == 0.5
    assert m["pairs"] == 4 and set(m["disagreements"]) == {"o1", "o3"}
    assert m["dismissed_tp_rate"]["rate"] == pytest.approx(0.2)                 # chỉ A gán tầng dismissed
    assert m["estimated_real_bugs_dismissed"]["point"] == 20


def test_project_history_recounts_legacy_triage_summary(tmp_path, monkeypatch):
    """Lượt quét cũ: triage_summary lưu sẵn đếm finding vượt ngân sách là needs-review; danh sách dự án phải đếm lại."""
    import json

    from aegis.web import server

    sid = "legacy_scan"
    d = tmp_path / sid
    d.mkdir()
    findings = [
        {"triage_status": "needs-review", "confidence": 0.5,
         "triage_decision": {"reason_codes": ["strategy:budget_defer"]}},
        {"triage_status": "confirmed", "confidence": 0.9, "triage_decision": {"reason_codes": ["llm:tp"]}},
        {"triage_status": "suppressed", "confidence": 0.97,
         "triage_decision": {"reason_codes": ["strategy:rule_nonflow_sink"]}},
    ]
    (d / "report.json").write_text(json.dumps({"findings": findings}), encoding="utf-8")
    job = {"scan_id": sid, "status": "completed", "target": str(tmp_path),
           "result": {"workflow_metadata": {"triage_summary": {"confirmed": 1, "needs-review": 1, "suppressed": 1}}}}
    monkeypatch.setattr(server, "_dir", lambda s: tmp_path / s)
    got = server._scan_history_item(job, server._assessment(job, [job], {}, {}))["by_triage"]
    assert got == {"confirmed": 0, "likely": 1, "needs-review": 0, "untriaged": 1, "suppressed": 1}
    assert (d / "index.json").is_file()          # bản rút gọn được lưu lại, lần sau không đọc report.json nữa


def test_engine_info_records_loaded_and_head_commit():
    from aegis.web import server

    info = server._engine_info(enable_ai=False)
    assert {"loaded_commit", "loaded_dirty", "head_commit", "head_dirty", "semgrep", "python", "model"} <= set(info)
    assert info["model"] is None and info["security_rules_only"] is True
