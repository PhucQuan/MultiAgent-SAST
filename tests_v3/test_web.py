"""Máy chủ web v3: API cho bảng điều khiển, trang gọn, chặn đọc tệp ngoài thư mục quét."""
import time
from pathlib import Path

from fastapi.testclient import TestClient

from aegis.web import server


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_WORK", str(tmp_path / "work"))
    return TestClient(server.app)


def _project(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("import os\nfrom flask import request\n\ndef init(app):\n    @app.route('/')\n"
                                 "    def h():\n        q = request.args.get('q')\n        os.system('ls ' + q)\n        return ''\n",
                                 encoding="utf-8")
    return proj


def _wait(c, sid):
    for _ in range(180):
        j = c.get(f"/api/v1/scan/{sid}/status").json()
        if j["status"] in ("completed", "failed"):
            return j
        time.sleep(1)
    raise AssertionError("quét quá lâu")


def test_pages_and_evaluation(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert "Aegis-SAST" in c.get("/").text
    assert c.get("/api/v1/status").json()["engine"] == "aegis-v3"
    ev = c.get("/api/evaluation").json()
    assert ev["rows"][-1]["highlight"]


def test_dashboard_contract_scan_without_llm(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    job = c.post("/api/v1/scan", json={"path": str(_project(tmp_path)), "config": {"enable_ai_verification": False}}).json()
    done = _wait(c, job["scan_id"])
    assert done["status"] == "completed", done
    res = c.get(f"/api/v1/scan/{job['scan_id']}/results").json()
    assert res["project_id"] == job["project_id"]
    (f,) = [x for x in res["findings"] if x["type"] == "COMMAND_INJECTION"]
    assert f["file"] == "app.py" and f["line"] == 8 and f["evidence"]["source"]["line"] == 7
    context = f["evidence"]["sink"]["context"]
    assert context["focus_line"] == 8 and context["start_line"] == 1
    assert "os.system('ls ' + q)" in context["lines"][7]
    assert c.get(f"/api/v1/scan/{job['scan_id']}/export/sarif").json()["version"] == "2.1.0"
    assert c.get(f"/api/v1/scan/{job['scan_id']}/export/markdown").status_code == 200
    assert c.post("/api/v1/findings/abc/disposition", json={"disposition": "confirmed"}).json()["ok"]
    view = c.get(f"/api/scans/{job['scan_id']}").json()
    assert view["meta"]["status"] == "done" and view["findings"][0]["snippet"]["code"]
    history = c.get("/api/v1/projects").json()["projects"]
    assert len(history) == 1 and history[0]["id"] == job["project_id"]
    assert history[0]["scans"][0]["scan_id"] == job["scan_id"]
    assert c.get(f"/api/v1/projects/{job['project_id']}/scans").json()["scans"][0]["total_findings"] == res["summary"]["total_vulnerabilities"]


def test_project_history_keeps_each_scan_after_reloading_api(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    target = _project(tmp_path)
    for sid, started_at in (
        ("proj_1796052000_a1b2c3", "2026-11-30 10:00:00"),
        ("proj_1796052060_d4e5f6", "2026-11-30 10:01:00"),
    ):
        server._write(sid, {
            "scan_id": sid,
            "status": "completed",
            "started_at": started_at,
            "finished_at": started_at,
            "target": str(target),
            "enable_ai": False,
            "result": {"summary": {
                "files_scanned": 3,
                "total_vulnerabilities": 2,
                "by_severity": {"high": 2},
            }},
            "error": None,
        })

    projects = c.get("/api/v1/projects").json()["projects"]
    assert len(projects) == 1
    project = projects[0]
    assert project["id"] == server._project_id(target)
    assert [scan["scan_id"] for scan in project["scans"]] == [
        "proj_1796052060_d4e5f6",
        "proj_1796052000_a1b2c3",
    ]

    reloaded = _client(tmp_path, monkeypatch)
    persisted = reloaded.get(f"/api/v1/projects/{project['id']}/scans").json()["scans"]
    assert len(persisted) == 2
    assert all(scan["total_findings"] == 2 for scan in persisted)


def test_rejects_bad_input(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert c.post("/api/v1/scan", json={"path": str(tmp_path / "nope")}).status_code == 400
    assert c.post("/api/v1/scan", json={"path": str(tmp_path), "strategy": "S9"}).status_code == 400
    assert c.get("/api/v1/scan/..%2f../status").status_code == 404
    assert c.post("/api/v1/findings/x/disposition", json={"disposition": "hack"}).status_code == 400


def test_snippet_blocks_path_escape(tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "secret.txt").write_text("x", encoding="utf-8")
    assert server._snippet(tmp_path / "in", "../secret.txt", 1) is None


def test_legacy_report_matches_dashboard_contract():
    from aegis.ir.models import Finding, Label, Verdict
    from aegis.web.legacy_report import build_report

    f = Finding(engine="trace", rule_id="trace.CWE-78", cwe="CWE-78", file="a.py", line=3, message="m", origin="trace")
    items = [(f, Verdict(finding_id=f.id, label=Label.TP, confidence=0.9, reasoning="vì sao", strategy="S1_single")),
             (Finding(engine="semgrep", rule_id="x", cwe="CWE-79", file="b.py", line=1, message="m", origin="detector"),
              Verdict(finding_id="y", label=Label.FP, confidence=0.9, strategy="S1_single"))]
    r = build_report(items, Path("."), None, None, 1.0, 2, {})
    assert r["triage_summary"] == {"confirmed": 1, "needs-review": 0, "likely": 0, "suppressed": 1}
    first = r["findings"][0]
    assert first["type"] == "COMMAND_INJECTION" and first["triage_status"] == "confirmed"
