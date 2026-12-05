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
    assert "Veritrace" in c.get("/").text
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
    assert f["triage_status"] == "needs-review" and f["confidence"] is None      # quét không AI: chưa được xác nhận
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


def test_evidence_source_uses_entry_file_not_sink_file(tmp_path):
    """Luồng liên tệp: dòng nguồn thuộc tệp của hàm điểm vào, không phải tệp của điểm nguy hiểm."""
    from types import SimpleNamespace

    from aegis.ir.models import Finding
    from aegis.web.legacy_report import _evidence

    (tmp_path / "app.py").write_text("from flask import request\nfrom util import go\n\ndef h():\n    q = request.args.get('q')\n    go(q)\n", encoding="utf-8")
    (tmp_path / "util.py").write_text("import os\n\ndef go(c):\n    os.system(c)\n", encoding="utf-8")
    surface = SimpleNamespace(funcs={"app.py::h": SimpleNamespace(file="app.py")})
    route = SimpleNamespace(file="util.py", entry="app.py::h", source_lines=[5])
    f = Finding(engine="trace", rule_id="trace.CWE-78", cwe="CWE-78", file="util.py", line=4, message="m")
    ev = _evidence(tmp_path, f, route, surface)
    assert ev["source"]["file"] == "app.py" and ev["source"]["line"] == 5
    assert "request.args" in ev["source"]["snippet"]
    assert ev["sink"]["file"] == "util.py"


def test_unfiltered_finding_is_not_reported_as_confirmed():
    from aegis.ir.models import Label, Verdict
    from aegis.web.legacy_report import _status

    raw = Verdict(finding_id="x", label=Label.TP, confidence=1.0, strategy="S0_none")
    assert _status(raw) == "needs-review"
    triaged = Verdict(finding_id="x", label=Label.TP, confidence=0.95, strategy="S1_single")
    assert _status(triaged) == "confirmed"


def test_language_is_detected_from_source_files(tmp_path):
    from aegis.web.scan_service import detect_language

    (tmp_path / "A.java").write_text("class A {}", encoding="utf-8")
    (tmp_path / "B.java").write_text("class B {}", encoding="utf-8")
    (tmp_path / "x.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    for i in range(5):
        (tmp_path / "node_modules" / f"m{i}.py").write_text("y = 2\n", encoding="utf-8")   # thư mục bị bỏ qua
    assert detect_language(tmp_path) == "java"
    assert detect_language(tmp_path / "node_modules") == "python"


def test_web_scan_runs_on_java_project(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    proj = tmp_path / "jproj"
    proj.mkdir()
    (proj / "A.java").write_text(
        "public class A { void m(HttpServletRequest request) throws Exception {\n"
        'java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");\n'
        "} }\n", encoding="utf-8")
    job = c.post("/api/v1/scan", json={"path": str(proj), "config": {"enable_ai_verification": False}}).json()
    done = _wait(c, job["scan_id"])
    assert done["status"] == "completed", done
    res = c.get(f"/api/v1/scan/{job['scan_id']}/results").json()
    weak = [x for x in res["findings"] if x["type"] == "WEAK_CRYPTO"]
    assert weak and weak[0]["language"] == "java" and weak[0]["file"] == "A.java"
    bad = c.post("/api/v1/scan", json={"path": str(proj), "config": {"language": "cobol"}})
    assert bad.status_code == 400


def test_status_reports_ai_configuration_without_leaking_secrets(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                       # không có .env.local ở đây
    monkeypatch.delenv("OPENAI_COMPATIBLE_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_COMPATIBLE_BASE_URL", raising=False)
    c = _client(tmp_path, monkeypatch)
    off = c.get("/api/v1/status").json()
    assert off["ai"] == {"configured": False, "model": None} and off["languages"] == ["python", "java"]
    monkeypatch.setenv("OPENAI_COMPATIBLE_MODEL", "demo-model")
    monkeypatch.setenv("OPENAI_COMPATIBLE_BASE_URL", "http://secret-host:1234/v1")
    monkeypatch.setenv("OPENAI_COMPATIBLE_API_KEY", "sk-should-never-appear")
    on = c.get("/api/v1/status").json()
    assert on["ai"] == {"configured": True, "model": "demo-model"}
    text = c.get("/api/v1/status").text
    assert "sk-should-never-appear" not in text and "secret-host" not in text


def test_requested_language_accepts_auto_and_rejects_unknown():
    import pytest
    from fastapi import HTTPException

    req = server.ScanRequest
    assert server._requested_language(req(path="x")) is None
    assert server._requested_language(req(path="x", language="auto")) is None
    assert server._requested_language(req(path="x", language="Java")) == "java"
    assert server._requested_language(req(path="x", config=server.ScanConfig(language="python"))) == "python"
    with pytest.raises(HTTPException):
        server._requested_language(req(path="x", language="cobol"))


def _zip_bytes(entries: dict[str, str]) -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in entries.items():
            zf.writestr(name, text)
    return buf.getvalue()


def test_upload_zip_scans_and_streams_log(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    app_py = (_project(tmp_path) / "app.py").read_text(encoding="utf-8")
    data = _zip_bytes({"demo-app/app.py": app_py, "demo-app/node_modules/x/y.js": "1", "demo-app/.git/config": "x"})
    r = c.post("/api/v1/scan/upload", files={"file": ("demo-app.zip", data, "application/zip")}, data={"strategy": "S0"})
    assert r.status_code == 200, r.text
    job = r.json()
    done = _wait(c, job["scan_id"])
    assert done["status"] == "completed", done
    stages = [e["stage"] for e in done["progress"]]
    assert stages[:2] == ["upload", "upload"] and {"detect", "evidence", "triage", "complete"} <= set(stages)
    assert all("level" in e for e in done["progress"])
    assert any(e["stage"] == "triage" and e.get("total") == e.get("triaged") for e in done["progress"])
    res = c.get(f"/api/v1/scan/{job['scan_id']}/results").json()
    assert any(f["type"] == "COMMAND_INJECTION" and f["file"] == "app.py" for f in res["findings"])
    (proj,) = c.get("/api/v1/projects").json()["projects"]
    assert proj["name"] == "demo-app" and proj["path"] == "Uploaded: demo-app.zip"


def test_upload_rejects_unsafe_or_invalid_archives(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    slip = _zip_bytes({"../evil.py": "x = 1"})
    assert c.post("/api/v1/scan/upload", files={"file": ("a.zip", slip)}).status_code == 400
    assert not (tmp_path / "evil.py").exists()
    assert c.post("/api/v1/scan/upload", files={"file": ("a.zip", b"not a zip")}).status_code == 400
    assert c.post("/api/v1/scan/upload", files={"file": ("a.txt", b"x")}).status_code == 400
    ok = _zip_bytes({"a.py": "x = 1"})
    assert c.post("/api/v1/scan/upload", files={"file": ("a.zip", ok)}, data={"language": "cobol"}).status_code == 400


def test_upload_corrupted_zip_is_a_clean_400_not_a_crash(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    good = _zip_bytes({"a.py": "x = 1\n" * 200})
    cut = good[:len(good) // 2] + b"\x00" * (len(good) - len(good) // 2)      # tiêu đề còn, dữ liệu hỏng
    r = c.post("/api/v1/scan/upload", files={"file": ("broken.zip", cut)})
    assert r.status_code == 400 and any(w in r.json()["detail"].lower() for w in ("corrupted", "valid zip"))


def test_abandoned_running_scan_is_reported_as_interrupted(tmp_path, monkeypatch):
    import json
    import os
    c = _client(tmp_path, monkeypatch)
    job = c.post("/api/v1/scan", json={"path": str(_project(tmp_path)), "config": {"enable_ai_verification": False}}).json()
    _wait(c, job["scan_id"])
    path = server._dir(job["scan_id"]) / "job.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["status"] = "running"                                  # như thể dịch vụ bị tắt giữa chừng
    path.write_text(json.dumps(data), encoding="utf-8")
    old = time.time() - 7200
    os.utime(path, (old, old))
    got = c.get(f"/api/v1/scan/{job['scan_id']}/status").json()
    assert got["status"] == "failed" and "Interrupted" in got["error"]


def test_database_project_finding_management_and_dashboard(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    project = c.post("/api/v1/projects", json={
        "name": "Managed app", "source_path": str(tmp_path / "managed"),
        "source_type": "folder", "description": "test project",
    })
    assert project.status_code == 201, project.text
    project_id = project.json()["id"]
    scan_id = "managed_scan_1"
    started = "2026-12-01T10:00:00+00:00"
    server.database.record_scan_started(scan_id, project_id, "Managed app", str(tmp_path / "managed"), started)
    report = {
        "scan_metadata": {"files_scanned": 4},
        "summary": {
            "files_scanned": 4, "total_vulnerabilities": 1,
            "by_severity": {"critical": 1, "high": 0, "medium": 0, "low": 0},
        },
        "errors": [],
        "findings": [{
            "id": "unstable-id", "type": "SQL_INJECTION", "rule_id": "sql.raw",
            "severity": "critical", "confidence": 0.9, "file": "app.py", "line": 12,
            "message": "Untrusted input reaches SQL execution",
            "explanation": "Data flow reaches execute().", "recommendation": "Use parameters.",
            "metadata": {"cwe": ["CWE-89: SQL Injection"], "sink_function": "execute"},
            "evidence": {"source": {"file": "app.py", "line": 8}, "sink": {"file": "app.py", "line": 12,
                         "snippet": "execute(query)"}, "intermediate_steps": []},
        }],
    }
    server.database.record_scan_completed(scan_id, report, "2026-12-01T10:01:00+00:00")

    overview = c.get("/api/v1/dashboard/overview")
    assert overview.status_code == 200
    assert overview.json()["total_projects"] == 1
    assert overview.json()["total_scans"] == 1
    assert overview.json()["critical_count"] == 1

    findings = c.get("/api/v1/findings", params={"project_id": project_id, "cwe_id": "CWE-89"}).json()
    assert findings["total"] == 1
    fingerprint = findings["items"][0]["fingerprint"]
    detail = c.get(f"/api/v1/findings/{fingerprint}").json()
    assert detail["data"]["evidence"]["sink"]["snippet"] == "execute(query)"
    updated = c.patch(f"/api/v1/findings/{fingerprint}/status",
                      json={"status": "accepted_risk", "note": "Reviewed"}).json()
    assert updated["status"] == "accepted_risk"
    assert updated["status_history"][0]["old_status"] == "open"
    legacy = c.post(f"/api/v1/findings/{fingerprint}/disposition",
                    json={"disposition": "false-positive"})
    assert legacy.status_code == 200
    assert c.get(f"/api/v1/findings/{fingerprint}").json()["status"] == "false_positive"
    scan_list = c.get("/api/v1/scans", params={"project_id": project_id, "started_after": "2026-12-01",
                                                "started_before": "2026-12-01", "limit": 1})
    assert scan_list.status_code == 200 and scan_list.json()["total"] == 1
    assert scan_list.json()["items"][0]["scan_id"] == scan_id

    edited = c.put(f"/api/v1/projects/{project_id}", json={
        "name": "Renamed app", "source_path": str(tmp_path / "managed"),
        "source_type": "folder", "description": "updated",
    })
    assert edited.status_code == 200 and edited.json()["name"] == "Renamed app"
    deleted = c.delete(f"/api/v1/projects/{project_id}")
    assert deleted.status_code == 200
    assert c.get(f"/api/v1/findings/{fingerprint}").status_code == 404


def test_scan_comparison_requires_complete_scans_and_tracks_fixed_findings(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    project = c.post("/api/v1/projects", json={
        "name": "Compare app", "source_path": str(tmp_path / "compare"),
    }).json()
    project_id = project["id"]
    finding = {
        "type": "COMMAND_INJECTION", "rule_id": "command.exec", "severity": "high",
        "file": "app.py", "line": 5, "message": "shell execution",
        "metadata": {"cwe": ["CWE-78"], "sink_function": "system"},
        "evidence": {"source": {}, "sink": {}, "intermediate_steps": []},
    }
    report = {"scan_metadata": {"files_scanned": 2}, "summary": {
        "files_scanned": 2, "total_vulnerabilities": 1, "by_severity": {"high": 1},
    }, "errors": [], "findings": [finding]}
    for scan_id, started in (("compare_scan_1", "2026-12-01T10:00:00+00:00"),
                             ("compare_scan_2", "2026-12-02T10:00:00+00:00")):
        server.database.record_scan_started(scan_id, project_id, "Compare app", "src", started)
        server.database.record_scan_completed(scan_id, report, started)
    same = c.get("/api/v1/scans/compare", params={"scan_a": "compare_scan_1", "scan_b": "compare_scan_2"})
    assert same.status_code == 200 and len(same.json()["persisting_findings"]) == 1

    fixed_report = {**report, "summary": {**report["summary"], "total_vulnerabilities": 0,
                                          "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0}},
                    "findings": []}
    server.database.record_scan_started("compare_scan_3", project_id, "Compare app", "src", "2026-12-03T10:00:00+00:00")
    server.database.record_scan_completed("compare_scan_3", fixed_report, "2026-12-03T10:01:00+00:00")
    comparison = c.get("/api/v1/scans/compare", params={"scan_a": "compare_scan_2", "scan_b": "compare_scan_3"})
    assert comparison.status_code == 200 and len(comparison.json()["fixed_findings"]) == 1
    finding = c.get("/api/v1/findings").json()["items"][0]
    assert finding["status"] == "fixed"

    incomplete = {**fixed_report, "scan_metadata": {"files_scanned": 0}, "summary": {
        **fixed_report["summary"], "files_scanned": 0,
    }}
    server.database.record_scan_started("compare_scan_4", project_id, "Compare app", "src", "2026-12-04T10:00:00+00:00")
    server.database.record_scan_completed("compare_scan_4", incomplete, "2026-12-04T10:01:00+00:00")
    rejected = c.get("/api/v1/scans/compare", params={"scan_a": "compare_scan_3", "scan_b": "compare_scan_4"})
    assert rejected.status_code == 409


def _chat_scan(c, tmp_path):
    proj = _project(tmp_path)
    (proj / "db.py").write_text("import sqlite3\nfrom flask import request\n\ndef q(app):\n    @app.route('/u')\n    def u():\n"
                                "        n = request.args.get('n')\n        sqlite3.connect('x').execute(\"SELECT * FROM t WHERE n='\" + n + \"'\")\n        return ''\n",
                                encoding="utf-8")
    job = c.post("/api/v1/scan", json={"path": str(proj), "config": {"enable_ai_verification": False}}).json()
    assert _wait(c, job["scan_id"])["status"] == "completed"
    return job["scan_id"]


def test_copilot_answers_from_scan_data_without_a_model(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                        # không có .env.local: chế độ local
    monkeypatch.delenv("OPENAI_COMPATIBLE_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_COMPATIBLE_BASE_URL", raising=False)
    c = _client(tmp_path, monkeypatch)
    sid = _chat_scan(c, tmp_path)

    def ask(text, **kw):
        r = c.post("/api/v1/chat", json={"message": text, "scan_id": sid, **kw})
        assert r.status_code == 200, r.text
        return r.json()

    summary = ask("summary")
    assert summary["mode"] == "local" and "findings" in summary["reply"] and "By severity" in summary["reply"]
    assert summary["note"] is None                      # ý rõ ràng: trả lời tức thì, không nhắc chuyện chưa có mô hình
    assert "not configured" in ask("is the flask route handler really reachable from the internet?")["note"]
    top = ask("what should I fix first?")
    assert top["citations"] and top["citations"][0]["severity"] in {"critical", "high"}
    ref = top["citations"][0]["ref"]
    explain = ask(f"explain {ref}")
    assert "Data flow" in explain["reply"] and explain["citations"][0]["finding_id"] == top["citations"][0]["finding_id"]
    fix = ask(f"how do I fix {ref}")
    assert "```python" in fix["reply"]
    sql = ask("any sql injection?")
    assert all("SQL" in x["title"].upper() or x["cwe"] == "CWE-89" for x in sql["citations"])
    vi = ask("tóm tắt kết quả")
    assert vi["language"] == "vi" and "cảnh báo" in vi["reply"]
    scoped = ask("how do I fix this", finding_id=top["citations"][0]["finding_id"])
    assert "```python" in scoped["reply"]
    assert ask("zzzz qqqq")["suggestions"]
    assert c.post("/api/v1/chat", json={"message": "x" * 3000, "scan_id": sid}).status_code == 400
    assert c.post("/api/v1/chat", json={"message": "hi", "scan_id": "nope"}).status_code == 404
    none = c.post("/api/v1/chat", json={"message": "summary"}).json()
    assert "No scan is selected" in none["reply"]


def test_copilot_uses_model_when_configured_and_falls_back_on_error(tmp_path, monkeypatch):
    from aegis.llm.client import ScriptedLLM
    c = _client(tmp_path, monkeypatch)
    sid = _chat_scan(c, tmp_path)
    seen = {}

    def handler(system, user):
        seen["system"], seen["user"] = system, user
        return "The command injection in [F1] is the most urgent."

    monkeypatch.setattr(server, "_chat_llm", lambda: ScriptedLLM(handler))
    r = c.post("/api/v1/chat", json={"message": "what is urgent?", "scan_id": sid, "mode": "ai"}).json()
    assert r["mode"] == "ai" and r["citations"][0]["ref"] == "F1"
    quick = c.post("/api/v1/chat", json={"message": "summary", "scan_id": sid}).json()
    assert quick["mode"] == "local"                      # ý rõ ràng thì trả lời tức thì, không gọi mô hình
    free = c.post("/api/v1/chat", json={"message": "is the flask route handler really reachable from the internet?", "scan_id": sid}).json()
    assert free["mode"] == "ai"                          # câu hỏi dài, tự do: dùng mô hình
    assert "<scan_data>" in seen["user"] and "untrusted" in seen["system"]
    forced = c.post("/api/v1/chat", json={"message": "summary", "scan_id": sid, "mode": "local"}).json()
    assert forced["mode"] == "local"

    def boom():
        raise RuntimeError("down")

    monkeypatch.setattr(server, "_chat_llm", lambda: ScriptedLLM(lambda s, u: boom()))
    failed = c.post("/api/v1/chat", json={"message": "summary", "scan_id": sid, "mode": "ai"}).json()
    assert failed["mode"] == "local" and "unavailable" in failed["note"]


def test_copilot_empty_model_reply_falls_back_to_scan_data(tmp_path, monkeypatch):
    from aegis.llm.client import ScriptedLLM
    c = _client(tmp_path, monkeypatch)
    sid = _chat_scan(c, tmp_path)
    monkeypatch.setattr(server, "_chat_llm", lambda: ScriptedLLM(lambda s, u: "<think>thinking only</think>"))
    r = c.post("/api/v1/chat", json={"message": "summary", "scan_id": sid, "mode": "ai"}).json()
    assert r["mode"] == "local" and "By severity" in r["reply"] and "no usable answer" in r["note"]
