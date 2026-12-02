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
