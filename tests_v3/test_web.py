"""Giao diện web: quét không cần mô hình (S0), xem kết quả, chặn đọc tệp ngoài thư mục quét."""
import time
from pathlib import Path

from fastapi.testclient import TestClient

from aegis.web import server


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_WORK", str(tmp_path / "work"))
    return TestClient(server.app)


def test_index_and_evaluation_served(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert "Aegis-SAST" in c.get("/").text
    ev = c.get("/api/evaluation").json()
    assert ev["rows"][-1]["highlight"] and ev["rows"][-1]["recall"] == 1.0
    assert "S1" in c.get("/api/info").json()["strategies"]


def test_scan_without_llm_and_report(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("import os\nfrom flask import request\n\ndef init(app):\n    @app.route('/')\n"
                                 "    def h():\n        q = request.args.get('q')\n        os.system('ls ' + q)\n        return ''\n",
                                 encoding="utf-8")
    c = _client(tmp_path, monkeypatch)
    sid = c.post("/api/scans", json={"path": str(proj), "strategy": "S0", "trace_routes": True}).json()["id"]
    for _ in range(120):
        d = c.get(f"/api/scans/{sid}").json()
        if d["meta"]["status"] != "running":
            break
        time.sleep(1)
    assert d["meta"]["status"] == "done", d["meta"]
    assert d["findings"] and d["findings"][0]["file"] == "app.py" and d["findings"][0]["snippet"]["code"]
    assert c.get(f"/api/scans/{sid}/download/json").status_code == 200
    assert c.get(f"/api/scans/{sid}/download/exe").status_code == 404


def test_rejects_bad_input(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert c.post("/api/scans", json={"path": str(tmp_path / "nope")}).status_code == 400
    assert c.post("/api/scans", json={"path": str(tmp_path), "strategy": "S9"}).status_code == 400
    assert c.get("/api/scans/..%2f..").status_code == 404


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
    assert r["summary"]["total_vulnerabilities"] == 1 and r["summary"]["by_severity"]["critical"] == 1
    first = r["findings"][0]
    assert first["type"] == "COMMAND_INJECTION" and first["triage_status"] == "confirmed"
    assert first["triage_decision"]["recommendation"] and first["evidence"]["sink"]["line"] == 3
