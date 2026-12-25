"""Luật nghiệp vụ của web: trạng thái hiệu lực, so sánh hai lượt quét, quality gate, phân quyền."""
import json
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from aegis.web import auth, lifecycle, server

TODAY = "2026-12-25 10:00:00"


def row(fp, status="likely", sev="high", tier="vulnerability", **kw):
    return {"id": f"id-{fp}", "fp": fp, "fp1": None, "sev": sev, "osev": None, "tier": tier, "status": status, "cwe": "CWE-89",
            "file": "a.py", "line": 1, "rule": "r", "lang": "python", **kw}


# ---- luật thuần --------------------------------------------------------------------------------------
@pytest.mark.parametrize("status,feedback,expected", [
    ("likely", None, "open"),
    ("suppressed", None, "dismissed"),
    ("likely", {"disposition": "false_positive"}, "false_positive"),
    ("suppressed", {"disposition": "confirmed"}, "open"),                 # người lật lại kết luận của máy
    ("suppressed", {"disposition": "needs_review"}, "open"),
    ("likely", {"disposition": "accepted_risk", "expires_at": "2027-01-31"}, "accepted_risk"),
    ("likely", {"disposition": "accepted_risk", "expires_at": "2026-12-01"}, "open"),   # hết hạn thì mở lại
    ("likely", {"disposition": "suppressed"}, "accepted_risk"),           # tên cũ
])
def test_reviewer_decision_wins_over_machine(status, feedback, expected):
    assert lifecycle.resolution(status, feedback, TODAY) == expected


def test_posture_counts_vulnerabilities_and_hotspots_separately():
    rows = [row("a"), row("b", "needs-review", "medium"), row("c", "suppressed"), row("d"),
            row("h", "untriaged", "low", "hotspot", osev="high"), row("k", "untriaged", "low", "hotspot", osev="critical")]
    decisions = {"d": {"disposition": "false_positive"}, "k": {"disposition": "confirmed"}}
    p = lifecycle.posture(rows, decisions, TODAY)
    assert (p["open"], p["hotspots"], p["resolved"]) == (3, 1, 2)
    assert p["by_severity"] == {"critical": 1, "high": 1, "medium": 1, "low": 0}   # hotspot được xác nhận: về mức gốc
    assert (p["actionable"], p["undecided"]) == (2, 1)
    assert sum(p["by_triage"].values()) == len(rows)


def test_compare_separates_new_from_total_difference():
    before = [row("a"), row("b"), row("c", "suppressed"), row("gone")]
    after = [row("a"), row("b", "suppressed"), row("c"), row("n")]
    d = lifecycle.compare(after, before, {}, TODAY)
    assert d["state"] == {"a": "recurring", "c": "reopened", "n": "new"}
    assert (d["new"], d["reopened"], d["recurring"], d["gone"], d["dismissed_since"]) == (1, 1, 1, 1, 1)
    assert lifecycle.compare(after, None, {}, TODAY)["state"] == {}


def test_reviewer_decision_taken_after_both_scans_does_not_make_findings_look_reopened():
    d = lifecycle.compare([row("a")], [row("a")], {"a": {"disposition": "accepted_risk", "expires_at": "2026-12-01"}}, TODAY)
    assert d["state"] == {"a": "recurring"}


def gate(rows, state=None, baseline=True, partial=False, decisions=None, **policy):
    return lifecycle.evaluate_gate(policy, rows, state or {}, baseline, decisions or {}, TODAY, partial)


def test_gate_never_calls_undecided_or_partial_a_pass():
    assert gate([row("a")])["status"] == "failed"
    assert gate([row("a", "needs-review")])["status"] == "review"
    assert gate([row("a", "untriaged")], block_undecided=True)["status"] == "failed"
    assert gate([], partial=True)["status"] == "incomplete"
    assert gate([row("a", "suppressed"), row("b", sev="medium"), row("h", tier="hotspot")])["status"] == "passed"
    assert gate([row("a")], enabled=False)["status"] == "off"
    assert gate([row("a")], decisions={"a": {"disposition": "false_positive"}})["status"] == "passed"


def test_gate_scope_new_ignores_known_findings_but_first_scan_checks_all():
    rows, state = [row("a"), row("n", "needs-review")], {"a": "recurring", "n": "new"}
    assert gate(rows, state)["status"] == "review"
    assert gate(rows, state, scope="all")["status"] == "failed"
    assert gate(rows, state, baseline=False)["status"] == "failed"


def test_disappeared_findings_are_only_comparable_with_same_engine():
    base = {"engine": {"loaded_commit": "c1", "loaded_dirty": False, "semgrep": "1", "model": "m"},
            "ai": True, "language": None, "depth": 8, "health": "complete"}
    assert lifecycle.comparable(base, base)
    assert not lifecycle.comparable(base, {**base, "ai": False})
    assert not lifecycle.comparable(base, {**base, "engine": {**base["engine"], "loaded_commit": "c2"}})
    assert not lifecycle.comparable({**base, "engine": None}, {**base, "engine": None})


# ---- qua API -----------------------------------------------------------------------------------------
def finding(line, text, status="likely", severity="HIGH", **kw):
    return {"id": f"f{line}", "file": "app.py", "line": line, "rule_id": "sqli", "type": "SQL_INJECTION", "severity": severity,
            "message": "m", "triage_status": status, "decision_source": "ai", "explanation": "because", "language": "python",
            "metadata": {"cwe": ["CWE-89: SQL"]}, "evidence": {"sink": {"snippet": text}}, **kw}


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_WORK", str(tmp_path / "work"))
    monkeypatch.delenv("AEGIS_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("AEGIS_AUTH", raising=False)
    target = tmp_path / "proj"
    target.mkdir()

    def save(sid, at, findings, health="complete", failed=None):
        report = {"findings": findings, "summary": {}, "workflow_summary": {"scan_health": {"status": health, "reasons": []}}}
        server._dir(sid).mkdir(parents=True, exist_ok=True)
        (server._dir(sid) / "report.json").write_text(json.dumps(report), encoding="utf-8")
        server._write(sid, {"scan_id": sid, "status": "completed", "started_at": at, "finished_at": at, "target": str(target),
                            "enable_ai": True, "progress": [], "error": None,
                            "result": {"summary": {}, "health": {"status": health, "detectors": {"failed": failed or {}}}, "ai": {"enabled": True}}})
    client = TestClient(server.app)
    client.save = save
    return client


def test_reviewer_decision_reaches_counts_gate_sarif_and_history(api):
    api.save("s1", "2026-12-01 10:00:00", [finding(1, "q1")])
    api.save("s2", "2026-12-02 10:00:00", [finding(5, "q1"), finding(9, "q2")])
    res = api.get("/api/v1/scan/s2/results").json()
    old, new = res["findings"]
    assert (old["lifecycle"], new["lifecycle"]) == ("recurring", "new")
    assert old["first_seen"] == "2026-12-01 10:00:00" and new["first_seen"] == "2026-12-02 10:00:00"
    assert res["posture"]["open"] == 2 and res["gate"]["status"] == "failed" and res["gate"]["blocking"] == 1

    url = f"/api/v1/findings/{new['fingerprint']}/disposition"
    assert api.post(url, json={"disposition": "false_positive"}).status_code == 400              # phải có lý do
    assert api.post(url, json={"disposition": "accepted_risk", "note": "x"}).status_code == 400   # phải có thời hạn
    late = (date.today() + timedelta(days=900)).isoformat()
    assert api.post(url, json={"disposition": "accepted_risk", "note": "x", "expires_at": late}).status_code == 400
    assert api.post(url, json={"disposition": "false_positive", "reason": "sanitized", "note": "bound"}).status_code == 200

    after = api.get("/api/v1/scan/s2/results").json()
    assert after["posture"]["open"] == 1 and after["gate"]["status"] == "passed"
    scan = api.get("/api/v1/projects").json()["projects"][0]["scans"][0]
    assert scan["total_findings"] == after["summary"]["total_vulnerabilities"] == 1
    assert scan["gate"]["status"] == api.get("/api/v1/scan/s2/gate").json()["status"] == "passed"
    results = api.get("/api/v1/scan/s2/export/sarif").json()["runs"][0]["results"]
    assert "suppressions" not in results[0] and "sanitized" in results[1]["suppressions"][0]["justification"]
    assert results[0]["baselineState"] == "unchanged" and results[0]["partialFingerprints"]["aegisFingerprint/v2"]

    assert api.post(url, json={"disposition": "reopen"}).status_code == 200
    events = api.get(f"/api/v1/findings/{new['fingerprint']}/history").json()["events"]
    assert [e["disposition"] for e in events] == ["reopen", "false_positive"]
    assert api.get("/api/v1/scan/s2/results").json()["posture"]["open"] == 2
    actions = [log["action"] for log in api.get("/api/v1/admin/audit-logs").json()["logs"]]
    assert "finding.false_positive" in actions and "finding.reopen" in actions


def test_bulk_decision_and_gate_policy(api):
    api.save("s1", "2026-12-01 10:00:00", [finding(1, "a"), finding(2, "b"), finding(3, "c", severity="MEDIUM")])
    res = api.get("/api/v1/scan/s1/results").json()
    fps = [f["fingerprint"] for f in res["findings"][:2]]
    body = {"fingerprints": fps, "disposition": "false_positive", "reason": "test_code"}
    assert api.post("/api/v1/findings/bulk-disposition", json=body).json()["updated"] == 2
    assert api.get("/api/v1/scan/s1/gate").json()["status"] == "passed"
    url = f"/api/v1/projects/{res['project_id']}/gate"
    assert api.put(url, json={"min_severity": "nope"}).status_code == 422
    assert api.put(url, json={"min_severity": "medium", "scope": "all"}).json()["gate_policy"]["min_severity"] == "medium"
    assert api.get("/api/v1/scan/s1/gate").json()["status"] == "failed"


def test_scan_with_a_failed_detector_is_not_a_baseline(api):
    api.save("s1", "2026-12-01 10:00:00", [finding(1, "q1")])
    api.save("s2", "2026-12-02 10:00:00", [], health="partial", failed={"semgrep": "timed out"})
    api.save("s3", "2026-12-03 10:00:00", [finding(1, "q1")])
    res = api.get("/api/v1/scan/s3/results").json()
    assert res["findings"][0]["lifecycle"] == "recurring" and res["gate"]["status"] == "passed"


def test_missing_report_is_a_404_not_a_crash(api):
    api.save("s1", "2026-12-01 10:00:00", [finding(1, "q1")])
    (server._dir("s1") / "report.json").unlink()
    assert api.get("/api/v1/scan/s1/results").status_code == 404


def test_partial_scan_is_not_a_pass(api):
    api.save("s1", "2026-12-01 10:00:00", [], health="partial")
    assert api.get("/api/v1/scan/s1/gate").json()["status"] == "incomplete"


def test_old_database_gets_the_new_columns(tmp_path):
    import sqlite3

    from aegis.db import AegisStore

    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE review_dispositions (fingerprint VARCHAR(255) PRIMARY KEY, disposition VARCHAR(32) NOT NULL, "
                     "note TEXT, reviewer VARCHAR(128), updated_at VARCHAR(32))")
        conn.execute("INSERT INTO review_dispositions VALUES ('x', 'false_positive', 'n', 'me', '2026-01-01')")
    store = AegisStore(f"sqlite:///{path.as_posix()}")
    assert store.all_dispositions()["x"]["reason"] is None
    store.save_dispositions(["x"], "accepted_risk", "n", "me", "2026-01-02", None, "2027-01-01")
    assert store.all_dispositions()["x"]["expires_at"] == "2027-01-01"


# ---- đăng nhập và phân quyền ---------------------------------------------------------------------------
def test_sign_in_and_roles(api, monkeypatch):
    api.save("s1", "2026-12-01 10:00:00", [finding(1, "a")])
    assert api.get("/api/v1/auth/me").json() == {"auth_required": False, "user": None}
    admin = api.get("/api/v1/admin/users").json()["users"][0]
    viewer = api.post("/api/v1/admin/users", json={"name": "V", "email": "v@example.com", "role": "viewer"}).json()
    key = api.post(f"/api/v1/admin/users/{viewer['id']}/access-key").json()["secret"]
    admin_key = api.post(f"/api/v1/admin/users/{admin['id']}/access-key").json()["secret"]
    ci = api.post("/api/v1/admin/tokens", json={"name": "ci", "scopes": "scan:read"}).json()["secret"]
    assert api.post("/api/v1/admin/tokens", json={"name": "x", "scopes": f"user:{admin['id']}"}).status_code == 400

    monkeypatch.setenv("AEGIS_AUTH", "required")
    origin = {"Origin": "http://localhost:3100"}
    denied = api.get("/api/v1/projects", headers=origin)
    assert denied.status_code == 401 and denied.headers["access-control-allow-origin"] == "http://localhost:3100"
    assert api.get("/api/v1/status").status_code == 200
    assert api.post("/api/v1/auth/login", json={"key": "wrong"}).status_code == 401
    assert api.post("/api/v1/auth/login", json={"key": ci}).status_code == 401          # token CI không đăng nhập được
    assert api.post("/api/v1/auth/login", json={"key": key}).json()["user"]["role"] == "viewer"
    fp = api.get("/api/v1/scan/s1/results").json()["findings"][0]["fingerprint"]
    decide = {"disposition": "confirmed", "reviewer": "someone-else"}
    assert api.post(f"/api/v1/findings/{fp}/disposition", json=decide).status_code == 403
    assert api.get("/api/v1/admin/users").status_code == 403
    api.post("/api/v1/auth/logout")
    assert api.get("/api/v1/projects").status_code == 401

    bearer = {"Authorization": f"Bearer {ci}"}
    assert api.get("/api/v1/scan/s1/gate", headers=bearer).status_code == 200
    assert api.delete("/api/v1/scan/s1", headers=bearer).status_code == 403
    assert api.post("/api/v1/scan/snippet", headers=bearer, json={"code": "x=1"}).status_code == 403

    boss = {"Authorization": f"Bearer {admin_key}"}
    assert api.post(f"/api/v1/findings/{fp}/disposition", headers=boss, json=decide).status_code == 200
    seen = api.get("/api/v1/scan/s1/results", headers=boss).json()["findings"][0]["reviewer_feedback"]
    assert seen["reviewer"] == admin["email"]                                          # không mạo danh được
    assert api.patch(f"/api/v1/admin/users/{admin['id']}", headers=boss, json={"role": "viewer"}).status_code == 400
    assert api.patch(f"/api/v1/admin/users/{viewer['id']}", headers=boss, json={"status": "suspended"}).status_code == 200
    assert api.get("/api/v1/projects", headers={"Authorization": f"Bearer {key}"}).status_code == 401   # khóa có hiệu lực ngay


def test_local_paths_are_admin_only_when_sign_in_is_required(api, monkeypatch, tmp_path):
    dev = api.post("/api/v1/admin/users", json={"name": "D", "email": "d@example.com", "role": "developer"}).json()
    key = api.post(f"/api/v1/admin/users/{dev['id']}/access-key").json()["secret"]
    monkeypatch.setenv("AEGIS_AUTH", "required")
    headers = {"Authorization": f"Bearer {key}"}
    assert api.post("/api/v1/scan", headers=headers, json={"path": str(tmp_path)}).status_code == 403
    assert api.post("/api/v1/autonomous/runs", headers=headers, json={"prompt": "scan", "path": str(tmp_path)}).status_code == 403


def test_every_route_has_a_minimum_role():
    assert auth.minimum_role("GET", "/api/v1/admin/users") == "admin"
    assert auth.minimum_role("PUT", "/api/v1/projects/project_1/gate") == "admin"
    assert auth.minimum_role("DELETE", "/api/v1/scan/s1") == "admin"
    assert auth.minimum_role("POST", "/api/v1/findings/x/disposition") == "analyst"
    assert auth.minimum_role("POST", "/api/v1/scan/git") == "developer"
    assert auth.minimum_role("GET", "/api/v1/projects") == "viewer"
    assert not auth.is_public("/api/v1/projects") and not auth.is_public("/openapi.json")


# ---- webhook -------------------------------------------------------------------------------------------
def test_webhook_needs_a_secret_and_ignores_irrelevant_events(api, monkeypatch):
    import hashlib
    import hmac

    started = []
    monkeypatch.setattr(server, "start_git_scan", lambda req: started.append(req.branch) or {"ok": True})
    monkeypatch.delenv("AEGIS_WEBHOOK_SECRET", raising=False)
    assert api.post("/api/v1/ci/webhook/github", content=b"{}").status_code == 403
    monkeypatch.setenv("AEGIS_WEBHOOK_SECRET", "s")

    def send(**payload):
        repo = {"clone_url": "https://github.com/a/b.git", "full_name": "a/b"}
        body = json.dumps({"repository": repo, **payload}).encode()
        sig = "sha256=" + hmac.new(b"s", body, hashlib.sha256).hexdigest()
        return api.post("/api/v1/ci/webhook/github", content=body, headers={"X-Hub-Signature-256": sig}).json()

    head = {"ref": "feature", "repo": {"full_name": "a/b"}}
    assert send(ref="refs/heads/old", deleted=True)["ignored"]
    assert send(ref="refs/tags/v1")["ignored"]
    assert send(action="closed", pull_request={"head": head})["ignored"]
    assert send(action="opened", pull_request={"head": {"ref": "x", "repo": {"full_name": "evil/b"}}})["ignored"]
    send(ref="refs/heads/main")
    send(action="synchronize", pull_request={"head": head})
    assert started == ["main", "feature"]
