"""Tests for Phase 1 (DB + SSE + Cancel), Phase 2 (AI Remediation + Verification Gate), and Phase 3 (Git Auto-Commit + CI)."""
from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import time
from pathlib import Path

from fastapi.testclient import TestClient

from aegis.web import server


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setattr(server, "_store", lambda: tmp_path / "web_scans")
    server._DB_CACHE.clear()
    return TestClient(server.app)


def _wait(client: TestClient, sid: str, timeout: float = 240.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = client.get(f"/api/v1/scan/{sid}/status").json()
        if job["status"] in ("completed", "failed", "cancelled"):
            return job
        time.sleep(0.25)
    raise TimeoutError(f"Scan {sid} did not finish")


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text(
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/run')\ndef run():\n    cmd = request.args.get('cmd', '')\n    os.system(cmd)\n    return 'ok'\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "aegis@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Aegis Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial vulnerable app"], cwd=repo, check=True, capture_output=True)


def test_remediate_verify_export_and_git_branch_commit(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_COMPATIBLE_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_COMPATIBLE_BASE_URL", raising=False)
    c = _client(tmp_path, monkeypatch)

    repo = tmp_path / "demo_repo"
    _init_git_repo(repo)

    # 1. Scan repository (S0)
    r = c.post("/api/v1/scan", json={"path": str(repo), "config": {"enable_ai_verification": False}})
    assert r.status_code == 200, r.text
    sid = r.json()["scan_id"]
    done = _wait(c, sid)
    assert done["status"] == "completed", done.get("error")

    # DB file created and populated
    assert (tmp_path / "web_scans" / "aegis.db").is_file()

    # 2. SSE stream returns terminal status event cleanly
    with c.stream("GET", f"/api/v1/scan/{sid}/stream") as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
        assert "event: status" in body and '"status": "completed"' in body

    # 3. Generate & verify patch for os.system finding
    results = c.get(f"/api/v1/scan/{sid}/results").json()
    finding = next(f for f in results["findings"] if f["file"] == "app.py")
    fix_resp = c.post(f"/api/v1/scan/{sid}/findings/{finding['id']}/fix")
    assert fix_resp.status_code == 200, fix_resp.text
    patch = fix_resp.json()
    assert patch["verification_status"] == "passed"
    assert patch["verification_log"]["syntax_ok"] is True
    assert patch["verification_log"]["security_check_ok"] is True
    assert "subprocess.run" in patch["unified_diff"]

    # 4. Export patch returns real unified diff
    exported = c.get(f"/api/v1/scan/{sid}/export/patch")
    assert exported.status_code == 200 and "--- a/app.py" in exported.text and "+++ b/app.py" in exported.text

    # 5. Apply verified patch to dedicated aegis-fix/* branch & commit (never touching main/master directly)
    applied = c.post(f"/api/v1/patches/{patch['id']}/apply", json={"push": False, "open_pr": False})
    assert applied.status_code == 200, applied.text
    app_data = applied.json()
    assert app_data["status"] == "committed"
    assert app_data["git_branch"].startswith("aegis-fix/")
    assert len(app_data["commit_sha"]) >= 7
    head_branch = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
    assert head_branch == app_data["git_branch"]


def test_ci_workflow_template_and_webhook_hmac(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    tpl = c.get("/api/v1/ci/workflow-template")
    assert tpl.status_code == 200
    assert "upload-sarif" in tpl.json()["content"]

    monkeypatch.setenv("AEGIS_WEBHOOK_SECRET", "top-secret")
    payload = json.dumps({"repository": {}}).encode("utf-8")
    assert c.post("/api/v1/ci/webhook/github", content=payload).status_code == 401
    sig = "sha256=" + hmac.new(b"top-secret", payload, hashlib.sha256).hexdigest()
    ok = c.post("/api/v1/ci/webhook/github", content=payload, headers={"X-Hub-Signature-256": sig})
    assert ok.status_code == 200 and ok.json()["ignored"] is True


def test_autonomous_arten_pipeline_end_to_end(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_COMPATIBLE_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_COMPATIBLE_BASE_URL", raising=False)
    c = _client(tmp_path, monkeypatch)

    repo = tmp_path / "arten_target"
    _init_git_repo(repo)
    (repo / "secrets.py").write_text('API_KEY = "sk_live_1234567890abcdef1234"\n', encoding="utf-8")

    r = c.post(
        "/api/v1/autonomous/runs",
        json={
            "prompt": "Find all Command Injection and hardcoded secrets, and generate verified patches.",
            "path": str(repo),
            "enable_ai": False,
            "auto_fix": True,
        },
    )
    assert r.status_code == 200, r.text
    run_id = r.json()["run_id"]

    deadline = time.time() + 240.0
    final = None
    while time.time() < deadline:
        final = c.get(f"/api/v1/autonomous/runs/{run_id}").json()
        if final["status"] in ("completed", "failed", "stopped"):
            break
        time.sleep(0.25)
    assert final is not None and final["status"] == "completed", final
    agents_seen = {s["agent"] for s in final["steps"]}
    assert {"goals", "planner", "worker", "graph", "stop", "reporter"} <= agents_seen
    assert final["graph"]["counts"]["findings"] >= 2
    assert len(final["report"]["patches"]) >= 1
    assert "Autonomous Security Audit Report" in final["report"]["markdown"]
    # "completed" nghĩa là đã ghi xong: báo cáo và phiên làm việc phải mở được ngay
    assert c.get(f"/api/v1/scan/{run_id}/results").status_code == 200
    saved = json.loads((tmp_path / "web_scans" / run_id / "autonomous_run.json").read_text(encoding="utf-8"))
    assert saved["status"] == "completed" and saved["finished_at"]


def test_polyglot_all_languages_and_test_exclusion(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_COMPATIBLE_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_COMPATIBLE_BASE_URL", raising=False)
    c = _client(tmp_path, monkeypatch)

    # Status advertises polyglot languages
    st = c.get("/api/v1/status").json()
    for lang in ("python", "java", "typescript", "javascript", "go", "php", "rust", "iac"):
        assert lang in st["languages"]

    repo = tmp_path / "polyglot_app"
    (repo / "frontend").mkdir(parents=True)
    (repo / "services").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    # TypeScript / React XSS
    (repo / "frontend" / "Viewer.tsx").write_text(
        "export function Viewer({ html }: { html: string }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "}\n",
        encoding="utf-8",
    )
    # Go Command Injection
    (repo / "services" / "runner.go").write_text(
        'package main\nimport "os/exec"\nfunc run(u string) { exec.Command("sh", "-c", u).Run() }\n',
        encoding="utf-8",
    )
    # Express JS intra-file taint SQLi (caught by Semgrep AST taint mode, not plain regex!)
    (repo / "services" / "users.js").write_text(
        'function handler(req, res, db) {\n  const id = req.query.id;\n  const q = "SELECT * FROM users WHERE id = " + id;\n  db.query(q);\n}\n',
        encoding="utf-8",
    )
    # PHP RCE via AST
    (repo / "services" / "tool.php").write_text(
        '<?php\n$c = $_GET["cmd"];\nsystem($c);\n',
        encoding="utf-8",
    )
    # Dockerfile running as root
    (repo / "Dockerfile").write_text("FROM python:3.12\nUSER root\nCMD [\"python\", \"app.py\"]\n", encoding="utf-8")
    # Unit test file that MUST be excluded by default
    (repo / "tests" / "test_noise.py").write_text(
        "import os\ndef test_dummy():\n    os.system('echo hello')\n",
        encoding="utf-8",
    )

    r = c.post("/api/v1/scan", json={"path": str(repo), "language": "auto", "strategy": "S0"})
    assert r.status_code == 200, r.text
    sid = r.json()["scan_id"]
    done = _wait(c, sid)
    assert done["status"] == "completed", done.get("error")

    results = c.get(f"/api/v1/scan/{sid}/results").json()
    files = {f["file"].replace("\\", "/") for f in results["findings"]}
    langs = {f["language"] for f in results["findings"]}
    assert "frontend/Viewer.tsx" in files
    assert "services/runner.go" in files
    assert "services/users.js" in files
    assert "services/tool.php" in files
    assert "Dockerfile" in files
    assert not any("test_noise.py" in f for f in files)
    assert {"typescript", "go", "javascript", "php", "iac"} <= langs
    # Confirm Semgrep AST engine actually fired on non-Python files
    engines = {f.get("metadata", {}).get("engine") or f.get("engine") for f in results["findings"]}
    assert "semgrep" in engines or any("aegis-jsts-" in (f.get("rule_id") or "") for f in results["findings"])


def test_commit_on_uploaded_copy_without_git_and_refuse_push_without_remote(tmp_path):
    import pytest

    from aegis.ci import apply_patch_and_commit

    work = tmp_path / "copy"
    work.mkdir()
    (work / "app.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
    # bản sao không có .git: mặc định bị từ chối
    with pytest.raises(ValueError, match="not a Git repository"):
        apply_patch_and_commit(work, "app.py", "print(1)\n", "aegis-fix/x", "fix")
    assert not (work / ".git").exists()
    # bản sao do Aegis quản lý: tạo kho cục bộ, ghi nhận trạng thái gốc, commit trên nhánh aegis-fix
    res = apply_patch_and_commit(work, "app.py", "print(1)\n", "aegis-fix/x", "fix: remove os.system", init_if_missing=True)
    assert res["local_only"] is True and res["branch"] == "aegis-fix/x" and res["commit_sha"]
    log = subprocess.run(["git", "log", "--format=%s", "aegis-fix/x"], cwd=work, capture_output=True, text=True).stdout.splitlines()
    assert log == ["fix: remove os.system", "chore: baseline snapshot before Aegis fixes"]
    # chưa có remote origin thì từ chối push, và không ghi thêm commit
    with pytest.raises(ValueError, match="origin"):
        apply_patch_and_commit(work, "app.py", "print(2)\n", "aegis-fix/y", "fix2", push=True)
    assert (work / "app.py").read_text(encoding="utf-8") == "print(1)\n"


def test_generated_workflow_command_is_valid_for_the_cli():
    """Lệnh `aegis scan` trong mẫu GitHub Actions phải đọc được bằng chính bộ tham số của CLI."""
    import re
    import shlex

    from aegis.ci import github_actions_workflow
    from aegis.cli import build_parser

    tpl = github_actions_workflow(tool_repo="owner/aegis", tool_ref="v3.0.0", fail_on="critical")
    assert "pip install -e ." not in tpl and "ref: v3.0.0" in tpl and "repository: owner/aegis" in tpl
    m = re.search(r"python -m aegis (scan .+?)\n\s+(--config .+?)\n", tpl.replace("\\\n", "\n"))
    assert m, tpl
    cmd = f"{m.group(1)} {m.group(2)}".replace('"$STRATEGY"', "S1").replace('"$AEGIS_LANGUAGE"', "python")
    cmd = cmd.replace('"$AEGIS_FAIL_ON"', "critical")
    a = build_parser().parse_args(shlex.split(cmd))
    assert a.path == "target" and a.strategy == "S1" and a.fail_on == "critical" and a.output == "aegis-out"
    assert "sarif_file: aegis-out/aegis.sarif" in tpl and "checkout_path: target" in tpl


def test_cli_marks_partial_scan_and_gates_on_severity(tmp_path, monkeypatch):
    from aegis import cli
    from aegis.detect.semgrep import BackendUnavailable
    from aegis.ir.models import Finding

    class Broken:
        name = "semgrep"

        def run(self, target):
            raise BackendUnavailable("semgrep không có trong PATH")

    class One:
        name = "fake"

        def run(self, target):
            return [Finding(engine="fake", rule_id="r", cwe="CWE-78", file="a.py", line=1, severity="high", message="m")]

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
    real_pipeline = cli.Pipeline

    def make(detectors):
        def factory(*args, **kwargs):
            return real_pipeline(*args, detectors=detectors, **kwargs)
        return factory

    out = tmp_path / "out"
    monkeypatch.setattr(cli, "Pipeline", make([Broken(), One()]))
    rc = cli.main(["scan", str(tmp_path / "src"), "--strategy", "S0", "--no-playbook", "-o", str(out)])
    summary = json.loads((out / "scan-summary.json").read_text(encoding="utf-8"))
    sarif = json.loads((out / "aegis.sarif").read_text(encoding="utf-8"))
    assert rc == cli.EXIT_PARTIAL and summary["health"]["status"] == "partial"
    assert summary["health"]["detectors"] == {"ran": ["fake"], "failed": {"semgrep": "semgrep không có trong PATH"}}
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False

    rc = cli.main(["scan", str(tmp_path / "src"), "--strategy", "S0", "--no-playbook", "-o", str(out),
                   "--allow-partial", "--fail-on", "high"])
    assert rc == cli.EXIT_GATE
    monkeypatch.setattr(cli, "Pipeline", make([One()]))
    assert cli.main(["scan", str(tmp_path / "src"), "--strategy", "S0", "--no-playbook", "-o", str(out), "--fail-on", "critical"]) == 0


def test_scan_health_flags_all_ai_calls_failed():
    from aegis.pipeline import scan_health

    h = scan_health({"detectors": {"ran": ["semgrep"], "failed": {}},
                     "triage": {"strategy": "S1_single", "total": 4, "rule_decided": 1, "model_calls_ok": 0, "errors": 3}})
    assert h["status"] == "partial" and "all 3 AI triage call(s) failed" in h["reasons"][0]
    h = scan_health({"detectors": {"ran": ["semgrep"], "failed": {}},
                     "triage": {"strategy": "S1_single", "total": 4, "rule_decided": 0, "model_calls_ok": 3, "errors": 1}})
    assert h["status"] == "complete" and "1/4" in h["reasons"][0]


def test_auxiliary_paths_rank_after_product_code():
    from aegis.detect.polyglot import is_auxiliary_path, is_test_path

    assert is_auxiliary_path("docs/docs/API-Reference/python-examples/upload-file.py")
    assert is_auxiliary_path("examples\\demo\\app.py")
    assert not is_auxiliary_path("src/backend/base/langflow/api/v1/files.py")
    assert not is_auxiliary_path("docs.py")  # a file named docs is product code
    assert not is_test_path("docs/guide/example.py")  # auxiliary is not the same as excluded
