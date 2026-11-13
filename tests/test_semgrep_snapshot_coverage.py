import json
from types import SimpleNamespace

from aegis_sast.integrations.semgrep_runner import SemgrepRunner


def test_empty_scanned_paths_is_not_reported_as_success(tmp_path, monkeypatch):
    target = tmp_path / "project"
    target.mkdir()
    (target / "app.py").write_text("print('hello')", encoding="utf-8")
    payload = {"results": [], "errors": [], "paths": {"scanned": []}}
    monkeypatch.setattr("aegis_sast.integrations.semgrep_runner.subprocess.run",
                        lambda *_a, **_k: SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr=""))
    runner = SemgrepRunner()
    assert runner.run(str(target)) == []
    assert runner.last_scanned_count == 0
    assert runner.last_error


def test_snapshot_scan_does_not_inherit_workspace_gitignore(tmp_path, monkeypatch):
    target = tmp_path / "app.py"
    target.write_text("print('hello')", encoding="utf-8")
    called = {}
    def run(command, **_kwargs):
        called["cmd"] = command
        return SimpleNamespace(returncode=0, stdout=json.dumps({
            "results": [], "errors": [], "paths": {"scanned": [str(target)]}}), stderr="")
    monkeypatch.setattr("aegis_sast.integrations.semgrep_runner.subprocess.run", run)
    runner = SemgrepRunner()
    runner.run(str(target), no_git_ignore=True)
    assert "--no-git-ignore" in called["cmd"]
    assert runner.last_scanned_count == 1
    assert runner.last_error is None
