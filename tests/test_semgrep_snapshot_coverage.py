import json
from types import SimpleNamespace

from aegis_sast.integrations.semgrep_runner import SemgrepRunner


def test_semgrep_jobs_can_be_limited_and_invalid_values_fail_closed(tmp_path, monkeypatch):
    target = tmp_path / "app.py"
    target.write_text("print('hello')", encoding="utf-8")
    commands = []
    def run(command, **_kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=0, stdout=json.dumps({
            "results": [], "errors": [], "paths": {"scanned": [str(target)]}}), stderr="")
    monkeypatch.setattr("aegis_sast.integrations.semgrep_runner.subprocess.run", run)
    monkeypatch.setenv("AEGIS_SEMGREP_JOBS", "1")
    runner = SemgrepRunner()
    runner.run(str(target))
    assert commands[0][commands[0].index("--jobs") + 1] == "1"
    monkeypatch.setenv("AEGIS_SEMGREP_JOBS", "0")
    assert runner.run(str(target)) == []
    assert runner.last_error and len(commands) == 1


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


def test_duplicate_rule_ids_in_different_directories_remain_distinct(tmp_path, monkeypatch):
    rules = tmp_path / "rules"
    for name, pattern in (("a", "print(...)"), ("b", "exec(...)")):
        directory = rules / name
        directory.mkdir(parents=True)
        (directory / "rule.yaml").write_text(
            f"rules:\n- id: same-name\n  languages: [python]\n  message: match\n"
            f"  severity: WARNING\n  pattern: '{pattern}'\n", encoding="utf-8")
    target = tmp_path / "app.py"
    target.write_text("print('hello')\nexec('pass')\n", encoding="utf-8")
    def run(command, **_kwargs):
        assert "--no-rewrite-rule-ids" not in command
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({
            "errors": [], "paths": {"scanned": [str(target)]}, "results": [
                {"check_id": "a.same-name", "path": str(target), "start": {"line": 1}, "extra": {}},
                {"check_id": "b.same-name", "path": str(target), "start": {"line": 2}, "extra": {}},
            ]}))
    monkeypatch.setattr("aegis_sast.integrations.semgrep_runner.subprocess.run", run)
    runner = SemgrepRunner(rules_path=str(rules))
    matches = runner.run(str(target))
    assert runner.last_error is None
    assert {match.line for match in matches} == {1, 2}
