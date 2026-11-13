from pathlib import Path

import pytest

from backend.orchestrator.engines import EngineResult, EngineRunner
from backend.orchestrator.pipeline import EnterpriseOptions, run_enterprise_scan
from backend.orchestrator.snapshot import create_snapshot, verify_snapshot


def test_snapshot_engines_read_same_copy_when_original_changes(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    source = project / "app.py"
    source.write_text("x = 1\n", encoding="utf-8")
    seen = []
    def first(_self, target, _out, **_kwargs):
        seen.append((target, (Path(target) / "app.py").read_text()))
        source.write_text("x = 2\n", encoding="utf-8")
        return EngineResult(engine="aegis", status="completed")
    def second(_self, target, _out, **_kwargs):
        seen.append((target, (Path(target) / "app.py").read_text()))
        return EngineResult(engine="semgrep", status="completed")
    monkeypatch.setattr(EngineRunner, "run_aegis", first)
    monkeypatch.setattr(EngineRunner, "run_semgrep", second)
    result = run_enterprise_scan(str(project), str(tmp_path / "out"), ["aegis", "semgrep"],
                                 EnterpriseOptions(use_snapshot=True))
    assert seen[0] == seen[1]
    assert seen[0][1] == "x = 1\n"
    assert result["snapshot"]["integrity"] == "verified"
    assert result["snapshot"]["atomic_capture"] is False


def test_mutated_snapshot_stops_following_engine_and_marks_incomplete(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("x = 1\n")
    called = []
    def corrupt(_self, target, _out, **_kwargs):
        (Path(target) / "app.py").write_text("x = 2\n")
        return EngineResult(engine="aegis", status="completed")
    def second(*_args, **_kwargs):
        called.append(True)
        return EngineResult(engine="semgrep", status="completed")
    monkeypatch.setattr(EngineRunner, "run_aegis", corrupt)
    monkeypatch.setattr(EngineRunner, "run_semgrep", second)
    result = run_enterprise_scan(str(project), str(tmp_path / "out"), ["aegis", "semgrep"],
                                 EnterpriseOptions(use_snapshot=True))
    assert not called
    assert result["snapshot"]["integrity"] == "changed"
    assert result["gate"]["gate"].startswith("INCOMPLETE")


def test_snapshot_excludes_output_folder_and_git(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("x=1")
    (project / ".git").mkdir()
    (project / ".git" / "config").write_text("private")
    snapshot, manifest = create_snapshot(project, project / "out")
    assert list(manifest["files"]) == ["app.py"]
    assert ".git" in manifest["excluded"]
    assert "out" in manifest["excluded"]
    assert verify_snapshot(snapshot, manifest)
    (snapshot / "empty").mkdir()
    assert not verify_snapshot(snapshot, manifest)
    (snapshot / "empty").rmdir()
    (snapshot / "added.py").write_text("x=2")
    assert not verify_snapshot(snapshot, manifest)


def test_snapshot_fails_on_symlink_instead_of_silently_skipping(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("x=1")
    try:
        (project / "linked.py").symlink_to(outside)
    except OSError:
        pytest.skip("Không có quyền tạo symlink")
    with pytest.raises(ValueError, match="liên kết"):
        create_snapshot(project, tmp_path / "out")


def test_snapshot_repeat_scans_use_separate_engine_output(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("x=1")
    used = []
    def engine(_self, _target, output, **_kwargs):
        used.append(output)
        return EngineResult(engine="aegis", status="completed")
    monkeypatch.setattr(EngineRunner, "run_aegis", engine)
    for _ in range(2):
        run_enterprise_scan(str(project), str(tmp_path / "out"), ["aegis"],
                            EnterpriseOptions(use_snapshot=True))
    assert used[0] != used[1]


def test_snapshot_creation_failure_is_incomplete_and_never_runs_engine(tmp_path, monkeypatch):
    import backend.orchestrator.snapshot as snapshot_module
    monkeypatch.setattr(snapshot_module, "create_snapshot", lambda *_args: (_ for _ in ()).throw(ValueError("copy failed")))
    monkeypatch.setattr(EngineRunner, "run_aegis", lambda *_args, **_kwargs: pytest.fail("Không được chạy"))
    result = run_enterprise_scan(str(tmp_path), str(tmp_path / "out"), ["aegis"],
                                 EnterpriseOptions(use_snapshot=True))
    assert result["gate"]["gate"] == "INCOMPLETE: snapshot unavailable"
    assert result["snapshot"]["reason"] == "copy failed"


def test_api_request_exposes_snapshot_option(tmp_path):
    from backend.api import ScanRequest, _resolve_scan_request
    request = ScanRequest(target=str(tmp_path), engines=["aegis"], use_snapshot=True)
    assert _resolve_scan_request(request)[2].use_snapshot is True


def test_shannon_requires_separate_url_and_preserves_url(tmp_path, monkeypatch):
    called = []
    def fake_shannon(_self, target, _output, *_args, **_kwargs):
        called.append(target)
        return EngineResult(engine="shannon", status="completed")
    monkeypatch.setattr(EngineRunner, "run_shannon", fake_shannon)
    missing = run_enterprise_scan(str(tmp_path), str(tmp_path / "out"), ["shannon"])
    assert missing["gate"]["gate"].startswith("INCOMPLETE")
    assert not called
    result = run_enterprise_scan(str(tmp_path), str(tmp_path / "out2"), ["shannon"],
                                 EnterpriseOptions(shannon_target="http://127.0.0.1:8000"))
    assert called == ["http://127.0.0.1:8000"]
    assert result["engines"][0]["status"] == "completed"


def test_shannon_url_rejects_embedded_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(EngineRunner, "run_shannon", lambda *_args: pytest.fail("Không được chạy"))
    result = run_enterprise_scan(str(tmp_path), str(tmp_path / "out"), ["shannon"],
                                 EnterpriseOptions(shannon_target="https://user:pass@example.com"))
    assert result["gate"]["gate"].startswith("INCOMPLETE")
