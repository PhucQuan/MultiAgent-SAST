"""Bandit as a parallel Python SAST engine: JSON mapping, path normalisation, and graceful skip when absent."""
from __future__ import annotations

from aegis.detect.bandit import BanditDetector, parse_bandit
from aegis.detect.semgrep import BackendUnavailable


def test_parse_maps_cwe_severity_and_relativises_path():
    report = {"results": [
        {"filename": "/proj/app/run.py", "line_number": 9, "line_range": [9, 10], "issue_severity": "HIGH",
         "issue_confidence": "HIGH", "issue_cwe": {"id": 78}, "test_id": "B602", "issue_text": "shell=True"},
        {"filename": "/proj/util/h.py", "line_number": 3, "issue_severity": "MEDIUM", "issue_cwe": {"id": 327},
         "test_id": "B303", "issue_text": "weak md5"},
    ]}
    fs = parse_bandit(report, "/proj", "bandit")
    assert [f.file for f in fs] == ["app/run.py", "util/h.py"]
    assert fs[0].cwe == "CWE-78" and fs[0].severity == "high" and fs[0].rule_id == "B602"
    assert fs[0].end_line == 10
    assert fs[1].cwe == "CWE-327" and fs[1].severity == "medium" and fs[1].engine == "bandit"


def test_missing_cwe_object_is_tolerated():
    fs = parse_bandit({"results": [{"filename": "a.py", "line_number": 1, "issue_severity": "LOW"}]}, ".", "bandit")
    assert fs[0].cwe == "" and fs[0].severity == "low" and fs[0].line == 1


def test_detector_skips_gracefully_when_not_installed(monkeypatch, tmp_path):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda _: None)
    monkeypatch.setattr("aegis.detect.bandit._module_available", lambda: False)
    try:
        BanditDetector().run(str(tmp_path))
    except BackendUnavailable as e:
        assert "bandit" in str(e).lower()
    else:
        raise AssertionError("expected BackendUnavailable")


def test_sast_agent_tool_returns_second_engine_findings(tmp_path, monkeypatch):
    """The agent can call a second SAST engine on one file and get its hits back as evidence."""
    import json as _json
    import subprocess

    from aegis.triage.strategies.agent_tools import ToolBox

    (tmp_path / "v.py").write_text("import subprocess\nsubprocess.call(cmd, shell=True)\n", encoding="utf-8")

    class _P:
        stdout = _json.dumps({"results": [
            {"filename": str(tmp_path / "v.py"), "line_number": 2, "issue_severity": "HIGH",
             "issue_cwe": {"id": 78}, "test_id": "B602", "issue_text": "subprocess with shell=True"}]})

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _P())
    ev = ToolBox(tmp_path).sast("v.py")
    assert ev is not None and ev.kind == "tool_result"
    assert "B602" in ev.content and "CWE-78" in ev.content


def test_sast_tool_refuses_paths_outside_root(tmp_path):
    from aegis.triage.strategies.agent_tools import ToolBox
    assert ToolBox(tmp_path).sast("../../etc/passwd") is None
