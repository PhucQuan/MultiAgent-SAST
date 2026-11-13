import json
from types import SimpleNamespace

import pytest

from scripts.run_owasp_benchmark_fresh import run_benchmark


@pytest.mark.parametrize("exit_code, data", [
    (2, {"results": [], "errors": []}),
    (0, {"results": [], "errors": [{"message": "parse failure"}]}),
    (0, {"errors": []}),
])
def test_incomplete_semgrep_output_is_never_scored(tmp_path, monkeypatch, exit_code, data):
    calls = []
    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        output = cmd[cmd.index("--output") + 1]
        with open(output, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return SimpleNamespace(returncode=exit_code, stderr="failure")
    monkeypatch.setattr("scripts.run_owasp_benchmark_fresh.subprocess.run", fake_run)
    code = run_benchmark(tmp_path, tmp_path / "expected.csv", tmp_path, tmp_path / "out")
    assert code == 1
    assert len(calls) == 1
    assert not list((tmp_path / "out").rglob("aegis_sast_report.json"))
