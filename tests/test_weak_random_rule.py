import json
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis_sast.integrations.semgrep_runner import SemgrepRunner


ROOT = Path(__file__).resolve().parents[1]


def test_weak_random_rule_requires_security_use_and_respects_reassignment():
    executable = shutil.which("semgrep")
    if not executable:
        pytest.skip("semgrep chưa được cài")
    proc = subprocess.run(
        [executable, "scan", "--config", str(ROOT / "rules/reviewed/python-weak-random-session.yaml"),
         "--json", "--metrics=off", "--disable-version-check", "--no-git-ignore",
         str(ROOT / "tests/fixtures/weak_random_session.py")],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert not data.get("errors")
    lines = {row["start"]["line"] for row in data["results"]}
    assert {7, 11, 33, 38, 48, 53}.issubset(lines)
    assert lines.isdisjoint({16, 21, 28, 43})


def test_default_config_includes_reviewed_rule_but_explicit_config_overrides(tmp_path):
    default_args = SemgrepRunner()._resolve_config_args()
    assert str(ROOT / "rules/reviewed/python-weak-random-session.yaml") in default_args
    custom = tmp_path / "custom.yaml"
    custom.write_text("rules: []\n", encoding="utf-8")
    assert SemgrepRunner(rules_path=str(custom))._resolve_config_args() == ["--config", str(custom)]
