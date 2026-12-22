from types import SimpleNamespace

from aegis.ir.models import Finding, Label, Verdict
from aegis.triage.verify import HOTSPOT, VULNERABILITY, constant_sink_verdict, context_evidence, priority, tier_of

MIGRATION = '''import sqlalchemy as sa
from alembic import op

_TABLE = "sso_config"
_TRIGGER = "trg_" + _TABLE


def upgrade():
    op.execute(sa.text(f"CREATE TRIGGER {_TRIGGER} BEFORE UPDATE ON {_TABLE}"))


def unsafe(name):
    op.execute(sa.text(f"DROP TABLE {name}"))


def rebound():
    table = _TABLE
    op.execute(sa.text(f"DROP TABLE {table}"))


def bound(conn, flow_id):
    conn.execute("DELETE FROM events WHERE flow_id = ?", (flow_id,))
'''

FILES = '''from pathlib import Path


def remove(backup: Path):
    backup.unlink(missing_ok=True)


def load():
    return Path("static/config.json").read_text(encoding="utf-8")
'''


def _f(cwe: str, line: int, file: str = "mig.py") -> Finding:
    return Finding(engine="semgrep", rule_id="aegis-python-sqli-sqlalchemy-text", cwe=cwe, file=file, line=line)


def test_constant_sink_is_dismissed_with_definitions(tmp_path):
    (tmp_path / "mig.py").write_text(MIGRATION, encoding="utf-8")
    res = constant_sink_verdict(tmp_path, _f("CWE-89", 9))
    assert res is not None
    v, items = res
    assert v.label is Label.FP and v.strategy == "S0_constant_args"
    assert {"mig.py:4-4", "mig.py:5-5"} <= set(v.cited_refs)       # both constants are cited
    assert all(r in {e.ref for e in items} for r in v.cited_refs)  # every citation is backed by evidence


def test_parameter_local_alias_and_bound_query(tmp_path):
    (tmp_path / "mig.py").write_text(MIGRATION, encoding="utf-8")
    assert constant_sink_verdict(tmp_path, _f("CWE-89", 13)) is None   # function parameter reaches the query
    assert constant_sink_verdict(tmp_path, _f("CWE-89", 18)) is None   # local name: not proven constant
    assert constant_sink_verdict(tmp_path, _f("CWE-89", 22)) is not None  # literal query, bound parameters


def test_receiver_carries_the_path(tmp_path):
    (tmp_path / "files.py").write_text(FILES, encoding="utf-8")
    assert constant_sink_verdict(tmp_path, _f("CWE-22", 5, "files.py")) is None    # backup is a parameter
    assert constant_sink_verdict(tmp_path, _f("CWE-22", 9, "files.py")) is not None


def test_tiers_and_priority():
    sqli = _f("CWE-89", 9)
    assert tier_of(sqli) == HOTSPOT
    assert tier_of(sqli.model_copy(update={"rule_id": "py-sqli-taint"})) == VULNERABILITY
    assert tier_of(_f("CWE-798", 1)) == VULNERABILITY            # a hard-coded secret needs no source
    proven = SimpleNamespace(flow=True, tainted=True, source_lines=[3], path=[])
    unproven = SimpleNamespace(flow=True, tainted=False, source_lines=[], path=[])
    trace = Finding(engine="trace", cwe="CWE-78", file="a.py", line=4)
    assert tier_of(trace, proven) == VULNERABILITY and priority(trace, proven) == 0
    assert tier_of(trace, unproven) == HOTSPOT and priority(trace, unproven) == 2
    tp = Verdict(finding_id=sqli.id, label=Label.TP, cited_refs=["mig.py:9-9"])
    assert tier_of(sqli, None, tp) == VULNERABILITY


def test_context_evidence_follows_callees(tmp_path):
    (tmp_path / "loader.py").write_text(
        "def check(name):\n    if '..' in name:\n        raise ValueError(name)\n    return name\n\n\n"
        "def run_file(name):\n    return open(check(name))\n", encoding="utf-8")
    (tmp_path / "api.py").write_text(
        "from loader import run_file\n\n\ndef handler(flow_name):\n    return run_file(f'{flow_name}.json')\n",
        encoding="utf-8")
    refs = {e.ref for e in context_evidence(tmp_path, Finding(engine="trace", cwe="CWE-22", file="api.py", line=5))}
    assert "loader.py:7-8" in refs and "loader.py:1-4" in refs     # the guard one call deeper is included
