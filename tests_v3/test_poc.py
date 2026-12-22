"""PoC witness: confirmed on real flows, never on bound parameters, list argv or validated paths; side effects blocked."""
from __future__ import annotations

import textwrap
from pathlib import Path

from aegis.poc import run_witness

APP = textwrap.dedent('''
    import os
    import subprocess
    from pathlib import Path

    BASE = Path("/srv/files")

    def find_user(db, name: str):
        return db.execute(f"SELECT * FROM users WHERE name = '{name}'")

    def find_user_safe(db, name: str):
        return db.execute("SELECT * FROM users WHERE name = :n", {"n": name})

    def ping(host: str):
        return os.system("ping -c 1 " + host)

    def ping_list(host: str):
        return subprocess.run(["ping", "-c", "1", host], check=False)

    def read_file(name: str):
        return open(os.path.join("/srv/files", name)).read()

    def read_file_safe(name: str):
        p = (BASE / name).resolve()
        if not str(p).startswith(str(BASE)):
            raise ValueError("outside base")
        return p.read_text()

    async def find_user_async(session, name: str):
        return await session.execute("SELECT * FROM t WHERE n = '%s'" % name)

    class Repo:
        def lookup(self, db, key: str):
            return db.execute("SELECT v FROM kv WHERE k = '" + key + "'")
''')


def _app(tmp_path: Path) -> Path:
    pkg = tmp_path / "demoapp"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "views.py").write_text(APP, encoding="utf-8")
    return tmp_path


def _w(root, qual, cwe, api):
    return run_witness(root, "demoapp/views.py", qual, cwe, api, runner="local", timeout=60)


def test_sql_injection_confirmed_and_bound_parameter_not(tmp_path):
    root = _app(tmp_path)
    assert _w(root, "find_user", "CWE-89", "db.execute").confirmed
    safe = _w(root, "find_user_safe", "CWE-89", "db.execute")
    assert not safe.confirmed and safe.status == "not_reached"
    assert _w(root, "find_user_async", "CWE-89", "session.execute").confirmed
    assert _w(root, "Repo.lookup", "CWE-89", "db.execute").confirmed


def test_command_injection_blocked_and_list_argv_not_confirmed(tmp_path):
    root = _app(tmp_path)
    r = _w(root, "ping", "CWE-78", "os.system")
    assert r.confirmed and r.hits[0]["event"] == "os.system"
    assert "blocked" in r.detail            # the command never ran
    assert not _w(root, "ping_list", "CWE-78", "subprocess.run").confirmed


def test_path_traversal_confirmed_and_validated_path_not(tmp_path):
    root = _app(tmp_path)
    assert _w(root, "read_file", "CWE-22", "open").confirmed
    assert not _w(root, "read_file_safe", "CWE-22", "read_text").confirmed


def test_missing_entry_is_inconclusive_not_safe(tmp_path):
    r = _w(_app(tmp_path), "does_not_exist", "CWE-89", "db.execute")
    assert r.status == "inconclusive" and not r.confirmed  # entry missing: nothing ran


def test_missing_dependency_bases_and_metadata_do_not_break_import(tmp_path: Path):
    """Real libraries subclass classes of packages that are not installed and read their own version at import."""
    (tmp_path / "lib.py").write_text(textwrap.dedent('''
        from importlib.metadata import version
        from typing import Generic, TypeVar

        from not_installed_pydantic import BaseModel
        from not_installed_langchain import Runnable

        __version__ = version("not-installed-lib")
        T = TypeVar("T")

        class Outcome(BaseModel, Runnable, Generic[T], frozen=True):
            pass

        Alias = Outcome[str]

        def run(expr: str):
            return eval(expr)
    '''), encoding="utf-8")
    r = run_witness(tmp_path, "lib.py", "run", "CWE-95", "eval", runner="local", timeout=30)
    assert r.status == "confirmed", r.detail


PIPE_APP = textwrap.dedent('''
    from subprocess import PIPE, Popen

    def _pipeline(cmd):
        last, stdin = None, None
        for part in cmd.split("|"):          # the program splits the command itself, no shell involved
            p = Popen(part.split(), shell=False, stdin=stdin, stdout=PIPE, stderr=PIPE)
            if last is not None:
                last.stdout.close()
                last.kill()
                last.wait()
            last, stdin = p, p.stdout
        return last.communicate()

    def notify(name: str):
        return _pipeline("echo alert " + name)

    def notify_safe(name: str):
        return _pipeline("echo alert " + name.replace("|", " "))
''')


def test_self_split_pipeline_confirmed_and_stripped_operator_not(tmp_path: Path):
    (tmp_path / "pipe.py").write_text(PIPE_APP, encoding="utf-8")
    bad = run_witness(tmp_path, "pipe.py", "notify", "CWE-78", "Popen", runner="local", timeout=30)
    good = run_witness(tmp_path, "pipe.py", "notify_safe", "CWE-78", "Popen", runner="local", timeout=30)
    assert bad.status == "confirmed", bad.detail
    assert good.status != "confirmed", good.hits


def test_agentic_loop_confirms_when_model_proposes_a_working_payload(tmp_path: Path):
    """When the fixed payload list stops short, a model that proposes a surviving payload drives the loop to confirm;
    a safe variant it cannot defeat is left unconfirmed. The sandbox, not the model, decides confirmation."""
    import json as _json

    from aegis.llm.client import ScriptedLLM

    (tmp_path / "split.py").write_text(textwrap.dedent('''
        from subprocess import PIPE, Popen

        def _run(cmd):
            last, stdin = None, None
            for part in cmd.split("|"):
                p = Popen(part.split(), shell=False, stdin=stdin, stdout=PIPE, stderr=PIPE)
                if last is not None:
                    last.stdout.close(); last.kill(); last.wait()
                last, stdin = p, p.stdout
            return last.communicate()

        def notify(name):          # splits on "|" itself, no shell
            return _run("echo hi " + name)

        def notify_safe(name):
            return _run("echo hi " + name.replace("|", " "))
    '''), encoding="utf-8")

    def handler(_system, user):
        import re
        c = re.search(r"'(AEGIS[0-9A-F]+)'", user).group(1)
        return _json.dumps({"payloads": [{"payload": f"x |{c} #", "probes": ["@program"], "why": "pipe split"}]})

    import aegis.poc as poc
    base = [v for v in poc._PAYLOADS["CWE-78"] if "@program" not in v[1]]
    saved = poc._PAYLOADS["CWE-78"]
    poc._PAYLOADS["CWE-78"] = base      # ablate the hand-written exploit so only the loop can confirm
    try:
        bad = run_witness(tmp_path, "split.py", "notify", "CWE-78", "Popen", runner="local", timeout=30,
                          llm=ScriptedLLM(handler=handler), explore_rounds=2)
        good = run_witness(tmp_path, "split.py", "notify_safe", "CWE-78", "Popen", runner="local", timeout=30,
                           llm=ScriptedLLM(handler=handler), explore_rounds=2)
    finally:
        poc._PAYLOADS["CWE-78"] = saved
    assert bad.status == "confirmed", bad.detail
    assert good.status != "confirmed", good.hits
