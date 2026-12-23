"""PoC witness for traced Python routes: call the entry function with a canary payload and watch the sink.

Two runners share one harness (``harness.py``):

* ``docker`` (default when Docker answers): ``--network none``, read-only root and source mount, memory/CPU/pid
  limits, non-root user, dropped capabilities. Build an image that has the project's dependencies installed
  (``docker/poc.Dockerfile``) and point ``AEGIS_POC_IMAGE`` at it; with a bare python image most third-party
  imports become recording mocks instead.
* ``local`` (opt-in, light): a child ``python -I`` with a scrubbed environment and a timeout. The harness blocks
  process, network and file-write events through audit hooks, but this is NOT an isolation boundary: use it only on
  code you already trust enough to import (your own repository), never on uploads.

The result is one-sided. ``confirmed`` upgrades a finding with a reproducible witness; every other status leaves
the AI verdict unchanged, because a payload that did not reach the sink in a mocked run proves nothing about safety.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

HARNESS = Path(__file__).with_name("harness.py")

# Payload variants per CWE family, tried in order until one reaches the sink in a dangerous form. Each variant has
# probes the string carrying the canary must satisfy at the sink: a literal substring, "@unquoted" (the canary is
# outside every quoted literal) or "@startswith:<prefix>". Later variants target sanitisers that only handle the
# textbook form (strip "../" once, drop ";", block one metadata address, remove <script> tags).
_PAYLOADS: dict[str, list[tuple[str, list[str]]]] = {
    # the trailing comment must fall outside any literal: then the OR clause is SQL, not data
    "CWE-89": [("x' OR 1=1 -- {c}", ["@unquoted:--"]), ('x" OR 1=1 -- {c}', ["@unquoted:--"]),
               ("1 OR 1=1 -- {c}", ["@unquoted:--"])],
    "CWE-78": [("x; echo {c} #", ["@unquoted:;"]), ("x && echo {c}", ["@unquoted:&&"]),
               ("x | echo {c}", ["@unquoted:|"]), ("$(echo {c})", ["@unquoted:$("]),
               ("x\necho {c}", ["@unquoted:\n"]), ("x |{c} #", ["@program"]), ("x && {c} #", ["@program"])],
    "CWE-22": [("../../../{c}/passwd", ["@dotdot"]), ("....//....//....//{c}/passwd", ["@dotdot"]),
               ("/etc/{c}/passwd", ["@startswith:/etc/"]),
               ("files/../../../{c}/passwd", ["@dotdot"]), ("%2e%2e%2f%2e%2e%2f%2e%2e%2f{c}/passwd", ["@dotdot"]),
               ("../../../../../../../../../../{c}/passwd", ["@rootchild"])],
    "CWE-94": [("__import__('os').getenv('{c}')", ["__import__"]), ("().__class__.__mro__[-1] or '{c}'", ["__class__"]),
               ("open('{c}').read()", ["open"])],
    "CWE-1336": [("{{{{ {c}.__class__ }}}}", ["{{"])],
    "CWE-918": [("http://169.254.169.254/{c}", ["@startswith:http://169.254.169.254"]),
                ("http://127.0.0.1:22/{c}", ["@startswith:http://127.0.0.1"]),
                ("http://2130706433/{c}", ["@startswith:http://2130706433"]),
                ("http://[::1]/{c}", ["@startswith:http://[::1]"])],
    "CWE-79": [("<script>{c}</script>", ["<script>"]), ("<img src=x onerror={c}>", ["<img", "onerror="]),
               ("<svg onload={c}>", ["<svg", "onload="]),
               ('" onmouseover={c} x="', ['" onmouseover=', "@intag"]), ("<b><img src=x onerror={c}>", ["<img", "onerror="])],
    "CWE-502": [("{c}", [])],
}
for _alias, _base in (("CWE-77", "CWE-78"), ("CWE-73", "CWE-22"), ("CWE-23", "CWE-22"), ("CWE-95", "CWE-94"),
                      ("CWE-80", "CWE-79")):
    _PAYLOADS[_alias] = _PAYLOADS[_base]
CONFIRMED = "confirmed"


@dataclass
class PocResult:
    status: str   # confirmed | reached_sanitized | reached_other | not_reached | raised | inconclusive | skipped
    runner: str
    detail: str = ""
    hits: list[dict] = field(default_factory=list)
    payload: str = ""
    entry: str = ""
    tried: list[str] = field(default_factory=list)
    executed: list[int] = field(default_factory=list)    # indexes of watched line ranges that ran

    @property
    def confirmed(self) -> bool:
        return self.status == CONFIRMED

    def evidence_text(self) -> str:
        n = f" ({len(self.tried)} payload variant(s) tried)" if len(self.tried) > 1 else ""
        lines = [f"Dynamic witness ({self.runner} sandbox): called {self.entry} with payload {self.payload!r}{n}.",
                 f"Result: {self.status}. {self.detail}".strip()]
        for h in self.hits[:3]:
            lines.append(f"- sink observed via {h.get('via')}: {h.get('event')} args={h.get('args')}")
        return "\n".join(lines)


def payloads_for(cwe: str, canary: str) -> list[tuple[str, list[str]]]:
    return [(tpl.format(c=canary), probes) for tpl, probes in _PAYLOADS.get(cwe, [("{c}", [])])]


def payload_for(cwe: str, canary: str) -> tuple[str, list[str]]:
    return payloads_for(cwe, canary)[0]


def docker_available() -> bool:
    exe = shutil.which("docker")
    if not exe:
        return False
    try:
        return subprocess.run([exe, "info", "--format", "{{.ServerVersion}}"], capture_output=True, timeout=8).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def choose_runner(mode: str | None = None) -> str | None:
    """off | docker | local | auto (docker if it answers, else nothing; local is never chosen implicitly).

    The default is ``auto``: every scan tries to execute its traced routes in the isolated Docker sandbox, and a
    machine without Docker simply skips the step. ``AEGIS_POC=off`` turns it off.
    """
    mode = (mode or os.environ.get("AEGIS_POC", "auto")).strip().lower()
    if mode in ("", "0", "off", "false", "no"):
        return None
    if mode == "local":
        return "local"
    if mode in ("docker", "auto", "1", "on", "true"):
        return "docker" if docker_available() else None
    return None


def _scrubbed_env() -> dict[str, str]:
    keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "WINDIR", "COMSPEC", "LANG", "LC_ALL")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8", NO_PROXY="*", no_proxy="*",
               HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9")
    return env


def _parse(stdout: str) -> dict:
    for line in reversed((stdout or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {}


_RANK = {CONFIRMED: 0, "reached_sanitized": 1, "reached_other": 2, "not_reached": 3, "raised": 4, "inconclusive": 5,
         "skipped": 6}


def run_witness(root: str | Path, file: str, qual: str, cwe: str, api: str = "", runner: str = "docker",
                timeout: int = 60, extra_paths: list[str] | None = None,
                watch: list[tuple[str, int, int]] | None = None, llm=None, explore_rounds: int = 0) -> PocResult:
    """Try each payload variant for the CWE until one reaches the sink intact. Returns that run, or the most
    informative non-confirmed run; ``tried`` lists every payload so a reviewer can repeat the experiment.

    When ``llm`` is given and the fixed list does not confirm, the model reads what reached the sink and proposes
    further payloads for up to ``explore_rounds`` rounds (the sandbox still decides confirmation)."""
    root = Path(root).resolve()
    canary = "AEGIS" + secrets.token_hex(6).upper()
    best: PocResult | None = None
    tried: list[str] = []
    history: list[tuple[str, PocResult]] = []
    dead = False
    for payload, probes in payloads_for(cwe, canary):
        tried.append(payload)
        res = _run_once(root, file, qual, cwe, api, runner, timeout, extra_paths, canary, payload, probes, watch)
        history.append((payload, res))
        if res.confirmed:
            best = res
            break
        if best is None or _RANK.get(res.status, 9) < _RANK.get(best.status, 9):
            best = res
        if res.status in ("inconclusive", "skipped") and ("import failed" in res.detail or "entry not found" in res.detail
                                                           or "could not start" in res.detail):
            dead = True
            break       # the same for every payload
    assert best is not None
    if not best.confirmed and llm is not None and explore_rounds > 0 and not dead:
        from aegis.poc.explore import explore

        def run_one(p: str, probes: list[str]) -> PocResult:
            tried.append(p)
            return _run_once(root, file, qual, cwe, api, runner, timeout, extra_paths, canary, p, probes, watch)

        ex = explore(run_one, cwe=cwe, api=api, canary=canary, history=history, llm=llm, rounds=explore_rounds)
        if ex.result is not None and (not best.confirmed or ex.result.confirmed):
            best = ex.result
    best.tried = tried
    return best


def _run_once(root: Path, file: str, qual: str, cwe: str, api: str, runner: str, timeout: int,
              extra_paths: list[str] | None, canary: str, payload: str, probes: list[str],
              watch: list[tuple[str, int, int]] | None = None) -> PocResult:
    sink_names = [p for p in api.replace("(", ".").split(".") if p.isidentifier()][-1:]
    entry = f"{file}::{qual}"
    with tempfile.TemporaryDirectory(prefix="aegis_poc_") as tmp:
        tmp_dir = Path(tmp)
        shutil.copy2(HARNESS, tmp_dir / "harness.py")
        in_container = runner == "docker"
        cfg = {"root": "/src" if in_container else str(root), "file": file.replace("\\", "/"), "qual": qual, "cwe": cwe,
               "canary": canary, "payload": payload, "intact_probes": probes, "sink_names": sink_names,
               "extra_paths": extra_paths or [], "call_timeout": max(5, timeout // 3),
               "watch": [list(w) for w in (watch or [])]}
        (tmp_dir / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
        if in_container:
            image = os.environ.get("AEGIS_POC_IMAGE", "python:3.12-slim")
            cmd = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,size=64m",
                   "--memory", os.environ.get("AEGIS_POC_MEMORY", "512m"), "--cpus", "1", "--pids-limit", "128",
                   "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534",
                   "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "HOME=/tmp",
                   "-v", f"{root}:/src:ro", "-v", f"{tmp_dir}:/aegis:ro", "-w", "/tmp",
                   image, "python", "-I", "-X", "utf8", "/aegis/harness.py", "/aegis/config.json"]
            env = None
        else:
            cmd = [sys.executable, "-I", "-X", "utf8", str(tmp_dir / "harness.py"), str(tmp_dir / "config.json")]
            env = _scrubbed_env()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=timeout, cwd=str(tmp_dir), env=env)
        except subprocess.TimeoutExpired:
            return PocResult("inconclusive", runner, f"timed out after {timeout}s", payload=payload, entry=entry)
        except OSError as e:
            return PocResult("skipped", runner, f"could not start runner: {e}", payload=payload, entry=entry)
    out = _parse(p.stdout)
    if not out:
        err = (p.stderr or "").strip().splitlines()[-1:] or [f"exit code {p.returncode}"]
        return PocResult("inconclusive", runner, f"harness produced no result: {err[0][:200]}", payload=payload, entry=entry)
    detail = out.get("error") or out.get("blocked") or ""
    return PocResult(out.get("status", "inconclusive"), runner, str(detail)[:300], out.get("hits", []), payload, entry,
                     executed=list(out.get("executed") or []))


def witness_route(root: str | Path, route, surface, runner: str, timeout: int = 60) -> PocResult:
    """Run the witness from the route's entry function; fall back to the sink's own function."""
    funcs = getattr(surface, "funcs", {}) if surface is not None else {}
    order = list(dict.fromkeys(x for x in [route.entry, *(route.path or [])[-1:]] if x))
    res = PocResult("skipped", runner, "no callable entry function on this route")
    for fid in order:
        fn = funcs.get(fid)
        if fn is None or "<" in fn.qual:
            continue
        res = run_witness(root, fn.file, fn.qual, route.cwe, route.api or "", runner, timeout)
        if res.status not in ("inconclusive", "skipped"):
            return res
    return res


__all__ = ["CONFIRMED", "PocResult", "choose_runner", "docker_available", "payload_for", "run_witness", "witness_route"]
