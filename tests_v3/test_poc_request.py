"""Request-borne payloads: handlers that read ``request`` are exercised, and only with input a client could really send."""
from __future__ import annotations

import textwrap

import pytest

from aegis.poc import run_witness

HANDLERS = '''
    import html, os, shlex, subprocess
    {imports}

    BASE = "/srv/files"

    @app.route("/ping")
    def ping():
        return str(os.system("ping -c 1 " + request.args.get("host", "")))

    @app.route("/ping2")
    def ping_quoted():
        return str(os.system("ping -c 1 " + shlex.quote(request.args["host"])))

    @app.route("/ping3")
    def ping_int():
        return str(os.system("ping -c " + str(request.args.get("n", 1, type=int)) + " localhost"))

    @app.route("/save", methods=["GET", "POST"])
    def post_only():
        if request.method == "POST":
            return open(os.path.join(BASE, request.form["name"])).read()
        return "form"

    @app.route("/json", methods=["POST"])
    def from_json():
        data = request.get_json()
        return subprocess.run("ls " + data["dir"], shell=True).stdout

    @app.route("/f/<name>")
    def plain_segment(name):
        return open(os.path.join(BASE, name)).read()

    @app.route("/g/<path:name>")
    def path_segment(name):
        return open(os.path.join(BASE, name)).read()

    @app.route("/h/<int:n>")
    def int_segment(n):
        return open(os.path.join(BASE, str(n))).read()

    @app.route("/hello")
    def hello():
        return "<h1>" + request.args.get("name", "") + "</h1>"

    @app.route("/hello2")
    def hello_escaped():
        return "<h1>" + html.escape(request.args.get("name", "")) + "</h1>"

    @app.route("/agent")
    def header_strip():
        ua = request.headers.get("X-Host", "")
        for c in ";&|$`":
            ua = ua.replace(c, "")
        return str(os.system("host " + ua))

    @app.route("/upload", methods=["POST"])
    def upload():
        f = request.files["file"]
        f.save(os.path.join(BASE, f.filename))
        return "ok"

    @app.route("/user")
    def server_state():
        return str(os.system("id " + str(request.user.name)))
'''
FLASK = "from flask import Flask, request\n    app = Flask(__name__)"
STUB = "from sanic import app, request"     # not installed: the framework itself is a mock

CASES = [("ping", "CWE-78", True), ("ping_quoted", "CWE-78", False), ("ping_int", "CWE-78", False),
         ("post_only", "CWE-22", True), ("from_json", "CWE-78", True), ("plain_segment", "CWE-22", False),
         ("path_segment", "CWE-22", True), ("int_segment", "CWE-22", False), ("hello", "CWE-79", True),
         ("hello_escaped", "CWE-79", False), ("header_strip", "CWE-78", False), ("upload", "CWE-22", True),
         ("server_state", "CWE-78", False)]


@pytest.fixture(scope="module")
def roots(tmp_path_factory):
    out = {}
    for name, imports in (("real", FLASK), ("stub", STUB)):
        root = tmp_path_factory.mktemp(name)
        (root / "webapp.py").write_text(textwrap.dedent(HANDLERS.replace("{imports}", imports)), encoding="utf-8")
        out[name] = root
    return out


@pytest.mark.parametrize("qual,cwe,vulnerable", CASES)
@pytest.mark.parametrize("framework", ["real", "stub"])
def test_handler_reading_the_request(roots, framework, qual, cwe, vulnerable):
    if framework == "real":
        pytest.importorskip("flask")
    res = run_witness(roots[framework], "webapp.py", qual, cwe, "", runner="local", timeout=60)
    assert res.confirmed is vulnerable, (res.status, res.detail, res.hits)
    if not vulnerable:
        assert res.status != "inconclusive" or "blocked" in res.detail, res.detail


VIEWS = '''
    import os
    from pathlib import Path
    from missing_framework import Depends, View, router, structlog

    def current_user():
        return "root"

    class Download(View):
        def get(self, request):
            return open(os.path.join("/srv", request.GET["f"])).read()

        def head(self):
            return open(os.path.join("/srv", self.request.GET.get("f"))).read()

    @router.post("/a")
    async def starlette_style(request: "Request"):
        body = await request.json()
        return os.system("ls " + body["dir"])

    @router.get("/b")
    async def injected(user: str = Depends(current_user)):
        return os.system("id " + user)

    def only_logged(q: str):
        structlog.info(q)
        return "ok"
'''


@pytest.mark.parametrize("qual,cwe,vulnerable", [
    ("Download.get", "CWE-22", True), ("Download.head", "CWE-22", True), ("starlette_style", "CWE-78", True),
    ("injected", "CWE-78", False), ("only_logged", "CWE-79", False)])
def test_request_objects_of_other_frameworks(tmp_path, qual, cwe, vulnerable):
    (tmp_path / "views.py").write_text(textwrap.dedent(VIEWS), encoding="utf-8")
    res = run_witness(tmp_path, "views.py", qual, cwe, "", runner="local", timeout=60)
    assert res.confirmed is vulnerable, (res.status, res.detail, res.hits)


SHELL = '''
    import os, shlex, subprocess

    def quoted(v):
        return subprocess.run("ls " + shlex.quote(v), shell=True)

    def quoted_popen(v):
        return os.popen("ls " + shlex.quote(v)).read()

    def raw(v):
        return subprocess.run("ls " + v, shell=True)

    def double_quoted(v):
        return subprocess.run('ls "%s"' % v.replace('"', ""), shell=True)
'''


@pytest.mark.parametrize("qual,vulnerable", [("quoted", False), ("quoted_popen", False), ("raw", True),
                                             ("double_quoted", True)])
def test_shell_true_respects_quoting(tmp_path, qual, vulnerable):
    """``shell=True`` spawns a shell with one string: quoting inside that string decides, not the program name."""
    (tmp_path / "sh.py").write_text(textwrap.dedent(SHELL), encoding="utf-8")
    res = run_witness(tmp_path, "sh.py", qual, "CWE-78", "", runner="local", timeout=60)
    assert res.confirmed is vulnerable, (res.status, res.payload, res.hits)
