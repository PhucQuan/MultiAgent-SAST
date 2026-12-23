"""Bước 1 và 2 của agent lần theo mã: bản đồ ứng dụng và chọn tuyến (không LLM)."""
from pathlib import Path

from aegis.trace import Surface, generate_routes


def _proj(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, src in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
    return tmp_path


def _routes(root, **kw):
    return generate_routes(Surface(root), **kw)


def test_flow_route_with_alias_and_taint(tmp_path):
    root = _proj(tmp_path, {"app.py": (
        "import subprocess as sp\n"
        "from flask import request\n"
        "def init(app):\n"
        "    @app.route('/x')\n"
        "    def h():\n"
        "        p = request.args.get('q')\n"
        "        cmd = f'echo {p}'\n"
        "        sp.run(cmd, shell=True)\n"
        "        return 'ok'\n")})
    r = [x for x in _routes(root) if x.cwe == "CWE-78"]
    assert len(r) == 1 and r[0].tainted and r[0].entry_kind == "route" and r[0].hops == 0 and r[0].api == "subprocess.run"


def test_constant_command_is_not_a_sink(tmp_path):
    root = _proj(tmp_path, {"app.py": (
        "import os\nfrom flask import request\n"
        "def init(app):\n"
        "    @app.route('/x')\n"
        "    def h():\n"
        "        os.system('ls -l')\n"
        "        return request.args.get('a')\n")})
    assert not [x for x in _routes(root) if x.cwe == "CWE-78"]


def _cwe(root, cwe):
    return [x for x in _routes(root) if x.cwe == cwe]


_FASTAPI = "from fastapi import APIRouter\nrouter = APIRouter()\n"


def test_sqlalchemy_statement_with_bound_values_is_not_a_sql_sink(tmp_path):
    root = _proj(tmp_path, {"app.py": _FASTAPI + (
        "import sqlalchemy as sa\nfrom sqlmodel import select, col\nfrom sqlalchemy import update\n"
        "@router.delete('/t/{flow_id}')\n"
        "async def h(flow_id: str, session):\n"
        "    stmt = sa.delete(T).where(col(T.flow_id) == flow_id)\n"
        "    await session.execute(stmt)\n"
        "    q = select(T)\n"
        "    if flow_id:\n"
        "        q = q.where(T.id == flow_id)\n"
        "    await session.execute(q)\n"
        "    await session.execute(update(T).where(T.id == flow_id).values(x=flow_id))\n"
        "    await session.execute(sa.text('SELECT * FROM t WHERE id = :i'), {'i': flow_id})\n")})
    assert not _cwe(root, "CWE-89")


def test_raw_sql_built_from_user_data_is_still_a_sink(tmp_path):
    root = _proj(tmp_path, {"app.py": _FASTAPI + (
        "import sqlalchemy as sa\n"
        "@router.get('/t')\n"
        "async def h(name: str, session, cur):\n"
        "    await session.execute(sa.text(f\"SELECT * FROM t WHERE n = '{name}'\"))\n"
        "    await session.execute(sa.select(T).where(sa.text(f'n = {name}')))\n"
        "    q = 'SELECT * FROM t WHERE n = {}'\n"
        "    cur.execute(q.format(name))\n"
        "    cur.execute('SELECT * FROM t WHERE n = %s', (name,))\n")})
    lines = sorted(x.line for x in _cwe(root, "CWE-89") if x.tainted)
    assert lines == [6, 7, 9]  # câu có tham số ràng buộc ở dòng 10 không phải điểm nguy hiểm


def test_argv_list_without_shell_only_program_and_inline_code_matter(tmp_path):
    root = _proj(tmp_path, {"app.py": _FASTAPI + (
        "import asyncio, subprocess, sys\n"
        "@router.post('/m')\n"
        "async def h(version: str, prog: str, code: str):\n"
        "    await asyncio.create_subprocess_exec(sys.executable, '-m', 'tool', '--target', version)\n"
        "    subprocess.run(['git', 'log', version])\n"
        "    subprocess.run([prog, '--help'])\n"
        "    subprocess.run([sys.executable, '-c', code])\n"
        "    subprocess.run(f'git log {version}', shell=True)\n"
        "    await asyncio.create_subprocess_exec(prog)\n")})
    tainted = sorted(x.line for x in _cwe(root, "CWE-78") if x.tainted)
    assert tainted == [8, 9, 10, 11]
    assert not {6, 7} & {x.line for x in _cwe(root, "CWE-78")}  # chương trình cố định: không còn là điểm nguy hiểm


def test_path_construction_is_not_a_sink_but_the_file_read_is(tmp_path):
    root = _proj(tmp_path, {"app.py": _FASTAPI + (
        "from pathlib import Path\n"
        "@router.get('/f')\n"
        "async def h(name: str):\n"
        "    p = Path('/data') / name\n"
        "    return p.read_text()\n")})
    r = _cwe(root, "CWE-22")
    assert [x.line for x in r] == [7] and r[0].tainted


def test_existence_check_is_reported_only_when_user_data_reaches_it(tmp_path):
    root = _proj(tmp_path, {"app.py": _FASTAPI + (
        "import os\nfrom pathlib import Path\n"
        "@router.get('/f')\n"
        "async def h(name: str):\n"
        "    os.path.exists('/etc/app.conf')\n"
        "    Path('/tmp/cache').exists()\n"
        "    return os.path.exists(name)\n")})
    r = _cwe(root, "CWE-22")
    assert [(x.line, x.tainted) for x in r] == [(9, True)]


def test_taint_crosses_files_through_parameters(tmp_path):
    root = _proj(tmp_path, {
        "util/db.py": "def run(conn, q):\n    cur = conn.cursor()\n    cur.execute(q)\n",
        "web.py": ("from flask import request\nfrom util.db import run\n"
                   "def init(app):\n    @app.route('/u')\n    def u():\n        run(None, request.form['id'])\n        return ''\n")})
    r = [x for x in _routes(root) if x.cwe == "CWE-89"]
    assert r and r[0].tainted and r[0].hops == 1 and r[0].path[0].endswith("::init.u") and r[0].path[1] == "util/db.py::run"


def test_untainted_parameter_stays_untainted_across_call(tmp_path):
    root = _proj(tmp_path, {
        "util.py": "def run(cur, q):\n    cur.execute(q)\n",
        "web.py": ("from flask import request\nfrom util import run\n"
                   "def init(app):\n    @app.route('/u')\n    def u():\n        run(None, 'SELECT 1')\n        return request.args.get('x')\n")})
    r = [x for x in _routes(root) if x.cwe == "CWE-89"]
    assert r and not any(x.tainted for x in r)


def test_misuse_sinks_use_arguments(tmp_path):
    root = _proj(tmp_path, {"m.py": (
        "import hashlib, random, secrets\n"
        "def f(resp):\n"
        "    resp.set_cookie('a', 'b')\n"
        "    resp.set_cookie('c', 'd', secure=True)\n"
        "    hashlib.md5(b'x'); hashlib.sha256(b'x'); hashlib.new('sha1')\n"
        "    random.random(); secrets.token_hex(8)\n")})
    got = sorted((x.cwe, x.line) for x in _routes(root))
    assert ("CWE-614", 3) in got and ("CWE-614", 4) not in got
    assert ("CWE-328", 5) in got and got.count(("CWE-328", 5)) == 2          # md5 và hashlib.new('sha1') cùng dòng, sha256 không có
    assert got.count(("CWE-330", 6)) == 1                                     # chỉ random.random, secrets không bị báo


def test_mutation_session_key_and_wrapper(tmp_path):
    root = _proj(tmp_path, {"app.py": (
        "import subprocess\nimport flask\nfrom flask import request\nfrom helpers import wrap\n"
        "def init(app):\n"
        "    @app.route('/a')\n"
        "    def a():\n"
        "        argv = ['sh', '-c']\n"
        "        argv.append(request.args['c'])\n"
        "        subprocess.run(argv)\n"
        "        flask.session[request.args['k']] = '1'\n"
        "        w = wrap(request)\n"
        "        subprocess.call(w.get('z'))\n"
        "        return ''\n"),
        "helpers.py": "def wrap(r):\n    return r\n"})
    r = _routes(root)
    assert any(x.cwe == "CWE-78" and x.line == 10 and x.tainted for x in r)
    assert any(x.cwe == "CWE-501" and x.tainted for x in r)
    assert any(x.cwe == "CWE-78" and x.line == 13 and x.tainted for x in r)


def test_unreachable_sink_is_kept_but_low_ranked(tmp_path):
    root = _proj(tmp_path, {"lib.py": "import pickle\ndef load(b):\n    return pickle.loads(b)\n"})
    r = _routes(root)
    assert r and r[0].cwe == "CWE-502" and r[0].entry is None and not r[0].tainted
    assert _routes(root, include_unreachable=False) == []
    api = _routes(root, public_api=True)
    assert api[0].tainted and api[0].entry.endswith("::load")      # chế độ thư viện: tham số hàm công khai coi như đầu vào


def test_max_hops_limits_search(tmp_path):
    chain = "def a(x):\n    b(x)\ndef b(x):\n    c(x)\ndef c(x):\n    d(x)\ndef d(x):\n    import os\n    os.system(x)\n"
    root = _proj(tmp_path, {"m.py": "from flask import request\n" + chain + "def init(app):\n    @app.route('/')\n    def h():\n        a(request.args['q'])\n"})
    assert any(x.tainted for x in _routes(root, max_hops=5) if x.cwe == "CWE-78")
    assert not any(x.tainted for x in _routes(root, max_hops=2) if x.cwe == "CWE-78")


def test_finding_header_carries_cwe_definition(monkeypatch):
    from aegis.ir.models import Finding
    from aegis.knowledge.cwe import describe
    from aegis.triage.base import finding_header

    f = Finding(cwe="CWE-501", file="a.py", line=3, message="m")
    assert "Trust Boundary Violation" in finding_header(f) and "nhạy cảm" in finding_header(f)   # nêu rõ không phải lộ thông tin
    assert "Loại lỗi cần xét" not in finding_header(Finding(cwe="CWE-9999", file="a.py", line=1))
    assert "Loại lỗi cần xét" not in finding_header(Finding(file="a.py", line=1))
    monkeypatch.setenv("AEGIS_CWE_DEFS", "0")
    assert describe("CWE-501") is None and "Loại lỗi cần xét" not in finding_header(f)


# ---- Bước 4: kiểm tra hồ sơ đường đi -------------------------------------------------------------
def _verify_project(tmp_path):
    return _proj(tmp_path, {
        "util.py": "import subprocess\ndef go(cmd):\n    subprocess.run(cmd, shell=True)\n",
        "app.py": ("from flask import request\nfrom util import go\n"
                   "def init(app):\n"
                   "    @app.route('/x')\n"
                   "    def h():\n"
                   "        p = request.args.get('q')\n"
                   "        c = 'echo ' + p\n"
                   "        go(c)\n"
                   "        return ''\n")})


def test_verify_accepts_real_cross_file_path(tmp_path):
    from aegis.trace.verify import Hop, PathClaim, verify_path

    root = _verify_project(tmp_path)
    s = Surface(root)
    claim = PathClaim("CWE-78", [Hop("app.py", 6), Hop("app.py", 7), Hop("app.py", 8), Hop("util.py", 3)])
    r = verify_path(s, claim)
    assert r.ok, r.errors


def test_verify_rejects_invented_paths(tmp_path):
    from aegis.trace.verify import Hop, PathClaim, verify_path

    s = Surface(_verify_project(tmp_path))
    bad_file = verify_path(s, PathClaim("CWE-78", [Hop("nope.py", 1)]))
    bad_line = verify_path(s, PathClaim("CWE-78", [Hop("app.py", 999)]))
    not_source = verify_path(s, PathClaim("CWE-78", [Hop("app.py", 7), Hop("app.py", 8), Hop("util.py", 3)]))
    wrong_cwe = verify_path(s, PathClaim("CWE-89", [Hop("app.py", 6), Hop("app.py", 7), Hop("app.py", 8), Hop("util.py", 3)]))
    no_call = verify_path(s, PathClaim("CWE-78", [Hop("app.py", 6), Hop("app.py", 7), Hop("util.py", 3)]))   # dòng 7 không gọi go()
    backwards = verify_path(s, PathClaim("CWE-78", [Hop("app.py", 8), Hop("app.py", 6)]))
    for r in (bad_file, bad_line, not_source, wrong_cwe, no_call, backwards):
        assert not r.ok and r.errors
    assert "không tồn tại" in bad_file.errors[0] and "ngoài tệp" in bad_line.errors[0]


def test_verify_requires_data_to_flow_between_lines_and_safe_needs_sanitizer(tmp_path):
    from aegis.trace.verify import Hop, PathClaim, verify_path

    root = _proj(tmp_path, {"a.py": (
        "import os\nfrom flask import request\n"
        "def init(app):\n"
        "    @app.route('/')\n"
        "    def h():\n"
        "        p = request.args.get('q')\n"
        "        other = os.environ.get('CMD')\n"
        "        os.system(other)\n"
        "        return ''\n")})
    s = Surface(root)
    r = verify_path(s, PathClaim("CWE-78", [Hop("a.py", 6), Hop("a.py", 8)]))
    assert not r.ok and "chảy" in r.errors[0]                       # dòng 8 dùng 'other', không dính 'p'
    safe_no_proof = verify_path(s, PathClaim("CWE-78", [Hop("a.py", 6), Hop("a.py", 8)], verdict="safe"))
    assert any("làm sạch" in e for e in safe_no_proof.errors)


# ---- Cổng đường đi trong bộ lọc ------------------------------------------------------------------
class _FakeLLM:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), 0

    def chat(self, system, user, **kw):
        self.calls += 1
        return self.replies.pop(0)


def test_pathgate_ok_retry_and_invalid(tmp_path):
    from aegis.ir.models import EvidencePack, Finding, Label
    from aegis.triage.strategies.pathgate import PathGate

    root = _verify_project(tmp_path)
    s = Surface(root)
    f = Finding(engine="trace", rule_id="r", cwe="CWE-78", file="util.py", line=3, message="m", origin="hunt", id="x")
    tp = '{"label":"true_positive","confidence":0.9,"reasoning":"r","cited_refs":[]}'
    good = '{"hops":[{"file":"app.py","line":6},{"file":"app.py","line":7},{"file":"app.py","line":8},{"file":"util.py","line":3}]}'
    bad = '{"hops":[{"file":"app.py","line":7},{"file":"app.py","line":8}]}'
    assert "path_ok" in PathGate(_FakeLLM([tp, good]), s).triage(f, EvidencePack(finding_id="x")).policy_events
    v = PathGate(_FakeLLM([tp, bad, good]), s).triage(f, EvidencePack(finding_id="x"))
    assert v.policy_events == ["path_ok_after_retry"]
    v = PathGate(_FakeLLM([tp, bad, bad]), s).triage(f, EvidencePack(finding_id="x"))
    assert v.label is Label.ABSTAIN and v.policy_events[0].startswith("path_invalid")
    assert v.confidence == 0.0 and "giữ cảnh báo" in v.reasoning
    safe = ('{"hops":[{"file":"app.py","line":6},{"file":"app.py","line":7},{"file":"app.py","line":8},{"file":"util.py","line":3}],'
            '"safe":true,"sanitizer":{"file":"app.py","line":7}}')
    v = PathGate(_FakeLLM([tp, safe]), s).triage(f, EvidencePack(finding_id="x"))
    assert v.label is Label.ABSTAIN and "path_safe_claim_requires_review" in v.policy_events
    assert "chưa chứng minh hiệu lực làm sạch" in v.reasoning
    fp = _FakeLLM(['{"label":"false_positive","confidence":0.9,"reasoning":"r","cited_refs":[]}'])
    assert PathGate(fp, s).triage(f, EvidencePack(finding_id="x")).policy_events == [] and fp.calls == 1


def test_pathgate_skips_data_path_for_nonflow_sink(tmp_path):
    from aegis.ir.models import EvidencePack, Finding, Label
    from aegis.triage.strategies.pathgate import PathGate

    root = _proj(tmp_path, {"app.py": (
        "import hashlib\n"
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "@app.route('/')\n"
        "def h():\n"
        "    value = hashlib.new('md5')\n"
        "    return value.hexdigest()\n")})
    s = Surface(root)
    llm = _FakeLLM(['{"label":"true_positive","confidence":0.9,"reasoning":"r","cited_refs":[]}'])
    f = Finding(engine="trace", rule_id="r", cwe="CWE-328", file="app.py", line=6, message="m", origin="hunt")
    v = PathGate(llm, s).triage(f, EvidencePack(finding_id=f.id))
    assert v.label is Label.TP
    assert v.policy_events == ["path_not_required_nonflow"]
    assert llm.calls == 1


# ---- Java ----------------------------------------------------------------------------------------
def _java(tmp_path, body, props=""):
    d = tmp_path / "j"
    d.mkdir()
    (d / "A.java").write_text("public class A { void m(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
                              + body + "\n} }\n", encoding="utf-8")
    if props:
        (d / "app.properties").write_text(props, encoding="utf-8")
    return d


def test_java_routes_find_sources_sinks_and_weak_algorithms(tmp_path):
    from aegis.trace.java_routes import generate_java_routes

    d = _java(tmp_path, 'String p = request.getParameter("x");\nRuntime.getRuntime().exec("ls " + p);\n'
                        'java.security.MessageDigest a = java.security.MessageDigest.getInstance("MD5");\n'
                        'java.security.MessageDigest b = java.security.MessageDigest.getInstance("SHA-256");\n'
                        'java.util.Random r = new java.util.Random();\njava.security.SecureRandom s = new java.security.SecureRandom();')
    rs = {(r.cwe, r.api): r for r in generate_java_routes(d)}
    cmd = rs[("CWE-78", "Runtime.getRuntime().exec")]
    assert cmd.flow and cmd.tainted and cmd.source_lines == [2]
    md5 = [r for r in generate_java_routes(d) if r.cwe == "CWE-328"]
    assert sorted(r.weak for r in md5) == [False, True]
    assert rs[("CWE-330", "new Random")].weak and not rs[("CWE-330", "new SecureRandom")].weak


def test_java_algorithm_resolved_from_project_properties(tmp_path):
    from aegis.trace.java_routes import generate_java_routes

    d = _java(tmp_path, 'String alg = props.getProperty("hashAlg1", "SHA512");\n'
                        'java.security.MessageDigest.getInstance(alg);', props="hashAlg1=MD5\n")
    (route,) = [r for r in generate_java_routes(d) if r.cwe == "CWE-328"]
    assert route.weak      # giá trị cấu hình MD5 thắng giá trị mặc định SHA512 trong mã
