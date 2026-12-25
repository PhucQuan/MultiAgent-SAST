"""Danh mục điểm vào và điểm nguy hiểm cho Python (bước 1 của agent lần theo mã).

Danh mục dựa trên API của thư viện phổ biến, không gắn với tên biến hay cấu trúc của bộ benchmark nào.
Mỗi điểm nguy hiểm thuộc một loại lỗi (CWE). Có hai nhóm:
- cần luồng dữ liệu (flow=True): chỉ nguy hiểm khi dữ liệu từ người dùng chảy tới (chèn lệnh, SQL, đường dẫn...);
- tự nó đã là lỗi dùng API (flow=False): số ngẫu nhiên yếu, băm yếu, cookie không có cờ secure.
"""
from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass, field

# ---- Điểm vào -----------------------------------------------------------------------------------
ROUTE_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "head", "options", "websocket", "api_route",
                    "websocket_route", "before_request", "errorhandler"}
REQUEST_ATTRS = {"args", "form", "values", "cookies", "headers", "json", "data", "files", "view_args", "stream",
                 "get_json", "get_data", "query_string", "full_path", "url", "GET", "POST", "COOKIES", "META", "body",
                 "FILES", "query_params", "path_params", "environ", "form_data"}
REQUEST_ROOTS = {"flask.request", "request", "self.request", "starlette.requests.request"}
OTHER_SOURCE_CALLS = {"input", "sys.stdin.read", "sys.stdin.readline", "sys.stdin.readlines"}
OTHER_SOURCE_ATTRS = {"sys.argv"}
NON_TAINT_PARAMS = {"self", "cls", "request", "app", "response", "req", "res", "ctx", "session", "db", "conn"}


# ---- Điểm nguy hiểm -----------------------------------------------------------------------------
def _kw(call: ast.Call, name: str):
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _cookie_without_secure(call: ast.Call) -> bool:
    v = _kw(call, "secure")
    return v is None or (isinstance(v, ast.Constant) and not v.value)


def _weak_hash_new(call: ast.Call) -> bool:
    a = call.args[0] if call.args else None
    return isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.lower().replace("-", "") in {"md5", "md4", "sha1"}


def _yaml_unsafe(call: ast.Call) -> bool:
    loader = _kw(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
    text = ast.unparse(loader) if loader is not None else ""
    return "Safe" not in text


def _positional(call: ast.Call, i: int, *names: str) -> list[ast.AST]:
    for k in call.keywords:
        if k.arg in names:
            return [k.value]
    return [call.args[i]] if len(call.args) > i and not isinstance(call.args[i], ast.Starred) else []


# Cờ khiến chương trình được gọi diễn giải đối số tiếp theo thành mã hoặc lệnh (python -c, sh -c, cmd /c, node -e...).
_INLINE_CODE_FLAGS: set = {"-c", "/c", "/C", "-Command", "-command", "-e", "--eval"}


def _program_is_fixed(head: list[ast.AST]) -> bool:
    """[python, "-m", "gói", *đối_số]: mô-đun hay tệp chạy đã cố định trước phần mở rộng, nên phần sau chỉ là đối số.

    [sh, "-c", *x] hay [python, *x] thì không: phần mở rộng có thể chứa chính mã cần chạy."""
    rest = [a.value if isinstance(a, ast.Constant) else None for a in head[1:]]
    if any(v in _INLINE_CODE_FLAGS for v in rest):
        return False
    return any(isinstance(v, str) and v and not v.startswith("-") for v in rest)


def _argv_payload(argv: list[ast.AST]) -> list[ast.AST]:
    """Với lệnh dạng danh sách không qua shell, chỉ tên chương trình và đối số đứng sau cờ chạy mã mới chèn được lệnh.

    Các phần tử còn lại chỉ là đối số của chương trình (nhiều nhất là chèn đối số, CWE-88), không phải chèn lệnh."""
    if not argv:
        return []
    star = next((i for i, a in enumerate(argv) if isinstance(a, ast.Starred)), None)
    if star is not None and not _program_is_fixed(argv[:star]):
        return list(argv)
    out = [argv[0]]
    for a, nxt in zip(argv, argv[1:], strict=False):
        if isinstance(a, ast.Constant) and a.value in _INLINE_CODE_FLAGS:
            out.append(nxt)
    return out


def _subprocess_payload(call: ast.Call) -> list[ast.AST] | None:
    """subprocess.run/Popen/...: shell=True thì cả lệnh nguy hiểm; dạng danh sách thì chỉ chương trình và mã nội tuyến."""
    shell = _kw(call, "shell")
    extra = [v for v in [_kw(call, "executable")] if v is not None]
    if shell is not None and not (isinstance(shell, ast.Constant) and not shell.value):
        return None
    cmd = _positional(call, 0, "args")
    if cmd and isinstance(cmd[0], (ast.List, ast.Tuple)):
        return _argv_payload(list(cmd[0].elts)) + extra
    return cmd + extra  # chuỗi không qua shell chính là tên chương trình; biến chứa danh sách thì giữ nguyên để an toàn


def _exec_payload(path_index: int) -> Callable[[ast.Call], list[ast.AST]]:
    """os.exec*/os.spawn*/asyncio.create_subprocess_exec: đường dẫn chương trình rồi tới các phần tử argv."""
    def pick(call: ast.Call) -> list[ast.AST]:
        args = list(call.args[path_index:])
        if len(args) == 2 and isinstance(args[1], (ast.List, ast.Tuple)):  # os.execv(path, [argv...])
            return [args[0], *_argv_payload(list(args[1].elts))[1:]]
        return _argv_payload(args)
    return pick


def _first_arg(*names: str) -> Callable[[ast.Call], list[ast.AST]]:
    return lambda call: _positional(call, 0, *names)


def _redirect_stays_on_site(value: ast.AST, _resolve, name_ok: Callable[[str, bool], bool] = lambda _n, _b: False) -> bool:
    """Địa chỉ chuyển hướng bắt đầu bằng một đoạn đường dẫn cố định ("/a/..."), nên không thể trỏ sang máy chủ khác.

    "/" đứng một mình thì không đủ: "/" + "/evil.com" thành "//evil.com", là địa chỉ của máy chủ khác."""
    if isinstance(value, ast.Name):
        return name_ok(value.id, False)
    head = value
    while isinstance(head, ast.BinOp) and isinstance(head.op, ast.Add):
        head = head.left
    if isinstance(head, ast.JoinedStr):
        head = head.values[0] if head.values else ast.Constant("")
    return (isinstance(head, ast.Constant) and isinstance(head.value, str) and len(head.value) > 1
            and head.value[0] == "/" and head.value[1] not in "/\\")


# Trình dựng câu lệnh của SQLAlchemy/SQLModel: giá trị trong .where(...) được gửi kèm dưới dạng tham số ràng buộc.
_SQL_BUILDERS = {"select", "update", "delete", "insert"}
_SQL_RAW_TEXT = {"text", "literal_column", "TextClause"}
_SQL_LIBS = ("sqlalchemy", "sqlmodel")


def _sql_text_is_literal(call: ast.Call) -> bool:
    return bool(call.args) and isinstance(call.args[0], ast.Constant)


def sql_statement_is_bound(value: ast.AST, resolve: Callable[[str | None], str | None],
                           name_ok: Callable[[str, bool], bool] = lambda _n, _b: False) -> bool:
    """Giá trị truyền vào execute() không thể mang SQL do người dùng chèn vào.

    Đúng khi đó là chuỗi hằng, hoặc là câu lệnh dựng bằng select/update/delete/insert (hay text với chuỗi hằng) của
    SQLAlchemy/SQLModel, kể cả khi được gán qua biến rồi nối thêm .where(...). Một text()/literal_column() có chuỗi ghép
    từ biến ở bất kỳ đâu trong câu lệnh làm điều kiện sai. name_ok(tên, chỉ_nhận_câu_lệnh) do bên gọi cung cấp để xét
    các phép gán của một biến trong cùng hàm."""
    if isinstance(value, ast.Constant):
        return isinstance(value.value, (str, bytes))
    if isinstance(value, ast.Name):
        return name_ok(value.id, False)
    for n in ast.walk(value):
        if isinstance(n, ast.Call):
            name = (resolve(_name(n.func)) or "").rsplit(".", 1)[-1]
            if name in _SQL_RAW_TEXT and not _sql_text_is_literal(n):
                return False
    # Lời gọi trong cùng của chuỗi phương thức: delete(T).where(...).values(...) -> delete(T)
    root, node = None, value
    while isinstance(node, (ast.Call, ast.Attribute, ast.Subscript)):
        if isinstance(node, ast.Call):
            root, node = node, node.func
        else:
            node = node.value
    if root is None:
        return False
    full = resolve(_name(root.func)) or ""
    if any(full == lib or full.startswith(lib + ".") for lib in _SQL_LIBS):
        return full.rsplit(".", 1)[-1] in _SQL_BUILDERS | _SQL_RAW_TEXT
    # stmt.where(...) với stmt đã là câu lệnh SQLAlchemy (không nhận chuỗi: "SELECT {}".format(x) vẫn nguy hiểm)
    return isinstance(node, ast.Name) and isinstance(root.func, ast.Attribute) and name_ok(node.id, True)


def _name(n: ast.AST) -> str | None:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        base = _name(n.value)
        return f"{base}.{n.attr}" if base else None
    return None


@dataclass(frozen=True)
class SinkRule:
    cwe: str
    label: str
    exact: tuple[str, ...] = ()           # tên đầy đủ sau khi giải import; kết thúc bằng ".*" là khớp tiền tố
    methods: tuple[str, ...] = ()         # tên phương thức khi không biết kiểu của đối tượng (yếu hơn)
    needs_import: tuple[str, ...] = ()    # với luật theo phương thức: tệp phải import một trong các mô-đun này
    flow: bool = True
    check: Callable[[ast.Call], bool] | None = None
    # Các biểu thức của lời gọi thực sự mang dữ liệu nguy hiểm; None nghĩa là mọi đối số. Trả None cũng là mọi đối số.
    payload: Callable[[ast.Call], list[ast.AST] | None] | None = None
    # Giá trị của payload không thể mang dữ liệu tấn công (vd. câu lệnh SQLAlchemy có tham số ràng buộc).
    # Đối số thứ ba cho biết một biến cục bộ có luôn được gán giá trị an toàn hay không.
    safe: Callable[[ast.AST, Callable[[str | None], str | None], Callable[[str, bool], bool]], bool] | None = None
    # Chỉ báo khi dữ liệu nhiễm thực sự tới được; không sinh điểm nóng (hotspot) khi không lần được nguồn.
    taint_only: bool = False


SINKS: list[SinkRule] = [
    # Chuỗi lệnh đi qua shell: toàn bộ chuỗi là dữ liệu nguy hiểm.
    SinkRule("CWE-78", "chạy lệnh hệ thống", exact=("os.system", "os.popen", "os.popen2", "subprocess.getoutput",
             "subprocess.getstatusoutput", "asyncio.create_subprocess_shell", "commands.getoutput"),
             payload=_first_arg("command", "cmd")),
    # subprocess.*: shell=True thì như trên; dạng danh sách thì chỉ tên chương trình (và mã sau -c) mới chèn được lệnh.
    SinkRule("CWE-78", "chạy lệnh hệ thống", exact=("subprocess.run", "subprocess.call", "subprocess.check_call",
             "subprocess.check_output", "subprocess.Popen"), payload=_subprocess_payload),
    # Gọi thẳng chương trình, không có shell: dữ liệu ở các phần tử argv khác chỉ là đối số của chương trình đó.
    SinkRule("CWE-78", "chạy lệnh hệ thống", exact=("os.execl", "os.execle", "os.execlp", "os.execv", "os.execve", "os.execvp",
             "asyncio.create_subprocess_exec"), payload=_exec_payload(0)),
    SinkRule("CWE-78", "chạy lệnh hệ thống", exact=("os.spawnl", "os.spawnv", "os.spawnlp", "os.spawnvp"), payload=_exec_payload(1)),
    # Chỉ câu lệnh (đối số đầu) mang SQL; bộ tham số đi kèm được ràng buộc nên không chèn được. Câu lệnh dựng bằng
    # SQLAlchemy/SQLModel (select/update/delete/insert, text với chuỗi hằng) cũng ràng buộc tham số.
    SinkRule("CWE-89", "truy vấn SQL", methods=("execute", "executemany", "executescript", "raw", "mogrify"),
             payload=_first_arg("sql", "statement", "query", "operation", "raw_query"), safe=sql_statement_is_bound),
    # Chỉ các thao tác thật sự đọc, ghi, xóa, liệt kê hay giải nén theo đường dẫn. Dựng đối tượng Path hay hỏi tệp có tồn tại
    # không (exists, isfile, stat...) không truy cập nội dung tệp; tuyến nguy hiểm vẫn được bắt ở thao tác đọc/ghi sau đó
    # vì đối tượng Path mang dữ liệu nhiễm theo phép gán.
    SinkRule("CWE-22", "mở hoặc thao tác tệp theo đường dẫn", exact=("open", "io.open", "os.open", "os.remove", "os.unlink",
             "os.rename", "os.replace", "os.listdir", "os.scandir", "os.mkdir", "os.makedirs", "os.rmdir", "os.chmod", "shutil.copy",
             "shutil.copyfile", "shutil.copytree", "shutil.move", "shutil.rmtree", "flask.send_file", "flask.send_from_directory",
             "tarfile.open", "zipfile.ZipFile", "codecs.open", "os.walk", "os.readlink", "glob.glob", "glob.iglob",
             "fastapi.responses.FileResponse", "starlette.responses.FileResponse"),
             methods=("read_text", "write_text", "read_bytes", "write_bytes", "extractall", "extract", "unlink", "iterdir", "rglob",
                      "touch")),
    # Hỏi tệp có tồn tại không theo đường dẫn người dùng đưa vào: lộ thông tin về hệ thống tệp, không đọc nội dung.
    # Gọi trên đường dẫn do chương trình tự dựng thì rất phổ biến và vô hại, nên chỉ báo khi có tuyến dữ liệu nhiễm.
    SinkRule("CWE-22", "kiểm tra tệp tồn tại theo đường dẫn", exact=("os.path.exists", "os.path.isfile", "os.path.isdir",
             "os.path.islink", "os.path.getsize", "os.path.getmtime", "os.path.getctime", "os.path.getatime", "os.stat", "os.lstat",
             "os.access"), methods=("exists", "is_file", "is_dir"), taint_only=True),
    SinkRule("CWE-79", "chèn dữ liệu vào HTML", exact=("flask.make_response", "flask.render_template_string", "flask.Markup",
             "markupsafe.Markup", "jinja2.Markup", "django.utils.safestring.mark_safe", "django.http.HttpResponse",
             "django.http.HttpResponseBadRequest", "fastapi.responses.HTMLResponse", "starlette.responses.HTMLResponse",
             "flask.Response", "werkzeug.wrappers.Response")),
    SinkRule("CWE-502", "giải tuần tự hóa", exact=("pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.load", "cPickle.loads",
             "dill.load", "dill.loads", "marshal.load", "marshal.loads", "shelve.open", "jsonpickle.decode", "jsonpickle.loads",
             "pandas.read_pickle", "torch.load", "joblib.load", "yaml.unsafe_load", "yaml.full_load", "yaml.load_all",
             "yaml.unsafe_load_all", "cloudpickle.load", "cloudpickle.loads")),
    SinkRule("CWE-502", "yaml.load không dùng bộ nạp an toàn", exact=("yaml.load",), check=_yaml_unsafe),
    SinkRule("CWE-94", "thực thi mã tùy ý", exact=("eval", "exec", "compile", "builtins.eval", "builtins.exec", "importlib.import_module",
             "__import__", "runpy.run_path", "runpy.run_module", "flask.render_template_string", "jinja2.Template",
             "jinja2.Environment.from_string")),
    SinkRule("CWE-614", "cookie không có cờ secure", methods=("set_cookie",), flow=False, check=_cookie_without_secure),
    SinkRule("CWE-601", "chuyển hướng", exact=("flask.redirect", "werkzeug.utils.redirect", "django.shortcuts.redirect",
             "django.http.HttpResponseRedirect", "django.http.HttpResponsePermanentRedirect", "fastapi.responses.RedirectResponse",
             "starlette.responses.RedirectResponse", "aiohttp.web.HTTPFound"),
             payload=_first_arg("url", "location", "to", "redirect_to"), safe=_redirect_stays_on_site),
    SinkRule("CWE-90", "truy vấn LDAP", methods=("search", "search_s", "search_st", "search_ext", "search_ext_s"), needs_import=("ldap", "ldap3")),
    SinkRule("CWE-611", "phân tích XML", exact=("xml.dom.minidom.parse", "xml.dom.minidom.parseString", "xml.sax.parse",
             "xml.sax.parseString", "xml.sax.make_parser", "xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring",
             "xml.etree.ElementTree.XML", "xml.etree.ElementTree.iterparse", "xml.etree.ElementTree.XMLParser", "xml.dom.pulldom.parse",
             "xml.dom.pulldom.parseString", "xml.dom.expatbuilder.parse", "xml.dom.expatbuilder.parseString", "lxml.etree.parse",
             "lxml.etree.fromstring", "lxml.etree.XML", "lxml.etree.XMLParser", "lxml.etree.iterparse", "lxml.objectify.parse",
             "lxml.objectify.fromstring")),
    SinkRule("CWE-643", "truy vấn XPath", exact=("elementpath.select", "elementpath.iter_select", "elementpath.Selector", "elementpath.XPath2Parser"),
             methods=("xpath",)),
    SinkRule("CWE-918", "gửi yêu cầu mạng theo địa chỉ", exact=("requests.get", "requests.post", "requests.put", "requests.delete",
             "requests.head", "requests.patch", "requests.request", "urllib.request.urlopen", "urllib.request.urlretrieve",
             "httpx.get", "httpx.post", "httpx.request", "http.client.HTTPConnection", "http.client.HTTPSConnection", "aiohttp.request")),
    SinkRule("CWE-330", "số ngẫu nhiên không an toàn", exact=("random.random", "random.randint", "random.randrange", "random.choice",
             "random.choices", "random.shuffle", "random.sample", "random.getrandbits", "random.uniform", "random.gauss",
             "random.normalvariate", "random.triangular", "random.betavariate", "random.expovariate", "random.lognormvariate",
             "random.vonmisesvariate", "random.paretovariate", "random.weibullvariate", "random.gammavariate", "random.randbytes",
             "random.Random"), flow=False),
    SinkRule("CWE-328", "hàm băm yếu", exact=("hashlib.md5", "hashlib.sha1", "hashlib.md4", "Crypto.Hash.MD5.new", "Crypto.Hash.SHA1.new",
             "Cryptodome.Hash.MD5.new", "Cryptodome.Hash.SHA1.new"), flow=False),
    SinkRule("CWE-328", "hashlib.new với thuật toán yếu", exact=("hashlib.new",), flow=False, check=_weak_hash_new),
]

# Điểm nguy hiểm kiểu gán: session[...] = giá trị (ranh giới tin cậy)
SESSION_ROOTS = {"flask.session", "session", "request.session"}
SESSION_CWE, SESSION_LABEL = "CWE-501", "ghi dữ liệu người dùng vào phiên"
ROUTE_RETURN_CWE, ROUTE_RETURN_LABEL = "CWE-79", "giá trị trả về của hàm xử lý yêu cầu"


@dataclass
class Rules:
    sinks: list[SinkRule] = field(default_factory=lambda: list(SINKS))
