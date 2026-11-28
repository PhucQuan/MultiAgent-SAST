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


@dataclass(frozen=True)
class SinkRule:
    cwe: str
    label: str
    exact: tuple[str, ...] = ()           # tên đầy đủ sau khi giải import; kết thúc bằng ".*" là khớp tiền tố
    methods: tuple[str, ...] = ()         # tên phương thức khi không biết kiểu của đối tượng (yếu hơn)
    needs_import: tuple[str, ...] = ()    # với luật theo phương thức: tệp phải import một trong các mô-đun này
    flow: bool = True
    check: Callable[[ast.Call], bool] | None = None


SINKS: list[SinkRule] = [
    SinkRule("CWE-78", "chạy lệnh hệ thống", exact=("os.system", "os.popen", "os.popen2", "os.execl", "os.execle", "os.execlp",
             "os.execv", "os.execve", "os.execvp", "os.spawnl", "os.spawnv", "os.spawnlp", "os.spawnvp", "subprocess.run",
             "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput",
             "subprocess.getstatusoutput", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec", "commands.getoutput")),
    SinkRule("CWE-89", "truy vấn SQL", methods=("execute", "executemany", "executescript", "raw", "mogrify")),
    SinkRule("CWE-22", "mở hoặc thao tác tệp theo đường dẫn", exact=("open", "io.open", "os.open", "os.remove", "os.unlink",
             "os.rename", "os.replace", "os.listdir", "os.scandir", "os.mkdir", "os.makedirs", "os.rmdir", "os.chmod", "shutil.copy",
             "shutil.copyfile", "shutil.copytree", "shutil.move", "shutil.rmtree", "flask.send_file", "flask.send_from_directory",
             "pathlib.Path", "pathlib.PurePath", "tarfile.open", "zipfile.ZipFile", "codecs.open", "os.path.exists", "os.path.isfile",
             "os.path.isdir", "os.path.islink", "os.path.getsize", "os.path.getmtime", "os.path.getctime", "os.path.getatime",
             "os.stat", "os.lstat", "os.access", "os.walk", "os.readlink", "glob.glob", "glob.iglob"),
             methods=("read_text", "write_text", "read_bytes", "write_bytes", "extractall", "extract", "exists", "is_file", "is_dir",
                      "unlink", "iterdir", "rglob", "touch")),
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
             "starlette.responses.RedirectResponse", "aiohttp.web.HTTPFound")),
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
