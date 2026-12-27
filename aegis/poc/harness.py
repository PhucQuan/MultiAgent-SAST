"""PoC harness: runs INSIDE the sandbox, never imported by the scanner itself.

Usage: python -I harness.py <config.json>

It loads the entry function of a traced route, calls it with a canary payload in every argument, and watches the
sink. Two observers:

* PEP 578 audit hooks see subprocess/os.system/exec/compile/open/socket/pickle events with their real arguments.
  Every such event is BLOCKED (raises) once the target is loaded, so nothing is executed, written or sent.
* Missing third-party packages and non-string parameters are replaced by recording mocks; every call made on them
  (``session.execute(...)``, ``sqlalchemy.text(...)``, ``jinja2.Template(...)``) is inspected afterwards.

Verdicts are one-sided: ``confirmed`` means the payload reached the sink argument with its metacharacters intact;
anything else is ``inconclusive`` or ``not_reached`` and never proves the code safe.
Prints one JSON object on the last line of stdout.
"""
from __future__ import annotations

import asyncio
import importlib.abc
import importlib.machinery
import importlib.util
import inspect
import json
import os
import re
import sys
import threading
import traceback
import types
from pathlib import Path
from unittest import mock

CFG = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
CANARY = CFG["canary"]
PAYLOAD = CFG["payload"]
CWE = CFG["cwe"]
SINK_NAMES = {s.lower() for s in CFG.get("sink_names", [])}
ROOT = Path(CFG["root"])

# audit events that are sinks for each CWE family
_SINK_EVENTS = {
    "CWE-78": ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile", "os.popen"),
    "CWE-77": ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.popen"),
    "CWE-94": ("exec",),          # executed code only: ast.literal_eval compiles but never executes
    "CWE-95": ("exec",),
    "CWE-502": ("pickle.find_class", "marshal.loads"),
    "CWE-22": ("open", "os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.listdir", "os.scandir", "shutil.rmtree",
               "shutil.copyfile", "shutil.move", "os.chmod"),
    "CWE-73": ("open", "os.remove", "os.rename", "os.listdir", "os.scandir"),
    "CWE-918": ("socket.connect", "socket.getaddrinfo", "urllib.Request", "http.client.connect"),
    "CWE-89": ("sqlite3.connect",),
}
# events blocked once the target code runs, whether or not they carry the canary
_BLOCK = ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile", "os.popen",
          "socket.connect", "socket.bind", "socket.sendto", "socket.getaddrinfo", "urllib.Request", "http.client.connect",
          "os.remove", "os.rename", "os.rmdir", "os.mkdir", "shutil.rmtree", "shutil.move", "shutil.copyfile",
          "os.chmod", "os.kill", "ctypes.dlopen", "ctypes.cdata", "winreg.SetValue", "os.putenv", "os.unsetenv")

_SHELLS = {"sh", "bash", "dash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "/bin/sh"}
_QUERY_CWES = {"CWE-89", "CWE-90", "CWE-643", "CWE-943", "CWE-94", "CWE-95", "CWE-1336"}
_RENDER_CWES = {"CWE-79", "CWE-80"}
_QUERY_KW = {"sql", "statement", "query", "clause", "text", "source", "expression", "template"}
HITS: list[dict] = []
ARMED = threading.Event()        # set once the target module is imported; imports themselves may open files


class Blocked(PermissionError):
    pass


def _has(obj, depth: int = 0) -> bool:
    if depth > 3:
        return False
    if isinstance(obj, (bytes, bytearray)):
        return CANARY.encode() in bytes(obj)
    if isinstance(obj, str):
        return CANARY in obj
    if isinstance(obj, types.CodeType):
        return any(_has(c, depth + 1) for c in obj.co_consts)
    if isinstance(obj, (list, tuple, set, frozenset)):
        return any(_has(x, depth + 1) for x in list(obj)[:50])
    if isinstance(obj, dict):
        return any(_has(k, depth + 1) or _has(v, depth + 1) for k, v in list(obj.items())[:50])
    if isinstance(obj, (Path, )) or type(obj).__name__.endswith("Path"):
        return CANARY in str(obj)
    if type(obj).__name__ in ("TextClause", "Template", "SQL", "Composed") or hasattr(obj, "text"):
        try:
            return CANARY in str(obj)
        except Exception:
            return False
    return False


def _short(obj) -> str:
    try:
        s = repr(obj)
    except Exception:
        s = f"<{type(obj).__name__}>"
    return s[:300]


def _strings(obj, depth: int = 0) -> list[str]:
    if depth > 3:
        return []
    if isinstance(obj, (bytes, bytearray)):
        return [bytes(obj).decode("utf-8", "replace")]
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, types.CodeType):    # code compiled from the payload: its names and constants
        return [" ".join(obj.co_names) + " " + " ".join(s for c in obj.co_consts for s in _strings(c, depth + 1))]
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [s for x in list(obj)[:50] for s in _strings(x, depth + 1)]
    if isinstance(obj, dict):
        return [s for k, v in list(obj.items())[:50] for s in (*_strings(k, depth + 1), *_strings(v, depth + 1))]
    try:
        return [str(obj)]
    except Exception:
        return []


def _unquoted(s: str, marker: str | None = None) -> bool:
    """The marker (default: the canary) sits outside every quoted literal. SQL '' escapes and shell quoting count as
    quoted. A payload like ``x' OR 1=1 -- C`` is dangerous only if its ``--`` lands outside the literal."""
    end = s.find(CANARY)
    if marker:
        end = s.rfind(marker, 0, end if end >= 0 else len(s))
    if end < 0:
        return False
    quote, i = None, 0
    while i < end:
        c = s[i]
        if quote is None and c in "'\"`":
            quote = c
        elif quote is not None and c == quote:
            if i + 1 < len(s) and s[i + 1] == quote and quote != "`":
                i += 1          # doubled quote inside a literal
            else:
                quote = None
        elif quote == '"' and c == "\\":
            i += 1
        i += 1
    return quote is None or (quote == '"' and marker == "$(")      # a shell still expands $( ) inside double quotes


def _probe_ok(probe: str, s: str) -> bool:
    if probe == "@unquoted":
        return _unquoted(s)
    if probe.startswith("@unquoted:"):
        return _unquoted(s, probe[len("@unquoted:"):])
    if probe.startswith("@startswith:"):
        want = probe[len("@startswith:"):].lower()
        got = s.lstrip().lower()
        return got.startswith(want) or got.replace("\\", "/").startswith(want.replace("\\", "/"))
    if probe == "@program":     # judged on the spawned process only (see _audit)
        return False
    if probe == "@rootchild":   # normalised path whose first component is the canary: it left every base directory
        t = re.sub(r"^[A-Za-z]:", "", s.replace("\\", "/"))
        return t.startswith("/" + CANARY + "/") or t == "/" + CANARY
    if probe == "@dotdot":      # a real parent-directory segment, not "...." inside a file name
        return ".." in re.split(r"[\\/]", s)
    if probe == "@intag":       # inside an HTML tag (attribute context), not in text content
        i = s.find(CANARY)
        return s.rfind("<", 0, i) > s.rfind(">", 0, i)
    if "/" in probe:            # path separators differ by platform (normpath on Windows emits backslashes)
        return probe in s or probe.replace("/", "\\") in s
    return probe in s


def _intact(args) -> bool:
    """Payload metacharacters survived in the same string as the canary (not escaped, quoted away or normalised)."""
    probes = CFG.get("intact_probes") or []
    carriers = [s for s in _strings(args) if CANARY in s]
    return any(all(_probe_ok(p, s) for p in probes) for s in carriers) if probes else bool(carriers)


def _audit(event: str, args) -> None:
    if not ARMED.is_set():
        return
    family = _SINK_EVENTS.get(CWE, ())
    sink_event = any(event == e or event.startswith(e + ".") for e in family)
    carries = _has(args)
    if sink_event and carries:
        intact = _intact(args)
        if event == "subprocess.Popen" and len(args) > 1:
            argv, exe = args[1], args[0]
            first = argv[0] if isinstance(argv, (list, tuple)) and argv else str(argv).split(" ")[0] if argv else ""
            names = {Path(str(x).strip('"')).name.lower() for x in (first, exe) if x}
            if "@program" in (CFG.get("intact_probes") or []):
                # programs that split a command line themselves (on "|", "&&") and spawn each part: the attacker
                # injected a command if the canary became the program of a new process
                intact = any(CANARY in Path(str(x).strip("\"'")).name for x in (first, exe) if x)
            else:
                intact = intact and bool(names & _SHELLS)   # no shell in between: argument injection at most
        HITS.append({"via": "audit", "event": event, "args": _short(args), "intact": intact})
        raise Blocked(f"aegis-poc blocked {event}")      # observed at the sink: stop before it acts
    if event == "subprocess.Popen" and not carries and getattr(_INERT, "on", False):
        return     # raised by _InertPopen, which starts nothing; a real Popen stays blocked below
    if event == "open" and not carries:
        mode = args[1] if len(args) > 1 else "r"
        if isinstance(mode, str) and not any(c in mode for c in "wax+"):
            return     # plain reads stay allowed so lazy imports keep working
    if any(event == e or event.startswith(e + ".") for e in _BLOCK) or (event == "open" and carries):
        raise Blocked(f"aegis-poc blocked {event}")


sys.addaudithook(_audit)


_INERT = threading.local()


class _InertPopen:
    """Stands in for subprocess.Popen while the target runs. It raises the same audit event (so a sink call carrying
    the canary is recorded and blocked exactly as before) but never starts a process: a command without the canary
    "finishes" at once with empty output, so code that runs a harmless command first (``a | b``) still reaches ``b``."""

    def __init__(self, args, *a, executable=None, cwd=None, env=None, **k):
        shell = k.get("shell") or (len(a) > 6 and a[6])
        spawned = args
        if shell:                 # as CPython does: the string becomes one argument of a shell
            line = [args] if isinstance(args, (str, bytes)) else list(args)
            spawned = ["/bin/sh", "-c", *line]
        _INERT.on = True
        try:
            sys.audit("subprocess.Popen", executable or
                      (spawned[0] if isinstance(spawned, (list, tuple)) and spawned else spawned), spawned, cwd, env)
        finally:
            _INERT.on = False
        self.args, self.returncode, self.pid = args, 0, 0
        self._text = bool(k.get("text") or k.get("universal_newlines") or k.get("encoding") or k.get("errors"))
        self.stdin = self.stdout = self.stderr = None
        if k.get("stdout") is not None:
            self.stdout = _io.BytesIO()
        if k.get("stderr") is not None:
            self.stderr = _io.BytesIO()

    def communicate(self, input=None, timeout=None):
        empty = "" if self._text else b""
        return (empty, empty)

    def wait(self, timeout=None):
        return 0

    def poll(self):
        return 0

    def kill(self):
        return None

    terminate = kill

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


import io as _io  # noqa: E402
import subprocess as _subprocess  # noqa: E402

_subprocess.Popen = _InertPopen

_PATH_CWES = {"CWE-22", "CWE-23", "CWE-73", "CWE-36"}
if CWE in _PATH_CWES:
    # An attacker names a file that exists (/etc/passwd, a key file). Paths carrying the canary therefore "exist" while
    # the target runs, so code that checks existence before opening still reaches the open() we observe.
    import os.path as _osp

    def _claims_exists(real):
        def wrapper(p, *a, **k):
            if ARMED.is_set() and _has(p if isinstance(p, (str, bytes)) else str(p)):
                return True
            return real(p, *a, **k)
        return wrapper

    for _name in ("isfile", "exists", "lexists"):
        setattr(_osp, _name, _claims_exists(getattr(_osp, _name)))
    for _name in ("is_file", "exists"):
        setattr(Path, _name, _claims_exists(getattr(Path, _name)))

# ---- stub finder: missing third-party packages become recording mocks ---------------------------------------
# Code run from a source checkout is not "installed": importlib.metadata.version() on it (or on a mocked dependency)
# would fail at import time, so an unknown distribution reports a placeholder version instead.
import importlib.metadata as _md  # noqa: E402

_real_version = _md.version


def _version(name):
    try:
        return _real_version(name)
    except _md.PackageNotFoundError:
        return "99.0.0"


_md.version = _version

_PLACEHOLDERS: dict[int, type] = {}


class _StubMock(mock.MagicMock):
    """A missing name that can also be subclassed (``class Model(pydantic.BaseModel)``): as a base it turns into a
    real, permissive class, so several missing bases (or a missing and a real one) do not clash on metaclasses."""

    def __mro_entries__(self, bases):
        cls = _PLACEHOLDERS.get(id(self))
        if cls is None:
            def _init(obj, *a, **k):
                return None

            def _attr(obj, name):
                if name.startswith("__"):
                    raise AttributeError(name)
                return mock.MagicMock(name=name)

            def _init_subclass(sub, **_kw):       # drop class keywords (frozen=True...), keep the rest of the MRO
                super(cls, sub).__init_subclass__()

            cls = type(str(getattr(self, "_mock_name", None) or "Missing"), (),
                       {"__init__": _init, "__getattr__": _attr, "__init_subclass__": classmethod(_init_subclass)})
            _PLACEHOLDERS[id(self)] = cls
        return (cls,)

    def __call__(self, *a, **k):
        """Used as a decorator at import time (``@app.route("/x")`` with Flask missing), hand the function back: a
        mock in its place would hide the very code the run is about."""
        res = super().__call__(*a, **k)
        if len(a) == 1 and not k and not ARMED.is_set() and _from_project(a[0]):
            return a[0]
        return res


# ---- the HTTP request ---------------------------------------------------------------------------------------
# Web handlers read their input from a request object, not from parameters. This stand-in answers every accessor with
# the payload, within what a client can really send: conversions run as in werkzeug (``type=int`` on a non-number gives
# the default), a header or cookie cannot hold a line break, and one request has one method.
_REQUEST_GLOBALS = {"flask", "quart", "bottle", "sanic"}
_LOG_NAMES = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log", "jsonify", "print"}


class _Values(dict):
    """A multi-dict in which the client sent every key. Callable and awaitable, because frameworks disagree on whether
    ``request.json`` / ``request.form`` is a property, a method or a coroutine."""

    def __init__(self, value, key="value"):
        super().__init__({key: value})
        self._value = value

    def __missing__(self, key):
        return self._value

    def __contains__(self, key):
        return True

    def get(self, key, default=None, type=None, **_k):
        if type is None:
            return self._value
        try:
            return type(self._value)
        except (ValueError, TypeError):
            return default

    def pop(self, key, default=None):
        return self._value

    def getlist(self, key, type=None):
        v = self.get(key, None, type)
        return [] if v is None else [v]

    getall = get_all = getlist

    def to_dict(self, *a, **k):
        return self

    def copy(self):
        return self

    def __call__(self, *a, **k):
        return self

    def __await__(self):
        return self
        yield


class _NoValues(dict):
    """Headers and cookies when the payload could not travel in one."""

    def get(self, key, default=None, type=None, **_k):
        return default

    def getlist(self, key, type=None):
        return []


class _Body(bytes):
    def __call__(self, *a, **k):
        return self

    def __await__(self):
        return self
        yield


class _Upload:
    def __init__(self):
        self.filename = PAYLOAD                                   # werkzeug and starlette keep the client's name
        self.name = PAYLOAD.replace("\\", "/").rsplit("/", 1)[-1]  # Django keeps its last component only
        self.content_type = "text/plain"
        self.file = self.stream = _io.BytesIO(PAYLOAD.encode())

    def read(self, *a):
        return _Body(PAYLOAD.encode())

    def save(self, dst, *a, **k):
        if isinstance(dst, (str, bytes, os.PathLike)):
            open(dst, "wb").close()


class _Request:
    def __init__(self):
        self.method = "GET"
        value = _Values(PAYLOAD)
        for name in ("args", "form", "values", "json", "query", "query_params", "GET", "POST", "data", "params", "forms",
                     "post", "match_info", "path_params", "view_args", "validated_data"):
            setattr(self, name, value)
        carried = _NoValues() if set(PAYLOAD) & set("\r\n\0") else value
        self.headers = self.cookies = self.COOKIES = self.META = carried
        self.files = self.FILES = _Values(_Upload())
        self.body = _Body(json.dumps({"value": PAYLOAD}).encode())
        self.is_json = True
        self.content_type = "application/json"
        self.text = PAYLOAD

    def get_json(self, *a, **k):
        return self.json

    def get_data(self, cache=True, as_text=False, **_k):
        return self.text if as_text else _Body(PAYLOAD.encode())

    def __getattr__(self, name):         # anything else (user, session, app) is server state, not client input
        if name.startswith("__"):
            raise AttributeError(name)
        m = _recorder(f"request.{name}", False)
        self.__dict__[name] = m
        return m


def _from_project(obj) -> bool:
    """A function or class defined in a file under the scanned root."""
    if isinstance(obj, types.FunctionType):
        name = obj.__code__.co_filename
    elif isinstance(obj, type):
        name = getattr(sys.modules.get(obj.__module__), "__file__", None) or ""
    else:
        return False
    try:
        return bool(name) and Path(name).resolve().is_relative_to(ROOT.resolve())
    except OSError:
        return False


STUBS: dict[str, mock.MagicMock] = {}
REQUEST = _Request()


# the framework HTTP request, not an application model that merely ends in "Request" (SearchRequest, LoginRequest…)
_REQUEST_TYPES = {"request", "httprequest", "wsgirequest", "asgirequest", "httpserverrequest"}


def _is_request(p: inspect.Parameter) -> bool:
    ann = p.annotation
    if ann is inspect.Parameter.empty:
        return p.name in ("request", "req") and p.name in RECEIVERS
    name = ann if isinstance(ann, str) else getattr(ann, "__name__", "") or str(ann)
    tokens = re.findall(r"[A-Za-z_]\w*", str(name))   # last identifier: "fastapi.Request" / "Optional[Request]" -> Request
    return bool(tokens) and tokens[-1].lower() in _REQUEST_TYPES


def _source_tree(fn):
    import ast
    import textwrap
    try:
        return ast.parse(textwrap.dedent(inspect.getsource(fn)))
    except (OSError, TypeError, SyntaxError):
        return None


def _choose_method(tree) -> None:
    """One request has one method: POST when the handler tests for it, otherwise GET."""
    import ast
    words = {n.value.upper() for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
             and len(n.value) <= 7} if tree is not None else set()
    REQUEST.method = next((m for m in ("POST", "PUT", "PATCH", "DELETE") if m in words), "GET")


_SEGMENT = re.compile(r"<(?:(?P<conv>\w+)(?:\([^)]*\))?:)?(?P<name>\w+)>|\{(?P<name2>\w+)(?::(?P<conv2>\w+))?\}")


def _segments(tree) -> dict[str, str]:
    """Parameters filled from the URL path, with their converter. A plain segment cannot contain a slash (the server
    decodes %2F before routing), and a typed one only accepts its type."""
    import ast
    fn = tree.body[0] if tree is not None and tree.body else None
    out: dict[str, str] = {}
    for dec in getattr(fn, "decorator_list", []):
        if not isinstance(dec, ast.Call):
            continue
        for a in [*dec.args[:1], *[k.value for k in dec.keywords if k.arg in ("rule", "path")]]:
            if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.startswith("/"):
                for m in _SEGMENT.finditer(a.value):
                    out[m["name"] or m["name2"]] = (m["conv"] or m["conv2"] or "string").lower()
    return out


def _path_value(conv: str):
    if conv in ("int", "integer"):
        return 1
    if conv in ("float", "number"):
        return 1.0
    if conv == "uuid":
        import uuid
        return uuid.UUID(int=1)
    if conv != "path" and "/" in PAYLOAD:
        return "item"
    return PAYLOAD


def _json_only(tree) -> bool:
    """A FastAPI route without a response class serialises its return value to JSON: markup in it is not rendered."""
    import ast
    fn = tree.body[0] if tree is not None and tree.body else None
    if not any(m.split(".")[0] == "fastapi" for m in sys.modules):
        return False
    decs = [d for d in getattr(fn, "decorator_list", []) if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
            and d.func.attr in ("get", "post", "put", "patch", "delete", "api_route")]
    return bool(decs) and not any(k.arg == "response_class" for d in decs for k in d.keywords)


class _StubLoader(importlib.abc.Loader):
    def create_module(self, spec):
        top = spec.name.split(".")[0]
        if top not in STUBS:
            STUBS[top] = _StubMock(name=top)
            if top in _REQUEST_GLOBALS:
                STUBS[top].request = REQUEST
        root = STUBS[top]
        m = root
        for part in spec.name.split(".")[1:]:
            m = getattr(m, part)
        mod = types.ModuleType(spec.name)
        mod.__path__ = []          # behave like a package so submodules resolve

        def _ga(attr, _m=m):
            if attr == "__version__":   # version gates at import time (psutil.__version__ >= 5.3): high enough to pass minimums
                return "99.0.0"
            if attr.startswith("__"):
                raise AttributeError(attr)
            return getattr(_m, attr)

        mod.__getattr__ = _ga
        return mod

    def exec_module(self, module):
        return None


class _StubFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        top = name.split(".")[0]
        if top in sys.stdlib_module_names or top in _LOCAL_TOPS:
            return None
        if top not in STUBS:
            for finder in sys.meta_path:
                if finder is self:
                    continue
                try:
                    if finder.find_spec(top, None) is not None:
                        return None
                except Exception:
                    continue
        return importlib.machinery.ModuleSpec(name, _StubLoader(), is_package=True)


def _package_root(file: Path) -> tuple[Path, str]:
    parts = [file.stem]
    d = file.parent
    while (d / "__init__.py").exists() and d != d.parent:
        parts.insert(0, d.name)
        d = d.parent
    return d, ".".join(parts)


TARGET = (ROOT / CFG["file"]).resolve()
SYS_ROOT, MODNAME = _package_root(TARGET)
_LOCAL_TOPS = {MODNAME.split(".")[0]}
for extra in [SYS_ROOT, ROOT, *[ROOT / p for p in CFG.get("extra_paths", [])]]:
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))
for p in (SYS_ROOT, ROOT, *[ROOT / x for x in CFG.get("extra_paths", [])]):    # the project only, not the standard library
    try:
        _LOCAL_TOPS.update(c.name if c.is_dir() else c.stem for c in Path(p).iterdir() if c.suffix in ("", ".py"))
    except OSError:
        pass
sys.meta_path.append(_StubFinder())


# ---- argument synthesis ------------------------------------------------------------------------------------
_PARAM_MARKERS = {"Query", "Body", "Path", "Form", "Header", "Cookie", "File", "FieldInfo"}
RECORDERS: dict[str, mock.Mock] = {}


def _receivers(fn) -> set[str]:
    """Parameters the body uses as objects (``db.execute``, ``session.get``): those get a recording mock."""
    import ast
    import textwrap
    try:
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    except (OSError, TypeError, SyntaxError):
        return set()
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.attr not in _STR_METHODS:
            out.add(n.value.id)
    return out


_STR_METHODS = {n for n in dir(str) if not n.startswith("_")}
RECEIVERS: set[str] = set()
SEGMENTS: dict[str, str] = {}


def _arg_for(p: inspect.Parameter, is_async: bool):
    ann = p.annotation
    default = p.default
    if p.name in SEGMENTS:
        return _path_value(SEGMENTS[p.name])
    if _is_request(p):
        return REQUEST
    dname = type(default).__name__ if default is not inspect.Parameter.empty else ""
    injected = dname == "Depends" or inspect.isfunction(default) \
        or (isinstance(default, mock.Mock) and ".Depends" in repr(default))    # built by the server, not sent by the client
    if injected or (ann is inspect.Parameter.empty and p.name in RECEIVERS):
        return _recorder(p.name, is_async)
    names = {getattr(ann, "__name__", ""), str(ann)}
    if ann is inspect.Parameter.empty or ann is str or any("str" in n for n in names) or dname in _PARAM_MARKERS:
        return PAYLOAD
    if ann in (int, float):
        return ann(1)
    if ann is bool:
        return True
    if ann in (bytes, bytearray):
        return PAYLOAD.encode()
    if any(n.startswith(("list", "List", "Sequence")) for n in names):
        return [PAYLOAD]
    if any(n.startswith(("dict", "Dict", "Mapping")) for n in names):
        return {"value": PAYLOAD, "name": PAYLOAD, "path": PAYLOAD}
    fields = getattr(ann, "model_fields", None)
    if isinstance(fields, dict) and hasattr(ann, "model_construct"):
        try:
            return ann.model_construct(**{k: PAYLOAD for k in fields})
        except Exception:
            pass
    return _recorder(p.name, is_async)


def _recorder(name: str, is_async: bool):
    r = mock.AsyncMock(name=name) if is_async else mock.MagicMock(name=name)
    RECORDERS[name] = r
    return r


def _resolve(module, qual: str):
    obj, owner = module, None
    for part in qual.split("."):
        owner, obj = obj, getattr(obj, part)
    return owner, obj


def _mock_hits(name: str, m) -> None:
    for call in list(getattr(m, "mock_calls", []))[:2000]:
        cname, args, kwargs = call
        last = (cname or name).split(".")[-1].split("(")[0].lower()
        if CWE in _QUERY_CWES:   # the statement itself must carry the payload; bound parameters are safe
            args = args[:1]
            kwargs = {k: v for k, v in kwargs.items() if k.lower() in _QUERY_KW}
        if not (_has(args) or _has(kwargs)):
            continue
        is_sink = last in SINK_NAMES or (not SINK_NAMES and last not in _LOG_NAMES)
        HITS.append({"via": "mock", "event": f"{name}.{cname}" if cname else name, "args": _short((args, kwargs)),
                     "intact": _intact((args, kwargs)), "sink": is_sink})


# ---- which cited line ranges actually ran ------------------------------------------------------------------
WATCH: dict[str, list[tuple[int, int, int]]] = {}
EXECUTED: set[int] = set()
for _i, (_rel, _a, _b) in enumerate(CFG.get("watch") or []):
    _abs = os.path.normcase(os.path.abspath(str(ROOT / _rel)))
    WATCH.setdefault(_abs, []).append((int(_a), int(_b), _i))


def _tracer(frame, event, arg):
    name = os.path.normcase(os.path.abspath(frame.f_code.co_filename))
    ranges = WATCH.get(name)
    if not ranges:
        return None

    def local(fr, ev, a):
        if ev == "line":
            ln = fr.f_lineno
            for lo, hi, idx in ranges:
                if lo <= ln <= hi:
                    EXECUTED.add(idx)
        return local
    return local


def main() -> dict:
    out = {"module": MODNAME, "qual": CFG["qual"], "status": "inconclusive", "hits": [], "error": None}
    try:
        module = importlib.import_module(MODNAME)
    except BaseException as e:
        out["error"] = f"import failed: {type(e).__name__}: {e}"[:400]
        return out
    try:
        owner, fn = _resolve(module, CFG["qual"])
    except AttributeError as e:
        out["error"] = f"entry not found: {e}"[:300]
        return out
    target = inspect.unwrap(fn) if callable(fn) else fn
    is_async = inspect.iscoroutinefunction(target)
    try:
        sig = inspect.signature(target)
    except (TypeError, ValueError) as e:
        out["error"] = f"no signature: {e}"
        return out
    RECEIVERS.update(_receivers(target))
    tree = _source_tree(target)
    SEGMENTS.update(_segments(tree))
    _choose_method(tree)
    context = _bind_request()
    kwargs, args = {}, []
    params = list(sig.parameters.values())
    bound_self = None
    if params and params[0].name in ("self", "cls") and inspect.isclass(owner):
        bound_self = owner if params[0].name == "cls" else _instance(owner, is_async)
        params = params[1:]
        _give_request(bound_self)
    for p in params:
        if p.kind is p.VAR_POSITIONAL:
            args.append(PAYLOAD)
        elif p.kind is p.VAR_KEYWORD:
            kwargs["value"] = PAYLOAD
        elif p.kind is p.POSITIONAL_ONLY:
            args.append(_arg_for(p, is_async))
        else:
            kwargs[p.name] = _arg_for(p, is_async)
    call_args = [bound_self, *args] if bound_self is not None else args
    loop = asyncio.new_event_loop()    # before arming: on Windows the loop opens a local socket pair
    if WATCH:
        sys.settrace(_tracer)
        threading.settrace(_tracer)
    ARMED.set()
    try:
        if context is not None:
            context.push()
        res = target(*call_args, **kwargs)
        if inspect.isawaitable(res):
            res = loop.run_until_complete(asyncio.wait_for(_await(res), timeout=CFG.get("call_timeout", 15)))
        elif inspect.isgenerator(res):
            for _ in zip(range(100), res, strict=False):
                pass
        out["completed"] = True
    except Blocked as e:
        out["blocked"] = str(e)
    except BaseException as e:
        out["error"] = f"{type(e).__name__}: {e}"[:400]
        out["trace"] = traceback.format_exc(limit=4)[-800:]
    finally:
        ARMED.clear()
        sys.settrace(None)
        threading.settrace(None)
    out["executed"] = sorted(EXECUTED)
    for name, m in [*STUBS.items(), *RECORDERS.items()]:
        _mock_hits(name, m)
    if bound_self is not None and isinstance(bound_self, mock.Mock):
        _mock_hits("self", bound_self)
    if CWE in _RENDER_CWES and out.get("completed"):   # the handler's own output is the sink for XSS
        body = getattr(res, "body", None) or getattr(res, "data", None) or res
        if isinstance(body, (str, bytes, bytearray)) and _has(body) and not _json_only(tree):
            text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body)
            HITS.append({"via": "return", "event": "return", "args": text[:300], "intact": _intact(text), "sink": True})
    out["hits"] = HITS[:20]
    sink_hits = [h for h in HITS if h.get("via") == "audit" or h.get("sink")]
    if any(h["intact"] for h in sink_hits):
        out["status"] = "confirmed"
    elif sink_hits:
        out["status"] = "reached_sanitized"
    elif HITS:
        out["status"] = "reached_other"
    elif out.get("completed"):
        out["status"] = "not_reached"
    elif out.get("error") and not out.get("blocked"):
        out["status"] = "raised"          # the code (often a guard) threw before the payload reached any sink
    return out


def _bind_request():
    """With the real Flask installed, ``request`` is a proxy that needs a live context: point the project's modules at
    the stand-in instead, and return an application context for helpers such as ``current_app``."""
    flask = sys.modules.get("flask")
    if flask is None or "flask" in STUBS:
        return None
    for name, mod in list(sys.modules.items()):
        if name.split(".")[0] in _LOCAL_TOPS and getattr(mod, "__dict__", {}).get("request") is flask.request:
            mod.request = REQUEST
    try:
        flask.request = REQUEST
        return flask.Flask("aegis_poc").test_request_context("/")
    except Exception:
        return None


def _give_request(obj) -> None:
    """Class-based views read ``self.request`` (Django, DRF, aiohttp, Tornado) or ``self.get_argument`` (Tornado)."""
    if isinstance(obj, (type, mock.Mock)):
        return
    values = {"request": REQUEST}
    if not any("get_argument" in vars(c) for c in type(obj).__mro__):
        values["get_argument"] = values["get_query_argument"] = values["get_body_argument"] = REQUEST.args.get
    for k, v in values.items():
        try:
            if k not in vars(obj):
                setattr(obj, k, v)
        except (AttributeError, TypeError):
            return


def _instance(cls, is_async: bool):
    try:
        return cls.__new__(cls)
    except Exception:
        return _recorder("self", is_async)


async def _await(res):
    return await res


if __name__ == "__main__":
    result = main()
    sys.stdout.write("\n" + json.dumps(result, default=str) + "\n")
    sys.stdout.flush()
