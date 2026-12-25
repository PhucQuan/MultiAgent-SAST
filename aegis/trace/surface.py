"""Bước 1: dựng bản đồ ứng dụng bằng AST (không dùng LLM).

Từ một thư mục mã Python, tìm: các hàm, đồ thị lời gọi, điểm vào (hàm xử lý yêu cầu, chỗ đọc dữ liệu người dùng)
và điểm nguy hiểm theo danh mục. Lời gọi không giải được chắc chắn được đánh dấu mơ hồ, không đoán.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from .catalog import (
    OTHER_SOURCE_ATTRS,
    OTHER_SOURCE_CALLS,
    REQUEST_ATTRS,
    REQUEST_ROOTS,
    ROUTE_DECORATORS,
    ROUTE_RETURN_CWE,
    ROUTE_RETURN_LABEL,
    SESSION_CWE,
    SESSION_LABEL,
    SESSION_ROOTS,
    Rules,
)

_JSON_RESPONSES = {"jsonify", "JSONResponse", "JsonResponse", "ORJSONResponse", "UJSONResponse", "json_response"}
_RAW_RESPONSES = {"Response", "HTMLResponse", "HttpResponse", "StreamingResponse", "PlainTextResponse",
                  "TemplateResponse", "Markup", "HttpResponseBadRequest", "HttpResponseServerError"}
_RENDERED_TYPES = re.compile(r"html|xml|svg", re.I)
_WEB_FRAMEWORKS = ("flask", "quart", "django", "rest_framework", "fastapi", "starlette", "aiohttp", "sanic", "bottle", "tornado",
                   "pyramid", "werkzeug", "falcon", "litestar", "connexion", "webob", "cherrypy")
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages", ".tox", "build", "dist"}


def dotted(n: ast.AST) -> str | None:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        d = dotted(n.value)
        return f"{d}.{n.attr}" if d else None
    if isinstance(n, (ast.Call, ast.Subscript)):
        return dotted(n.func if isinstance(n, ast.Call) else n.value)
    return None


@dataclass
class Sink:
    cwe: str
    label: str
    file: str
    line: int
    api: str
    flow: bool
    func_id: str
    node: ast.AST = field(repr=False, default=None)
    weak: bool = False  # khớp theo tên phương thức hoặc giá trị trả về, độ tin cậy thấp hơn
    payload: list[ast.AST] | None = field(repr=False, default=None)  # biểu thức mang dữ liệu nguy hiểm; None = mọi đối số
    taint_only: bool = False  # chỉ thành tuyến khi dữ liệu nhiễm tới được


@dataclass
class CallSite:
    node: ast.Call = field(repr=False)
    line: int
    callees: list[str]
    ambiguous: bool = False


@dataclass
class Func:
    id: str
    file: str
    qual: str
    name: str
    line: int
    end: int
    params: list[str]
    decorators: list[str]
    class_qual: str | None
    entry_kind: str | None = None          # route | view | None
    node: ast.AST = field(repr=False, default=None)
    calls: list[CallSite] = field(default_factory=list)
    sinks: list[Sink] = field(default_factory=list)
    source_lines: list[int] = field(default_factory=list)


def _own_nodes(fn: ast.AST):
    """Duyệt thân hàm nhưng không đi vào hàm hoặc lớp lồng bên trong (chúng là Func riêng)."""
    stack = list(reversed(getattr(fn, "body", [])))
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(n))))


class Surface:
    def __init__(self, root: str | Path, rules: Rules | None = None):
        self.root = Path(root)
        self.rules = rules or Rules()
        self.funcs: dict[str, Func] = {}
        self.imports: dict[str, dict[str, str]] = {}       # tệp -> {tên: đường dẫn đầy đủ}
        self.module_file: dict[str, str] = {}               # tên mô-đun -> tệp
        self._by_qual: dict[tuple[str, str], Func] = {}
        self._methods: dict[str, list[Func]] = {}
        self._assign_cache: dict[tuple[str, str], list[ast.AST] | None] = {}
        self.stats = {"files": 0, "syntax_errors": 0, "unresolved_calls": 0, "resolved_calls": 0}
        self._build()

    # ---- dựng ---------------------------------------------------------------------------------
    def _files(self):
        for p in sorted(self.root.rglob("*.py")):
            if SKIP_DIRS & set(p.relative_to(self.root).parts):
                continue
            yield p

    def _build(self) -> None:
        trees: dict[str, ast.Module] = {}
        for p in self._files():
            rel = p.relative_to(self.root).as_posix()
            try:
                trees[rel] = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
            except (SyntaxError, ValueError):
                self.stats["syntax_errors"] += 1
                continue
            mod = rel[:-3].replace("/", ".")
            self.module_file[mod[: -len(".__init__")] if mod.endswith(".__init__") else mod] = rel
        self.stats["files"] = len(trees)
        for rel, tree in trees.items():
            self.imports[rel] = self._imports(rel, tree)
            self._collect(rel, tree)
        for f in self.funcs.values():
            self._by_qual[(f.file, f.qual)] = f
            if f.class_qual and f.name != "<module>":
                self._methods.setdefault(f.name, []).append(f)
        for f in self.funcs.values():
            self._scan(f)

    def _imports(self, rel: str, tree: ast.Module) -> dict[str, str]:
        table: dict[str, str] = {}
        pkg = rel.rsplit("/", 1)[0].replace("/", ".") if "/" in rel else ""
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    table[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom):
                base = n.module or ""
                if n.level:
                    parts = pkg.split(".") if pkg else []
                    parts = parts[: len(parts) - (n.level - 1)] if n.level > 1 else parts
                    base = ".".join([x for x in parts + ([base] if base else []) if x])
                for a in n.names:
                    table[a.asname or a.name] = f"{base}.{a.name}" if base else a.name
        return table

    def _collect(self, rel: str, tree: ast.Module) -> None:
        mod = Func(id=f"{rel}::<module>", file=rel, qual="<module>", name="<module>", line=1,
                   end=getattr(tree, "end_lineno", 1) or 1, params=[], decorators=[], class_qual=None, node=tree)
        self.funcs[mod.id] = mod

        def walk(body, prefix: str, cls: str | None) -> None:
            for n in body:
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qual = f"{prefix}{n.name}"
                    a = n.args
                    params = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs] + ([a.vararg.arg] if a.vararg else []) + ([a.kwarg.arg] if a.kwarg else [])
                    decos = [d for d in (dotted(x) for x in n.decorator_list) if d]
                    kind = None
                    if any(d.rsplit(".", 1)[-1] in ROUTE_DECORATORS and "." in d for d in decos):
                        kind = "route"
                    elif "request" in params[:2]:
                        kind = "view"
                    f = Func(id=f"{rel}::{qual}", file=rel, qual=qual, name=n.name, line=n.lineno, end=n.end_lineno or n.lineno,
                             params=params, decorators=decos, class_qual=cls, entry_kind=kind, node=n)
                    self.funcs[f.id] = f
                    walk(n.body, qual + ".", cls)
                elif isinstance(n, ast.ClassDef):
                    cq = f"{prefix}{n.name}"
                    walk(n.body, cq + ".", cq)
                else:
                    walk(list(ast.iter_child_nodes(n)), prefix, cls)

        walk(tree.body, "", None)

    # ---- phân giải tên ------------------------------------------------------------------------
    def resolve(self, rel: str, name: str | None) -> str | None:
        if not name:
            return None
        head, _, rest = name.partition(".")
        full = self.imports.get(rel, {}).get(head)
        if full:
            return f"{full}.{rest}" if rest else full
        return name

    def is_source(self, rel: str, n: ast.AST) -> bool:
        if isinstance(n, ast.Call):  # đối tượng yêu cầu được truyền nguyên vẹn vào một hàm (hàm bọc, tiện ích): kết quả coi như nhiễm
            for x in list(n.args) + [k.value for k in n.keywords]:
                if isinstance(x, ast.Name) and self.resolve(rel, x.id) in REQUEST_ROOTS:
                    return True
        if isinstance(n, (ast.Attribute, ast.Subscript, ast.Call)):
            d = self.resolve(rel, dotted(n))
            if not d:
                return False
            if d in OTHER_SOURCE_CALLS or any(d == a or d.startswith(a + ".") for a in OTHER_SOURCE_ATTRS):
                return True
            for root in REQUEST_ROOTS:
                if d.startswith(root + "."):
                    return d[len(root) + 1:].split(".")[0] in REQUEST_ATTRS
        return False

    # ---- quét từng hàm ------------------------------------------------------------------------
    def _scan(self, f: Func) -> None:
        imports_here = set(self.imports.get(f.file, {}).values()) | set(self.imports.get(f.file, {}))
        for n in _own_nodes(f.node):
            if isinstance(n, ast.Call):
                self._scan_call(f, n, imports_here)
            if isinstance(n, (ast.Attribute, ast.Subscript, ast.Call)) and self.is_source(f.file, n):
                if getattr(n, "lineno", 0) not in f.source_lines:
                    f.source_lines.append(n.lineno)
            if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for t in targets:
                    if isinstance(t, ast.Subscript) and self.resolve(f.file, dotted(t.value)) in SESSION_ROOTS | {"session"}:
                        f.sinks.append(Sink(SESSION_CWE, SESSION_LABEL, f.file, n.lineno, "session[...] =", True, f.id, n))
            if (isinstance(n, ast.Return) and n.value is not None and self._answers_browser(f, imports_here)
                    and not isinstance(n.value, ast.Constant)
                    and not self._json_return(f, n.value, imports_here)):
                f.sinks.append(Sink(ROUTE_RETURN_CWE, ROUTE_RETURN_LABEL, f.file, n.lineno, "return", True, f.id, n, weak=True))
        f.source_lines.sort()

    @staticmethod
    def _answers_browser(f: Func, imports_here: set[str]) -> bool:
        """Giá trị trả về của hàm là nội dung phản hồi HTTP: hàm có decorator định tuyến, hoặc hàm nhận ``request`` trong
        một tệp có dùng framework web. Hàm trung gian nhận ``request`` của thư viện khác (vd. lời gọi mô hình) thì không."""
        if f.entry_kind == "route":
            return True
        return f.entry_kind == "view" and any(i.split(".")[0] in _WEB_FRAMEWORKS for i in imports_here)

    def _json_return(self, f: Func, value: ast.AST, imports_here: set[str]) -> bool:
        """The handler's return value is serialised as JSON, so it cannot inject HTML.

        FastAPI encodes every return value as JSON unless the route declares an HTML response class or the handler
        builds a Response itself (those are separate sinks). In any framework a dict/list literal or a call to a
        JSON response or a model class is serialised, not rendered."""
        if isinstance(value, (ast.Dict, ast.List, ast.ListComp, ast.DictComp)):
            return True
        if isinstance(value, ast.Call):
            for kw in value.keywords:   # media_type="text/event-stream": trình duyệt không dựng nội dung thành HTML
                if (kw.arg in {"media_type", "mimetype", "content_type"} and isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, str) and not _RENDERED_TYPES.search(kw.value.value)):
                    return True
        callee = dotted(value.func) if isinstance(value, ast.Call) else None
        last = (callee or "").split(".")[-1]
        if last in _JSON_RESPONSES or (last[:1].isupper() and last not in _RAW_RESPONSES):
            return True
        if any(i == "fastapi" or i.startswith("fastapi.") for i in imports_here):
            for d in getattr(f.node, "decorator_list", []):
                for kw in getattr(d, "keywords", []):
                    if kw.arg == "response_class" and "HTML" in (dotted(kw.value) or "") + ast.unparse(kw.value):
                        return False
            return last not in _RAW_RESPONSES and last not in {"make_response", "render_template_string", "Markup"}
        return False

    def _scan_call(self, f: Func, call: ast.Call, imports_here: set[str]) -> None:
        raw = dotted(call.func)
        full = self.resolve(f.file, raw)
        last = call.func.attr if isinstance(call.func, ast.Attribute) else (call.func.id if isinstance(call.func, ast.Name) else "")
        for r in self.rules.sinks:
            hit, weak = False, False
            if full and any(full == e or (e.endswith(".*") and full.startswith(e[:-1])) for e in r.exact):
                hit = True
            elif last and last in r.methods and (not r.needs_import or any(m in imports_here or any(i.startswith(m) for i in imports_here) for m in r.needs_import)):
                hit, weak = True, True
            if not hit or (r.check is not None and not r.check(call)):
                continue
            payload = r.payload(call) if r.payload else None
            if payload is not None:
                if not payload or all(self._static(f, p) for p in payload):
                    continue  # không đối số nào có thể mang dữ liệu: chương trình cố định, câu SQL hằng...
                if r.safe and all(self._safe(f, p, r.safe) for p in payload):
                    continue  # vd. câu lệnh SQLAlchemy với tham số ràng buộc
            f.sinks.append(Sink(r.cwe, r.label, f.file, call.lineno, full or last, r.flow, f.id, call, weak, payload,
                                r.taint_only))
        callees, amb = self._callees(f, call, raw, full, last)
        f.calls.append(CallSite(call, call.lineno, callees, amb))
        self.stats["resolved_calls" if callees else "unresolved_calls"] += 1

    # ---- giá trị của một biến trong cùng hàm ---------------------------------------------------------
    def _assigned(self, f: Func, name: str) -> list[ast.AST] | None:
        """Mọi giá trị được gán cho biến trong thân hàm; None nếu biến còn được gán theo cách khác (tham số, for, with,
        +=, unpack, import, except...) nên không thể biết hết giá trị của nó."""
        key = (f.id, name)
        if key in self._assign_cache:
            return self._assign_cache[key]
        values: list[ast.AST] | None = None if name in f.params else []

        def binds(target: ast.AST | None) -> bool:
            return target is not None and any(isinstance(x, ast.Name) and x.id == name for x in ast.walk(target))

        for n in _own_nodes(f.node) if values is not None else ():
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        if t.id == name:
                            values.append(n.value)
                    elif binds(t):
                        values = None
            elif isinstance(n, ast.AnnAssign):
                if isinstance(n.target, ast.Name) and n.target.id == name and n.value is not None:
                    values.append(n.value)
            elif isinstance(n, (ast.AugAssign, ast.For, ast.AsyncFor, ast.NamedExpr)):
                if binds(n.target):
                    values = None
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                if any(binds(it.optional_vars) for it in n.items):
                    values = None
            elif isinstance(n, (ast.Global, ast.Nonlocal)):
                if name in n.names:
                    values = None
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                if any((al.asname or al.name.split(".")[0]) == name for al in n.names):
                    values = None
            elif isinstance(n, ast.ExceptHandler) and n.name == name:
                values = None
            if values is None:
                break
        self._assign_cache[key] = values or None
        return self._assign_cache[key]

    _STATIC_NAMES = {"sys.executable"}

    def _static(self, f: Func, e: ast.AST, seen: frozenset = frozenset()) -> bool:
        """Biểu thức luôn là hằng số trong mã: chuỗi/số hằng, sys.executable, hay biến chỉ được gán những giá trị đó."""
        if isinstance(e, ast.Constant):
            return True
        if isinstance(e, (ast.Attribute, ast.Name)) and self.resolve(f.file, dotted(e)) in self._STATIC_NAMES:
            return True
        if isinstance(e, ast.Name) and e.id not in seen:
            vals = self._assigned(f, e.id)
            return bool(vals) and all(self._static(f, v, seen | {e.id}) for v in vals)
        return False

    def _safe(self, f: Func, e: ast.AST, rule_safe, seen: frozenset = frozenset()) -> bool:
        resolve = lambda name: self.resolve(f.file, name)  # noqa: E731

        def name_ok(name: str, statement_only: bool) -> bool:
            if name in seen:
                return True  # stmt = stmt.where(...): các phép gán khác của biến quyết định
            vals = self._assigned(f, name)
            return bool(vals) and all(
                not (statement_only and isinstance(v, ast.Constant)) and self._safe(f, v, rule_safe, seen | {name})
                for v in vals)

        return rule_safe(e, resolve, name_ok)

    def _callees(self, f: Func, call: ast.Call, raw: str | None, full: str | None, last: str) -> tuple[list[str], bool]:
        rel = f.file
        if isinstance(call.func, ast.Name):
            parts = f.qual.split(".") if f.qual != "<module>" else []
            for i in range(len(parts), -1, -1):
                q = ".".join(parts[:i] + [call.func.id])
                for cand in (q, q + ".__init__"):
                    if (rel, cand) in self._by_qual:
                        return [self._by_qual[(rel, cand)].id], False
        if raw and raw.split(".")[0] in {"self", "cls"} and f.class_qual and isinstance(call.func, ast.Attribute):
            q = f"{f.class_qual}.{call.func.attr}"
            if (rel, q) in self._by_qual:
                return [self._by_qual[(rel, q)].id], False
        if full:
            segs = full.split(".")
            for k in range(len(segs) - 1, 0, -1):
                mod = ".".join(segs[:k])
                if mod in self.module_file:
                    q = ".".join(segs[k:])
                    t = self.module_file[mod]
                    for cand in (q, q + ".__init__"):
                        if (t, cand) in self._by_qual:
                            return [self._by_qual[(t, cand)].id], False
                    break
            if len(segs) == 1 and segs[0] in self.imports.get(rel, {}).values():
                pass
        if isinstance(call.func, ast.Attribute) and last and not last.startswith("__"):
            cands = self._methods.get(last, [])
            if len(cands) == 1:
                return [cands[0].id], False
            if len(cands) > 1:
                return [], True
        return [], False

    # ---- thống kê -----------------------------------------------------------------------------
    def entries(self, public_api: bool = False) -> list[Func]:
        out = [f for f in self.funcs.values() if f.entry_kind or (f.source_lines and f.name != "<module>")]
        if public_api:
            out += [f for f in self.funcs.values() if f not in out and f.name != "<module>" and not f.name.startswith("_") and f.params]
        return out
