"""Ranh giới tin cậy: những chỗ dữ liệu từ điểm vào đi tới một API bên ngoài mà công cụ chưa có mô hình.

Rule và danh mục sink chỉ bắt được những gì đã biết. Số API trên thế giới là vô hạn, nhưng số chỗ trong MỘT kho mã mà dữ liệu
không tin cậy rơi vào code bên ngoài thì hữu hạn và đếm được. Module này liệt kê các chỗ đó để LLM gán nhãn từng API
(sink, chỉ truyền dữ liệu, an toàn) và để tác tử điều tra có danh sách cụ thể thay vì đọc mò.

Ý tưởng tham khảo (cài đặt viết riêng):
- CodeQL: truy vấn untrusted-data-to-external-api và bảng đếm API ngoài nhận dữ liệu bẩn; chế độ dependency của model editor,
  trong đó tham số của API công khai được coi là đầu vào khi quét thư viện.
- Pysa: bộ sinh mô hình tự đánh dấu tham số của điểm vào thay vì viết tay từng hàm.
- Shannon: vẽ ranh giới tin cậy và luồng dữ liệu trước, rồi mới mở từng cuộc điều tra có mục tiêu.

Phân tích ở đây cố ý thô và nhanh: taint đi theo tên biến trong một hàm, lời gọi không rõ thì coi như truyền taint
(giống mặc định của Semgrep), giữa các hàm thì lan theo tham số tới điểm bất động. Nó dùng để liệt kê ứng viên, không để kết luận.
"""
from __future__ import annotations

import ast
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..trace.multi_surface import _JAVA_ENTRY_ANNOTATIONS, _JAVA_ENTRY_METHODS, _JAVA_PARSER, _JAVA_SOURCE_RE
from ..trace.surface import SKIP_DIRS

_TEST_RE = re.compile(r"(^|/)(tests?|testing|__tests__|src/test)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|Tests?\.java$", re.I)

# Java: kiểu thư viện chuẩn chỉ chứa/biến đổi dữ liệu, không phải ranh giới đáng xét.
_JAVA_SAFE_PREFIXES = ("java.util.", "java.time.", "java.math.", "org.slf4j.", "org.apache.commons.logging.",
                       "org.apache.logging.", "org.springframework.util.Assert", "org.springframework.util.StringUtils",
                       "org.springframework.util.CollectionUtils", "org.springframework.util.ObjectUtils")
# java.lang được nhập ngầm; chỉ bỏ qua các lớp giá trị, giữ lại Class, Runtime, ProcessBuilder, Thread...
_JAVA_LANG_SAFE = {"String", "StringBuilder", "StringBuffer", "Math", "StrictMath", "Integer", "Long", "Double", "Float",
                   "Short", "Byte", "Boolean", "Character", "Number", "Objects", "List", "Map", "Set", "Arrays",
                   "Collections", "Optional", "Stream", "Collectors", "UUID", "Duration", "Instant"}
# Lời gọi trên đối tượng không rõ kiểu: các tên rất phổ biến của collection, chuỗi, logging, builder.
_COMMON_METHODS = {
    "add", "addAll", "put", "putAll", "get", "getOrDefault", "set", "remove", "contains", "containsKey", "size", "isEmpty",
    "equals", "hashCode", "toString", "valueOf", "append", "format", "of", "asList", "stream", "map", "filter", "collect",
    "forEach", "toList", "toArray", "iterator", "keySet", "values", "entrySet", "length", "trim", "strip", "split",
    "substring", "startsWith", "endsWith", "toLowerCase", "toUpperCase", "replace", "join", "orElse", "orElseGet",
    "ifPresent", "isPresent", "requireNonNull", "debug", "info", "warn", "error", "trace", "isDebugEnabled", "println",
    "print", "printf", "notNull", "state", "isTrue", "hasText", "hasLength", "notEmpty", "build", "builder", "compareTo",
    "max", "min", "sum", "count", "sorted", "distinct", "limit", "skip", "anyMatch", "allMatch", "noneMatch", "findFirst",
    # Python
    "items", "keys", "pop", "extend", "update", "setdefault", "copy", "lower", "upper", "encode", "decode", "startswith",
    "endswith", "rstrip", "lstrip", "splitlines", "warning", "exception", "critical", "insert", "index", "sort", "reverse",
}
_PY_SAFE_BUILTINS = {"len", "str", "int", "float", "bool", "list", "dict", "set", "tuple", "frozenset", "print", "isinstance",
                     "issubclass", "range", "enumerate", "zip", "sorted", "reversed", "min", "max", "sum", "any", "all",
                     "repr", "hash", "iter", "next", "map", "filter", "abs", "round", "id", "callable", "format", "bytes",
                     "bytearray", "ord", "chr", "hex", "oct", "bin", "divmod", "pow", "super", "object", "type", "vars",
                     "hasattr", "NotImplementedError", "ValueError", "TypeError", "KeyError", "RuntimeError", "Exception"}
_PY_SAFE_MODULES = ("logging", "typing", "collections", "dataclasses", "itertools", "functools", "math", "datetime",
                    "json.dumps", "re.escape", "time", "uuid", "enum", "copy", "string", "textwrap", "operator.itemgetter")
_PY_ROUTE_DECOS = re.compile(r"\.(route|get|post|put|delete|patch|websocket|api_route)$|^(api_view|action)$")


@dataclass
class Boundary:
    language: str
    file: str
    line: int
    api: str            # tên đầy đủ nếu suy ra được, ví dụ "new com.tangosol.util.extractor.UniversalExtractor"
    args: list[int]     # vị trí tham số nhận dữ liệu bẩn
    func: str           # hàm chứa lời gọi
    entry: str          # điểm vào đầu tiên của chuỗi
    chain: list[str]    # điểm vào -> ... -> hàm chứa lời gọi
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _Func:
    id: str
    language: str
    file: str
    qual: str
    name: str
    cls: str | None
    line: int
    params: list[str]
    public: bool
    route: bool
    node: Any = None
    param_types: dict[str, str] = field(default_factory=dict)


def _is_test(rel: str) -> bool:
    return bool(_TEST_RE.search(rel))


def _files(root: Path, exts: tuple[str, ...], max_files: int) -> list[Path]:
    out = []
    for p in sorted(root.rglob("*")):
        if len(out) >= max_files:
            break
        if p.is_file() and p.suffix.lower() in exts and not (SKIP_DIRS & set(p.relative_to(root).parts)):
            out.append(p)
    return out


# ======================================================================================================================
# Java
# ======================================================================================================================
def _t(n: Any) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _walk(n: Any):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _simple_type(text: str) -> str:
    return re.sub(r"<.*$", "", text.strip()).split(".")[-1].replace("[]", "").strip()


def _mods(n: Any) -> str:
    return " ".join(_t(c) for c in n.children if c.type == "modifiers")


class _JavaIndex:
    def __init__(self, root: Path, max_files: int):
        self.root = root
        self.funcs: dict[str, _Func] = {}
        self.by_name: dict[str, list[_Func]] = defaultdict(list)
        self.classes: set[str] = set()
        self.imports: dict[str, dict[str, str]] = {}        # file -> simple -> FQN
        self.fields: dict[tuple[str, str], dict[str, str]] = {}  # (file, class) -> field -> type
        self.lines: dict[str, list[str]] = {}
        for p in _files(root, (".java",), max_files):
            self._index(p)

    def _index(self, path: Path) -> None:
        rel = path.relative_to(self.root).as_posix()
        raw = path.read_bytes()
        self.lines[rel] = raw.decode("utf-8", "replace").splitlines()
        tree = _JAVA_PARSER.parse(raw)
        imp: dict[str, str] = {}
        for n in tree.root_node.children:
            if n.type == "import_declaration":
                txt = _t(n)
                if " static " in txt or txt.rstrip(";").endswith("*"):
                    continue
                fqn = txt.replace("import", "", 1).strip().rstrip(";").strip()
                imp[fqn.split(".")[-1]] = fqn
        self.imports[rel] = imp
        for cls in _walk(tree.root_node):
            if cls.type not in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
                continue
            cname = _t(cls.child_by_field_name("name"))
            self.classes.add(cname)
            cls_public = "public" in _mods(cls) or cls.type == "interface_declaration"
            cls_anns = _mods(cls)
            body = cls.child_by_field_name("body")
            if body is None:
                continue
            fmap: dict[str, str] = {}
            for m in body.children:
                if m.type == "field_declaration":
                    ftype = _t(m.child_by_field_name("type"))
                    for d in m.children:
                        if d.type == "variable_declarator":
                            fmap[_t(d.child_by_field_name("name"))] = ftype
            self.fields[(rel, cname)] = fmap
            for m in body.children:
                if m.type not in ("method_declaration", "constructor_declaration"):
                    continue
                name = _t(m.child_by_field_name("name")) or cname
                mods = _mods(m)
                params, ptypes = [], {}
                pn = m.child_by_field_name("parameters")
                for c in (pn.children if pn is not None else []):
                    if c.type in ("formal_parameter", "spread_parameter"):
                        nm = c.child_by_field_name("name")
                        if nm is None:  # spread_parameter: tên nằm trong variable_declarator
                            nm = next((x.child_by_field_name("name") for x in c.children if x.type == "variable_declarator"), None)
                        if nm is not None:
                            params.append(_t(nm))
                            ptypes[_t(nm)] = _t(c.child_by_field_name("type"))
                line = m.start_point[0] + 1
                own = any(re.search(rf"@{a}\b", mods) for a in _JAVA_ENTRY_ANNOTATIONS)
                by_class = "public" in mods and any(re.search(rf"@{a}\b", cls_anns) for a in _JAVA_ENTRY_ANNOTATIONS)
                # doGet/doDelete... chỉ là điểm vào khi đúng là servlet; VectorStore.doDelete thì không
                servlet = name in _JAVA_ENTRY_METHODS and any("ServletRequest" in t for t in ptypes.values())
                route = own or by_class or servlet
                public = cls_public and ("public" in mods or cls.type == "interface_declaration")
                fn = _Func(id=f"{rel}::{cname}.{name}:{line}", language="java", file=rel, qual=f"{cname}.{name}", name=name,
                           cls=cname, line=line, params=params, public=public, route=route, node=m, param_types=ptypes)
                self.funcs[fn.id] = fn
                self.by_name[name].append(fn)

    def fqn(self, file: str, text: str) -> str:
        """Tên đầy đủ của kiểu theo import của tệp; kiểu lồng như DocumentChunk.Id thì giải phần đầu."""
        parts = re.sub(r"<.*$", "", text.strip()).replace("[]", "").split(".")
        imp = self.imports.get(file, {})
        if parts[0] in imp:
            return ".".join([imp[parts[0]], *parts[1:]])
        return ".".join(parts)


def _java_local_types(fn: _Func) -> dict[str, str]:
    types = dict(fn.param_types)
    for n in _walk(fn.node):
        if n.type == "local_variable_declaration":
            ty = _t(n.child_by_field_name("type"))
            for d in n.children:
                if d.type == "variable_declarator":
                    types[_t(d.child_by_field_name("name"))] = ty
        elif n.type == "enhanced_for_statement":
            types[_t(n.child_by_field_name("name"))] = _t(n.child_by_field_name("type"))
    return types


def _java_tainted(node: Any, taint: set[str]) -> bool:
    for n in _walk(node):
        if n.type == "identifier" and _t(n) in taint:
            par = n.parent
            # tên phương thức hay tên trường không phải là biến
            if par is not None and par.type == "method_invocation" and par.child_by_field_name("name") == n:
                continue
            if par is not None and par.type == "field_access" and par.child_by_field_name("field") == n:
                continue
            return True
        if n.type == "method_invocation" and _JAVA_SOURCE_RE.search(_t(n)):
            return True
    return False


def _java_propagate(fn: _Func, taint: set[str]) -> set[str]:
    """Taint theo tên biến trong một hàm; chạy hai vòng để bắt gán trong vòng lặp."""
    taint = set(taint)
    for _ in range(2):
        for n in _walk(fn.node):
            if n.type == "variable_declarator":
                val = n.child_by_field_name("value")
                if val is not None and _java_tainted(val, taint):
                    taint.add(_t(n.child_by_field_name("name")))
            elif n.type == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and left.type == "identifier" and right is not None and _java_tainted(right, taint):
                    taint.add(_t(left))
            elif n.type == "enhanced_for_statement":
                val = n.child_by_field_name("value")
                if val is not None and _java_tainted(val, taint):
                    taint.add(_t(n.child_by_field_name("name")))
            elif n.type == "lambda_expression":
                call = n.parent.parent if n.parent is not None else None
                if call is not None and call.type == "method_invocation" and _java_tainted(call.child_by_field_name("object") or call, taint):
                    ps = n.child_by_field_name("parameters")
                    for c in ([ps] if ps is not None and ps.type == "identifier" else (ps.children if ps is not None else [])):
                        if c.type == "identifier":
                            taint.add(_t(c))
                        elif c.type in ("formal_parameter", "inferred_parameters"):
                            for x in _walk(c):
                                if x.type == "identifier":
                                    taint.add(_t(x))
    return taint


def _java_args(call: Any) -> list[Any]:
    a = call.child_by_field_name("arguments")
    return [c for c in a.children if c.is_named] if a is not None else []


def _java_analyze(idx: _JavaIndex) -> tuple[list[Boundary], dict[str, Any]]:
    funcs = list(idx.funcs.values())
    routes = [f for f in funcs if f.route and not _is_test(f.file)]
    mode = "app" if routes else "library"
    entries = routes if routes else [f for f in funcs if f.public and not _is_test(f.file)]
    tainted: dict[str, set[int]] = {}
    chain: dict[str, list[str]] = {}
    work: list[str] = []
    for f in entries:
        tainted[f.id] = set(range(len(f.params)))
        chain[f.id] = [f.qual]
        work.append(f.id)
    # các hàm có nguồn trực tiếp (request.getParameter...) cũng là điểm vào dù không có tham số bẩn
    for f in funcs:
        if f.id not in tainted and not _is_test(f.file) and _JAVA_SOURCE_RE.search(_t(f.node)):
            tainted[f.id], chain[f.id] = set(), [f.qual]
            work.append(f.id)
    found: dict[tuple[str, int, str], Boundary] = {}
    skipped = Counter()
    while work:
        fid = work.pop()
        fn = idx.funcs[fid]
        taint = _java_propagate(fn, {fn.params[i] for i in tainted[fid] if i < len(fn.params)})
        if not taint and not _JAVA_SOURCE_RE.search(_t(fn.node)):
            continue
        types = _java_local_types(fn)
        fields = idx.fields.get((fn.file, fn.cls or ""), {})
        for n in _walk(fn.node):
            if n.type not in ("method_invocation", "object_creation_expression"):
                continue
            args = _java_args(n)
            bad = [i for i, a in enumerate(args) if _java_tainted(a, taint)]
            if not bad:
                continue
            line = n.start_point[0] + 1
            if n.type == "object_creation_expression":
                simple = _simple_type(_t(n.child_by_field_name("type")))
                if simple in idx.classes:
                    targets = [f for f in idx.by_name.get(simple, []) if f.cls == simple and len(f.params) == len(args)]
                    _java_push(targets, bad, fid, tainted, chain, work)
                    continue
                fqn = idx.fqn(fn.file, _t(n.child_by_field_name("type")))
                if fqn.startswith(_JAVA_SAFE_PREFIXES) or (fqn == simple and simple in _JAVA_LANG_SAFE) \
                        or (fqn == simple and simple.endswith(("Exception", "Error"))):
                    skipped["jdk"] += 1
                    continue
                api = f"new {fqn}"
            else:
                mname = _t(n.child_by_field_name("name"))
                obj = n.child_by_field_name("object")
                otext = _t(obj)
                otype = ""
                if obj is None or otext in ("this", "super"):
                    targets = [f for f in idx.by_name.get(mname, []) if f.cls == fn.cls and len(f.params) == len(args)] \
                        or [f for f in idx.by_name.get(mname, []) if len(f.params) == len(args)]
                    if targets:
                        _java_push(targets, bad, fid, tainted, chain, work)
                        continue
                elif obj.type == "identifier":
                    otype = _simple_type(types.get(otext) or fields.get(otext) or (otext if otext[:1].isupper() else ""))
                elif obj.type == "field_access" and _t(obj.child_by_field_name("object")) == "this":
                    otype = _simple_type(fields.get(_t(obj.child_by_field_name("field")), ""))
                if otype and otype in idx.classes:
                    targets = [f for f in idx.by_name.get(mname, []) if f.cls == otype and len(f.params) == len(args)] \
                        or [f for f in idx.by_name.get(mname, []) if len(f.params) == len(args)]
                    _java_push(targets, bad, fid, tainted, chain, work)
                    continue
                if not otype:
                    targets = [f for f in idx.by_name.get(mname, []) if len(f.params) == len(args)]
                    if targets:  # kiểu không rõ nhưng trùng tên hàm trong dự án: coi như gọi nội bộ (giống MultiSurface)
                        _java_push(targets, bad, fid, tainted, chain, work)
                        continue
                    if mname in _COMMON_METHODS or ".builder()" in otext:
                        skipped["common"] += 1
                        continue
                    api = f"?.{mname}"
                else:
                    fqn = idx.fqn(fn.file, otype)
                    if fqn.startswith(_JAVA_SAFE_PREFIXES) or (fqn == otype and otype in _JAVA_LANG_SAFE) or mname in ("equals", "hashCode", "toString"):
                        skipped["jdk"] += 1
                        continue
                    api = f"{fqn}.{mname}"
            key = (fn.file, line, api)
            if key not in found:
                lines = idx.lines.get(fn.file, [])
                found[key] = Boundary("java", fn.file, line, api, bad, fn.qual, chain[fid][0], list(chain[fid]),
                                      lines[line - 1].strip()[:200] if 0 < line <= len(lines) else "")
    stats = {"mode": mode, "entries": len(entries), "functions": len(funcs), "tainted_functions": len(tainted),
             "skipped_common": skipped["common"], "skipped_jdk": skipped["jdk"]}
    return list(found.values()), stats


def _java_push(targets: list[_Func], bad: list[int], src: str, tainted: dict[str, set[int]], chain: dict[str, list[str]],
               work: list[str]) -> None:
    for t in targets[:6]:
        cur = tainted.setdefault(t.id, set())
        new = {i for i in bad if i < len(t.params)} - cur
        if new:
            cur |= new
            if t.id not in chain:
                chain[t.id] = (chain.get(src, []) + [t.qual])[:8]
            work.append(t.id)


# ======================================================================================================================
# Python
# ======================================================================================================================
class _PyIndex:
    def __init__(self, root: Path, max_files: int):
        self.root = root
        self.funcs: dict[str, _Func] = {}
        self.by_name: dict[str, list[_Func]] = defaultdict(list)
        self.imports: dict[str, dict[str, str]] = {}
        self.lines: dict[str, list[str]] = {}
        self.modules: set[str] = set()
        for p in _files(root, (".py",), max_files):
            rel = p.relative_to(root).as_posix()
            self.modules.add(rel[:-3].replace("/", ".").removesuffix(".__init__"))
        for p in _files(root, (".py",), max_files):
            self._index(p)

    def _index(self, path: Path) -> None:
        rel = path.relative_to(self.root).as_posix()
        src = path.read_text(encoding="utf-8", errors="replace")
        self.lines[rel] = src.splitlines()
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return
        imp: dict[str, str] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    imp[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    imp[a.asname or a.name] = f"{n.module}.{a.name}"
        self.imports[rel] = imp
        private_mod = any(part.startswith("_") and part != "__init__.py" for part in rel.split("/"))

        def visit(body: list[ast.stmt], cls: str | None, cls_public: bool) -> None:
            for n in body:
                if isinstance(n, ast.ClassDef):
                    visit(n.body, n.name, cls_public and not n.name.startswith("_"))
                elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    params = [a.arg for a in n.args.posonlyargs + n.args.args + n.args.kwonlyargs]
                    if cls and params and params[0] in ("self", "cls"):
                        params = params[1:]
                    decos = [ast.unparse(d.func if isinstance(d, ast.Call) else d) for d in n.decorator_list]
                    route = any(_PY_ROUTE_DECOS.search(d) for d in decos) or (bool(params) and params[0] == "request")
                    public = cls_public and not private_mod and not n.name.startswith("_")
                    qual = f"{cls}.{n.name}" if cls else n.name
                    fn = _Func(id=f"{rel}::{qual}:{n.lineno}", language="python", file=rel, qual=qual, name=n.name, cls=cls,
                               line=n.lineno, params=params, public=public, route=route, node=n)
                    self.funcs[fn.id] = fn
                    self.by_name[n.name].append(fn)
        visit(tree.body, None, True)


def _py_names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _py_targets(t: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(t) if isinstance(n, ast.Name)}


def _py_propagate(fn: _Func, taint: set[str]) -> set[str]:
    taint = set(taint)
    for _ in range(2):
        for n in ast.walk(fn.node):
            if isinstance(n, ast.Assign) and _py_names(n.value) & taint:
                for t in n.targets:
                    taint |= _py_targets(t)
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None and _py_names(n.value) & taint:
                taint |= _py_targets(n.target)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)) and _py_names(n.iter) & taint:
                taint |= _py_targets(n.target)
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for it in n.items:
                    if it.optional_vars is not None and _py_names(it.context_expr) & taint:
                        taint |= _py_targets(it.optional_vars)
            elif isinstance(n, ast.NamedExpr) and _py_names(n.value) & taint:
                taint.add(n.target.id)
    return taint


def _py_analyze(idx: _PyIndex) -> tuple[list[Boundary], dict[str, Any]]:
    funcs = list(idx.funcs.values())
    routes = [f for f in funcs if f.route and not _is_test(f.file)]
    mode = "app" if routes else "library"
    entries = routes if routes else [f for f in funcs if f.public and not _is_test(f.file)]
    tainted: dict[str, set[int]] = {f.id: set(range(len(f.params))) for f in entries}
    chain: dict[str, list[str]] = {f.id: [f.qual] for f in entries}
    work = [f.id for f in entries]
    found: dict[tuple[str, int, str], Boundary] = {}
    skipped = Counter()
    while work:
        fid = work.pop()
        fn = idx.funcs[fid]
        taint = _py_propagate(fn, {fn.params[i] for i in tainted[fid] if i < len(fn.params)})
        if not taint:
            continue
        imp = idx.imports.get(fn.file, {})
        for n in ast.walk(fn.node):
            if not isinstance(n, ast.Call):
                continue
            pos = [i for i, a in enumerate(n.args) if _py_names(a) & taint]
            kw = [k.arg for k in n.keywords if k.arg and _py_names(k.value) & taint]
            if not pos and not kw:
                continue
            f = n.func
            name, api = "", ""
            if isinstance(f, ast.Name):
                name = f.id
                if name in imp and not any(imp[name].startswith(m + ".") or imp[name] == m for m in idx.modules):
                    api = imp[name]
                elif name in idx.by_name:
                    _py_push(idx.by_name[name], pos, kw, fid, tainted, chain, work)
                    continue
                elif name in imp:
                    _py_push(idx.by_name.get(imp[name].split(".")[-1], []), pos, kw, fid, tainted, chain, work)
                    continue
                elif name in _PY_SAFE_BUILTINS:
                    skipped["builtin"] += 1
                    continue
                else:
                    api = f"builtins.{name}"
            elif isinstance(f, ast.Attribute):
                name = f.attr
                base = f.value
                if isinstance(base, ast.Name) and base.id in imp and not any(imp[base.id].startswith(m) for m in idx.modules):
                    api = f"{imp[base.id]}.{name}"
                elif name in idx.by_name:
                    _py_push(idx.by_name[name], pos, kw, fid, tainted, chain, work)
                    continue
                elif name in _COMMON_METHODS:
                    skipped["common"] += 1
                    continue
                else:
                    api = f"?.{name}"
            else:
                continue
            if api.startswith(_PY_SAFE_MODULES):
                skipped["stdlib"] += 1
                continue
            key = (fn.file, n.lineno, api)
            if key not in found:
                lines = idx.lines.get(fn.file, [])
                found[key] = Boundary("python", fn.file, n.lineno, api, pos + [-1] * len(kw), fn.qual, chain[fid][0], list(chain[fid]),
                                      lines[n.lineno - 1].strip()[:200] if 0 < n.lineno <= len(lines) else "")
    stats = {"mode": mode, "entries": len(entries), "functions": len(funcs), "tainted_functions": len(tainted),
             "skipped_common": skipped["common"], "skipped_builtin": skipped["builtin"], "skipped_stdlib": skipped["stdlib"]}
    return list(found.values()), stats


def _py_push(targets: list[_Func], pos: list[int], kw: list[str], src: str, tainted: dict[str, set[int]],
             chain: dict[str, list[str]], work: list[str]) -> None:
    for t in targets[:6]:
        idxs = {i for i in pos if i < len(t.params)} | {t.params.index(k) for k in kw if k in t.params}
        cur = tainted.setdefault(t.id, set())
        new = idxs - cur
        if new:
            cur |= new
            if t.id not in chain:
                chain[t.id] = (chain.get(src, []) + [t.qual])[:8]
            work.append(t.id)


# ======================================================================================================================
def find_boundaries(root: str | Path, max_files: int = 3000) -> dict[str, Any]:
    """Liệt kê ranh giới tin cậy cho Java và Python. Trả về {boundaries, by_api, stats}; by_api xếp theo số chỗ giảm dần."""
    root = Path(root)
    out: list[Boundary] = []
    stats: dict[str, Any] = {}
    if any(True for _ in _files(root, (".java",), 1)):
        b, s = _java_analyze(_JavaIndex(root, max_files))
        out += b
        stats["java"] = s
    if any(True for _ in _files(root, (".py",), 1)):
        b, s = _py_analyze(_PyIndex(root, max_files))
        out += b
        stats["python"] = s
    out.sort(key=lambda b: (b.file, b.line))
    by_api = Counter(b.api for b in out)
    stats["boundaries"] = len(out)
    stats["distinct_apis"] = len(by_api)
    return {"boundaries": out, "by_api": by_api.most_common(), "stats": stats}
