"""Đề cử tuyến cho Java: dùng cây cú pháp (tree-sitter) tìm nguồn dữ liệu người dùng và điểm nguy hiểm theo loại lỗi.

Khác bản Python ở chỗ chưa dựng đồ thị lời gọi giữa các tệp; mỗi điểm nguy hiểm được gắn với phương thức chứa nó.
Loại lỗi không cần theo dõi luồng dữ liệu (băm, mã hóa, số ngẫu nhiên, cookie) được quyết bằng luật kiểm tra thuật toán.
"""
from __future__ import annotations

import re
from pathlib import Path

import tree_sitter_java
from tree_sitter import Language, Node, Parser

from .routes import Route

_PARSER = Parser(Language(tree_sitter_java.language()))

SOURCE_RE = re.compile(r"\.(getParameter|getParameterValues|getParameterMap|getParameterNames|getHeader|getHeaders|getHeaderNames|"
                       r"getCookies|getQueryString|getInputStream|getReader|getRequestURI|getRequestURL|getPathInfo|getValue)\s*\(")
SQL_NAMES = {"executeQuery", "execute", "executeUpdate", "prepareCall", "prepareStatement", "addBatch", "query", "queryForObject",
             "queryForInt", "queryForLong", "queryForList", "queryForMap", "queryForRowSet", "batchUpdate", "update"}
FILE_TYPES = {"File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile", "FileSystemResource"}
WEAK_HASH = re.compile(r'"(MD2|MD4|MD5|SHA-?1|SHA)"', re.I)
WEAK_CIPHER = re.compile(r'"(DES|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish|IDEA)(/[^"]*)?"|"[^"]*/ECB/[^"]*"|"AES"', re.I)


def _text(n: Node | None) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _walk(n: Node):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(reversed(x.children))


def _enclosing_method(n: Node) -> Node | None:
    while n is not None and n.type not in ("method_declaration", "constructor_declaration"):
        n = n.parent
    return n


def _args(call: Node) -> list[Node]:
    a = call.child_by_field_name("arguments")
    return [c for c in a.children if c.is_named] if a is not None else []


def _non_literal(args: list[Node]) -> bool:
    return any(a.type not in ("string_literal", "decimal_integer_literal", "true", "false", "null_literal") for a in args)


def _sinks(root: Node, props: dict[str, str]):
    """Sinh (cwe, nhãn, api, nút, cần_luồng, yếu) cho từng điểm nguy hiểm trong cây."""
    for n in _walk(root):
        if n.type == "method_invocation":
            name, obj, args = _text(n.child_by_field_name("name")), _text(n.child_by_field_name("object")), _args(n)
            full = f"{obj}.{name}" if obj else name
            method = _enclosing_method(n)
            mtext = _text(method)
            if name == "exec" and obj:
                yield "CWE-78", "chạy lệnh hệ điều hành", full, n, True, True
            elif name == "command" and obj and args and "ProcessBuilder" in mtext:
                yield "CWE-78", "chạy lệnh hệ điều hành", full, n, True, True
            elif name in SQL_NAMES and args and _non_literal(args[:1]) and (name not in ("update", "query") or "jdbc" in obj.lower() or "template" in obj.lower()):
                yield "CWE-89", "truy vấn SQL", full, n, True, True
            elif name in ("print", "println", "write", "printf", "format", "append") and ("getWriter" in obj or "getOutputStream" in obj) and _non_literal(args):
                yield "CWE-79", "xuất ra trang web", full, n, True, True
            elif name == "search" and obj and args:
                yield "CWE-90", "truy vấn LDAP", full, n, True, True
            elif name in ("evaluate", "compile") and obj and re.search(r"xp|xpath", obj, re.I):
                yield "CWE-643", "truy vấn XPath", full, n, True, True
            elif name in ("setAttribute", "putValue") and re.search(r"session", obj, re.I):
                yield "CWE-501", "ghi dữ liệu vào phiên", full, n, True, True
            elif obj.split(".")[-1] in ("Files", "Paths", "Path") and args and _non_literal(args[:1]) and name in (
                    "newInputStream", "newOutputStream", "newBufferedReader", "newBufferedWriter", "readAllBytes", "readAllLines",
                    "readString", "write", "writeString", "lines", "copy", "delete", "deleteIfExists", "get", "of", "createFile"):
                yield "CWE-22", "mở tệp theo đường dẫn", full, n, True, True
            elif name == "getInstance" and obj.endswith("MessageDigest"):
                yield "CWE-328", "hàm băm", full, n, False, _weak(n, mtext, props, WEAK_HASH)
            elif name == "getInstance" and obj.endswith("Cipher"):
                yield "CWE-327", "mã hóa", full, n, False, _weak(n, mtext, props, WEAK_CIPHER)
            elif name == "random" and obj.endswith("Math"):
                yield "CWE-330", "số ngẫu nhiên yếu", full, n, False, True
            elif name == "addCookie":
                yield "CWE-614", "cookie", full, n, False, not re.search(r"setSecure\s*\(\s*true\s*\)", mtext)
        elif n.type == "object_creation_expression":
            t = _text(n.child_by_field_name("type")).split(".")[-1].split("<")[0]
            args = _args(n)
            if t in FILE_TYPES and args and _non_literal(args):
                yield "CWE-22", "mở tệp theo đường dẫn", f"new {t}", n, True, True
            elif t == "ProcessBuilder":
                yield "CWE-78", "chạy lệnh hệ điều hành", "new ProcessBuilder", n, True, True
            elif t in ("Random", "SecureRandom", "ThreadLocalRandom"):
                yield "CWE-330", "số ngẫu nhiên", f"new {t}", n, False, t != "SecureRandom"


PROP_CALL = re.compile(r'getProperty\(\s*"([^"]+)"\s*(?:,\s*"([^"]*)")?')


def load_properties(root: Path) -> dict[str, str]:
    """Đọc mọi tệp .properties của dự án để suy ra giá trị cấu hình (thuật toán băm, mã hóa...)."""
    props: dict[str, str] = {}
    for p in Path(root).rglob("*.properties"):
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                props.setdefault(k.strip(), v.strip())
    return props


def _weak(call: Node, mtext: str, props: dict[str, str], pattern: re.Pattern) -> bool:
    """Thuật toán yếu nếu chuỗi trực tiếp, giá trị cấu hình của dự án, hoặc giá trị mặc định trong mã khớp mẫu yếu."""
    if pattern.search(_text(call)):
        return True
    for key, default in PROP_CALL.findall(mtext):
        value = props.get(key, default)
        if value and pattern.search(f'"{value}"'):
            return True
    return False


def _identifiers(n: Node) -> set[str]:
    return {_text(x) for x in _walk(n) if x.type == "identifier"}


def _has_source(n: Node) -> bool:
    return any(x.type == "method_invocation" and SOURCE_RE.search("." + _text(x.child_by_field_name("name")) + "(")
               for x in _walk(n))


def _tainted_vars(method: Node) -> set[str]:
    """Biến nhận dữ liệu từ nguồn người dùng, trực tiếp hoặc qua phép gán từ biến đã nhiễm (không xét thứ tự dòng)."""
    pairs = []
    for x in _walk(method):
        if x.type == "variable_declarator":
            name, val = x.child_by_field_name("name"), x.child_by_field_name("value")
            if name is not None and val is not None:
                pairs.append(({_text(name)}, val))
        elif x.type == "method_invocation":   # cho vào bộ sưu tập: map.put(k, v), list.add(v) làm bộ sưu tập nhiễm theo
            obj, args = x.child_by_field_name("object"), x.child_by_field_name("arguments")
            if obj is not None and obj.type == "identifier" and args is not None:
                pairs.append(({_text(obj)}, args))
        elif x.type == "assignment_expression":
            left, right = x.child_by_field_name("left"), x.child_by_field_name("right")
            if left is not None and right is not None:
                pairs.append((_identifiers(left), right))
    tainted: set[str] = set()
    for x in _walk(method):   # tham số kiểu yêu cầu HTTP là nguồn dữ liệu người dùng; lớp bọc yêu cầu thừa hưởng độ nhiễm
        if x.type == "formal_parameter" and "Request" in _text(x.child_by_field_name("type")):
            name = x.child_by_field_name("name")
            if name is not None:
                tainted.add(_text(name))
    changed = True
    while changed:
        changed = False
        for targets, value in pairs:
            if not targets <= tainted and (_has_source(value) or _identifiers(value) & tainted):
                tainted |= targets
                changed = True
    return tainted


def generate_java_routes(root: str | Path, rel_to: str | Path | None = None, props_root: str | Path | None = None) -> list[Route]:
    root = Path(root)
    props = load_properties(props_root or root)
    base = Path(rel_to) if rel_to else root
    routes: list[Route] = []
    for p in sorted(root.rglob("*.java")):
        src = p.read_bytes()
        tree = _PARSER.parse(src)
        rel = p.resolve().relative_to(base.resolve()).as_posix()
        for cwe, label, api, node, needs_flow, weak in _sinks(tree.root_node, props):
            method = _enclosing_method(node)
            src_lines = []
            if method is not None:
                for m in _walk(method):
                    if m.type == "method_invocation" and SOURCE_RE.search("." + _text(m.child_by_field_name("name")) + "("):
                        src_lines.append(m.start_point[0] + 1)
            tainted = bool(src_lines)
            if needs_flow and method is not None:   # đối số của điểm nguy hiểm có dính dữ liệu người dùng không
                arg_nodes = _args(node)
                tv = _tainted_vars(method)
                tainted = any(_has_source(a) or (_identifiers(a) & tv) for a in arg_nodes) if arg_nodes else False
            score = (2.0 if needs_flow else 1.0) + (1.0 if tainted else 0.0) + (0.5 if weak else 0.0)
            routes.append(Route(cwe=cwe, label=label, file=rel, line=node.start_point[0] + 1, api=api, weak=weak, flow=needs_flow,
                                entry=None, entry_kind=None, path=[], hops=0, tainted=tainted,
                                source_lines=sorted(set(src_lines)), score=score))
    routes.sort(key=lambda r: -r.score)
    return routes


def method_span(path: str | Path, line: int) -> tuple[int, int, list[str]]:
    """Dòng bắt đầu, kết thúc (đánh số từ 1) và nội dung của phương thức Java chứa `line`; không thấy thì lấy cả tệp."""
    src = Path(path).read_bytes()
    lines = src.decode("utf-8", "replace").splitlines()
    best = None
    for n in _walk(_PARSER.parse(src).root_node):
        if n.type in ("method_declaration", "constructor_declaration") and n.start_point[0] + 1 <= line <= n.end_point[0] + 1:
            if best is None or (n.end_point[0] - n.start_point[0]) < (best.end_point[0] - best.start_point[0]):
                best = n
    if best is None:
        return 1, len(lines), lines
    return best.start_point[0] + 1, best.end_point[0] + 1, lines[best.start_point[0]:best.end_point[0] + 1]


def method_with_callees_spans(path: str | Path, line: int, max_callees: int = 4) -> list[tuple[int, int, list[str]]]:
    """Trích phương thức Java chứa `line` cùng các phương thức phụ cùng tệp mà nó gọi (ngữ cảnh liên hàm)."""
    src = Path(path).read_bytes()
    lines = src.decode("utf-8", "replace").splitlines()
    root = _PARSER.parse(src).root_node
    methods: list[Node] = []
    best = None
    for n in _walk(root):
        if n.type in ("method_declaration", "constructor_declaration"):
            methods.append(n)
            if n.start_point[0] + 1 <= line <= n.end_point[0] + 1:
                if best is None or (n.end_point[0] - n.start_point[0]) < (best.end_point[0] - best.start_point[0]):
                    best = n
    if best is None:
        return [(1, len(lines), lines)]

    spans: list[tuple[int, int, list[str]]] = [
        (best.start_point[0] + 1, best.end_point[0] + 1, lines[best.start_point[0]:best.end_point[0] + 1])
    ]
    called_names = {
        _text(x.child_by_field_name("name"))
        for x in _walk(best)
        if x.type == "method_invocation"
    }
    added = 0
    for m in methods:
        if m is best or added >= max_callees:
            continue
        mname = _text(m.child_by_field_name("name"))
        if mname in called_names:
            spans.append((m.start_point[0] + 1, m.end_point[0] + 1, lines[m.start_point[0]:m.end_point[0] + 1]))
            added += 1
    return spans
