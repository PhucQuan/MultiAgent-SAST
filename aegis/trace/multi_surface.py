"""Bề mặt mã nguồn đa ngôn ngữ (Java và PHP) không cần biên dịch.

Thiết kế lấy cảm hứng từ Tabby (đồ thị lời gọi ngược từ điểm nguy hiểm cho Java) và LLMDFA
(phân tích không cần biên dịch cho kho mã thiếu phụ thuộc).
- Java: dùng tree-sitter-java để trích xuất lớp, phương thức, annotation điểm vào web, lời gọi và sink.
- PHP: bộ phân tích cấu trúc theo khối dấu ngoặc và biểu thức chính quy (không cần cài thêm gói ngoài),
  nhận diện điểm vào ($_GET/$_POST/$_REQUEST/Controller), lớp/hàm, lời gọi liên tệp và sink phổ biến.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import tree_sitter_java
from tree_sitter import Language, Node, Parser

from .surface import SKIP_DIRS

_JAVA_PARSER = Parser(Language(tree_sitter_java.language()))

# ---- Danh mục điểm vào và sink thực tế (Java) -----------------------------------------------------------
_JAVA_ENTRY_ANNOTATIONS = (
    "RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
    "Path", "GET", "POST", "PUT", "DELETE", "WebServlet", "MessageMapping",
)
_JAVA_ENTRY_METHODS = {"doGet", "doPost", "doPut", "doDelete", "service", "execute"}
_JAVA_SOURCE_RE = re.compile(
    r"\.(getParameter|getParameterValues|getParameterMap|getHeader|getHeaders|getCookies|"
    r"getQueryString|getInputStream|getReader|getRequestURI|getPathInfo|getOriginalFilename)\s*\("
    r"|@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)\b"
)

# (cwe, label, method_names, object_hint_regex_or_None)
_JAVA_METHOD_SINKS: list[tuple[str, str, set[str], re.Pattern[str] | None]] = [
    ("CWE-78", "OS command execution", {"exec"}, re.compile(r"runtime|getruntime", re.I)),
    ("CWE-502", "Java deserialization", {"readObject", "readUnshared"}, re.compile(r"objectinput|xmldecoder|ois|in", re.I)),
    ("CWE-502", "Fastjson/Jackson/YAML unsafe deserialization", {"parseObject", "parse", "enableDefaultTyping", "activateDefaultTyping", "load"}, re.compile(r"json|yaml|mapper", re.I)),
    ("CWE-917", "JNDI / SpEL / OGNL expression injection", {"lookup", "parseExpression", "getValue", "setValue", "eval"}, re.compile(r"context|jndi|spel|expression|ognl|scriptengine|engine", re.I)),
    ("CWE-89", "SQL execution", {"executeQuery", "execute", "executeUpdate", "prepareCall", "addBatch", "createNativeQuery", "queryForObject", "queryForList"}, None),
    ("CWE-22", "File path operation", {"newInputStream", "newOutputStream", "readAllBytes", "readString", "writeString", "copy", "delete", "transferTo"}, re.compile(r"files|path|file|multipart", re.I)),
    ("CWE-918", "Outbound HTTP / SSRF", {"openConnection", "openStream", "getForObject", "postForObject", "exchange"}, re.compile(r"url|http|resttemplate|webclient|client", re.I)),
    ("CWE-611", "XML parsing / XXE", {"parse", "unmarshal", "read"}, re.compile(r"documentbuilder|saxparser|xmlreader|jaxb|saxbuilder|xmlinput", re.I)),
    ("CWE-79", "Direct response write / XSS", {"print", "println", "write"}, re.compile(r"getwriter|getoutputstream|response|out", re.I)),
]
_JAVA_NEW_SINKS: dict[str, tuple[str, str]] = {
    "ProcessBuilder": ("CWE-78", "OS command execution"),
    "File": ("CWE-22", "File path construction"),
    "FileInputStream": ("CWE-22", "File read"),
    "FileOutputStream": ("CWE-22", "File write"),
    "FileReader": ("CWE-22", "File read"),
    "FileWriter": ("CWE-22", "File write"),
    "ObjectInputStream": ("CWE-502", "Java deserialization"),
    "XMLDecoder": ("CWE-502", "XMLDecoder deserialization"),
    "URL": ("CWE-918", "URL construction / SSRF"),
}

# ---- Danh mục điểm vào và sink thực tế (PHP) ------------------------------------------------------------
_PHP_SOURCE_RE = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|->(?:input|query|post|get|header|cookie|file)\s*\("
)
_PHP_SINK_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("CWE-502", "PHP unsafe unserialize", re.compile(r"\bunserialize\s*\(", re.I)),
    ("CWE-94", "PHP dynamic code execution", re.compile(r"\b(?:eval|assert|create_function|call_user_func|call_user_func_array)\s*\(", re.I)),
    ("CWE-78", "PHP OS command execution", re.compile(r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(", re.I)),
    ("CWE-22", "PHP file inclusion / path operation", re.compile(r"\b(?:include|include_once|require|require_once|file_get_contents|file_put_contents|readfile|fopen|unlink|move_uploaded_file|copy|rename)\s*[\(\s]", re.I)),
    ("CWE-89", "PHP SQL query execution", re.compile(r"(?:\b(?:mysqli_query|mysql_query|pg_query)\s*\(|->(?:query|exec|select|statement)\s*\(|DB::(?:raw|select|statement)\s*\()", re.I)),
    ("CWE-918", "PHP outbound HTTP / SSRF", re.compile(r"\b(?:curl_exec|curl_setopt|fsockopen)\s*\(", re.I)),
    ("CWE-611", "PHP XML parsing / XXE", re.compile(r"\b(?:simplexml_load_string|simplexml_load_file|loadXML)\s*\(", re.I)),
    ("CWE-79", "PHP unescaped output / XSS", re.compile(r"\b(?:echo|print)\s+[^;]*\$_(?:GET|POST|REQUEST|COOKIE)", re.I)),
]
_PHP_CLASS_RE = re.compile(r"^\s*(?:abstract\s+|final\s+)?class\s+([A-Za-z_]\w*)")
_PHP_FUNC_RE = re.compile(r"^\s*(?:(?:public|protected|private|static|final|abstract)\s+)*function\s+&?\s*([A-Za-z_]\w*)\s*\(([^)]*)\)")
_PHP_CALL_RE = re.compile(r"(?:\$(?:this|\w+)->|([A-Za-z_]\w*)::|\b)([A-Za-z_]\w*)\s*\(")
_PHP_KEYWORDS = {
    "if", "else", "elseif", "for", "foreach", "while", "switch", "catch", "function", "return",
    "array", "isset", "empty", "unset", "list", "echo", "print", "new", "match", "fn",
}


@dataclass
class MultiSink:
    cwe: str
    label: str
    file: str
    line: int
    api: str
    func_id: str
    language: str
    snippet: str = ""


@dataclass
class MultiCall:
    line: int
    callee_name: str
    callees: list[str] = field(default_factory=list)
    ambiguous: bool = False


@dataclass
class MultiFunc:
    id: str
    language: str
    file: str
    qual: str
    name: str
    line: int
    end: int
    params: list[str] = field(default_factory=list)
    class_name: str | None = None
    entry_kind: str | None = None
    annotations: list[str] = field(default_factory=list)
    source_lines: list[int] = field(default_factory=list)
    calls: list[MultiCall] = field(default_factory=list)
    sinks: list[MultiSink] = field(default_factory=list)
    body: str = ""


def _jtext(n: Node | None) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _jwalk(n: Node):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _j_annotations(n: Node) -> list[str]:
    out: list[str] = []
    for c in n.children:
        if c.type == "modifiers":
            for m in c.children:
                if m.type in ("marker_annotation", "annotation"):
                    out.append(_jtext(m))
    return out


def _j_params(n: Node) -> list[str]:
    p = n.child_by_field_name("parameters")
    if p is None:
        return []
    out: list[str] = []
    for c in p.children:
        if c.type in ("formal_parameter", "spread_parameter"):
            nm = c.child_by_field_name("name")
            if nm is not None:
                out.append(_jtext(nm))
    return out


def _j_args_non_literal(call: Node) -> bool:
    args_node = call.child_by_field_name("arguments")
    if args_node is None:
        return False
    args = [c for c in args_node.children if c.is_named]
    if not args:
        return False
    return any(a.type not in ("string_literal", "decimal_integer_literal", "true", "false", "null_literal") for a in args)


class MultiSurface:
    """Bề mặt mã nguồn liên tệp cho Java và PHP (không cần biên dịch)."""

    def __init__(self, root: str | Path, languages: tuple[str, ...] = ("java", "php"), max_files: int = 3000):
        self.root = Path(root)
        self.languages = tuple(lang.lower() for lang in languages)
        self.max_files = max_files
        self.funcs: dict[str, MultiFunc] = {}
        self.sinks: list[MultiSink] = []
        self._by_name: dict[str, list[MultiFunc]] = defaultdict(list)
        self._by_class_method: dict[tuple[str, str], list[MultiFunc]] = defaultdict(list)
        self._callers: dict[str, list[str]] = defaultdict(list)
        self.stats: dict[str, Any] = {
            "java_files": 0, "php_files": 0, "functions": 0, "entries": 0,
            "sinks": 0, "resolved_calls": 0, "unresolved_calls": 0,
        }
        self._build()

    def _build(self) -> None:
        count = 0
        for p in sorted(self.root.rglob("*")):
            if count >= self.max_files:
                break
            if not p.is_file() or (SKIP_DIRS & set(p.relative_to(self.root).parts)):
                continue
            ext = p.suffix.lower()
            if ext == ".java" and "java" in self.languages:
                self._index_java(p)
                self.stats["java_files"] += 1
                count += 1
            elif ext in (".php", ".phtml", ".inc") and "php" in self.languages:
                self._index_php(p)
                self.stats["php_files"] += 1
                count += 1

        self._resolve_calls()
        self.stats["functions"] = len(self.funcs)
        self.stats["entries"] = sum(1 for f in self.funcs.values() if f.entry_kind or f.source_lines)
        self.stats["sinks"] = len(self.sinks)

    def _register_func(self, fn: MultiFunc) -> None:
        self.funcs[fn.id] = fn
        self._by_name[fn.name].append(fn)
        if fn.class_name:
            self._by_class_method[(fn.class_name, fn.name)].append(fn)

    # ---- Java (tree-sitter-java) ------------------------------------------------------------------------
    def _index_java(self, path: Path) -> None:
        rel = path.relative_to(self.root).as_posix()
        raw = path.read_bytes()
        lines = raw.decode("utf-8", "replace").splitlines()
        tree = _JAVA_PARSER.parse(raw)

        for cls in _jwalk(tree.root_node):
            if cls.type not in ("class_declaration", "interface_declaration", "enum_declaration"):
                continue
            cls_name = _jtext(cls.child_by_field_name("name")) or path.stem
            cls_anns = _j_annotations(cls)
            body = cls.child_by_field_name("body")
            if body is None:
                continue
            for member in body.children:
                if member.type not in ("method_declaration", "constructor_declaration"):
                    continue
                name = _jtext(member.child_by_field_name("name")) or cls_name
                start = member.start_point[0] + 1
                end = member.end_point[0] + 1
                qual = f"{cls_name}.{name}"
                fid = f"{rel}::{qual}:{start}"
                anns = cls_anns + _j_annotations(member)
                body_text = "\n".join(lines[start - 1 : end])
                entry_kind = None
                if any(any(a in ann for a in _JAVA_ENTRY_ANNOTATIONS) for ann in anns):
                    entry_kind = "route"
                elif name in _JAVA_ENTRY_METHODS:
                    entry_kind = "servlet"

                src_lines: list[int] = []
                for idx in range(start, end + 1):
                    if _JAVA_SOURCE_RE.search(lines[idx - 1]):
                        src_lines.append(idx)

                fn = MultiFunc(
                    id=fid, language="java", file=rel, qual=qual, name=name,
                    line=start, end=end, params=_j_params(member), class_name=cls_name,
                    entry_kind=entry_kind, annotations=anns, source_lines=src_lines, body=body_text,
                )
                self._scan_java_method(member, fn, lines)
                self._register_func(fn)

    def _scan_java_method(self, member: Node, fn: MultiFunc, lines: list[str]) -> None:
        for n in _jwalk(member):
            if n.type == "method_invocation":
                mname = _jtext(n.child_by_field_name("name"))
                obj = _jtext(n.child_by_field_name("object"))
                line = n.start_point[0] + 1
                if mname:
                    fn.calls.append(MultiCall(line=line, callee_name=mname))
                full = f"{obj}.{mname}" if obj else mname
                for cwe, label, names, hint in _JAVA_METHOD_SINKS:
                    if mname in names and (hint is None or hint.search(obj or full)):
                        if cwe in ("CWE-89", "CWE-22", "CWE-79") and not _j_args_non_literal(n):
                            continue
                        sk = MultiSink(
                            cwe=cwe, label=label, file=fn.file, line=line, api=full,
                            func_id=fn.id, language="java",
                            snippet=lines[line - 1].strip() if 1 <= line <= len(lines) else "",
                        )
                        fn.sinks.append(sk)
                        self.sinks.append(sk)
                        break
            elif n.type == "object_creation_expression":
                typ = _jtext(n.child_by_field_name("type")).split(".")[-1].split("<")[0]
                line = n.start_point[0] + 1
                if typ in _JAVA_NEW_SINKS and _j_args_non_literal(n):
                    cwe, label = _JAVA_NEW_SINKS[typ]
                    sk = MultiSink(
                        cwe=cwe, label=label, file=fn.file, line=line, api=f"new {typ}",
                        func_id=fn.id, language="java",
                        snippet=lines[line - 1].strip() if 1 <= line <= len(lines) else "",
                    )
                    fn.sinks.append(sk)
                    self.sinks.append(sk)

    # ---- PHP (brace-aware structural parser) ------------------------------------------------------------
    def _index_php(self, path: Path) -> None:
        rel = path.relative_to(self.root).as_posix()
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        n_lines = len(lines)
        cur_class: str | None = None
        class_brace_depth = 0
        brace_depth = 0
        claimed_lines: set[int] = set()

        i = 0
        while i < n_lines:
            line_text = lines[i]
            cm = _PHP_CLASS_RE.match(line_text)
            if cm:
                cur_class = cm.group(1)
                class_brace_depth = brace_depth + line_text.count("{") - line_text.count("}")

            fm = _PHP_FUNC_RE.match(line_text)
            if fm:
                fname = fm.group(1)
                params = [p.strip() for p in fm.group(2).split(",") if p.strip()]
                start = i + 1
                end = self._find_php_block_end(lines, i)
                qual = f"{cur_class}.{fname}" if cur_class else fname
                fid = f"{rel}::{qual}:{start}"
                body_lines = lines[start - 1 : end]
                src_lines = [start + off for off, ln in enumerate(body_lines) if _PHP_SOURCE_RE.search(ln)]
                entry_kind = None
                if cur_class and re.search(r"controller|action|endpoint|api|handler", cur_class, re.I):
                    entry_kind = "controller"
                elif src_lines:
                    entry_kind = "source"

                fn = MultiFunc(
                    id=fid, language="php", file=rel, qual=qual, name=fname,
                    line=start, end=end, params=params, class_name=cur_class,
                    entry_kind=entry_kind, source_lines=src_lines, body="\n".join(body_lines),
                )
                self._scan_php_body(fn, lines, start, end)
                self._register_func(fn)
                claimed_lines.update(range(start, end + 1))
                i = end
                continue

            brace_depth += line_text.count("{") - line_text.count("}")
            if cur_class and brace_depth < class_brace_depth:
                cur_class = None
            i += 1

        # Top-level PHP script (rất phổ biến trong PHP cổ điển và lỗ hổng thực tế)
        top_lines = [idx for idx in range(1, n_lines + 1) if idx not in claimed_lines]
        if top_lines:
            top_text = "\n".join(lines[idx - 1] for idx in top_lines)
            src_lines = [idx for idx in top_lines if _PHP_SOURCE_RE.search(lines[idx - 1])]
            fn = MultiFunc(
                id=f"{rel}::<script>:1", language="php", file=rel, qual="<script>", name="<script>",
                line=1, end=n_lines, entry_kind="script" if src_lines else None,
                source_lines=src_lines, body=top_text,
            )
            self._scan_php_lines(fn, lines, top_lines)
            if fn.sinks or fn.calls or fn.source_lines:
                self._register_func(fn)

    @staticmethod
    def _find_php_block_end(lines: list[str], start_idx: int) -> int:
        depth = 0
        opened = False
        for idx in range(start_idx, len(lines)):
            s = lines[idx]
            depth += s.count("{")
            if "{" in s:
                opened = True
            depth -= s.count("}")
            if opened and depth <= 0:
                return idx + 1
            if not opened and ";" in s and idx > start_idx:
                return idx + 1
        return len(lines)

    def _scan_php_body(self, fn: MultiFunc, lines: list[str], start: int, end: int) -> None:
        self._scan_php_lines(fn, lines, list(range(start, end + 1)))

    def _scan_php_lines(self, fn: MultiFunc, lines: list[str], line_nums: list[int]) -> None:
        for lno in line_nums:
            text = lines[lno - 1]
            stripped = text.strip()
            if stripped.startswith(("//", "#", "/*", "*")):
                continue
            for m in _PHP_CALL_RE.finditer(text):
                cname = m.group(2)
                if cname.lower() not in _PHP_KEYWORDS and cname != fn.name:
                    fn.calls.append(MultiCall(line=lno, callee_name=cname))
            for cwe, label, rx in _PHP_SINK_PATTERNS:
                m = rx.search(text)
                if m:
                    api = m.group(0).strip().rstrip("(").strip()
                    sk = MultiSink(
                        cwe=cwe, label=label, file=fn.file, line=lno, api=api,
                        func_id=fn.id, language="php", snippet=stripped,
                    )
                    fn.sinks.append(sk)
                    self.sinks.append(sk)
                    break

    # ---- Phân giải lời gọi liên tệp & đồ thị ngược (kiểu Tabby) -----------------------------------------
    def _resolve_calls(self) -> None:
        for fn in self.funcs.values():
            for cs in fn.calls:
                cands: list[MultiFunc] = []
                if fn.class_name and (fn.class_name, cs.callee_name) in self._by_class_method:
                    cands = [c for c in self._by_class_method[(fn.class_name, cs.callee_name)] if c.language == fn.language]
                if not cands:
                    cands = [c for c in self._by_name.get(cs.callee_name, []) if c.language == fn.language and c.id != fn.id]
                if not cands:
                    self.stats["unresolved_calls"] += 1
                    continue
                cs.callees = [c.id for c in cands[:6]]
                cs.ambiguous = len(cands) > 1
                self.stats["resolved_calls"] += 1
                for cid in cs.callees:
                    if fn.id not in self._callers[cid]:
                        self._callers[cid].append(fn.id)

    def callers_of(self, func_id: str) -> list[MultiFunc]:
        return [self.funcs[cid] for cid in self._callers.get(func_id, []) if cid in self.funcs]

    def backward_paths_to_entry(self, func_id: str, max_depth: int = 6, max_paths: int = 5) -> list[list[str]]:
        """Truy ngược từ hàm chứa sink về điểm vào web (entry point), tương tự cách Tabby lần chuỗi gọi."""
        if func_id not in self.funcs:
            return []
        found: list[list[str]] = []
        queue: deque[list[str]] = deque([[func_id]])
        while queue and len(found) < max_paths:
            path = queue.popleft()
            head = self.funcs[path[0]]
            if head.entry_kind or head.source_lines:
                found.append(path)
                continue
            if len(path) >= max_depth:
                continue
            for caller_id in self._callers.get(head.id, []):
                if caller_id not in path and caller_id in self.funcs:
                    queue.append([caller_id, *path])
        return found
