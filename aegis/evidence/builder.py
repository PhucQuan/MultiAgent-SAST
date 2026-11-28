"""Evidence Builder (deterministic, không gọi LLM).

Mỗi Evidence có `ref` kiểm chứng được ("file:a-b"); tầng triage dùng tập ref này để
bác bỏ lập luận trích dẫn bằng chứng không tồn tại.
"""
from __future__ import annotations

import ast
import re
from functools import lru_cache
from pathlib import Path

from ..ir.models import Evidence, EvidencePack, Finding

SANITIZER_HINTS = re.compile(
    r"\b(escape|quote|sanitize|sanitise|html\.escape|shlex\.quote|parameterized|bindparam|"
    r"realpath|abspath|secure_filename|is_relative_to|startswith|fullmatch|allowlist|whitelist|"
    r"PreparedStatement|setString|ESAPI|encodeFor\w+)\b", re.I)


@lru_cache(maxsize=4096)
def _lines_cached(path: str, mtime_ns: int) -> tuple[str, ...]:
    return tuple(Path(path).read_text(encoding="utf-8", errors="replace").splitlines())


def _py_lines(p: Path) -> tuple[str, ...]:
    return _lines_cached(str(p), p.stat().st_mtime_ns)


def _resolve_inside(root: Path, rel: str) -> Path | None:
    """Đường dẫn trong cảnh báo có thể do công cụ ngoài sinh ra: chỉ chấp nhận file nằm trong thư mục dự án."""
    root_r = root.resolve()
    cand = Path(rel) if Path(rel).is_absolute() else root / rel
    try:
        cand = cand.resolve()
    except OSError:
        return None
    if cand.is_file() and (cand == root_r or root_r in cand.parents):
        return cand
    return None


def _read(root: Path, rel: str) -> list[str] | None:
    p = _resolve_inside(root, rel)
    if p is None:
        return None
    try:
        return list(_py_lines(p))
    except OSError:
        return None


def code_slice(lines: list[str], line: int, radius: int = 12) -> tuple[int, int, str]:
    a, b = max(1, line - radius), min(len(lines), line + radius)
    body = "\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, b + 1))
    return a, b, body


def enclosing_function(src: str, line: int) -> tuple[int, int, str] | None:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    best = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= (n.end_lineno or n.lineno):
            if best is None or n.lineno >= best.lineno:
                best = n
    return (best.lineno, best.end_lineno or best.lineno, best.name) if best else None


def find_callers(root: Path, func: str, limit: int = 5) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    pat = re.compile(rf"\b{re.escape(func)}\s*\(")
    for p in root.rglob("*.py"):
        if any(part in {".venv", "node_modules", "__pycache__", ".git"} for part in p.parts):
            continue
        try:
            for i, text in enumerate(_py_lines(p), 1):
                if pat.search(text) and not text.lstrip().startswith(("def ", "#")):
                    out.append((str(p.relative_to(root)), i))
                    if len(out) >= limit:
                        return out
        except OSError:
            continue
    return out


def build_evidence(finding: Finding, root: str | Path, radius: int = 12, dataflow: bool = False) -> EvidencePack:
    root = Path(root)
    pack = EvidencePack(finding_id=finding.id)
    lines = _read(root, finding.file)
    if lines is None:
        return pack
    a, b, body = code_slice(lines, finding.line, radius)
    pack.items.append(Evidence(kind="code_slice", ref=f"{finding.file}:{a}-{b}", content=body))

    src = "\n".join(lines)
    if dataflow and finding.file.endswith(".py"):
        from .slice import slice_evidence
        ev = slice_evidence(finding.file, src, finding.line)
        if ev:
            pack.items.append(ev)
    fn = enclosing_function(src, finding.line) if finding.file.endswith(".py") else None
    if fn:
        fa, fb, name = fn
        if (fa, fb) != (a, b) and fb - fa <= 80:
            _, _, fbody = code_slice(lines, (fa + fb) // 2, (fb - fa) // 2 + 1)
            pack.items.append(Evidence(kind="code_slice", ref=f"{finding.file}:{fa}-{fb}", content=fbody))
        for cf, cl in find_callers(root, name):
            clines = _read(root, cf)
            if clines:
                ca, cb, cbody = code_slice(clines, cl, 4)
                pack.items.append(Evidence(kind="call_path", ref=f"{cf}:{ca}-{cb}", content=cbody))

    hits = [(i, text.strip()) for i, text in enumerate(lines[a - 1 : b], a) if SANITIZER_HINTS.search(text)]
    if hits:
        pack.items.append(Evidence(
            kind="sanitizer", ref=f"{finding.file}:{hits[0][0]}-{hits[-1][0]}",
            content="\n".join(f"{i}: {t}" for i, t in hits)))
    return pack
