"""Hướng 5: SBOM + reachability (CVE chỉ báo khi hàm lỗi gọi tới được) + RAG nhỏ."""
from __future__ import annotations

import ast
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ..ir.models import Evidence, Finding

_SKIP = {".venv", "node_modules", "__pycache__", ".git"}


@dataclass
class Dep:
    name: str
    version: str
    ecosystem: str


@dataclass
class Advisory:
    id: str            # CVE-...
    package: str
    symbols: list[str]  # hàm/API bị lỗi, vd ["yaml.load"]
    cwe: str = ""
    summary: str = ""
    severity: str = "high"


def parse_sbom(root: Path) -> list[Dep]:
    deps: list[Dep] = []
    req = root / "requirements.txt"
    if req.is_file():
        for raw_line in req.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("#", "-")) or "://" in line:  # bỏ chú thích, "-r file", url
                continue
            m = re.match(r"([A-Za-z0-9_.\-]+)\s*(?:==\s*([\w.\-]+))?", line)
            if m:
                deps.append(Dep(m.group(1).lower().replace("_", "-"), m.group(2) or "", "pypi"))
    pkg = root / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        for sec in ("dependencies", "devDependencies"):
            for n, v in ((data.get(sec) if isinstance(data, dict) else None) or {}).items():
                deps.append(Dep(n, str(v).lstrip("^~"), "npm"))
    return deps


def reachable_calls(root: Path, symbol: str) -> list[tuple[str, int]]:
    """Vị trí gọi `symbol` (so khớp theo đuôi, vd yaml.load) trong code ứng dụng."""
    hits: list[tuple[str, int]] = []
    for p in root.rglob("*.py"):
        if _SKIP & set(p.parts):
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and ast.unparse(n.func) == symbol:
                hits.append((str(p.relative_to(root)), n.lineno))
    return hits


def sca_findings(root: Path, advisories: list[Advisory]) -> tuple[list[Finding], list[Advisory]]:
    """(reachable findings, advisories bị loại vì không gọi tới được = nhiễu SCA bị giảm)."""
    deps = {d.name for d in parse_sbom(root)}
    reach, dropped = [], []
    for adv in advisories:
        if adv.package.lower().replace("_", "-") not in deps:
            continue
        calls = [c for s in adv.symbols for c in reachable_calls(root, s)]
        if not calls:
            dropped.append(adv)
            continue
        f, call_line = calls[0]
        reach.append(Finding(engine="sca", rule_id=adv.id, cwe=adv.cwe, severity=adv.severity,
                             file=f, line=call_line, message=f"{adv.id}: {adv.summary}", origin="sca"))
    return reach, dropped


class Retriever:
    """TF-IDF thuần Python cho kho CWE/CVE/doc framework (không cần vector DB)."""

    def __init__(self, docs: list[tuple[str, str]]):  # (ref, text)
        self.docs = docs
        self.tok = [self._t(t) for _, t in docs]
        n = len(docs)
        df = Counter(w for toks in self.tok for w in set(toks))
        self.idf = {w: math.log((n + 1) / (c + 1)) + 1 for w, c in df.items()}

    @staticmethod
    def _t(s: str) -> list[str]:
        return re.findall(r"[a-z0-9_]+", s.lower())

    def search(self, query: str, k: int = 3) -> list[Evidence]:
        q = Counter(self._t(query))
        scored = []
        for (ref, text), toks in zip(self.docs, self.tok, strict=False):
            c = Counter(toks)
            s = sum(q[w] * c[w] * self.idf.get(w, 0) for w in q) / (1 + math.log(1 + len(toks)))
            scored.append((s, ref, text))
        return [Evidence(kind="doc", ref=r, content=t) for s, r, t in sorted(scored, reverse=True)[:k] if s > 0]
