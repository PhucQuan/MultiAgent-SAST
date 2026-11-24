"""Tích hợp AgentGG (Apache-2.0): dùng kho 266 specialist agent làm TRI THỨC có cấu trúc.

Không sao chép nội dung: đọc trực tiếp từ thư mục agent của AgentGG lúc chạy và ghi nguồn
(slug) trong ref của evidence. Hai cách dùng:

1. Playbook: agent phù hợp nhất với finding -> evidence `doc` cho Court/Spec/Hunt
   (checklist "TP khi nào / bỏ qua khi nào" do cộng đồng AgentGG viết).
2. Regex lane: `precondition.regex.patterns` của agent chạy như một detector rẻ, bổ sung
   cho Semgrep (engine="agentgg").
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from ..context.sca import Retriever
from ..ir.models import Evidence, Finding

# Playbook AgentGG (Apache 2.0) được chép sẵn trong gói để bản clone mới cũng có tri thức tham khảo.
DEFAULT_HOME = Path(__file__).resolve().parent / "playbooks"

# Danh mục AgentGG -> CWE đại diện (chỉ để gợi ý khi finding thiếu CWE).
CATEGORY_CWE = {"injection": "CWE-89", "auth": "CWE-287", "cryptography": "CWE-327", "secrets": "CWE-798",
                "exposure": "CWE-200", "misconfiguration": "CWE-16", "logic": "CWE-840"}


@dataclass
class Playbook:
    slug: str
    name: str
    category: str
    description: str
    body: str
    patterns: list[dict] = field(default_factory=list)

    @property
    def ref(self) -> str:
        return f"agentgg:{self.category}/{self.slug}"


def _parse(path: Path, category: str) -> Playbook | None:
    text = path.read_text(encoding="utf-8", errors="replace")
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n(.*)$", text, re.S)
    if not m:
        return None
    try:
        meta = yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError:
        return None
    pats = (((meta.get("precondition") or {}).get("regex") or {}).get("patterns")) or []
    return Playbook(slug=str(meta.get("slug") or path.stem), name=str(meta.get("name") or path.stem),
                    category=category, description=str(meta.get("description") or ""),
                    body=m.group(2).strip(), patterns=[p for p in pats if isinstance(p, dict)])


class AgentGGKnowledge:
    def __init__(self, home: str | Path | None = None):
        self.home = Path(home) if home else DEFAULT_HOME
        self.playbooks: list[Playbook] = []
        if self.home.is_dir():
            for p in sorted(self.home.rglob("*.md")):
                pb = _parse(p, p.parent.name)
                if pb:
                    self.playbooks.append(pb)
        self._ret = Retriever([(pb.ref, f"{pb.name} {pb.description} {pb.slug.replace('-', ' ')}")
                               for pb in self.playbooks]) if self.playbooks else None
        self._by_ref = {pb.ref: pb for pb in self.playbooks}

    def __len__(self) -> int:
        return len(self.playbooks)

    def match(self, finding: Finding, k: int = 1, language: str | None = None) -> list[Playbook]:
        """Playbook gần finding nhất (theo rule_id, message, CWE). Lọc theo ngôn ngữ nếu biết."""
        if not self._ret:
            return []
        query = f"{finding.rule_id.replace('.', ' ').replace('-', ' ')} {finding.message} {finding.cwe}"
        out: list[Playbook] = []
        for ev in self._ret.search(query, k=k * 4):
            pb = self._by_ref[ev.ref]
            if language and not self._applies(pb, language):
                continue
            out.append(pb)
            if len(out) >= k:
                break
        return out

    @staticmethod
    def _applies(pb: Playbook, language: str) -> bool:
        exts = {"python": ".py", "java": ".java", "javascript": ".js", "typescript": ".ts", "php": ".php"}
        ext = exts.get(language, "")
        globs = [g for p in pb.patterns for g in (p.get("in") or [])]
        return not globs or not ext or any(g.endswith(ext) or g.endswith("*") for g in globs)

    def evidence(self, finding: Finding, k: int = 1, max_chars: int = 1800, language: str | None = None) -> list[Evidence]:
        return [Evidence(kind="doc", ref=pb.ref, content=f"{pb.name}\n{pb.body[:max_chars]}")
                for pb in self.match(finding, k, language)]

    # ---- Regex lane ----------------------------------------------------------
    def regex_scan(self, root: str | Path, max_files: int = 5000, max_per_rule: int = 50) -> list[Finding]:
        root = Path(root)
        cache: dict[Path, list[str]] = {}

        def lines_of(p: Path) -> list[str]:
            if p not in cache:
                cache[p] = p.read_text(encoding="utf-8", errors="replace").splitlines()
            return cache[p]

        files = [p for p in root.rglob("*") if p.is_file() and p.stat().st_size < 400_000
                 and not ({".git", "node_modules", ".venv", "__pycache__"} & set(p.parts))][:max_files]
        out: list[Finding] = []
        for pb in self.playbooks:
            n = 0
            for pat in pb.patterns:
                try:
                    rx = re.compile(pat.get("regex", ""))
                except re.error:
                    continue
                for p in files:
                    rel = p.relative_to(root).as_posix()
                    if not any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(p.name, g.replace("**/", ""))
                               for g in (pat.get("in") or ["*"])):
                        continue
                    if any(fnmatch.fnmatch(rel, g) for g in (pat.get("notIn") or [])):
                        continue
                    try:
                        for i, line in enumerate(lines_of(p), 1):
                            if rx.search(line):
                                out.append(Finding(engine="agentgg", rule_id=f"agentgg.{pb.category}.{pb.slug}",
                                                   cwe="", severity="medium", file=rel, line=i,
                                                   message=pat.get("label") or pb.name))
                                n += 1
                                if n >= max_per_rule:
                                    break
                    except OSError:
                        continue
                    if n >= max_per_rule:
                        break
        return out
