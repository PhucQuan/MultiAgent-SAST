"""Dynamic Skill Registry indexing local Aegis skills and external security audit skill packs.

Security boundary:
- Reads Markdown skill files only; never executes external scripts or hooks.
- Filters out purely offensive/exploitation-only skills from automated agent selection,
  focusing on defensive static analysis, architecture recon, insecure defaults, variant analysis,
  business-logic review, and multi-step false-positive verification.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

PACK_LABELS: dict[str, str] = {
    "aegis-core": "Aegis Core",
    "trailofbits-skills": "Trail of Bits",
    "anthropic-security-review": "Anthropic Security",
    "cloudflare-security-audit": "Cloudflare Audit",
    "find-cve-agent": "Find-CVE Agent",
    "claude-bughunter": "Claude BugHunter",
}

_OFFENSIVE_NAME_BLOCK = ("exploit-gen", "weaponize", "reverse-shell", "payload-delivery", "ransomware")


@dataclass
class SkillEntry:
    id: str
    name: str
    pack: str
    pack_label: str
    description: str
    path: str
    tags: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "pack": self.pack,
            "pack_label": self.pack_label,
            "description": self.description,
            "path": self.path,
            "tags": self.tags,
        }


def _parse_frontmatter(text: str) -> tuple[str | None, str | None]:
    name, desc = None, None
    m = re.match(r"^---\s*\n(.*?)\n---", text, flags=re.DOTALL)
    if m:
        block = m.group(1)
        nm = re.search(r"^name\s*:\s*['\"]?(.+?)['\"]?\s*$", block, flags=re.MULTILINE)
        dm = re.search(r"^description\s*:\s*['\"]?(.+?)['\"]?\s*$", block, flags=re.MULTILINE)
        if nm:
            name = nm.group(1).strip()
        if dm:
            desc = dm.group(1).strip()
    if not desc:
        for line in text.splitlines():
            clean = line.strip()
            if clean and not clean.startswith(("#", "---", "name:", "description:", "```")):
                desc = clean[:220]
                break
    return name, desc


def _infer_tags(name: str, desc: str) -> list[str]:
    blob = f"{name} {desc}".lower()
    tag_map = {
        "fp-check": ("false positive", "fp-check", "fp ", "triage", "verifier", "verify"),
        "static-analysis": ("semgrep", "codeql", "static", "ast", "taint", "sarif"),
        "context-recon": ("context", "architecture", "recon", "surface", "map"),
        "insecure-defaults": ("default", "sharp-edge", "footgun", "config", "secret"),
        "injection": ("sql", "command", "rce", "injection", "xss", "ssrf", "traversal", "deserial"),
        "business-logic": ("auth", "idor", "access control", "logic", "privilege", "race"),
        "remediation": ("fix", "patch", "remediat", "mitigat"),
    }
    return [tag for tag, kws in tag_map.items() if any(kw in blob for kw in kws)]


def discover_skills(root: Path | None = None) -> list[SkillEntry]:
    """Scan skills/ and refs/external_skills/ for SKILL.md and curated audit prompt docs."""
    base = Path(root or ROOT)
    entries: list[SkillEntry] = []
    seen_ids: set[str] = set()

    def add_md(md_path: Path, pack: str) -> None:
        try:
            text = md_path.read_text(encoding="utf-8", errors="replace")[:8000]
        except OSError:
            return
        fm_name, fm_desc = _parse_frontmatter(text)
        raw_name = fm_name or (md_path.parent.name if md_path.name.lower() == "skill.md" else md_path.stem)
        slug = re.sub(r"[^a-z0-9._-]", "-", raw_name.lower()).strip("-") or "skill"
        if any(bad in slug for bad in _OFFENSIVE_NAME_BLOCK):
            return
        sid = f"{pack}/{slug}"
        if sid in seen_ids:
            return
        seen_ids.add(sid)
        rel = str(md_path.relative_to(base)).replace("\\", "/")
        desc = (fm_desc or f"Security audit skill from {PACK_LABELS.get(pack, pack)}.").strip()
        entries.append(
            SkillEntry(
                id=sid,
                name=raw_name,
                pack=pack,
                pack_label=PACK_LABELS.get(pack, pack),
                description=desc[:260],
                path=rel,
                tags=_infer_tags(raw_name, desc),
            )
        )

    # 1. Local Aegis core skills
    local_dir = base / "skills"
    if local_dir.is_dir():
        for md in sorted(local_dir.rglob("SKILL.md")):
            add_md(md, "aegis-core")

    # 2. External cloned skill packs
    ext_dir = base / "refs" / "external_skills"
    if ext_dir.is_dir():
        for pack_dir in sorted(ext_dir.iterdir()):
            if not pack_dir.is_dir():
                continue
            pack = pack_dir.name
            found_any = False
            for md in sorted(pack_dir.rglob("SKILL.md")):
                add_md(md, pack)
                found_any = True
            # Some repos (like anthropic-security-review) store commands/prompts as *.md without SKILL.md
            if not found_any:
                for sub in ("commands", "skills", "prompts", ".claude"):
                    sub_dir = pack_dir / sub
                    if sub_dir.is_dir():
                        for md in sorted(sub_dir.rglob("*.md")):
                            add_md(md, pack)
                            found_any = True
                if not found_any and (pack_dir / "README.md").is_file():
                    add_md(pack_dir / "README.md", pack)

    return entries


def summarize_packs(skills: list[SkillEntry]) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for s in skills:
        counts[s.pack] = counts.get(s.pack, 0) + 1
    order = list(PACK_LABELS.keys())
    packs = sorted(counts.keys(), key=lambda p: (order.index(p) if p in order else 99, p))
    return [
        {"id": p, "label": PACK_LABELS.get(p, p), "count": counts[p]}
        for p in packs
    ]


def select_skills_for_objective(
    prompt: str,
    *,
    packs: list[str] | None = None,
    limit: int = 6,
    root: Path | None = None,
) -> list[SkillEntry]:
    """Select the highest-relevance defensive audit skills for an autonomous run."""
    all_skills = discover_skills(root)
    if packs:
        allowed = set(packs)
        pool = [s for s in all_skills if s.pack in allowed]
    else:
        pool = all_skills

    tokens = set(re.findall(r"[a-z0-9_-]{3,}", prompt.lower()))
    priority_names = {
        "audit-context-building": 5,
        "fp-check": 5,
        "static-analysis": 4,
        "sharp-edges": 4,
        "insecure-defaults": 4,
        "semgrep-rule-creator": 3,
        "security-audit": 4,
        "aegis-sast-agent": 3,
        "aegis-sast-triage": 3,
    }

    scored: list[tuple[int, SkillEntry]] = []
    for s in pool:
        score = priority_names.get(s.name.lower(), 0)
        blob = f"{s.name} {s.description} {' '.join(s.tags)}".lower()
        for tok in tokens:
            if tok in blob:
                score += 2
        if score > 0:
            scored.append((score, s))

    scored.sort(key=lambda pair: (-pair[0], pair[1].pack, pair[1].name))
    # Ensure diversity across packs when multiple packs are active
    picked: list[SkillEntry] = []
    per_pack: dict[str, int] = {}
    for _, s in scored:
        if len(picked) >= limit:
            break
        if per_pack.get(s.pack, 0) >= 2 and len(scored) > limit:
            continue
        picked.append(s)
        per_pack[s.pack] = per_pack.get(s.pack, 0) + 1
    return picked or pool[:limit]
