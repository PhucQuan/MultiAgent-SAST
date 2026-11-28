"""Lọc ứng viên CVE Python từ dữ liệu OSV: CWE web, có đúng một commit vá trên GitHub, có mã CVE."""
import collections
import json
import re
from pathlib import Path

SRC = Path(r"D:\aegis_work\datasets\osv_pypi\json")
OUT = Path(r"D:\aegis_work\datasets\cve_python_candidates.json")
WEB = {"CWE-22", "CWE-23", "CWE-73", "CWE-78", "CWE-77", "CWE-79", "CWE-80", "CWE-89", "CWE-94", "CWE-95", "CWE-502", "CWE-611", "CWE-918", "CWE-1336", "CWE-601"}
COMMIT = re.compile(r"https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})")
rows, skipped = [], []
for p in SRC.glob("GHSA-*.json"):
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        skipped.append(p.name)
        continue
    if d.get("withdrawn"):
        continue
    cwes = set((d.get("database_specific") or {}).get("cwe_ids") or []) & WEB
    if not cwes:
        continue
    cve = next((a for a in d.get("aliases", []) if a.startswith("CVE-")), None)
    commits = {m.groups() for r in d.get("references", []) for m in [COMMIT.search(r.get("url", ""))] if m}
    repos = {(o, n) for o, n, _ in commits}
    if not cve or len(commits) != 1 or len(repos) != 1:
        continue
    (owner, name, sha), = commits
    pkg = (d.get("affected") or [{}])[0].get("package", {}).get("name")
    rows.append({"ghsa": d["id"], "cve": cve, "cwe": sorted(cwes), "package": pkg, "repo": f"https://github.com/{owner}/{name}",
                 "fix_commit": sha, "published": d.get("published", "")[:10], "summary": d.get("summary", "")[:160],
                 "severity": (d.get("database_specific") or {}).get("severity")})
rows.sort(key=lambda r: r["published"])
OUT.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
print("candidates", len(rows), "unreadable files", len(skipped))
print("by CWE", collections.Counter(c for r in rows for c in r["cwe"]).most_common())
print("by year", sorted(collections.Counter(r["published"][:4] for r in rows).items()))
print("distinct repos", len({r["repo"] for r in rows}))
