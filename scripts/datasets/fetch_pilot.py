"""Chọn tập thí điểm 40 CVE Python theo quy tắc cố định rồi tải mã trước vá và sau vá.

Quy tắc chọn (ghi trước khi chạy hệ thống): hạn ngạch theo CWE; trong mỗi CWE lấy nửa công bố trước 2025-07-01
và nửa công bố từ 2026-03-01 (để so sánh nguy cơ mô hình đã thuộc CVE); xáo trộn với seed 2027; mỗi repo tối đa 1 CVE.
Chỉ tải hai commit: commit vá và commit cha (phiên bản có lỗi), bằng git fetch --depth 2.
"""
import json
import random
import subprocess
from pathlib import Path

CAND = Path(r"D:\aegis_work\datasets\cve_python_candidates.json")
ROOT = Path(r"D:\aegis_work\datasets\cve_python_pilot")
QUOTA = {"CWE-22": 6, "CWE-79": 6, "CWE-78": 4, "CWE-77": 2, "CWE-89": 5, "CWE-94": 4, "CWE-95": 1,
         "CWE-502": 4, "CWE-611": 2, "CWE-918": 4, "CWE-601": 2}
OLD, NEW = "2025-07-01", "2026-03-01"
rng = random.Random(2027)
rows = json.loads(CAND.read_text(encoding="utf-8"))
ROOT.mkdir(parents=True, exist_ok=True)
def git(*a, cwd):
    try:
        return subprocess.run(["git", "-c", "core.symlinks=false", "-c", "core.longpaths=true", *a], cwd=cwd,
                              capture_output=True, text=True, timeout=900)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(a, 1, "", "timeout")
def fetch(r):
    d = ROOT / r["ghsa"]
    if (d / "fixed").is_dir() and (d / "vulnerable").is_dir() and any((d / "vulnerable").iterdir()):
        return "ok"
    repo = d / "repo"; repo.mkdir(parents=True, exist_ok=True)
    if not (repo / ".git").exists():
        git("init", "-q", cwd=repo); git("remote", "add", "origin", r["repo"] + ".git", cwd=repo)
    f = git("fetch", "-q", "--depth", "2", "origin", r["fix_commit"], cwd=repo)
    if f.returncode != 0:
        return "fetch_failed: " + (f.stderr.strip() or f"exit {f.returncode}")[:200]
    for name, ref in (("fixed", "FETCH_HEAD"), ("vulnerable", "FETCH_HEAD~1")):
        if (d / name).is_dir():
            continue
        w = git("worktree", "add", "-q", "--detach", str(d / name), ref, cwd=repo)
        if w.returncode != 0:
            return f"{name}_failed: " + (w.stderr.strip() or f"exit {w.returncode}")[:200]
    return "ok"
# Quy tắc thay thế (ghi trước khi chạy hệ thống): CVE không tải được trên Windows thì lấy ứng viên kế tiếp cùng tầng
used_repo, picked, rejected = set(), [], []
for cwe, q in QUOTA.items():
    pool = [r for r in rows if r["cwe"][0] == cwe]
    for era, cond, k in (("old", lambda r: r["published"] < OLD, q - q // 2), ("new", lambda r: r["published"] >= NEW, q // 2)):
        cands = [r for r in pool if cond(r)]
        rng.shuffle(cands)
        got = 0
        for r in cands:
            if got >= k:
                break
            if r["repo"] in used_repo:
                continue
            st = fetch(r)
            print(r["ghsa"], r["cve"], cwe, era, st, flush=True)
            if st == "ok":
                used_repo.add(r["repo"]); picked.append({**r, "era": era, "target_cwe": cwe, "status": "ok"}); got += 1
            else:
                rejected.append({"ghsa": r["ghsa"], "reason": st})
        (ROOT / "manifest.json").write_text(json.dumps({"picked": picked, "rejected": rejected}, ensure_ascii=False, indent=1), encoding="utf-8")
print("done", len(picked), "picked;", len(rejected), "rejected")
