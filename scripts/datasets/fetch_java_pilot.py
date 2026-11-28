"""Chọn 20 CVE Java từ CWE-Bench-Java theo quy tắc cố định và tải mã có lỗi và đã vá.
Quy tắc thay thế (ghi trước khi chạy hệ thống): CVE không tải được thì lấy ứng viên kế tiếp cùng CWE theo thứ tự xáo trộn seed 2027.
"""
import csv
import json
import random
import subprocess
from pathlib import Path

SRC = Path(r"D:\aegis_work\datasets\iris\data\project_info.csv")
ROOT = Path(r"D:\aegis_work\datasets\cwe_bench_java_pilot")
QUOTA = {"CWE-022": 6, "CWE-079": 5, "CWE-094": 3, "CWE-078": 3, "CWE-502": 2, "CWE-611": 1}
rng = random.Random(2027)
rows = list(csv.DictReader(open(SRC, encoding="utf-8")))
ROOT.mkdir(parents=True, exist_ok=True)
def git(*a, cwd):
    try:
        return subprocess.run(["git", "-c", "core.symlinks=false", "-c", "core.longpaths=true", *a], cwd=cwd,
                              capture_output=True, text=True, timeout=1200)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(a, 1, "", "timeout")
def fetch(r):
    d = ROOT / r["project_slug"]
    if (d / "fixed").is_dir() and (d / "vulnerable").is_dir() and any((d / "fixed").iterdir()):
        return "ok"
    repo = d / "repo"; repo.mkdir(parents=True, exist_ok=True)
    if not (repo / ".git").exists():
        git("init", "-q", cwd=repo); git("remote", "add", "origin", r["github_url"] + ".git", cwd=repo)
    fix = r["fix_commit_ids"].split(";")[-1]
    for name, sha in (("vulnerable", r["buggy_commit_id"]), ("fixed", fix)):
        if (d / name).is_dir() and any((d / name).iterdir()):
            continue
        f = git("fetch", "-q", "--depth", "1", "origin", sha, cwd=repo)
        if f.returncode != 0:
            return f"{name}_fetch_failed: " + (f.stderr.strip() or f"exit {f.returncode}")[:200]
        w = git("worktree", "add", "-q", "-f", "--detach", str(d / name), sha, cwd=repo)
        if w.returncode != 0:
            return f"{name}_checkout_failed: " + (w.stderr.strip() or f"exit {w.returncode}")[:200]
    return "ok"
used, picked, rejected = set(), [], []
for cwe, k in QUOTA.items():
    pool = [r for r in rows if r["cwe_id"] == cwe]
    rng.shuffle(pool)
    got = 0
    for r in pool:
        if got >= k:
            break
        if r["github_url"] in used:
            continue
        st = fetch(r)
        print(r["project_slug"], cwe, st, flush=True)
        if st == "ok":
            used.add(r["github_url"]); picked.append({**r, "status": "ok"}); got += 1
        else:
            rejected.append({"slug": r["project_slug"], "reason": st})
    (ROOT / "manifest.json").write_text(json.dumps({"picked": picked, "rejected": rejected}, ensure_ascii=False, indent=1), encoding="utf-8")
print("done", len(picked), "picked;", len(rejected), "rejected")
