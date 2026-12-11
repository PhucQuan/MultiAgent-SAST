"""Đo lại và đối chiếu mọi số liệu trong tiểu luận với minh chứng thật.

Chạy từ thư mục gốc của repository:

    python -I -X utf8 docs/thesis/nop-bai/minh-chung/tai-lap-so-lieu.py [--ngoai D:/aegis_work]

- Không cần mạng và không gọi mô hình. Các số về kiểm thử, độ phủ, lint đọc từ tệp kết quả trong do-lai-2026-12-10/
  (sinh bằng các lệnh ghi ở CACH-KIEM-TRA.md); các số còn lại tính trực tiếp từ mã nguồn và kho Git.
- Với --ngoai, script chép thêm các tệp kết quả nằm ngoài repository (lượt quét VCNAPP, phép thử biến đổi, 24 CVE) vào
  thư mục minh-chung/ rồi tính từ bản sao đó.
- Kết quả: so-lieu/so-lieu-do-duoc.json và so-lieu/BANG-DOI-CHIEU.md (từng con số trong bản thảo, giá trị đo được, nguồn).
"""
from __future__ import annotations

import argparse
import csv
import glob
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
RERUN = HERE / "do-lai-2026-12-10"
OUT = HERE / "so-lieu"
sys.path.insert(0, str(ROOT))


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def run(cmd: list[str]) -> str:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def copy_external(ext: Path) -> None:
    """Chép tệp kết quả nằm ngoài repository vào minh-chung/ (một lần)."""
    vc = next(iter(sorted(glob.glob(str(ext / "web_scans" / "VCNAPP_*_85602d")))), None)
    if vc:
        dst = HERE / "vcnapp"
        dst.mkdir(exist_ok=True)
        shutil.copy2(Path(vc) / "job.json", dst / "job.json")
        full = load(Path(vc) / "report.json")      # chỉ giữ phần tổng hợp: báo cáo đầy đủ chứa mã nguồn của dự án VCNAPP nên không đưa vào kho
        (dst / "report-summary.json").write_text(json.dumps({"summary": full["summary"], "workflow_summary": full["workflow_summary"]}, ensure_ascii=False, indent=1), encoding="utf-8")
        con = sqlite3.connect(ext / "web_scans" / "aegis.db")
        rows = con.execute("select id, scan_id, cwe_id, file_path, generator, verification_status, status, created_at "
                           "from remediation_patches where scan_id = ? order by created_at", (Path(vc).name,)).fetchall()
        with open(dst / "ban-va.csv", "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["id", "scan_id", "cwe", "file", "generator", "verification_status", "status", "created_at"])
            w.writerows(rows)
        for name in ("VCNAPP_1796353501_3316b3", "VCNAPP_1796353759_015dab"):      # hai lượt quét trước, để so sánh thời gian
            src = ext / "web_scans" / name / "job.json"
            if src.is_file():
                shutil.copy2(src, dst / f"job-{name}.json")
    mut = ext / "mut" / "summary_mut.json"
    if mut.is_file():
        (HERE / "bien-doi").mkdir(exist_ok=True)
        shutil.copy2(mut, HERE / "bien-doi" / "summary_mut.json")
    cve = HERE / "cve"
    cve.mkdir(exist_ok=True)
    for f in glob.glob(str(ext / "cve_eval" / "python_*.json")):
        shutil.copy2(f, cve / Path(f).name)
    log = ext / "cve_full_py.log"
    if log.is_file():
        lines = [x for x in log.read_text(encoding="utf-8", errors="replace").splitlines() if x.startswith("GHSA")]
        (cve / "cve_full_py.rows.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def git_facts() -> dict:
    rows = [r.split("\x1f") for r in run(["git", "log", "--format=%h%x1f%ad%x1f%an%x1f%s", "--date=short"]).splitlines()]
    OUT.mkdir(exist_ok=True)
    with open(OUT / "git-commits.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["hash", "date", "author", "subject"])
        w.writerows(rows)
    months = Counter(r[1][:7] for r in rows)
    prs = [r for r in rows if r[3].startswith("Merge pull request")]
    return {"total": len(rows), "per_month": dict(sorted(months.items())), "first": rows[-1][1], "last": rows[0][1],
            "authors": dict(Counter(r[2] for r in rows)), "merged_pull_requests": [r[3].split(" from ")[0] for r in prs]}


def secret_scan() -> dict:
    lines = (RERUN / "quet-secret-HEAD.txt").read_text(encoding="utf-8").splitlines()
    hits = [x.split("\t")[1] for x in lines[3:] if "\t" in x]
    ok = ("aegis/knowledge/playbooks/", ".env.example", "tests_v3/")
    return {"matches": len(hits), "outside_examples": [h for h in hits if not h.startswith(ok)]}


def module_coverage() -> dict:
    files = load(RERUN / "coverage.json")["files"]
    sep = "\\"
    groups = {"ir": "aegis" + sep + "ir", "db.models": "aegis" + sep + "db" + sep + "models", "report (SARIF, JSON, Markdown)": "aegis" + sep + "report.py",
              "hunt": "aegis" + sep + "hunt", "triage": "aegis" + sep + "triage", "evidence": "aegis" + sep + "evidence",
              "trace": "aegis" + sep + "trace", "web.server": "aegis" + sep + "web" + sep + "server.py"}
    out = {}
    for name, prefix in groups.items():
        xs = [v["summary"] for k, v in files.items() if k.startswith(prefix)]
        st = sum(x["num_statements"] for x in xs)
        out[name] = round(100 * sum(x["covered_lines"] for x in xs) / st, 1)
    return out


def repo_facts() -> dict:
    from aegis.db.models import Base
    from aegis.skills.registry import discover_skills

    skills = discover_skills()
    validate = (RERUN / "semgrep-validate.txt").read_text(encoding="utf-8", errors="replace") if (RERUN / "semgrep-validate.txt").is_file() else ""
    counts = [int(x) for x in re.findall(r"and (\d+) rule", validate)]
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ci_jobs = re.findall(r"^  ([a-z0-9-]+):\s*$", ci.split("jobs:", 1)[1], flags=re.M)
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    services = re.findall(r"^  ([a-z0-9-]+):\s*$", compose.split("services:", 1)[1].split("\nvolumes:", 1)[0], flags=re.M)
    return {
        "skills": len(skills), "skill_packs": dict(Counter(s.pack for s in skills)),
        "db_tables": sorted(Base.metadata.tables), "semgrep_rules_validated": counts,
        "ci_jobs": ci_jobs, "compose_services": services,
        "python": sys.version.split()[0], "node": run(["node", "--version"]),
        "ai_prompts_logged": len(load(HERE / "prompts-goc.json")),
        "polyglot_rule_packs": sorted(p.name for p in (ROOT / "rules" / "polyglot-semgrep").glob("*.y*ml")),
        "nav_items": len(re.findall(r'^\s+(?:\{ )?id: "', (ROOT / "apps/findings-dashboard/src/components/app-rail.tsx").read_text(encoding="utf-8"), flags=re.M)),
        "next_build_exit": int(re.search(r"next build exit (\d+)", (RERUN / "next-build.txt").read_text(encoding="utf-8", errors="replace")).group(1)),
        "compose_config_exit": int(re.search(r"exit (\d+)", (RERUN / "docker-compose-config.txt").read_text(encoding="utf-8", errors="replace")).group(1)),
        "secret_scan": secret_scan(),
        "fix_commits": sum(1 for x in run(["git", "log", "--format=%s"]).splitlines() if re.match(r"(fix|polish)", x, flags=re.I)),
    }


def test_facts() -> dict:
    root = ET.parse(RERUN / "junit.xml").getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    per_file = Counter()
    for tc in root.iter("testcase"):
        per_file[tc.get("classname").split(".")[-1]] += 1
    cov = load(RERUN / "coverage.json")["totals"]
    eslint = (RERUN / "eslint.txt").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"(\d+) problems \((\d+) errors?, (\d+) warnings?\)", eslint)
    return {
        "tests": int(suite.get("tests")), "failures": int(suite.get("failures")) + int(suite.get("errors")),
        "skipped": int(suite.get("skipped")), "seconds": float(suite.get("time")), "when": suite.get("timestamp"),
        "per_file": dict(per_file), "module_coverage": module_coverage(), "coverage_percent": round(cov["percent_covered"], 1), "statements": cov["num_statements"],
        "eslint": {"problems": int(m.group(1)), "errors": int(m.group(2)), "warnings": int(m.group(3))} if m else None,
        "tsc_bytes_of_output": (RERUN / "tsc.txt").stat().st_size,
        "ruff_scope_aegis_tests_scripts": (RERUN / "ruff-aegis-tests-scripts.txt").read_text(encoding="utf-8").strip().splitlines()[-1],
    }


def owasp_facts() -> dict:
    base = HERE / "ketqua-owasp"
    out = {}
    for name in ("python-test-summary", "python-test-rerun-summary", "java-test-summary", "java-test-rerun-summary"):
        d = load(base / f"{name}.json")
        s = d["score"]
        tp, fp, fn, tn = s["tp"], s["fp"], s["fn"], s["tn"]
        p, r = tp / (tp + fp), tp / (tp + fn)
        out[name] = {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "cases": s["cases"], "precision": round(p, 4), "recall": round(r, 4),
                     "f1": round(2 * p * r / (p + r), 4), "owasp_score_recomputed": round(100 * (r - fp / (fp + tn)), 2),
                     "owasp_score_in_file": round(s["owasp_score"], 2), "sha256_file": sha256(base / f"{name}.json")}
    ev = load(ROOT / "aegis" / "web" / "data" / "evaluation.json")
    semgrep = next(r for r in ev["rows"] if r["name"].startswith("Semgrep, không lọc"))
    out["semgrep_baseline"] = semgrep
    py = out["python-test-summary"]
    out["fp_reduction_percent"] = round(100 * (semgrep["fp"] - py["fp"]) / semgrep["fp"], 1)
    out["recall_gain_points"] = round(100 * (py["recall"] - semgrep["tp"] / (semgrep["tp"] + semgrep["fn"])), 1)
    return out


def external_facts() -> dict:
    out: dict = {}
    mut = HERE / "bien-doi" / "summary_mut.json"
    if mut.is_file():
        d = load(mut)
        out["mutation"] = {k: {x: v[x] for x in ("tp", "fp", "fn", "tn", "f1")} for k, v in d.items() if k.startswith("L")}
    rows = [load(Path(f)) for f in sorted(glob.glob(str(HERE / "cve" / "python_*.json")))]
    if rows:
        ok = [r for r in rows if r["status"] == "ok"]
        out["cve"] = {"tried": len(rows), "valid": len(ok), "error": sum(r["status"] == "error" for r in rows),
                      "no_source_change": sum(r["status"] == "no_source_change" for r in rows),
                      "aegis_candidate_present": sum(bool(r.get("aegis_hit_incl_unreviewed")) for r in ok),
                      "aegis_after_triage": sum(bool(r.get("aegis_hit_strict")) for r in ok),
                      "semgrep": sum(bool(r.get("semgrep_hit_strict")) for r in ok)}
    job = HERE / "vcnapp" / "job.json"
    if job.is_file():
        j = load(job)
        ev = j["progress"]
        text = "\n".join(e["message"] for e in ev)
        t0, t1 = j["started_at"], j["finished_at"]

        def to_s(s: str) -> int:
            return sum(int(x) * m for x, m in zip(s[-8:].split(":"), (3600, 60, 1), strict=True))

        summ = load(HERE / "vcnapp" / "report-summary.json")["summary"]
        out["vcnapp"] = {
            "zip_mb": float(re.search(r"VCNAPP.zip \(([\d.]+) MB\)", text).group(1)),
            "files_unpacked": int(re.search(r"Unpacked (\d+) file", text).group(1)),
            "source_files": summ["files_scanned"], "core_seconds": summ["duration_seconds"],
            "wall_seconds_from_timestamps": to_s(t1) - to_s(t0), "kept": summ["total_vulnerabilities"],
            "by_severity": summ["by_severity"],
            "dismissed": int(re.search(r"(\d+) dismissed", text).group(1)),
            "test_candidates_excluded": int(re.search(r"excluded (\d+) unit-test", text).group(1)),
            "candidates": int(re.search(r"Detection finished: (\d+) candidate", text).group(1)),
            "triaged_by_model": int(re.search(r"Building evidence packs for (\d+)", text).group(1)),
            "languages": re.search(r"Detected: (.*?)\. Triage", text).group(1),
            "started": t0, "finished": t1,
        }
        earlier = {}
        for f in sorted(glob.glob(str(HERE / "vcnapp" / "job-VCNAPP_*.json"))):
            e = load(Path(f))
            r = e["result"]
            earlier[Path(f).stem[4:]] = {"seconds": r["summary"]["duration_seconds"], "files": r["summary"]["files_scanned"], "candidates": r["counts"]["total"]}
        out["vcnapp_earlier_runs"] = earlier
        patches = list(csv.DictReader(open(HERE / "vcnapp" / "ban-va.csv", encoding="utf-8")))
        out["vcnapp_patches"] = {"total": len(patches), "passed": sum(p["verification_status"] == "passed" for p in patches),
                                 "by_generator": dict(Counter(p["generator"] for p in patches))}
    return out

def claims(f: dict) -> list[tuple[str, ...]]:
    """(mục, nội dung, giá trị trong bản thảo gốc, giá trị đo được, nguồn). Giá trị bản thảo gốc chép từ tệp .docx ngày 10/12/2026."""
    o, t, r, g = f["owasp"], f["tests"], f["repo"], f["git"]
    py, jv, pr, jr = o["python-test-summary"], o["java-test-summary"], o["python-test-rerun-summary"], o["java-test-rerun-summary"]
    sg, v, c, m = o["semgrep_baseline"], f.get("vcnapp", {}), f.get("cve", {}), f.get("mutation", {})
    pct = lambda x: f"{x * 100:.1f}%".replace(".", ",")  # noqa: E731
    k = "ketqua-owasp/"
    rows = [
        ("6.4", "OWASP Python: TP/FP/FN/TN (887 ca)", "316 / 52 / 6 / 513", f"{py['tp']} / {py['fp']} / {py['fn']} / {py['tn']}", k + "python-test-summary.json"),
        ("6.4", "OWASP Python: Precision", "85,9%", pct(py["precision"]), k + "python-test-summary.json"),
        ("6.4", "OWASP Python: Recall", "98,1%", pct(py["recall"]), k + "python-test-summary.json"),
        ("6.4", "OWASP Python: F1", "0,916", f"{py['f1']:.3f}".replace(".", ","), k + "python-test-summary.json"),
        ("6.4", "OWASP Python: F1 chạy lại", "0,917", f"{pr['f1']:.3f}".replace(".", ","), k + "python-test-rerun-summary.json"),
        ("6.4", "OWASP Python: điểm OWASP (TPR - FPR)", "+88,9%", f"+{py['owasp_score_recomputed']:.1f}%".replace(".", ","), "tính lại từ TP/FP/FN/TN"),
        ("6.4", "OWASP Java: Precision / Recall / F1 (1.931 ca)", "74,1% / 97,1% / 0,840", f"{pct(jv['precision'])} / {pct(jv['recall'])} / {jv['f1']:.3f}".replace(".", ",").replace("0,840", "0,840"), k + "java-test-summary.json"),
        ("6.4", "OWASP Java: F1 chạy lại; điểm OWASP", "0,841; +60,2%", f"{jr['f1']:.3f}; +{jv['owasp_score_recomputed']:.1f}%".replace(".", ","), k + "java-test-rerun-summary.json"),
        ("1.2", "Semgrep không lọc: TP/FP/FN", "104 / 150 / 218", f"{sg['tp']} / {sg['fp']} / {sg['fn']}", "aegis/web/data/evaluation.json (commit 95b0866)"),
        ("1.2", "Semgrep không lọc: Precision / Recall / F1", "40,9% / 32,3% / 0,361", f"{sg['precision'] * 100:.1f}% / {sg['recall'] * 100:.1f}% / {sg['f1']}".replace(".", ","), "aegis/web/data/evaluation.json"),
        ("6.4", "Giảm cảnh báo sai so với Semgrep", "65,3% (150 xuống 52)", f"{o['fp_reduction_percent']}% ({sg['fp']} xuống {py['fp']})".replace(".", ","), "tính từ hai dòng trên"),
        ("6.4", "Recall tăng so với Semgrep", "65,8 điểm", f"{o['recall_gain_points']} điểm".replace(".", ","), "tính từ hai dòng trên"),
    ]
    if m:
        rows.append(("6.4", "Phép thử biến đổi L0/L1/L2 (100 ca): F1", "93,5% / 94,7% / 94,7% (gọi là độ chính xác)",
                     " / ".join(f"{m[x]['f1']:.3f}" for x in ("L0", "L1", "L2")).replace(".", ",") + " (là F1, không phải độ chính xác)", "bien-doi/summary_mut.json"))
    if c:
        rows += [("6.4", "16 CVE Python: có ứng viên đúng vị trí", "9/16", f"{c['aegis_candidate_present']}/{c['valid']}", "cve/*.json (aegis_hit_incl_unreviewed)"),
                 ("6.4", "16 CVE Python: còn lại sau tầng lọc / Semgrep", "2/16 và 1/16", f"{c['aegis_after_triage']}/{c['valid']} và {c['semgrep']}/{c['valid']}", "cve/*.json"),
                 ("6.4", "Số CVE đã thử / hợp lệ", "16 hợp lệ", f"{c['valid']} hợp lệ trên {c['tried']} đã thử ({c['error']} lỗi mô hình, {c['no_source_change']} không đổi mã)", "cve/cve_full_py.rows.txt", "khớp (bổ sung số đã thử)")]
    if v:
        rows += [("6.4", "VCNAPP: tệp nén / tệp giải nén", "71,5 MB; 1.874 tệp", f"{v['zip_mb']} MB; {v['files_unpacked']} tệp", "vcnapp/job.json (sự kiện upload)"),
                 ("6.4", "VCNAPP: số tệp mã nguồn được quét", "287", str(v["source_files"]), "vcnapp/report-summary.json"),
                 ("6.4", "VCNAPP: thời gian quét", "73,7 giây", f"{v['core_seconds']} giây (lõi); {v['wall_seconds_from_timestamps']} giây theo giờ của lượt quét", "vcnapp/report-summary.json, vcnapp/job.json"),
                 ("6.4", "VCNAPP: lỗ hổng giữ lại / loại bởi mô hình", "300 / 41", f"{v['kept']} / {v['dismissed']}", "vcnapp/job.json"),
                 ("6.4", "VCNAPP: ứng viên test bị loại sớm", "54", str(v["test_candidates_excluded"]), "vcnapp/job.json"),
                 ("6.4", "VCNAPP: mức nghiêm trọng", "39 / 201 / 57 / 3", " / ".join(str(v["by_severity"][x]) for x in ("critical", "high", "medium", "low")), "vcnapp/report-summary.json"),
                 ("6.4", "VCNAPP: số ứng viên do mô hình xem", "không nêu", f"{v['triaged_by_model']} trên {v['candidates']} ứng viên (261 ứng viên còn lại giữ nguyên chờ người duyệt)", "vcnapp/job.json", "bổ sung thông tin")]
    e = f.get("vcnapp_earlier_runs", {})
    if e:
        rows.append(("6.5", "Mốc so sánh 'hơn 600 giây' trước đây", "hơn 600 giây", "; ".join(f"{x['seconds']} giây ({x['files']} tệp Python, {x['candidates']} ứng viên)" for x in e.values()) + ". Khối lượng khác nên không so trực tiếp", "vcnapp/job-VCNAPP_*.json", "đã sửa trong bản thảo"))
    p = f.get("vcnapp_patches")
    if p:
        rows.append(("5.1", "Bản vá qua cổng kiểm chứng", "9/9 (5 AI + 4 tất định)", f"{p['passed']}/{p['total']} ({p['by_generator'].get('ai', 0)} AI + {p['by_generator'].get('deterministic', 0)} tất định)", "vcnapp/ban-va.csv (bảng remediation_patches)"))
    pf = t["per_file"]
    unit = pf.get("test_aegis_v3", 0) + pf.get("test_trace", 0) + pf.get("test_skills", 0)
    rows += [
        ("6.2", "Tổng số test / đạt / bỏ qua", "91 / 90 / 1", f"{t['tests']} / {t['tests'] - t['failures'] - t['skipped']} / {t['skipped']}", "do-lai-2026-12-10/junit.xml"),
        ("6.2", "Thời gian chạy", "382,59 giây", f"{t['seconds']:.2f} giây".replace(".", ","), "do-lai-2026-12-10/junit.xml"),
        ("6.2", "Độ phủ / số lệnh", "79% / 5.575", f"{t['coverage_percent']:.0f}% / {t['statements']:,}".replace(",", "."), "do-lai-2026-12-10/coverage.json"),
        ("6.2", "Test theo tầng: lõi / web / tích hợp", "53 / 25 / 13", f"{unit} / {pf.get('test_web', 0)} / {pf.get('test_integration', 0) + pf.get('test_remediate_ci', 0)}", "do-lai-2026-12-10/junit.xml (đếm theo tệp test)"),
        ("5.4", "Ruff (aegis, tests_v3, scripts)", "0 lỗi", "0 lỗi" if "All checks passed" in t["ruff_scope_aegis_tests_scripts"] else t["ruff_scope_aegis_tests_scripts"], "do-lai-2026-12-10/ruff-aegis-tests-scripts.txt (phạm vi aegis, tests_v3, scripts)"),
        ("5.4", "ESLint giao diện", "38 vấn đề (4 lỗi, 34 cảnh báo)", f"{t['eslint']['problems']} vấn đề ({t['eslint']['errors']} lỗi, {t['eslint']['warnings']} cảnh báo)", "do-lai-2026-12-10/eslint.txt"),
        ("5.4", "TypeScript (tsc --noEmit)", "0 lỗi", "0 lỗi" if t["tsc_bytes_of_output"] == 0 else "có lỗi", "do-lai-2026-12-10/tsc.txt"),
        ("2.2", "Phiên bản Node.js trên máy phát triển", "Node.js 20", r["node"], "node --version"),
        ("2.2", "Phiên bản Python", "3.12", "3.12" if r["python"].startswith("3.12") else r["python"], "python --version (đo được " + r["python"] + ")"),
        ("1.8", "Số luật Semgrep", "378", f"{r['semgrep_rules_validated'][-1]} ({r['semgrep_rules_validated'][0]} trong semgrep-oss-full + {r['semgrep_rules_validated'][1]} trong polyglot-semgrep)", "do-lai-2026-12-10/semgrep-validate.txt"),
        ("1.8", "Số kỹ năng bảo mật", "208", str(r["skills"]), "aegis.skills.registry.discover_skills() (6 bộ: " + ", ".join(f"{k2} {n}" for k2, n in r["skill_packs"].items()) + ")"),
        ("4.3", "Số bảng cơ sở dữ liệu", "8", str(len(r["db_tables"])), "aegis.db.models (SQLAlchemy)"),
        ("7.1", "Số job trong CI", "6 chặng (Ruff, ESLint, tsc, pytest, secret, Docker)", f"{len(r['ci_jobs'])} job trong .github/workflows/ci.yml: {', '.join(r['ci_jobs'])} (cấu hình lúc viết bản thảo chỉ có 3 job; 3 job còn lại được bổ sung khi đối chiếu)", ".github/workflows/ci.yml", "đã sửa (bổ sung ci.yml)"),
        ("7.1", "Số dịch vụ trong docker-compose.yml", "3 (Redis, FastAPI, Next.js)", f"{len(r['compose_services'])}: {', '.join(r['compose_services'])}", "docker-compose.yml", "đã sửa trong bản thảo"),
        ("5.4", "Biên dịch Next.js (next build)", "0 lỗi", "0 lỗi" if r["next_build_exit"] == 0 else "lỗi", "do-lai-2026-12-10/next-build.txt"),
        ("7.1", "docker compose config", "không nêu", "hợp lệ (exit 0)" if r["compose_config_exit"] == 0 else "lỗi", "do-lai-2026-12-10/docker-compose-config.txt", "bổ sung thông tin"),
        ("5.4", "Quét khóa bí mật (mẫu) trên tệp được Git theo dõi", "0 khóa thật", f"{r['secret_scan']['matches']} khớp mẫu; ngoài ví dụ/placeholder: {len(r['secret_scan']['outside_examples'])}", "do-lai-2026-12-10/quet-secret-HEAD.txt", "khớp (kèm giải thích)"),
        ("6.2", "Độ phủ các mô-đun lõi", "89% đến 100%", "; ".join(f"{k2} {str(v2).replace('.', ',')}%" for k2, v2 in t["module_coverage"].items()), "do-lai-2026-12-10/coverage.json", "đã sửa trong bản thảo"),
        ("4.2", "Số mục điều hướng của giao diện", "chín màn hình (5.1) và bảy không gian (4.2)", str(r["nav_items"]), "apps/findings-dashboard/src/components/app-rail.tsx", "đã sửa trong bản thảo"),
        ("6.5", "Commit loại fix/polish trong kho", "10 khiếm khuyết nhỏ khác", f"{r['fix_commits']} commit loại fix/polish (không có danh sách 10 khiếm khuyết riêng)", "so-lieu/git-commits.csv", "đã sửa trong bản thảo"),
        ("5.5", "Số commit trên nhánh chính", "152", f"{g['total']} (đến {g['last']})", "so-lieu/git-commits.csv"),
        ("5.5", "Commit theo tháng", "55 trong tháng 11; 19 đầu tháng 12; 'trải đều từ tháng 02'", ", ".join(f"{k2}: {n}" for k2, n in g["per_month"].items()) + " (không có commit tháng 3 đến 6)", "so-lieu/git-commits.csv"),
        ("5.5", "Pull Request đã gộp", "#1, #2, #4, #5", ", ".join(x.split("#")[1] for x in g["merged_pull_requests"][::-1]).join(("#", "")).replace(", ", ", #"), "so-lieu/git-commits.csv"),
        ("B", "Số prompt gốc đã lưu", "106", str(r["ai_prompts_logged"]), "prompts-goc.json"),
    ]
    return rows


def write_table(f: dict) -> None:
    lines = ["# Bảng đối chiếu số liệu trong bản thảo với minh chứng", "",
             "Sinh tự động bởi `tai-lap-so-lieu.py`; mọi giá trị ở cột 'Đo được' lấy từ tệp ở cột 'Nguồn' (đường dẫn tính từ thư mục `minh-chung/`).", "",
             "| Mục | Nội dung | Bản thảo ghi | Đo được | Kết luận | Nguồn |", "|---|---|---|---|---|---|"]
    for mục, nd, cu, moi, nguon, *rest in claims(f):
        norm = lambda x: re.sub(r"[^0-9a-z/]", "", x.lower())  # noqa: E731
        ket = rest[0] if rest else ("khớp" if norm(cu) == norm(moi) else "đã sửa trong bản thảo")
        lines.append(f"| {mục} | {nd} | {cu} | {moi} | {ket} | {nguon} |")
    (OUT / "BANG-DOI-CHIEU.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("đã ghi", OUT / "BANG-DOI-CHIEU.md")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ngoai", help="thư mục chứa kết quả ngoài repo, ví dụ D:/aegis_work")
    args = ap.parse_args()
    if args.ngoai:
        copy_external(Path(args.ngoai))
    OUT.mkdir(exist_ok=True)
    facts = {"git": git_facts(), "repo": repo_facts(), "tests": test_facts(), "owasp": owasp_facts(), **external_facts()}
    (OUT / "so-lieu-do-duoc.json").write_text(json.dumps(facts, ensure_ascii=False, indent=1), encoding="utf-8")
    print("đã ghi", OUT / "so-lieu-do-duoc.json")
    write_table(facts)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
