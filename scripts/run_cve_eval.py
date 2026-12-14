"""Đánh giá Aegis trên tập thí điểm CVE thật (tài liệu 132). Giao thức dưới đây được ghi trước khi chạy:

1. Mỗi CVE có hai bản mã: vulnerable (trước vá) và fixed (sau vá). Vị trí vá = các tệp mã nguồn thay đổi trong commit vá
   (bỏ tests/docs/examples) cùng các dòng thay đổi ở mỗi phía.
2. Hệ thống chạy KHÔNG biết vị trí vá, mã CVE hay tên CVE. Python: Semgrep + phân tích taint + đặc tả theo dự án + LLM triage.
   Java: phân tích taint + luật + đặc tả theo dự án + LLM triage (bộ luật Semgrep hiện không có luật Java).
3. Ngân sách: trên bản vulnerable, LLM triage tối đa K=80 ứng viên ưu tiên theo điểm tuyến (tuyến taint trước, rồi cảnh báo
   Semgrep); ứng viên vượt ngân sách được giữ (fail-open) nhưng KHÔNG tính là phát hiện (chỉ cảnh báo đã qua triage mới được tính; số có tính cả cảnh báo chưa xét ghi riêng). Trên bản fixed chỉ cần triage các ứng viên nằm trong tệp đã vá,
   vì chỉ chúng ảnh hưởng tới chỉ số.
4. Họ CWE dùng để so khớp: path (22, 23, 73), cmd (77, 78), code (94, 95, 1336), xss (79, 80), sql (89), deser (502),
   xxe (611), ssrf (918), redirect (601).
5. Phát hiện (vulnerable): có cảnh báo được giữ, cùng họ CWE, nằm trong một tệp đã vá. Phát hiện chặt: thêm điều kiện cách một
   dòng bị sửa ở phía cũ không quá 30 dòng.
6. Còn báo sau vá (fixed): có cảnh báo được giữ, cùng họ CWE, cùng tệp, cách một dòng bị sửa ở phía mới không quá 30 dòng.
7. Baseline Semgrep (Python): cùng quy tắc so khớp, chỉ dùng cảnh báo Semgrep không lọc.

  python scripts/run_cve_eval.py python   |   python scripts/run_cve_eval.py java
  python scripts/run_cve_eval.py python 0 diag   # chẩn đoán: chỉ triage cảnh báo trong tệp đã vá (dùng vị trí vá, không phải kết quả phát hiện)
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        _s.reconfigure(encoding="utf-8")

from aegis.ir.models import Evidence, EvidencePack, Finding, Label, Verdict  # noqa: E402
from aegis.knowledge.agentgg import AgentGGKnowledge  # noqa: E402
from aegis.llm.client import OpenAICompatLLM  # noqa: E402
from aegis.pipeline import Config, Pipeline  # noqa: E402
from aegis.skills import synthesize  # noqa: E402
from aegis.triage.policy import apply_policy  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402

DATA = Path(r"D:\aegis_work\datasets")
OUT = Path(r"D:\aegis_work\cve_eval")
EVAL_VERSION = 2  # kết quả cũ thiếu phân rã và kiểm tra lỗi dịch vụ; không tái sử dụng
K = 80
NEAR = 30
FAMILY = {}
for fam, ids in {"path": (22, 23, 73), "cmd": (77, 78), "code": (94, 95, 1336), "xss": (79, 80), "sql": (89,),
                 "deser": (502,), "xxe": (611,), "ssrf": (918,), "redirect": (601,)}.items():
    for i in ids:
        FAMILY[f"CWE-{i}"] = fam
SKIP = re.compile(r"(^|/)(tests?|testing|docs?|examples?|samples?|src/test|benchmarks?)(/|$)", re.I)


def fam(cwe: str | None) -> str | None:
    if not cwe:
        return None
    return FAMILY.get("CWE-" + str(int(cwe.upper().replace("CWE-", "")))) if cwe.upper().startswith("CWE-") else None


def changed(repo: Path, a: str, b: str, ext: str) -> dict:
    """Tệp nguồn thay đổi giữa hai commit, cùng các dòng bị sửa ở phía cũ và phía mới."""
    out = subprocess.run(["git", "diff", "--unified=0", "--no-color", a, b, "--", f"*{ext}"], cwd=repo,
                         capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    files, cur = {}, None
    for line in out.splitlines():
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else None
            if cur and not SKIP.search(cur):
                files.setdefault(cur, {"old": set(), "new": set()})
            else:
                cur = None
        elif line.startswith("--- a/") and cur is None:
            pass
        elif line.startswith("@@") and cur:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            o, on, n, nn = int(m[1]), int(m[2] or 1), int(m[3]), int(m[4] or 1)
            files[cur]["old"].update(range(o, o + max(on, 1)))
            files[cur]["new"].update(range(n, n + max(nn, 1)))
    return files


def near(line: int, lines: set[int]) -> bool:
    return any(abs(line - x) <= NEAR for x in lines)


# ---- quét một bản mã -------------------------------------------------------------------------------
def scan_python(code: Path, llm, budget_files: set[str] | None):
    cfg = Config(semgrep_config=str(ROOT / "rules" / "semgrep-oss-full"), mode="product", workers=8, language="python",
                 trace_routes=True, project_skills=True)
    pipe = Pipeline(SingleLLM(llm), cfg, llm=llm)
    findings = [f for f in pipe.detect(code) if not SKIP.search(f.file)]
    if budget_files is None:
        def route_score(f):
            m = re.search(r"điểm tuyến ([\d.]+)", f.message or "")
            return float(m.group(1)) if m else 0.0
        trace = sorted((f for f in findings if f.origin == "trace"), key=lambda f: -route_score(f))
        rest = [f for f in findings if f.origin != "trace"]
        to_triage = (trace + rest)[:K]
    else:
        to_triage = [f for f in findings if f.file in budget_files]
    packs = pipe.evidence(code, to_triage)
    verdicts = {f.id: v for f, v in pipe.triage_all(to_triage, packs)}
    items = []
    for f in findings:
        v = verdicts.get(f.id) or Verdict(finding_id=f.id, label=Label.TP, confidence=0.0, strategy="untriaged_budget",
                                          reasoning="Vượt ngân sách triage, giữ theo fail-open")
        items.append((f, v))
    return items, pipe.stats


def scan_java(code: Path, llm, budget_files: set[str] | None):
    from aegis.trace.java_routes import generate_java_routes, method_with_callees_spans

    routes = [r for r in generate_java_routes(code, props_root=code) if not SKIP.search(r.file)]
    best = {}
    for r in routes:
        best.setdefault((r.file, r.cwe, r.line), r)
    findings, route_of = [], {}
    for (file, cwe, line), r in best.items():
        f = Finding(engine="trace", rule_id=f"trace.{cwe}", cwe=cwe, file=file, line=line, severity="medium",
                    message=f"{r.label}: {r.api}", origin="trace")
        findings.append(f); route_of[f.id] = r
    verdicts, flow = {}, []
    for f in findings:
        r = route_of[f.id]
        if not r.flow:
            verdicts[f.id] = Verdict(finding_id=f.id, label=Label.TP if r.weak else Label.FP, confidence=1.0, strategy="rule")
        elif not r.tainted:
            verdicts[f.id] = Verdict(finding_id=f.id, label=Label.FP, confidence=0.9, strategy="rule_no_source")
        else:
            flow.append(f)
    flow.sort(key=lambda f: -route_of[f.id].score)
    to_triage = flow[:K] if budget_files is None else [f for f in flow if f.file in budget_files]
    skills = synthesize(llm, code, "java")
    kb = AgentGGKnowledge()
    strat = SingleLLM(llm)
    from concurrent.futures import ThreadPoolExecutor

    def one(f):
        spans = method_with_callees_spans(code / f.file, f.line)
        pack = EvidencePack(finding_id=f.id)
        for a, b, lines in spans:
            pack.items.append(Evidence(kind="code_slice", ref=f"{f.file}:{a}-{b}", content="\n".join(f"{a + i}: {t}" for i, t in enumerate(lines[:150]))))
        pack.items.extend(skills.for_file((code / f.file).read_text(encoding="utf-8", errors="replace")))
        pack.items.extend(kb.evidence(f, k=1, language="java"))
        try:
            v = strat.triage(f, pack)
        except Exception as e:  # noqa: BLE001 - fail-open
            v = Verdict(finding_id=f.id, label=Label.ABSTAIN, strategy="S1_single", reasoning=f"error: {e}")
        return f.id, apply_policy(v, f, pack, mode="product")
    with ThreadPoolExecutor(max_workers=8) as ex:
        verdicts.update(dict(ex.map(one, to_triage)))
    items = [(f, verdicts.get(f.id) or Verdict(finding_id=f.id, label=Label.TP, confidence=0.0, strategy="untriaged_budget"))
             for f in findings]
    return items, {"skills": skills.stats, "routes": len(routes)}


# ---- chấm ---------------------------------------------------------------------------------------
def score(items, target: str, files: dict, side: str, only_engine: str | None = None, kept_only=True, reviewed_only=True):
    """reviewed_only: chỉ tính cảnh báo đã qua triage. Cảnh báo vượt ngân sách (giữ theo fail-open) không được tính là phát hiện,
    vì giữ hết mọi cảnh báo thì luôn "phát hiện" được mà không có giá trị."""
    hit = strict = False
    for f, v in items:
        if only_engine and f.engine != only_engine:
            continue
        if kept_only and v.label is Label.FP:
            continue
        if reviewed_only and kept_only and v.strategy == "untriaged_budget":
            continue
        if fam(f.cwe) != target or f.file not in files:
            continue
        hit = True
        if near(f.line, files[f.file][side]):
            strict = True
    return hit, strict


def loss_stage(items, target: str, files: dict) -> str:
    """Xác định khâu làm mất CVE theo cùng tiêu chí ghép cảnh báo của phép chấm."""
    matched = [(f, v) for f, v in items if fam(f.cwe) == target and f.file in files]
    if not matched:
        return "no_candidate"
    reviewed = [(f, v) for f, v in matched if v.strategy != "untriaged_budget"]
    if not reviewed:
        return "outside_triage_budget"
    if any(v.label is not Label.FP for _, v in reviewed):
        return "found_after_triage"
    return "suppressed_by_triage"


def main(lang: str, limit: int = 0, diag: bool = False) -> int:
    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    if lang == "python":
        man = json.loads((ROOT / "datasets_manifest" / "cve_python_pilot.json").read_text(encoding="utf-8"))["picked"]
        base, ext, scan = DATA / "cve_python_pilot", ".py", scan_python
    else:
        man = json.loads((ROOT / "datasets_manifest" / "cwe_bench_java_pilot.json").read_text(encoding="utf-8"))["picked"]
        base, ext, scan = DATA / "cwe_bench_java_pilot", ".java", scan_java
    run_out = OUT / f"v{EVAL_VERSION}"
    run_out.mkdir(parents=True, exist_ok=True)
    results = []
    for r in (man[:limit] if limit else man):
        key = r.get("ghsa") or r["project_slug"]
        cwe = r.get("target_cwe") or "CWE-" + str(int(r["cwe_id"].replace("CWE-", "")))
        target = fam(cwe)
        out_file = run_out / (("diag_" if diag else "") + f"{lang}_{key}.json")
        if out_file.is_file():
            cached = json.loads(out_file.read_text(encoding="utf-8"))
            if cached.get("status") in {"ok", "no_source_change"}:
                results.append(cached)
                continue
        d = base / key
        repo = d / "repo"
        if lang == "python":
            a, b = "FETCH_HEAD~1", "FETCH_HEAD"
        else:
            a, b = r["buggy_commit_id"], r["fix_commit_ids"].split(";")[-1]
        files = changed(repo, a, b, ext)
        res = {"eval_version": EVAL_VERSION, "key": key, "cve": r.get("cve") or r.get("cve_id"), "cwe": cwe, "family": target, "era": r.get("era"),
               "changed_files": sorted(files), "started": time.strftime("%H:%M:%S")}
        if not files:
            res["status"] = "no_source_change"
        else:
            t0 = time.time()
            try:
                vitems, vstats = scan(d / "vulnerable", llm, set(files) if diag else None)
                fitems, _ = scan(d / "fixed", llm, set(files))
                api_errors = sum(v.reasoning.startswith("error:") for _, v in [*vitems, *fitems])
                if api_errors:
                    raise RuntimeError(f"{api_errors} lỗi dịch vụ trong kết luận triage; lượt CVE không hợp lệ")
                res.update(status="ok", seconds=round(time.time() - t0, 1), alerts_kept=sum(v.label is not Label.FP for _, v in vitems),
                           alerts_total=len(vitems), triaged=sum(v.strategy not in ("untriaged_budget",) for _, v in vitems))
                res["aegis_hit"], res["aegis_hit_strict"] = score(vitems, target, files, "old")
                res["loss_stage"] = loss_stage(vitems, target, files)
                res["aegis_hit_incl_unreviewed"], _ = score(vitems, target, files, "old", reviewed_only=False)
                res["aegis_after_fix"], res["aegis_after_fix_strict"] = score(fitems, target, files, "new")
                if lang == "python":
                    res["semgrep_hit"], res["semgrep_hit_strict"] = score(vitems, target, files, "old", "semgrep", kept_only=False)
                    res["semgrep_after_fix"], _ = score(fitems, target, files, "new", "semgrep", kept_only=False)
                res["matching_alerts"] = [{"file": f.file, "line": f.line, "cwe": f.cwe, "engine": f.engine, "label": v.label.value,
                                           "strategy": v.strategy, "policy_events": v.policy_events,
                                           "reason": (v.reasoning or "")[:200]}
                                          for f, v in vitems if fam(f.cwe) == target and f.file in files]
            except Exception as e:  # noqa: BLE001 - ghi lỗi, chạy tiếp CVE khác
                res.update(status="error", error=str(e)[:300])
        out_file.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
        results.append(res)
        print(key, res.get("cve"), cwe, res["status"], "aegis", res.get("aegis_hit"), res.get("aegis_hit_strict"),
              "after_fix", res.get("aegis_after_fix_strict"), "semgrep", res.get("semgrep_hit"), flush=True)
    ok = [x for x in results if x["status"] == "ok"]
    summ = {"lang": lang, "total": len(results), "ok": len(ok), "status": Counter(x["status"] for x in results)}
    summ["loss_stages"] = dict(Counter(x.get("loss_stage", "not_recorded") for x in ok))
    for k in ("aegis_hit", "aegis_hit_incl_unreviewed", "aegis_hit_strict", "aegis_after_fix_strict", "semgrep_hit", "semgrep_hit_strict"):
        if ok and k in ok[0]:
            summ[k] = sum(bool(x.get(k)) for x in ok)
    summ["by_era"] = {e: {"n": sum(x.get("era") == e for x in ok), "aegis_hit": sum(bool(x.get("aegis_hit")) and x.get("era") == e for x in ok)}
                      for e in ("old", "new")} if lang == "python" else None
    summ["by_family"] = {fm: {"n": sum(x["family"] == fm for x in ok), "aegis_hit": sum(bool(x.get("aegis_hit")) and x["family"] == fm for x in ok)}
                         for fm in sorted({x["family"] for x in ok})}
    (run_out / (("summary_diag_" if diag else "summary_") + f"{lang}.json")).write_text(json.dumps(summ, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    print(json.dumps(summ, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 0, len(sys.argv) > 3 and sys.argv[3] == "diag"))
