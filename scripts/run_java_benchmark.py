"""Chấm Aegis trên OWASP Benchmark Java 1.2: đề cử tuyến bằng cây cú pháp, luật quyết cho loại lỗi không cần luồng dữ liệu,
bộ lọc có bằng chứng (S1) cho loại lỗi cần luồng dữ liệu.

Việc chọn tuyến không đọc nhãn CWE; nhãn chuẩn chỉ dùng sau cùng để tính ma trận nhầm lẫn.
  python scripts/run_java_benchmark.py dev --benchmark-root D:\\BenchmarkJava --workers 4
  python scripts/run_java_benchmark.py test ...   # chỉ chạy một lần khi đã khóa cấu hình
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        _s.reconfigure(encoding="utf-8")

from analyze_bench import FAILED  # noqa: E402
from run_trace_e2e import _binary_metrics, _bootstrap, _per_category  # noqa: E402

from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import load_expected  # noqa: E402
from aegis.eval.run import triage_with  # noqa: E402
from aegis.ir.models import Evidence, EvidencePack, Finding, Label, Verdict  # noqa: E402
from aegis.knowledge.agentgg import AgentGGKnowledge  # noqa: E402
from aegis.llm.client import OpenAICompatLLM  # noqa: E402
from aegis.trace.java_routes import generate_java_routes, method_span  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402

BENCH = Path("D:/BenchmarkJava")
CASE = re.compile(r"(BenchmarkTest\d+)")


def _pack(finding: Finding, code_root: Path, kb, skills=None) -> EvidencePack:
    pack = EvidencePack(finding_id=finding.id)
    a, b, lines = method_span(code_root / finding.file, finding.line)
    body = "\n".join(f"{a + i}: {t}" for i, t in enumerate(lines))
    pack.items.append(Evidence(kind="code_slice", ref=f"{finding.file}:{a}-{b}", content=body))
    if skills is not None:   # đặt trước tri thức chung để không bị cắt khi gói bằng chứng dài
        pack.items.extend(skills.for_file((code_root / finding.file).read_text(encoding="utf-8", errors="replace")))
    pack.items.extend(kb.evidence(finding, k=1, language="java"))
    return pack


def main(which: str, bench: Path, output_dir: Path | None, workers: int, project_skills: bool = False) -> int:
    expected = load_expected(bench / "expectedresults-1.2.csv")
    code_root = bench / "src/main/java/org/owasp/benchmark/testcode"
    dev, test = split(sorted(expected))
    names = sorted(dev if which == "dev" else test)
    chosen = set(names)
    print(f"{which}: {len(names)} ca; thật={sum(expected[n]['real'] for n in names)}", flush=True)

    best = {}
    for r in generate_java_routes(code_root, props_root=bench / "src/main/resources"):
        m = CASE.search(r.file)
        if m and m.group(1) in chosen:
            best.setdefault((m.group(1), r.cwe), r)  # tuyến điểm cao nhất cho từng loại lỗi trong mỗi ca, không đọc nhãn

    findings, routes = [], {}
    for (_case, cwe), r in sorted(best.items()):
        f = Finding(engine="trace", rule_id=f"trace.{cwe}", cwe=cwe, file=r.file, line=r.line, severity="medium",
                    message=f"{r.label}: {r.api}", origin="trace")
        findings.append(f)
        routes[f.id] = r

    verdicts: dict[str, Verdict] = {}
    to_triage = []
    for f in findings:
        r = routes[f.id]
        if not r.flow:   # luật kiểm tra thuật toán hoặc cờ cookie quyết định, không cần mô hình
            label = Label.TP if r.weak else Label.FP
            verdicts[f.id] = Verdict(finding_id=f.id, label=label, confidence=1.0, strategy="rule_nonflow_sink",
                                     reasoning="Luật kiểm tra thuật toán/cờ bảo mật: " + ("yếu" if r.weak else "an toàn"))
        elif not r.tainted:   # không có nguồn dữ liệu người dùng trong phương thức
            verdicts[f.id] = Verdict(finding_id=f.id, label=Label.FP, confidence=0.9, strategy="rule_no_source",
                                     reasoning="Phương thức không đọc dữ liệu từ người dùng.")
        else:
            to_triage.append(f)
    print(f"tuyến {len(findings)}; luật quyết {len(findings) - len(to_triage)}; cần mô hình {len(to_triage)}", flush=True)

    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    kb = AgentGGKnowledge()
    skills = None
    if project_skills:
        from aegis.skills import synthesize
        skills = synthesize(llm, bench / "src/main", "java")  # gồm mã Java và tệp tài nguyên dùng chung
        print("kỹ năng theo dự án:", skills.stats, flush=True)
    packs = {f.id: _pack(f, code_root, kb, skills) for f in to_triage}
    verdicts.update(triage_with(SingleLLM(llm), to_triage, packs, "research", 0.0, workers,
                                lambda d, t: print(f"  [S1] {d}/{t}", file=sys.stderr, flush=True)))

    api_errors = sum(1 for v in verdicts.values() if v.reasoning.startswith("error:"))
    unparsable = sum(1 for v in verdicts.values() if v.reasoning.startswith(FAILED))
    alerts = defaultdict(set)
    for f in findings:
        if verdicts[f.id].label is not Label.FP:
            alerts[CASE.search(f.file).group(1)].add(f.cwe)
    predicted = {n: expected[n]["cwe"] in alerts[n] for n in names}
    score = _binary_metrics(names, expected, predicted)
    score["ci"] = _bootstrap(names, expected, predicted)
    cats = _per_category(names, expected, predicted)
    owasp = sum(c["owasp_score"] for c in cats.values()) / max(1, len(cats))

    work = Path(os.environ.get("AEGIS_WORK") or ("D:/aegis_work" if Path("D:/").exists() else ROOT / ".aegis_work"))
    out = output_dir or work / f"java_benchmark_{which}{'_skills' if project_skills else ''}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "findings.json").write_text(json.dumps([{"finding": f.model_dump(mode="json"), "verdict": verdicts[f.id].model_dump(mode="json")}
                                                    for f in findings], ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "summary.json").write_text(json.dumps({
        "profile": "aegis-java-trace-s1-v1", "project_skills": project_skills, "split": which, "score": score, "by_category": cats, "owasp_score": owasp,
        "api_errors": api_errors, "unparsable": unparsable, "model": llm.model,
        "prompt_sha256": hashlib.sha256((ROOT / "aegis/triage/strategies/simple.py").read_bytes()).hexdigest(),
        "generated": time.strftime("%Y-%m-%d %H:%M:%S")}, ensure_ascii=False, indent=1), encoding="utf-8")

    print(f"Aegis Java ({which}) | API lỗi={api_errors} không đọc được={unparsable}")
    print(f"TP={score['tp']} FP={score['fp']} FN={score['fn']} TN={score['tn']} | Precision={score['precision']:.3f} "
          f"Recall={score['recall']:.3f} F1={score['f1']:.3f} OWASP={owasp:.2f}/100")
    print("| Nhóm lỗi | TP | FP | FN | TN | Precision | Recall | F1 | OWASP |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name, c in cats.items():
        print(f"| {name} | {c['tp']} | {c['fp']} | {c['fn']} | {c['tn']} | {c['precision']:.3f} | {c['recall']:.3f} | {c['f1']:.3f} | {c['owasp_score']:.1f} |")
    return 2 if api_errors else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("split", choices=("dev", "test"))
    ap.add_argument("--benchmark-root", type=Path, default=BENCH)
    ap.add_argument("--output-dir", type=Path)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--project-skills", action="store_true")
    a = ap.parse_args()
    raise SystemExit(main(a.split, a.benchmark_root, a.output_dir, a.workers, a.project_skills))
