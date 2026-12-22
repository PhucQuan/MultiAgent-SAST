"""Chấm OWASP Benchmark for Python (1230 test): detector -> triage -> P/R/F1/FP-reduction/recall-loss.

Quy ước chấm (chuẩn OWASP Benchmark): finding chỉ tính khi CWE của nó khớp CWE của test case;
test "real=true" mà detector không có finding đúng CWE => FN gốc (`baseline_missed`),
nên recall luôn có mẫu số là TOÀN BỘ lỗ hổng thật của benchmark, không chỉ những cái detector thấy.
Split dev/test theo hash tên test (xác định, không dùng heuristic nhìn vào đáp án).
"""
from __future__ import annotations

import csv
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from ..detect.sarif import parse_sarif
from ..ir.models import Finding
from ..knowledge.agentgg import AgentGGKnowledge
from .metrics import split
from .run import run_strategies, to_markdown


def load_expected(path: Path) -> dict[str, dict]:
    out = {}
    with open(path, encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            name, cat, real, cwe = row[0].strip(), row[1].strip(), row[2].strip().lower() == "true", row[3].strip()
            out[name] = {"category": cat, "real": real, "cwe": f"CWE-{cwe}"}
    return out


def build_cases(sarif_path: Path, expected: dict[str, dict],
                extra: list[Finding] | None = None) -> tuple[list[Finding], dict[str, bool], int, dict[str, str]]:
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    raw = parse_sarif(doc, "semgrep")
    findings, truth, cat_of, seen = [], {}, {}, set()
    for f in [*raw, *(extra or [])]:  # extra engines (e.g. Bandit) share the (test, CWE) dedup below
        name = re.search(r"(BenchmarkTest\d+)", f.file)
        if not name or name.group(1) not in expected:
            continue
        exp = expected[name.group(1)]
        if f.cwe != exp["cwe"]:
            continue
        key = (name.group(1), f.cwe)
        if key in seen:  # 1 finding / (test, CWE): tránh đếm trùng nhiều rule cùng bắt một chỗ
            continue
        seen.add(key)
        f.file = f"{name.group(1)}.py"  # đường dẫn tương đối so với <root>/testcode
        f.id = f"{name.group(1)}:{f.cwe}"
        findings.append(f)
        truth[f.id] = exp["real"]
        cat_of[f.id] = exp["category"]
    found_real = {i.split(":")[0] for i, r in truth.items() if r}
    missed = sum(1 for n, e in expected.items() if e["real"] and n not in found_real)
    return findings, truth, missed, cat_of


def stratified(findings: list[Finding], cat_of: dict[str, str], truth: dict[str, bool], limit: int, seed: int = 7):
    """Lấy mẫu giữ tỉ lệ theo (category, real) để mẫu nhỏ vẫn đại diện."""
    if not limit or limit >= len(findings):
        return findings
    rng = random.Random(seed)
    groups = defaultdict(list)
    for f in findings:
        groups[(cat_of[f.id], truth[f.id])].append(f)
    out = []
    for g in groups.values():
        k = max(1, round(limit * len(g) / len(findings)))
        out += rng.sample(g, min(k, len(g)))
    return sorted(out, key=lambda f: f.id)


def run_owasp_benchmark(a, llm, make_strategies) -> int:
    root = Path(a.root)
    expected = load_expected(next(root.glob("expectedresults*.csv")))
    out_dir = Path(a.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    sarif = Path(a.sarif) if a.sarif else out_dir / "semgrep.sarif"
    if not sarif.exists():  # chưa có kết quả Semgrep thì tự quét bộ benchmark
        from ..detect.semgrep import run_to_sarif
        print(f"Chạy Semgrep trên {root / 'testcode'} (luật: {a.rules}) ...", flush=True)
        run_to_sarif(root / "testcode", a.rules, sarif)
    extra = None
    if getattr(a, "with_bandit", False):  # match the product pipeline's detector set (Semgrep + Bandit)
        from ..detect.bandit import BanditDetector
        print(f"Chạy Bandit trên {root / 'testcode'} (engine thứ hai) ...", flush=True)
        extra = BanditDetector().run(str(root / "testcode"))
        print(f"Bandit: {len(extra)} finding thô")
    findings, truth, _missed_all, cat_of = build_cases(sarif, expected, extra)
    print(f"Detector: {len(findings)} finding khớp CWE test case; {sum(truth.values())} thật / {len(truth) - sum(truth.values())} giả")

    dev, test = split(sorted(expected))  # split trên TOÀN BỘ test case, không phụ thuộc detector
    chosen = {"dev": set(dev), "test": set(test), "all": set(expected)}[a.split]
    findings = [f for f in findings if f.id.split(":")[0] in chosen]
    findings = stratified(findings, cat_of, truth, a.limit)
    truth_sel = {f.id: truth[f.id] for f in findings}
    if a.limit:
        baseline_missed = 0  # mẫu con: không phạt recall oan cho phần không được lấy mẫu
    else:
        found_real = {i.split(":")[0] for i, r in truth_sel.items() if r}
        baseline_missed = sum(1 for n in chosen if expected[n]["real"] and n not in found_real)
    print(f"Split={a.split} limit={a.limit}: {len(findings)} finding, baseline_missed={baseline_missed}")

    knowledge = None if a.no_playbook else AgentGGKnowledge()
    enrich = None
    if knowledge and len(knowledge):
        def enrich(f, pack):  # noqa: E306
            pack.items += knowledge.evidence(f, k=1, language="python")

    out = Path(a.output)
    out.mkdir(parents=True, exist_ok=True)
    strategies = make_strategies(a.strategies, llm, root / "testcode", a.tau, a.rounds, getattr(a, "theta", 0.8))
    res = run_strategies(
        findings, truth_sel, root / "testcode", strategies, mode=a.mode, baseline_missed=baseline_missed,
        verdict_dir=out / "verdicts", workers=a.workers, enrich=enrich, dataflow=getattr(a, "dataflow", False),
        progress=lambda s, d, n: print(f"  [{s}] {d}/{n}", file=sys.stderr, flush=True))

    # theo CWE cho strategy tốt nhất về F1
    md = [f"# OWASP Benchmark Python — split={a.split}, n={len(findings)}, playbook={'off' if a.no_playbook else 'on'}, "
          f"mode={a.mode}", "", to_markdown(res)]
    (out / "results.md").write_text("\n".join(md), encoding="utf-8")
    (out / "results.json").write_text(json.dumps({k: v.as_dict() for k, v in res.items()}, indent=1), encoding="utf-8")
    cats = Counter(cat_of[f.id] for f in findings)
    print("\n".join(md))
    print("Phân bố category:", dict(cats))
    return 0
