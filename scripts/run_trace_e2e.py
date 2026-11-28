"""Chấm cấu hình chuẩn duy nhất: Aegis + Semgrep + tuyến Python + S1.

Việc chọn tuyến không đọc nhãn CWE. Nhãn chuẩn chỉ được dùng sau khi quét để tính
ma trận nhầm lẫn. Cổng đường đi và hội đồng nhiều vai không thuộc cấu hình này.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8")

from analyze_bench import FAILED  # noqa: E402

from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import load_expected  # noqa: E402
from aegis.ir.models import Finding, Label, Verdict  # noqa: E402
from aegis.llm.client import OpenAICompatLLM  # noqa: E402
from aegis.pipeline import Config, Pipeline  # noqa: E402
from aegis.trace import Surface, generate_routes  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402

BENCH = Path("D:/BenchmarkPython")
CATEGORY_LABELS = {
    "cmdi": "COMMAND_INJECTION", "codeinj": "CODE_INJECTION",
    "deserialization": "INSECURE_DESERIALIZATION", "hash": "WEAK_CRYPTO",
    "ldapi": "LDAP_INJECTION", "pathtraver": "PATH_TRAVERSAL",
    "redirect": "OPEN_REDIRECT", "securecookie": "SECURE_COOKIE",
    "sqli": "SQL_INJECTION", "trustbound": "TRUST_BOUNDARY",
    "weakrand": "WEAK_RANDOM", "xpathi": "XPATH_INJECTION",
    "xss": "XSS", "xxe": "XXE",
}
CASE_RE = re.compile(r"(BenchmarkTest\d+)", re.IGNORECASE)


def select_best_routes(routes, names, per_cwe=False):
    """Chọn tuyến có điểm cao nhất mỗi ca (hoặc mỗi cặp ca và loại lỗi), không nhận hay đọc CWE nhãn chuẩn."""
    allowed = set(names)
    best = {}
    for route in routes:
        match = CASE_RE.search(str(route.file).replace("\\", "/"))
        case = match.group(1) if match else None
        key = (case, route.cwe) if per_cwe else case
        if case in allowed and (key not in best or route.score > best[key].score):
            best[key] = route
    return best


def _case_id(path: str) -> str | None:
    match = CASE_RE.search(str(path).replace("\\", "/"))
    return match.group(1) if match else None


def _fingerprint(bench: Path, expected_file: Path) -> str:
    digest = hashlib.sha256()
    for path in [expected_file, *sorted((bench / "testcode").rglob("*.py"))]:
        digest.update(path.relative_to(bench).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _revision() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True,
                              capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _endpoint_host(llm) -> str:
    try:
        parsed = urlsplit(str(llm.client.base_url))
        host = parsed.hostname or ""
        if parsed.port:
            host += f":{parsed.port}"
        return f"{parsed.scheme}://{host}" if host else "unavailable"
    except (AttributeError, ValueError):
        return "unavailable"


def _binary_metrics(names, expected, predicted):
    tp = fp = fn = tn = 0
    for name in names:
        positive = expected[name]["real"]
        found = predicted.get(name, False)
        if positive:
            tp += int(found)
            fn += int(not found)
        else:
            fp += int(found)
            tn += int(not found)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "cases": len(names),
            "precision": precision, "recall": recall,
            "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
            "owasp_score": 100 * (recall - fpr)}


def _bootstrap(names, expected, predicted, n=2000, seed=3):
    rng, values = random.Random(seed), defaultdict(list)
    for _ in range(n):
        sample = [rng.choice(names) for _ in names]
        score = _binary_metrics(sample, expected, predicted)
        for key in ("precision", "recall", "f1"):
            values[key].append(score[key])
    return {key: [sorted(vals)[int(.025 * n)], sorted(vals)[int(.975 * n)]]
            for key, vals in values.items()}


def _per_category(names, expected, predicted):
    groups = defaultdict(list)
    for name in names:
        groups[expected[name]["category"]].append(name)
    result = {}
    for raw, cases in sorted(groups.items()):
        score = _binary_metrics(cases, expected, predicted)
        score["name"] = CATEGORY_LABELS.get(raw, raw.upper())
        result[score["name"]] = score
    return result


def _semgrep_version() -> str:
    exe = shutil.which("semgrep")
    if not exe:
        return "missing"
    try:
        return subprocess.run([exe, "--version"], check=True, capture_output=True,
                              text=True, timeout=15).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def main(which: str, bench: Path = BENCH, output_dir: Path | None = None, workers: int = 1, per_cwe: bool = False,
         skills: bool = False) -> int:
    expected_file = bench / "expectedresults-0.1.csv"
    code_root = bench / "testcode"
    if not expected_file.is_file() or not code_root.is_dir():
        raise FileNotFoundError("Cần OWASP Benchmark Python 0.1 gồm testcode/ và expectedresults-0.1.csv")
    expected = load_expected(expected_file)
    dev, test = split(sorted(expected))
    names = sorted(dev if which == "dev" else test)
    print(f"{which}: {len(names)} ca; thật={sum(expected[n]['real'] for n in names)}", flush=True)

    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    config = Config(semgrep_config=str(ROOT / "rules" / "semgrep-oss-full"),
                    mode="research", workers=workers, language="python",
                    agentgg_playbooks=True, trace_routes=False, verify_paths=False,
                    project_skills=skills, skills_root=str(bench))
    pipeline = Pipeline(SingleLLM(llm), config, llm=llm)
    detected = pipeline.detect(code_root)
    if "semgrep" in pipeline.stats.get("skipped", {}):
        print("KHÔNG HỢP LỆ: Semgrep không chạy được.", file=sys.stderr)
        return 2

    selected_ids = set(names)
    findings = []
    seen = set()
    for finding in detected:
        case = _case_id(finding.file)
        if case not in selected_ids:
            continue
        finding.file = f"{case}.py"
        key = (finding.file, finding.line, finding.cwe or finding.rule_id)
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    surface = Surface(bench)
    best_routes = select_best_routes(generate_routes(surface), selected_ids, per_cwe)
    route_flow = {}
    for route in best_routes.values():
        case = _case_id(route.file)
        finding = Finding(engine="trace", rule_id=f"trace.{route.cwe}", cwe=route.cwe,
                          file=f"{case}.py", line=route.line, severity="medium",
                          message=f"{route.label}: {route.api}; {route.hops} lời gọi",
                          origin="trace")
        key = (finding.file, finding.line, finding.cwe or finding.rule_id)
        route_flow[key] = bool(route.flow)
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    flowless = {finding.id for finding in findings
                if (finding.file, finding.line, finding.cwe or finding.rule_id) in route_flow
                and not route_flow[(finding.file, finding.line, finding.cwe or finding.rule_id)]}
    to_triage = [finding for finding in findings if finding.id not in flowless]
    packs = pipeline.evidence(code_root, to_triage)
    triaged = pipeline.triage_all(to_triage, packs)
    verdicts = {finding.id: verdict for finding, verdict in triaged}

    all_items = []
    api_errors = 0
    unparsable = 0
    alerts_by_case = defaultdict(set)
    for finding in findings:
        if finding.id in flowless:
            verdict = Verdict(finding_id=finding.id, label=Label.TP,
                              strategy="rule_nonflow_sink", confidence=1.0,
                              reasoning="Giữ theo luật: điểm nguy hiểm không yêu cầu luồng dữ liệu.")
        else:
            verdict = verdicts[finding.id]
            api_errors += verdict.reasoning.startswith("error:")
            unparsable += verdict.reasoning.startswith(FAILED)
        case = _case_id(finding.file)
        if case and verdict.label is not Label.FP:
            alerts_by_case[case].add(finding.cwe)
        all_items.append({"finding": finding.model_dump(mode="json"),
                          "verdict": verdict.model_dump(mode="json")})

    # Chỉ ở bước chấm mới đối chiếu loại lỗi dự đoán với nhãn chuẩn.
    predicted = {name: expected[name]["cwe"] in alerts_by_case[name] for name in names}
    score = _binary_metrics(names, expected, predicted)
    category_scores = _per_category(names, expected, predicted)
    score.update(candidates=len(findings), routes=len(best_routes),
                 api_errors=api_errors, valid_for_metrics=api_errors == 0,
                 ci=_bootstrap(names, expected, predicted))
    work_dir = Path(os.environ.get("AEGIS_WORK") or ("D:/aegis_work" if Path("D:/").exists() else ROOT / ".aegis_work"))
    out = output_dir or work_dir / f"benchmark_{which}{'_percwe' if per_cwe else ''}{'_skills' if skills else ''}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "findings.json").write_text(json.dumps(all_items, ensure_ascii=False, indent=1), encoding="utf-8")
    result = {
        "profile": "aegis-python-full-s1-v1", "split": which,
        "benchmark": {"cases": len(names), "expected_sha256": hashlib.sha256(expected_file.read_bytes()).hexdigest(),
                      "dataset_sha256": _fingerprint(bench, expected_file)},
        "configuration": {"engines": ["aegis-semgrep", "python-trace"],
                          "triage": "S1", "project_skills": skills, "path_gate": False, "multiagent": False,
                          "route_selection": ("highest-ranked route per case and CWE" if per_cwe else "highest-ranked route per case") + ", independent of expected CWE",
                          "workers": workers, "temperature": 0.0, "max_tokens": 8192,
                          "min_request_interval_seconds": llm._min_request_interval,
                          "retries": llm.retries, "model": llm.model,
                          "endpoint_host": _endpoint_host(llm), "semgrep_version": _semgrep_version(),
                          "source_revision": _revision(),
                          "prompt_sha256": hashlib.sha256((ROOT / "aegis/triage/strategies/simple.py").read_bytes()).hexdigest()},
        "score": score, "by_category": category_scores,
        "owasp_score": sum(row["owasp_score"] for row in category_scores.values()) / max(1, len(category_scores)),
        "unparsable": {"count": unparsable, "denominator": len(to_triage),
                       "rate": unparsable / max(1, len(to_triage))},
    }
    (out / "summary.json").write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")

    print(f"Cấu hình chuẩn Aegis + Semgrep + tuyến Python + S1 | API lỗi={api_errors}")
    print(f"TP={score['tp']} FP={score['fp']} FN={score['fn']} TN={score['tn']} | "
          f"Precision={score['precision']:.3f} Recall={score['recall']:.3f} "
          f"F1={score['f1']:.3f} OWASP={result['owasp_score']:.2f}/100")
    print("| Nhóm lỗi | TP | FP | FN | TN | Precision | Recall | F1 | OWASP |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name, row in category_scores.items():
        print(f"| {name} | {row['tp']} | {row['fp']} | {row['fn']} | {row['tn']} | "
              f"{row['precision']:.3f} | {row['recall']:.3f} | {row['f1']:.3f} | {row['owasp_score']:.1f} |")
    print(f"| **Tổng** | **{score['tp']}** | **{score['fp']}** | **{score['fn']}** | **{score['tn']}** | "
          f"**{score['precision']:.3f}** | **{score['recall']:.3f}** | **{score['f1']:.3f}** | **{result['owasp_score']:.2f}** |")
    print(f"Báo cáo: {out / 'summary.json'}")
    if api_errors:
        print("KHÔNG HỢP LỆ: có lỗi API; không dùng điểm trong báo cáo.", file=sys.stderr)
        return 2
    return 0


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(description="Chấm cấu hình chuẩn Aegis-SAST trên OWASP Benchmark Python.")
    parser.add_argument("split", choices=("dev", "test"), help="Tập phát triển hoặc tập thi.")
    parser.add_argument("--benchmark-root", type=Path, default=BENCH)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--routes-per-cwe", action="store_true",
                        help="Thử nghiệm: giữ tuyến điểm cao nhất cho từng loại lỗi trong mỗi ca (mặc định: một tuyến mỗi ca).")
    parser.add_argument("--project-skills", action="store_true",
                        help="Tự sinh kỹ năng theo dự án (vai trò bảo mật của hàm tiện ích) trước khi lọc.")
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    raise SystemExit(main(args.split, args.benchmark_root, args.output_dir, args.workers, args.routes_per_cwe, args.project_skills))
