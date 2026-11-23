"""Đo đầu-cuối: tuyến do bước 1-2 đề cử -> khối lọc S1 -> Recall và Precision trên OWASP Python.

Mỗi (test case, loại lỗi) lấy tuyến xếp hạng cao nhất làm một cảnh báo, giống quy ước chấm của benchmark. Cấu hình lọc
giống hệt lần đo Semgrep + S1 (sổ tay bật, 8192 token, nhiệt độ 0), nên khác biệt chỉ nằm ở nguồn cảnh báo.
  python scripts/run_trace_e2e.py dev
  python scripts/run_trace_e2e.py test    # chỉ chạy một lần khi đã khóa mọi thứ
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

# PowerShell cũ trên Windows có thể dùng mã hóa cp1252, không in được tiếng Việt
# trong argparse và log. Ép UTF-8 để các lệnh hướng dẫn chạy được độc lập.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8")

from analyze_bench import FAILED  # noqa: E402
from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import load_expected  # noqa: E402
from aegis.eval.run import build_packs, triage_with  # noqa: E402
from aegis.ir.models import Finding  # noqa: E402
from aegis.knowledge.agentgg import AgentGGKnowledge  # noqa: E402
from aegis.llm.client import OpenAICompatLLM  # noqa: E402
from aegis.trace import Surface, generate_routes  # noqa: E402
from aegis.triage.strategies.pathgate import PathGate  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402
from aegis.triage.strategies.cascade import Cascade  # noqa: E402
from aegis.triage.strategies.court import Court  # noqa: E402

BENCH = Path("D:/BenchmarkPython")


def stats(ids, truth, kept, r_total):
    tp = sum(1 for i in ids if truth[i] and kept[i])
    k = sum(1 for i in ids if kept[i])
    p = tp / k if k else 0.0
    r = tp / r_total if r_total else 0.0
    return {"precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0, "kept": k, "tp": tp}


def boot(all_names, real_of, kept_of, n=2000, seed=3):
    """Lấy lại mẫu theo TOÀN BỘ case của tập (kể cả case không có tuyến, vốn tính là lỗi thật bị bỏ sót)."""
    rng, acc = random.Random(seed), defaultdict(list)
    for _ in range(n):
        s = [rng.choice(all_names) for _ in all_names]
        tp = sum(1 for x in s if real_of[x] and kept_of[x])
        k = sum(1 for x in s if kept_of[x])
        real = sum(1 for x in s if real_of[x])
        p, r = (tp / k if k else 0.0), (tp / real if real else 0.0)
        acc["precision"].append(p)
        acc["recall"].append(r)
        acc["f1"].append(2 * p * r / (p + r) if p + r else 0.0)
    return {k: (sorted(v)[int(0.025 * n)], sorted(v)[int(0.975 * n)]) for k, v in acc.items()}


def main(which: str, bench: Path = BENCH, output_dir: Path | None = None, include_s5: bool = False,
         workers: int = 8, theta: float = 0.8):
    expected_files = sorted(bench.glob("expectedresults*.csv"))
    if not expected_files:
        raise FileNotFoundError(f"Không tìm thấy expectedresults*.csv trong {bench}")
    expected = load_expected(expected_files[0])
    dev, test = split(sorted(expected))
    names = set(dev if which == "dev" else test)
    r_total = sum(1 for n in names if expected[n]["real"])

    surf = Surface(bench)
    best: dict[str, object] = {}
    for r in generate_routes(surf):                     # đã xếp theo điểm giảm dần
        m = re.search(r"testcode/(BenchmarkTest\d+)\.py$", r.file)
        if m and m.group(1) in names and r.cwe == expected[m.group(1)]["cwe"]:
            best.setdefault(m.group(1), r)
    findings, truth, flow, cat = [], {}, {}, {}
    for n in sorted(best):
        r, e = best[n], expected[n]
        f = Finding(engine="trace", rule_id=f"trace.{r.cwe}", cwe=r.cwe, file=f"{n}.py", line=r.line,
                    message=f"{r.label} ({r.api})", origin="hunt", id=f"{n}:{r.cwe}")
        findings.append(f)
        truth[f.id], flow[f.id], cat[f.id] = e["real"], r.flow, e["category"]
    ids = [f.id for f in findings]
    print(f"{which}: {len(names)} case, {r_total} thật; tuyến đề cử cho {len(findings)} case ({sum(truth.values())} thật); "
          f"cần kiểm tra luồng dữ liệu {sum(flow.values())}, không cần luồng dữ liệu {len(findings) - sum(flow.values())}", flush=True)

    kb = AgentGGKnowledge()
    packs = build_packs(findings, bench / "testcode", lambda f, p: p.items.extend(kb.evidence(f, k=1, language="python")))
    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    v = triage_with(SingleLLM(llm), findings, packs, "research", 0.0, workers,
                    lambda d, t: print(f"  [S1] {d}/{t}", file=sys.stderr, flush=True))
    gate = triage_with(PathGate(llm, surf, lambda f: f if "/" in f else f"testcode/{f}"), findings, packs, "research", 0.0, workers,
                       lambda d, t: print(f"  [Cổng] {d}/{t}", file=sys.stderr, flush=True))
    s5_gate = {}
    if include_s5:
        s5 = Cascade(SingleLLM(llm), Court(llm), theta=theta)
        s5_gate = triage_with(
            PathGate(llm, surf, lambda f: f if "/" in f else f"testcode/{f}", base_strategy=s5),
            findings, packs, "research", 0.0, workers,
            lambda d, t: print(f"  [S1→hội đồng→kiểm chứng] {d}/{t}", file=sys.stderr, flush=True))
    out = output_dir or ROOT / f"artifacts/aegis_v3/trace_e2e_{which}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "S1.json").write_text(json.dumps([x.model_dump(mode="json") for x in v.values()], ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "PathGate.json").write_text(json.dumps([x.model_dump(mode="json") for x in gate.values()], ensure_ascii=False, indent=1), encoding="utf-8")
    if include_s5:
        (out / "S5PathGate.json").write_text(json.dumps([x.model_dump(mode="json") for x in s5_gate.values()], ensure_ascii=False, indent=1), encoding="utf-8")

    lab = {i: v[i].label.value for i in ids}
    toks = {i: v[i].prompt_tokens + v[i].completion_tokens for i in ids}
    s5_toks = {i: s5_gate[i].prompt_tokens + s5_gate[i].completion_tokens for i in ids} if include_s5 else {}
    path_ok = {i: any(e.startswith(("path_ok", "path_not_required_nonflow")) for e in gate[i].policy_events)
               or lab[i] == "false_positive" for i in ids}
    gate_err = sum(1 for i in ids if gate[i].reasoning.startswith("error:"))
    print(f"cổng: {gate_err}/{len(ids)} case lỗi gọi API (số liệu cổng chỉ đáng tin khi bằng 0)", flush=True)
    arms = {
        "S0 (mọi tuyến, không lọc)": {i: True for i in ids},
        "S1 trên mọi tuyến": {i: lab[i] != "false_positive" for i in ids},
        "S1 trên tuyến cần luồng dữ liệu; lỗi dùng API giữ theo luật": {i: (lab[i] != "false_positive") if flow[i] else True for i in ids},
    }
    arms["S1 + cổng đường đi (loại nếu đường đi không hợp lệ)"] = {i: arms["S1 trên mọi tuyến"][i] and path_ok[i] for i in ids}
    arms["S1 + cổng hạ kết luận (giữ cảnh báo)"] = {i: gate[i].label.value != "false_positive" for i in ids}
    if include_s5:
        arms["S1→hội đồng cho ca chưa chắc + cổng hạ kết luận"] = {i: s5_gate[i].label.value != "false_positive" for i in ids}
    res = {"split": which, "benchmark_root": str(bench), "expected_results": expected_files[0].name,
           "cases": len(names), "real_total": r_total, "candidates": len(ids), "arms": {}}
    res["path_gate"] = {
        "validated": sum(any(e.startswith("path_ok") for e in gate[i].policy_events) for i in ids),
        "not_required_nonflow": sum("path_not_required_nonflow" in gate[i].policy_events for i in ids),
        "downgraded_kept": sum(any(e.startswith("path_invalid") for e in gate[i].policy_events)
                                and gate[i].label.value == "abstain" for i in ids),
        "api_errors": gate_err,
        "valid_for_metrics": gate_err == 0,
    }
    if include_s5:
        res["s5_path_gate"] = {
            "multiagent_escalations": sum(any(e == "cascade:escalated" for e in s5_gate[i].policy_events) for i in ids),
            "path_verified": sum(any(e.startswith("path_ok") for e in s5_gate[i].policy_events) for i in ids),
            "downgraded_kept": sum(any(e.startswith("path_invalid") for e in s5_gate[i].policy_events)
                                    and s5_gate[i].label.value == "abstain" for i in ids),
            "api_errors": sum(1 for i in ids if s5_gate[i].reasoning.startswith("error:")),
            "llm_calls": sum(s5_gate[i].llm_calls for i in ids),
        }
    for name, kept in arms.items():
        st = stats(ids, truth, kept, r_total)
        all_names = sorted(names)
        real_of = {x: expected[x]["real"] for x in all_names}
        kept_of = {x: bool(kept.get(f"{x}:{expected[x]['cwe']}", False)) if f"{x}:{expected[x]['cwe']}" in kept else False for x in all_names}
        st["ci"] = boot(all_names, real_of, kept_of)
        arm_toks = s5_toks if name.startswith("S1→hội đồng") else toks
        st["tokens_per_case"] = (sum(arm_toks[i] for i in ids if flow[i] or "S1 trên mọi" in name or name.startswith("S1→hội đồng")) / len(ids)) if "S0" not in name else 0
        res["arms"][name] = st
    kept = arms["S1 trên tuyến cần luồng dữ liệu; lỗi dùng API giữ theo luật"]
    bycat = defaultdict(lambda: [0, 0, 0, 0])
    for i in ids:
        c = bycat[cat[i]]
        c[0] += truth[i]
        c[1] += truth[i] and kept[i]
        c[2] += (not truth[i])
        c[3] += (not truth[i]) and kept[i]
    res["by_category"] = {k: {"real": a, "real_kept": b, "fake": c, "fake_kept": d} for k, (a, b, c, d) in bycat.items()}
    res["unparsable"] = sum(1 for i in ids if v[i].reasoning.startswith(FAILED)) / len(ids)
    (out / "summary.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")

    pc = lambda x: f"{x * 100:.1f}%"  # noqa: E731
    for name, st in res["arms"].items():
        print(f"{name:<62} P {st['precision']:.3f} ({st['ci']['precision'][0]:.2f}-{st['ci']['precision'][1]:.2f})  "
              f"R {st['recall']:.3f} ({st['ci']['recall'][0]:.2f}-{st['ci']['recall'][1]:.2f})  F1 {st['f1']:.3f}  giữ {st['kept']}  token/case {st['tokens_per_case']:.0f}")
    print("không đọc được:", pc(res["unparsable"]))
    for k, c in sorted(res["by_category"].items()):
        print(f"  {k:<16} thật giữ {c['real_kept']}/{c['real']}   giả giữ {c['fake_kept']}/{c['fake']}")


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(description="Đo Aegis v3 trên OWASP Benchmark Python.")
    parser.add_argument("split", choices=("dev", "test"), help="Tập phát triển hoặc tập thi.")
    parser.add_argument("--benchmark-root", type=Path, default=BENCH, help="Thư mục OWASP Benchmark Python.")
    parser.add_argument("--output-dir", type=Path, help="Nơi lưu báo cáo JSON; mặc định lưu trong artifacts.")
    parser.add_argument("--with-s5", action="store_true", help="thêm S1→hội đồng nhiều vai cho ca chưa chắc rồi kiểm tra đường đi")
    parser.add_argument("--workers", type=int, default=4, help="số ca gọi mô hình đồng thời; giảm xuống nếu máy chủ không ổn định")
    parser.add_argument("--theta", type=float, default=0.8, help="ngưỡng độ tin cậy để chuyển sang hội đồng")
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    main(args.split, args.benchmark_root, args.output_dir, args.with_s5, args.workers, args.theta)
