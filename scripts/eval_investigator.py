"""Đo tác tử điều tra trên OWASP Benchmark Python: so với kết luận S1 đã lưu, cùng một mẫu cảnh báo có nhãn chuẩn.

Mẫu: các cảnh báo có CWE trùng loại lỗi của ca (đúng phạm vi chấm điểm của benchmark), lấy ngẫu nhiên cân bằng giữa ca thật và ca không thật.
Không chỉnh prompt hay tham số sau khi thấy kết quả của tập test.

  python scripts/eval_investigator.py dev 30
  python scripts/eval_investigator.py test 100
  python scripts/eval_investigator.py test 0 hard     # mọi ca S1 abstain hoặc sai
"""
from __future__ import annotations

import json
import random
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8")

from aegis.autonomous.graph import KnowledgeGraph  # noqa: E402
from aegis.autonomous.investigator import Investigator  # noqa: E402
from aegis.autonomous.kg_build import build_graph  # noqa: E402
from aegis.eval.owasp import load_expected  # noqa: E402
from aegis.llm.client import OpenAICompatLLM  # noqa: E402

BENCH = Path("D:/BenchmarkPython")
RUNS = {"dev": Path("D:/aegis_work/benchmark_dev_percwe_skills/findings.json"), "test": Path("D:/aegis_work/rerun_py_test/findings.json")}


def confusion(rows, key):
    c = Counter()
    for r in rows:
        keep = r[key]
        c[("tp" if keep else "fn") if r["real"] else ("fp" if keep else "tn")] += 1
    p = c["tp"] / max(1, c["tp"] + c["fp"])
    rec = c["tp"] / max(1, c["tp"] + c["fn"])
    return {**c, "precision": round(p, 3), "recall": round(rec, 3), "f1": round(2 * p * rec / max(1e-9, p + rec), 3)}


def main(which: str, n: int, hard: bool = False, seed: int = 7, workers: int = 6,
         evidence_guided: bool = True) -> None:
    expected = load_expected(BENCH / "expectedresults-0.1.csv")
    items = json.loads(RUNS[which].read_text(encoding="utf-8"))
    pool = []
    for it in items:
        f, v = it["finding"], it["verdict"]
        case = f["file"][:-3]
        if case in expected and f.get("cwe") == expected[case]["cwe"]:
            pool.append({"finding": f, "s1": v, "real": expected[case]["real"]})
    rng = random.Random(seed)
    real = [x for x in pool if x["real"]]
    fake = [x for x in pool if not x["real"]]
    if hard:  # mọi cảnh báo S1 abstain hoặc kết luận sai: để xem tác tử xử lý ca khó thế nào (mẫu thiên lệch có chủ ý)
        sample = [x for x in pool if x["s1"]["label"] == "abstain" or (x["s1"]["label"] != "false_positive") != x["real"]]
    else:
        sample = rng.sample(real, min(n // 2, len(real))) + rng.sample(fake, min(n - n // 2, len(fake)))
    print(f"{which}: pool={len(pool)} (thật {len(real)}, không thật {len(fake)}); mẫu={len(sample)}", flush=True)

    t0 = time.time()
    graph = KnowledgeGraph(target=str(BENCH / "testcode"), objective="eval")
    stats = build_graph(graph, BENCH / "testcode")
    print(f"đồ thị: {stats} ({time.time() - t0:.0f}s)", flush=True)

    llm = OpenAICompatLLM.from_env(max_tokens=8192)
    inv = Investigator(llm, BENCH / "testcode", graph, mode="research", evidence_guided=evidence_guided)

    def run(x):
        f = x["finding"]
        item = {"id": f["id"], "file": f["file"], "line": f["line"], "cwe": f["cwe"], "type": f["rule_id"], "severity": f["severity"].upper(),
                "message": f["message"], "engine": f["engine"]}
        try:
            return x, inv.investigate(item), None
        except Exception as e:  # noqa: BLE001
            return x, None, f"{type(e).__name__}: {str(e)[:120]}"

    rows, errors = [], 0
    with ThreadPoolExecutor(max_workers=workers) as pool_:
        for k, fut in enumerate(as_completed([pool_.submit(run, x) for x in sample]), 1):
            x, out, err = fut.result()
            if out is None:
                errors += 1
                print(f"  lỗi: {err}", flush=True)
                continue
            inv_info = out["investigation"]
            rows.append({"id": x["finding"]["id"], "file": x["finding"]["file"], "cwe": x["finding"]["cwe"], "real": x["real"],
                         "s1_label": x["s1"]["label"], "s1_conf": x["s1"]["confidence"],
                         "s1_keep": x["s1"]["label"] != "false_positive",
                         "agent_label": inv_info["label"], "agent_status": out["triage_status"],
                         "agent_keep": out["triage_status"] != "suppressed", "tools_used": inv_info["tools_used"],
                         "llm_calls": inv_info["llm_calls"], "policy": inv_info["policy_events"],
                         "obligations": inv_info["obligations"],
                         "prompt_tokens": inv_info["prompt_tokens"], "completion_tokens": inv_info["completion_tokens"],
                         "redundant_calls_avoided": inv_info["redundant_calls_avoided"]})
            if k % 10 == 0:
                print(f"  {k}/{len(sample)} ({time.time() - t0:.0f}s)", flush=True)
    for r in rows:  # cascade: S1 trước, chỉ hỏi tác tử điều tra khi S1 abstain
        r["cascade_keep"] = r["agent_keep"] if r["s1_label"] == "abstain" else r["s1_keep"]
    summary = {"split": which, "hard_subset": hard, "evidence_guided": evidence_guided,
               "n": len(rows), "errors": errors, "seconds": round(time.time() - t0),
               "s1": confusion(rows, "s1_keep"), "agent": confusion(rows, "agent_keep"), "cascade_s1_then_agent_on_abstain": confusion(rows, "cascade_keep"),
               "s1_abstain": sum(r["s1_label"] == "abstain" for r in rows), "agent_abstain": sum(r["agent_label"] == "abstain" for r in rows),
               "mean_tool_calls": round(sum(r["tools_used"] for r in rows) / max(1, len(rows)), 2),
               "mean_llm_calls": round(sum(r["llm_calls"] for r in rows) / max(1, len(rows)), 2)}
    out_path = Path("D:/aegis_work") / f"investigator_eval_{which}{'_hard' if hard else ''}_{'guided' if evidence_guided else 'baseline'}.json"
    out_path.write_text(json.dumps({"summary": summary, "rows": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), hard="hard" in sys.argv[3:],
         evidence_guided="--baseline-react" not in sys.argv[3:])
