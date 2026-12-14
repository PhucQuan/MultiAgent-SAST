"""aegis scan <path> --strategy S3 [--agentgg-lane] [--spec CWE-78 ...] [--hunt] [--shannon-report f.md]
   aegis bench owasp-python --root D:/BenchmarkPython --sarif semgrep.sarif --strategies S0 S1 S3 S4"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .detect.codeql import CodeQLBackend
from .eval.owasp import run_owasp_benchmark
from .llm.client import OpenAICompatLLM
from .pipeline import Config, Pipeline
from .report import write_all
from .triage.strategies.agent_tools import AgentWithTools, ToolBox
from .triage.strategies.cascade import Cascade
from .triage.strategies.court import Court, WithAbstain
from .triage.strategies.simple import NoTriage, SingleLLM


def make_strategies(names, llm, root: Path, tau: float, rounds: int = 1, theta: float = 0.8):
    reg = {
        "S0": lambda: NoTriage(),
        "S1": lambda: SingleLLM(llm),
        "S2": lambda: AgentWithTools(llm, ToolBox(root)),
        "S3": lambda: Court(llm, rounds=rounds),
        "S4": lambda: WithAbstain(Court(llm, rounds=rounds), tau),
        "S5": lambda: Cascade(SingleLLM(llm), Court(llm, rounds=rounds), theta),
    }
    return [reg[n]() for n in names]


def _llm(a):
    return OpenAICompatLLM.from_env(model=a.model, max_tokens=a.max_tokens)


def cmd_scan(a) -> int:
    root = Path(a.path).resolve()
    if not root.is_dir():
        print(f"Lỗi: thư mục cần quét không tồn tại: {root}", file=sys.stderr)
        return 2
    llm = _llm(a) if (a.strategy != "S0" or a.spec) else None
    cfg = Config(semgrep_config=a.config, extra_rules=a.rules, agentgg_regex_lane=a.agentgg_lane,
                 agentgg_playbooks=not a.no_playbook, spec_cwes=a.spec, hunt=a.hunt, mode=a.mode,
                 shannon_report=a.shannon_report, workers=a.workers, language=a.language,
                 trace_routes=a.trace_routes, verify_paths=a.verify_paths)
    pipe = Pipeline(make_strategies([a.strategy], llm, root, a.tau, theta=a.theta)[0], cfg, llm=llm,
                    query_backend=CodeQLBackend() if a.hunt else None)
    res = pipe.run(root)
    paths = write_all(res.items, a.output, title=f"Aegis scan: {root.name}")
    print(f"{res.stats['findings']} finding -> giữ {res.stats['kept']}, loại {res.stats['findings'] - res.stats['kept']}")
    if res.stats["skipped"]:
        print("Bỏ qua:", res.stats["skipped"])
    print(*paths.values(), sep="\n")
    return 0


def cmd_bench(a) -> int:
    llm = _llm(a) if any(s != "S0" for s in a.strategies) else None
    return run_owasp_benchmark(a, llm, make_strategies)


def cmd_serve(a) -> int:
    from .web.server import serve
    serve(a.host, a.port)
    return 0


def cmd_variant(a) -> int:
    from .variant import VariantEngine, write_variant_report

    root = Path(a.path).resolve()
    if not root.is_dir():
        print(f"Lỗi: thư mục cần quét không tồn tại: {root}", file=sys.stderr)
        return 2
    llm = _llm(a) if (a.enrich or a.verify) else None
    engine = VariantEngine(llm=llm, verify_with_llm=a.verify)
    if a.patch:
        diff_text = Path(a.patch).read_text(encoding="utf-8", errors="replace")
        report = engine.run_from_diff(
            root, diff_text, name=a.name or "", cwe=a.cwe or "",
            language=a.language, enrich_signature=a.enrich, max_depth=a.max_depth,
        )
    else:
        seed = json.loads(Path(a.seed).read_text(encoding="utf-8"))
        report = engine.run_from_seed(root, seed, max_depth=a.max_depth)
    paths = write_variant_report(report, a.output)
    st = report.stats
    print(
        f"Variant sweep ({report.signature.name} | {report.signature.cwe or 'N/A'}): "
        f"{st['functions_scanned']} hàm -> {st['active_variants']} biến thể nghi ngờ "
        f"({st['new_sibling_variants']} tệp mới), {st['suppressed_guarded']} vị trí đã có guard"
    )
    print(*paths.values(), sep="\n")
    return 0


def main(argv=None) -> int:
    for st in (sys.stdout, sys.stderr):
        if hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="aegis")
    p.add_argument("--model", default=None, help="mặc định lấy từ .env (OPENAI_COMPATIBLE_MODEL)")
    p.add_argument("--max-tokens", type=int, default=8192)
    p.add_argument("--tau", type=float, default=0.8)
    p.add_argument("--theta", type=float, default=0.8, help="ngưỡng chuyển sang hội đồng của S5")
    p.add_argument("--mode", choices=["research", "product"], default="product")
    p.add_argument("--workers", type=int, default=4)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--strategy", default="S3", choices=["S0", "S1", "S2", "S3", "S4", "S5"])
    s.add_argument("--config", default="auto", help="Semgrep config (rule dir/registry)")
    s.add_argument("--rules", nargs="*", default=[], help="rule Semgrep bổ sung")
    s.add_argument("--language", default="python")
    s.add_argument("--trace-routes", action="store_true", help="thêm tuyến nguồn–điểm nguy hiểm từ đồ thị Python")
    s.add_argument("--verify-paths", action="store_true", help="kiểm tra đường đi bằng mã; trường hợp không rõ vẫn giữ cảnh báo")
    s.add_argument("--agentgg-lane", action="store_true", help="chạy regex lane của AgentGG")
    s.add_argument("--no-playbook", action="store_true", help="tắt playbook AgentGG trong evidence")
    s.add_argument("--spec", nargs="*", default=[], metavar="CWE", help="bật Spec Agent cho các CWE")
    s.add_argument("--hunt", action="store_true", help="bật Hunt Agent (cần CodeQL)")
    s.add_argument("--shannon-report", default=None, help="báo cáo Shannon (.md) để nâng finding đã exploit")
    s.add_argument("-o", "--output", default="aegis-out")
    s.set_defaults(fn=cmd_scan)

    b = sub.add_parser("bench")
    b.add_argument("suite", choices=["owasp-python"])
    b.add_argument("--root", required=True, help="thư mục OWASP Benchmark (chứa testcode/ và expectedresults)")
    b.add_argument("--sarif", default=None, help="kết quả Semgrep SARIF trên testcode; bỏ trống thì tự chạy Semgrep")
    b.add_argument("--rules", default="rules/semgrep-oss-full", help="thư mục luật Semgrep khi tự quét")
    b.add_argument("--strategies", nargs="+", default=["S0", "S1", "S3", "S4"])
    b.add_argument("--split", choices=["dev", "test", "all"], default="test")
    b.add_argument("--limit", type=int, default=0, help="giới hạn số finding (lấy mẫu phân tầng theo CWE)")
    b.add_argument("--no-playbook", action="store_true")
    b.add_argument("--dataflow", action="store_true", help="thêm đoạn cắt lùi theo luồng dữ liệu (AST) vào hồ sơ bằng chứng")
    b.add_argument("--rounds", type=int, default=1)
    b.add_argument("-o", "--output", default="artifacts/aegis_v3/bench")
    b.set_defaults(fn=cmd_bench)

    w = sub.add_parser("serve", help="mở giao diện web cục bộ")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)
    w.set_defaults(fn=cmd_serve)

    v = sub.add_parser("variant", help="săn biến thể lỗ hổng từ bản vá (diff) hoặc đặc tả seed cho Python/Java/PHP")
    v.add_argument("path", help="thư mục kho mã mục tiêu")
    src_grp = v.add_mutually_exclusive_group(required=True)
    src_grp.add_argument("--patch", help="tệp unified diff của bản vá gốc")
    src_grp.add_argument("--seed", help="tệp JSON đặc tả seed biến thể")
    v.add_argument("--name", default="", help="tên chiến dịch săn biến thể")
    v.add_argument("--cwe", default="", help="ghi đè mã CWE (vd CWE-22, CWE-502)")
    v.add_argument("--language", default="auto", choices=["auto", "python", "java", "php"])
    v.add_argument("--max-depth", type=int, default=6, help="độ sâu tối đa truy ngược đồ thị lời gọi")
    v.add_argument("--enrich", action="store_true", help="dùng LLM mở rộng đặc trưng biến thể từ diff")
    v.add_argument("--verify", action="store_true", help="dùng LLM xác minh ứng viên có trích dẫn mã")
    v.add_argument("-o", "--output", default="aegis-variant-out")
    v.set_defaults(fn=cmd_variant)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
