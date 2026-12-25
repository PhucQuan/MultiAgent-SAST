"""aegis scan <path> --strategy S3 [--agentgg-lane] [--spec CWE-78 ...] [--hunt] [--shannon-report f.md]
   aegis bench owasp-python --root D:/BenchmarkPython --sarif semgrep.sarif --strategies S0 S1 S3 S4"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .detect.codeql import CodeQLBackend
from .eval.owasp import run_owasp_benchmark
from .ir.models import Label
from .llm.client import OpenAICompatLLM
from .pipeline import Config, Pipeline, scan_health
from .report import write_all
from .trace.routes import DEFAULT_MAX_HOPS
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
        print(f"Error: scan target directory does not exist: {root}", file=sys.stderr)
        return 2
    llm = _llm(a) if (a.strategy != "S0" or a.spec) else None
    config, rules = a.config, list(a.rules or [])
    if not config:
        # Bundled rule packs for the languages found in the target. Semgrep's own "auto" config needs metrics,
        # which Aegis always disables, so it cannot be the default.
        from .detect.polyglot import profile_repository
        from .web.scan_service import _select_semgrep_configs
        lang = (a.language or "auto").lower()
        config, extra = _select_semgrep_configs(profile_repository(root), lang)
        rules = extra + rules
    cfg = Config(semgrep_config=config, extra_rules=rules, agentgg_regex_lane=a.agentgg_lane,
                 agentgg_playbooks=not a.no_playbook, spec_cwes=a.spec, hunt=a.hunt, mode=a.mode,
                 shannon_report=a.shannon_report, workers=a.workers, language=a.language,
                 trace_routes=a.trace_routes, verify_paths=a.verify_paths, max_analysis_depth=a.max_analysis_depth)
    pipe = Pipeline(make_strategies([a.strategy], llm, root, a.tau, theta=a.theta)[0], cfg, llm=llm,
                    query_backend=CodeQLBackend() if a.hunt else None)
    res = pipe.run(root)
    health = scan_health(res.stats)
    paths = write_all(res.items, a.output, title=f"Aegis scan: {root.name}", health=health)
    gate = _gate(res.items, a.fail_on)
    summary = {"target": str(root), "strategy": a.strategy, "findings": res.stats["findings"], "kept": res.stats["kept"],
               "health": health, "gate": gate, "skipped": res.stats["skipped"], "outputs": paths}
    paths["summary"] = str(Path(a.output) / "scan-summary.json")
    Path(paths["summary"]).write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{res.stats['findings']} finding(s) -> kept {res.stats['kept']}, dropped {res.stats['findings'] - res.stats['kept']}")
    for r in health["reasons"]:
        print(f"Warning: {r}", file=sys.stderr)
    print(*paths.values(), sep="\n")
    if health["status"] == "partial" and not a.allow_partial:
        print("PARTIAL scan: results are incomplete. Pass --allow-partial to accept it anyway.", file=sys.stderr)
        return EXIT_PARTIAL
    if gate["failed"]:
        print(f"Gate failed: {gate['count']} kept finding(s) at {gate['threshold']} severity or above.", file=sys.stderr)
        return EXIT_GATE
    return 0


EXIT_GATE, EXIT_PARTIAL = 1, 3
_SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _gate(items, threshold: str | None) -> dict:
    """Cổng chặn cho CI: đếm cảnh báo còn giữ (không bị loại là FP) có mức nghiêm trọng từ ngưỡng trở lên."""
    if not threshold:
        return {"threshold": None, "count": 0, "failed": False}
    t = _SEV_ORDER[threshold.lower()]
    n = sum(1 for f, v in items if v.label is not Label.FP and _SEV_ORDER.get(str(f.severity or "medium").lower(), 2) >= t)
    return {"threshold": threshold.lower(), "count": n, "failed": n > 0}


def cmd_bench(a) -> int:
    llm = _llm(a) if any(s != "S0" for s in a.strategies) else None
    return run_owasp_benchmark(a, llm, make_strategies)


def cmd_serve(a) -> int:
    from .web.server import serve
    serve(a.host, a.port, a.new_admin_key)
    return 0


def cmd_poc(a) -> int:
    from .poc import choose_runner, run_witness

    runner = a.runner if a.runner != "auto" else choose_runner("auto")
    if runner is None:
        print("Error: Docker is not available; use --runner local only on code you trust.", file=sys.stderr)
        return 2
    res = run_witness(a.path, a.file, a.qual, a.cwe, a.api, runner=runner, timeout=a.timeout)
    print(res.evidence_text())
    return 0 if res.confirmed else 1


def cmd_variant(a) -> int:
    from .variant import VariantEngine, write_variant_report

    root = Path(a.path).resolve()
    if not root.is_dir():
        print(f"Error: scan target directory does not exist: {root}", file=sys.stderr)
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
        f"{st['functions_scanned']} function(s) -> {st['active_variants']} suspected variant(s) "
        f"({st['new_sibling_variants']} new file(s)), {st['suppressed_guarded']} guarded location(s)"
    )
    print(*paths.values(), sep="\n")
    return 0


def main(argv=None) -> int:
    for st in (sys.stdout, sys.stderr):
        if hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8")
    a = build_parser().parse_args(argv)
    return a.fn(a)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aegis")
    p.add_argument("--model", default=None, help="defaults to OPENAI_COMPATIBLE_MODEL from .env")
    p.add_argument("--max-tokens", type=int, default=8192)
    p.add_argument("--tau", type=float, default=0.8)
    p.add_argument("--theta", type=float, default=0.8, help="confidence threshold for escalating to the S5 court")
    p.add_argument("--mode", choices=["research", "product"], default="product")
    p.add_argument("--workers", type=int, default=4)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--strategy", default="S3", choices=["S0", "S1", "S2", "S3", "S4", "S5"])
    s.add_argument("--config", default=None,
                   help="Semgrep config (rule dir or registry id); default: bundled rule packs for the detected languages")
    s.add_argument("--rules", nargs="*", default=[], help="extra Semgrep rules")
    s.add_argument("--language", default="python")
    s.add_argument("--trace-routes", action="store_true", help="add source-to-sink routes for Python or Java")
    s.add_argument("--max-analysis-depth", type=int, choices=range(1, 21), default=DEFAULT_MAX_HOPS,
                   metavar="1-20", help=f"maximum call hops for Python route analysis (default {DEFAULT_MAX_HOPS})")
    s.add_argument("--verify-paths", action="store_true", help="verify paths in code; unclear cases keep the finding")
    s.add_argument("--agentgg-lane", action="store_true", help="run the AgentGG regex lane")
    s.add_argument("--no-playbook", action="store_true", help="disable AgentGG playbooks in evidence")
    s.add_argument("--spec", nargs="*", default=[], metavar="CWE", help="enable the Spec Agent for these CWEs")
    s.add_argument("--hunt", action="store_true", help="enable the Hunt Agent (requires CodeQL)")
    s.add_argument("--shannon-report", default=None, help="Shannon report (.md) used to promote exploited findings")
    s.add_argument("-o", "--output", default="aegis-out")
    s.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default=None,
                   help="exit with code 1 if any kept finding is at or above this severity (for CI)")
    s.add_argument("--allow-partial", action="store_true",
                   help="do not exit with code 3 on a partial scan (a detector failed or every model call failed)")
    s.set_defaults(fn=cmd_scan)

    b = sub.add_parser("bench")
    b.add_argument("suite", choices=["owasp-python"])
    b.add_argument("--root", required=True, help="OWASP Benchmark directory (contains testcode/ and expectedresults)")
    b.add_argument("--sarif", default=None, help="Semgrep SARIF results on testcode; runs Semgrep if omitted")
    b.add_argument("--rules", default="rules/semgrep-oss-full", help="Semgrep rules directory used when scanning")
    b.add_argument("--strategies", nargs="+", default=["S0", "S1", "S3", "S4"])
    b.add_argument("--split", choices=["dev", "test", "all"], default="test")
    b.add_argument("--limit", type=int, default=0, help="limit the number of findings (stratified by CWE)")
    b.add_argument("--no-playbook", action="store_true")
    b.add_argument("--dataflow", action="store_true", help="add an AST backward data-flow slice to the evidence pack")
    b.add_argument("--with-bandit", action="store_true",
                   help="add Bandit as a second detection engine (matches the product pipeline's detector set)")
    b.add_argument("--rounds", type=int, default=1)
    b.add_argument("-o", "--output", default="artifacts/aegis_v3/bench")
    b.set_defaults(fn=cmd_bench)

    w = sub.add_parser("serve", help="start the local web UI")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)
    w.add_argument("--new-admin-key", action="store_true", help="issue a new administrator access key (when sign-in is required)")
    w.set_defaults(fn=cmd_serve)

    v = sub.add_parser("variant", help="hunt vulnerability variants from a patch (diff) or a seed spec for Python/Java/PHP")
    v.add_argument("path", help="target repository directory")
    src_grp = v.add_mutually_exclusive_group(required=True)
    src_grp.add_argument("--patch", help="unified diff of the original fix")
    src_grp.add_argument("--seed", help="JSON seed spec for the variant")
    v.add_argument("--name", default="", help="variant campaign name")
    v.add_argument("--cwe", default="", help="override the CWE (e.g. CWE-22, CWE-502)")
    v.add_argument("--language", default="auto", choices=["auto", "python", "java", "php"])
    v.add_argument("--max-depth", type=int, default=6, help="maximum call-graph back-tracing depth")
    v.add_argument("--enrich", action="store_true", help="use the LLM to enrich the variant signature from the diff")
    v.add_argument("--verify", action="store_true", help="use the LLM to verify candidates with code citations")
    v.add_argument("-o", "--output", default="aegis-variant-out")
    v.set_defaults(fn=cmd_variant)

    q = sub.add_parser("poc", help="dynamic witness: call one Python function with a canary payload in a sandbox")
    q.add_argument("path", help="project root")
    q.add_argument("file", help="file relative to the root, e.g. app/views.py")
    q.add_argument("qual", help="function or Class.method to call")
    q.add_argument("--cwe", required=True, help="e.g. CWE-89, CWE-78, CWE-22")
    q.add_argument("--api", default="", help="sink call, e.g. db.execute")
    q.add_argument("--runner", default="auto", choices=["auto", "docker", "local"],
                   help="local = light mode for trusted code only (audit hooks block side effects, not an isolation boundary)")
    q.add_argument("--timeout", type=int, default=60)
    q.set_defaults(fn=cmd_poc)

    return p


if __name__ == "__main__":
    sys.exit(main())
