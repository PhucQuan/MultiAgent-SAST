"""Đối chứng THẬT trên OWASP Benchmark (Python + Java): Semgrep vs Aegis Grounded Triage vs Codex CLI.

Lấy mẫu phân tầng cân bằng (mặc định 10 Python + 10 Java = 20 ca: 10 TP / 10 TN) trên 5 họ CWE tiêm nhiễm chính
(CWE-22, CWE-78, CWE-79, CWE-89, CWE-643). Mỗi ca được sao chép vào thư mục tạm cô lập hoàn toàn khỏi
expectedresults*.csv để bảo đảm 100% không rò rỉ nhãn (zero label leakage).
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.eval.provenance import provenance  # noqa: E402
from aegis.ir.models import Evidence, EvidencePack, Finding, Label  # noqa: E402
from aegis.llm.client import OpenAICompatLLM, begin_scope, extract_json  # noqa: E402
from aegis.trace import Surface, generate_routes  # noqa: E402
from aegis.trace.java_routes import generate_java_routes, method_with_callees_spans  # noqa: E402
from aegis.triage.policy import apply_policy  # noqa: E402
from aegis.triage.strategies.simple import SingleLLM  # noqa: E402

TARGET_CWES = (22, 78, 79, 89, 643)

CODEX_OWASP_PROMPT = (
    "Audit the single source file in this directory for real, exploitable security vulnerabilities "
    "(e.g., SQL injection, command injection, path traversal, XSS, XPath injection). "
    "Carefully trace data flow and check whether any sanitization, allowlist, parameterization, or dead-branch logic "
    "prevents exploitation. "
    "Return ONLY a JSON object with this exact schema:\n"
    '{"vulnerable": true|false, "cwe": "CWE-XX", "reasoning": "short evidence-based explanation"}'
)


def _load_stratified(csv_path: Path, code_dir: Path, ext: str, lang: str, per_class_per_cwe: int = 1, seed: int = 42) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    buckets: dict[tuple[int, bool], list[dict[str, Any]]] = {}
    with csv_path.open(encoding="utf-8", errors="replace") as f:
        for row in csv.reader(f):
            if not row or row[0].startswith("#") or len(row) < 4:
                continue
            name, cat, real_s, cwe_s = row[0].strip(), row[1].strip(), row[2].strip().lower(), row[3].strip()
            try:
                cwe_num = int(cwe_s)
            except ValueError:
                continue
            if cwe_num not in TARGET_CWES:
                continue
            fpath = code_dir / f"{name}{ext}"
            if not fpath.is_file():
                continue
            is_vuln = real_s == "true"
            buckets.setdefault((cwe_num, is_vuln), []).append({
                "id": f"{lang}_{name}",
                "lang": lang,
                "name": name,
                "category": cat,
                "cwe": f"CWE-{cwe_num}",
                "expected_vulnerable": is_vuln,
                "src_path": fpath,
                "ext": ext,
            })

    picked: list[dict[str, Any]] = []
    for cwe_num in TARGET_CWES:
        for is_vuln in (True, False):
            pool = buckets.get((cwe_num, is_vuln), [])
            rng.shuffle(pool)
            picked.extend(pool[:per_class_per_cwe])
    return picked


def _semgrep_batch(cases: list[dict[str, Any]], case_dirs: dict[str, Path]) -> tuple[dict[str, bool], float, int]:
    preds = {c["id"]: False for c in cases}
    t0 = time.perf_counter()
    errors = 0
    env = {**os.environ, "PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off"}
    for lang, cfg in (
        ("python", ROOT / "rules" / "semgrep-oss-full"),
        ("java", ROOT / "rules" / "polyglot-semgrep" / "java.yaml"),
    ):
        group = [c for c in cases if c["lang"] == lang]
        if not group or not cfg.exists():
            continue
        with tempfile.TemporaryDirectory() as td:
            broot = Path(td)
            for c in group:
                dst = broot / c["id"]
                dst.mkdir(parents=True, exist_ok=True)
                for p in case_dirs[c["id"]].iterdir():
                    if p.is_file():
                        (dst / p.name).write_bytes(p.read_bytes())
            try:
                proc = subprocess.run(
                    ["semgrep", "--config", str(cfg), "--json", "--quiet", "--no-git-ignore", str(broot)],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120,
                )
                if proc.stdout.strip().startswith("{"):
                    data = json.loads(proc.stdout)
                    for res in data.get("results", []):
                        rel = Path(res.get("path", "")).resolve().relative_to(broot.resolve())
                        cid = rel.parts[0]
                        if cid in preds:
                            preds[cid] = True
                else:
                    errors += 1
            except Exception:  # noqa: BLE001
                errors += 1
    return preds, round(time.perf_counter() - t0, 2), errors


def _run_aegis_owasp_case(c: dict[str, Any], cdir: Path, llm: OpenAICompatLLM) -> dict[str, Any]:
    scope = begin_scope()
    t0 = time.perf_counter()
    strat = SingleLLM(llm)
    pred = False
    err = ""
    try:
        if c["lang"] == "python":
            surf = Surface(cdir)
            routes = generate_routes(surf)
            if routes:
                r = max(routes, key=lambda x: x.score)
                fpath = cdir / r.file
                lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                f = Finding(engine="trace", rule_id=f"trace.{r.cwe}", cwe=r.cwe, file=r.file, line=r.line,
                            severity="medium", message=f"{r.label}: {r.api}", origin="trace")
                pack = EvidencePack(finding_id=f.id, items=[
                    Evidence(kind="code_slice", ref=f"{r.file}:1-{len(lines)}",
                             content="\n".join(f"{i + 1}: {ln}" for i, ln in enumerate(lines[:180])))
                ])
                v = apply_policy(strat.triage(f, pack), f, pack, mode="research")
                pred = v.label is not Label.FP
        else:
            routes = generate_java_routes(cdir, props_root=cdir)
            flow = [r for r in routes if r.flow and r.tainted]
            if flow:
                r = max(flow, key=lambda x: x.score)
                spans = method_with_callees_spans(cdir / r.file, r.line)
                f = Finding(engine="trace", rule_id=f"trace.{r.cwe}", cwe=r.cwe, file=r.file, line=r.line,
                            severity="medium", message=f"{r.label}: {r.api}", origin="trace")
                pack = EvidencePack(finding_id=f.id, items=[
                    Evidence(kind="code_slice", ref=f"{r.file}:{a}-{b}",
                             content="\n".join(f"{a + i}: {ln}" for i, ln in enumerate(lines[:160])))
                    for a, b, lines in spans
                ])
                v = apply_policy(strat.triage(f, pack), f, pack, mode="research")
                pred = v.label is not Label.FP
            elif any((not r.flow) and r.weak for r in routes):
                pred = True
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    return {
        "pred": pred,
        "elapsed": round(time.perf_counter() - t0, 2),
        "tokens": scope.prompt_tokens + scope.completion_tokens,
        "llm_calls": scope.calls,
        "error": err,
    }


_REACT_OWASP_SYS = (
    "You are a standard coding/security ReAct agent auditing a repository. "
    "Use tools to inspect the code, then decide if there is a real, exploitable vulnerability. "
    "Respond with ONE JSON object per turn:\n"
    '  {"action":"list_files"}\n'
    '  {"action":"read_file","file":"relative/path"}\n'
    '  {"action":"grep","pattern":"regex"}\n'
    '  {"action":"final","vulnerable":true|false,"cwe":"CWE-XX","reasoning":"short reason"}\n'
    "Inspect the file before deciding. Be careful about sanitizers, allowlists, parameterization, and dead branches."
)


def _run_react_owasp_case(cdir: Path, llm: OpenAICompatLLM, max_steps: int = 4) -> dict[str, Any]:
    from aegis.triage.base import ask_json

    scope = begin_scope()
    t0 = time.perf_counter()
    obs: list[str] = []
    pred = False
    err = ""
    tools = 0
    try:
        for step in range(max_steps + 1):
            force = step == max_steps
            user = f"Audit this repository for real vulnerabilities.\n\nObservations:\n{chr(10).join(obs)[-6000:] or '(none yet)'}"
            if force:
                user += "\n\nBudget exhausted: return action=final now."
            data = ask_json(llm, _REACT_OWASP_SYS, user) or {}
            act = str(data.get("action") or "").strip()
            if act == "final" or force:
                pred = bool(data.get("vulnerable", False))
                break
            tools += 1
            if act == "list_files":
                obs.append("[list_files]\n" + "\n".join(sorted(p.relative_to(cdir).as_posix() for p in cdir.rglob("*") if p.is_file())))
            elif act == "read_file":
                rel = str(data.get("file") or "").replace("\\", "/").lstrip("./")
                p = (cdir / rel).resolve()
                try:
                    p.relative_to(cdir.resolve())
                    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
                    obs.append(f"[read_file {rel}]\n" + "\n".join(f"{i + 1}: {ln}" for i, ln in enumerate(lines[:180])))
                except Exception:  # noqa: BLE001
                    obs.append(f"[read_file {rel}] (error)")
            elif act == "grep":
                pat = str(data.get("pattern") or "")
                import re as _re
                try:
                    rx = _re.compile(pat, _re.I)
                    hits = []
                    for p in sorted(cdir.rglob("*")):
                        if p.is_file():
                            for idx, ln in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                                if rx.search(ln):
                                    hits.append(f"{p.relative_to(cdir).as_posix()}:{idx}: {ln.strip()}")
                    obs.append(f"[grep {pat}]\n" + ("\n".join(hits[:15]) or "(no matches)"))
                except _re.error:
                    obs.append("[grep] invalid regex")
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    return {
        "pred": pred,
        "elapsed": round(time.perf_counter() - t0, 2),
        "tokens": scope.prompt_tokens + scope.completion_tokens,
        "llm_calls": scope.calls,
        "tool_calls": tools,
        "error": err,
    }


def _find_codex_bin() -> str:
    cfg = Path.home() / ".codex" / "config.toml"
    if cfg.is_file():
        import re as _re
        m = _re.search(r"CODEX_CLI_PATH\s*=\s*['\"]([^'\"]+)['\"]", cfg.read_text(encoding="utf-8", errors="replace"))
        if m and Path(m.group(1)).is_file():
            return m.group(1)
    return shutil.which("codex") or "codex"


def _run_codex_owasp_case(cdir: Path, timeout_s: int = 120) -> dict[str, Any]:
    codex_bin = _find_codex_bin()
    t0 = time.perf_counter()
    pred = False
    tokens = 0
    err = ""
    with tempfile.TemporaryDirectory() as td:
        out_msg = Path(td) / "last.txt"
        cmd = [
            codex_bin, "exec",
            "-s", "read-only",
            "-C", str(cdir),
            "--skip-git-repo-check",
            "--ephemeral",
            "--json",
            "-o", str(out_msg),
            CODEX_OWASP_PROMPT,
        ]
        try:
            proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                u = ev.get("usage")
                if isinstance(u, dict):
                    tokens += int(u.get("input_tokens") or 0) + int(u.get("output_tokens") or 0)
            raw = out_msg.read_text(encoding="utf-8", errors="replace") if out_msg.is_file() else proc.stdout[-3000:]
            parsed = extract_json(raw)
            if isinstance(parsed, dict) and "vulnerable" in parsed:
                pred = bool(parsed["vulnerable"])
            else:
                err = f"unparseable (rc={proc.returncode})"
        except subprocess.TimeoutExpired:
            err = f"timeout>{timeout_s}s"
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e}"
    return {"pred": pred, "elapsed": round(time.perf_counter() - t0, 2), "tokens": tokens, "error": err}


CLAUDE_MODEL = os.environ.get("AEGIS_CLAUDE_BASELINE_MODEL", "sonnet")


def _run_claude_owasp_case(cdir: Path, timeout_s: int = 300) -> dict[str, Any]:
    """Baseline: Claude Code chạy trực tiếp trên cùng tệp, chỉ được đọc (Read/Glob/Grep), không MCP, không skill.

    Token tính đủ mọi phần model xử lý: input + cache_creation + cache_read + output (gồm cả system prompt
    của Claude Code). Chi phí lấy từ total_cost_usd mà CLI báo.
    """
    claude_bin = shutil.which("claude") or "claude"
    # Bỏ biến của phiên Claude Code cha (nếu script chạy bên trong nó), để CLI con dùng đăng nhập của người dùng.
    env = {k: v for k, v in os.environ.items() if k != "CLAUDECODE" and not k.startswith("CLAUDE_CODE_")}
    t0 = time.perf_counter()
    pred, tokens, cost, turns, err = False, 0, 0.0, 0, ""
    cmd = [
        claude_bin, "-p",
        "--output-format", "json",
        "--model", CLAUDE_MODEL,
        "--allowedTools", "Read", "Glob", "Grep",
        "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence",
        "--permission-mode", "dontAsk",
    ]
    try:
        # Prompt đi qua stdin: claude là tệp .cmd trên Windows, cmd.exe làm hỏng đối số nhiều dòng có | và ".
        proc = subprocess.run(cmd, cwd=str(cdir), input=CODEX_OWASP_PROMPT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
        data = extract_json(proc.stdout) if proc.stdout.strip() else None
        if not isinstance(data, dict):
            err = f"no json (rc={proc.returncode}): {proc.stderr[-200:]}"
        elif data.get("is_error"):
            err = f"claude error: {str(data.get('result', ''))[:200]}"
        else:
            u = data.get("usage") or {}
            tokens = sum(int(u.get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens"))
            cost = float(data.get("total_cost_usd") or 0.0)
            turns = int(data.get("num_turns") or 0)
            parsed = extract_json(str(data.get("result") or ""))
            if isinstance(parsed, dict) and "vulnerable" in parsed:
                pred = bool(parsed["vulnerable"])
            else:
                err = "unparseable verdict"
    except subprocess.TimeoutExpired:
        err = f"timeout>{timeout_s}s"
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    return {"pred": pred, "elapsed": round(time.perf_counter() - t0, 2), "tokens": tokens, "llm_calls": turns, "cost_usd": round(cost, 4), "error": err}


def _metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-cwe", type=int, default=1, help="số ca mỗi lớp (TP/TN) mỗi CWE mỗi ngôn ngữ (1 -> 20 ca tổng)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--harness", choices=["react", "codex", "claude"], default="react")
    ap.add_argument("-o", "--output", default="artifacts/aegis_v3/owasp_vs_harness")
    args = ap.parse_args()

    py_cases = _load_stratified(
        Path(r"D:\BenchmarkPython\expectedresults-0.1.csv"),
        Path(r"D:\BenchmarkPython\testcode"),
        ".py", "python", per_class_per_cwe=args.per_cwe, seed=args.seed,
    )
    ja_cases = _load_stratified(
        Path(r"D:\BenchmarkJava\expectedresults-1.2.csv"),
        Path(r"D:\BenchmarkJava\src\main\java\org\owasp\benchmark\testcode"),
        ".java", "java", per_class_per_cwe=args.per_cwe, seed=args.seed,
    )
    cases = py_cases + ja_cases
    llm = OpenAICompatLLM.from_env(max_tokens=2048)

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)

    h_key = {"codex": "codex_cli", "claude": "claude_code"}.get(args.harness, "generic_react_agent")
    keys = ("semgrep", "aegis_grounded", h_key)
    counts = {k: {"tp": 0, "fp": 0, "tn": 0, "fn": 0} for k in keys}
    perf = {k: {"elapsed_seconds": 0.0, "tokens": 0, "llm_calls": 0, "errors": 0, "cost_usd": 0.0} for k in keys}
    rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as master_td:
        master = Path(master_td)
        case_dirs: dict[str, Path] = {}
        for c in cases:
            cdir = master / c["id"]
            cdir.mkdir(parents=True, exist_ok=True)
            (cdir / c["src_path"].name).write_bytes(c["src_path"].read_bytes())
            case_dirs[c["id"]] = cdir

        sg_preds, sg_sec, sg_err = _semgrep_batch(cases, case_dirs)
        perf["semgrep"]["elapsed_seconds"] = sg_sec
        perf["semgrep"]["errors"] = sg_err

        for idx, c in enumerate(cases, 1):
            cdir = case_dirs[c["id"]]
            ag = _run_aegis_owasp_case(c, cdir, llm)
            if args.harness == "codex":
                hr = _run_codex_owasp_case(cdir)
            elif args.harness == "claude":
                hr = _run_claude_owasp_case(cdir)
            else:
                hr = _run_react_owasp_case(cdir, llm)
            perf["aegis_grounded"]["elapsed_seconds"] += ag["elapsed"]
            perf["aegis_grounded"]["tokens"] += ag["tokens"]
            perf["aegis_grounded"]["llm_calls"] += ag.get("llm_calls", 0)
            perf["aegis_grounded"]["errors"] += int(bool(ag["error"]))
            perf[h_key]["elapsed_seconds"] += hr["elapsed"]
            perf[h_key]["tokens"] += hr["tokens"]
            perf[h_key]["llm_calls"] += hr.get("llm_calls", 0)
            perf[h_key]["errors"] += int(bool(hr["error"]))
            perf[h_key]["cost_usd"] += float(hr.get("cost_usd") or 0.0)

            preds = {"semgrep": sg_preds[c["id"]], "aegis_grounded": ag["pred"], h_key: hr["pred"]}
            truth = c["expected_vulnerable"]
            for k, p in preds.items():
                if truth and p:
                    counts[k]["tp"] += 1
                elif truth and not p:
                    counts[k]["fn"] += 1
                elif not truth and p:
                    counts[k]["fp"] += 1
                else:
                    counts[k]["tn"] += 1

            print(
                f"[{idx:02d}/{len(cases)}] {c['id']} ({c['cwe']}, truth={truth}) -> "
                f"sg={preds['semgrep']} aegis={preds['aegis_grounded']}({ag['elapsed']}s, tok={ag['tokens']}) "
                f"{h_key}={preds[h_key]}({hr['elapsed']}s, tok={hr['tokens']}, err={hr['error'] or 'ok'})",
                flush=True,
            )
            rows.append({
                "id": c["id"], "lang": c["lang"], "cwe": c["cwe"], "expected_vulnerable": truth,
                "preds": preds, "aegis": ag, h_key: hr,
            })

    methods = {
        k: {**_metrics(**counts[k]), "elapsed_seconds": round(perf[k]["elapsed_seconds"], 2),
            "tokens": perf[k]["tokens"], "llm_calls": perf[k]["llm_calls"], "errors": perf[k]["errors"],
            "cost_usd": round(perf[k]["cost_usd"], 4)}
        for k in keys
    }
    summary = {"total_cases": len(cases), "seed": args.seed, "model": llm.model, "harness": h_key, "methods": methods, "cases": rows}
    if args.harness == "claude":
        summary["harness_model"] = CLAUDE_MODEL
    summary["provenance"] = provenance(model=llm.model)
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    md = [
        f"# OWASP Benchmark Head-to-Head ({len(cases)} Balanced Cases: Python + Java, Model={llm.model}, Zero Label Leakage)",
        "",
        "| System | TP | FP | TN | FN | Precision | Recall | F1 | Time (s) | Total Tokens | LLM Calls | Errors |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for k in keys:
        m = methods[k]
        md.append(
            f"| `{k}` | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | "
            f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
            f"{m['elapsed_seconds']:.2f} | {m['tokens']} | {m['llm_calls']} | {m['errors']} |"
        )
    (out_dir / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n" + "\n".join(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
