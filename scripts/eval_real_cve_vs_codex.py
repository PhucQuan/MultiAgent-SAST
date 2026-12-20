"""Đối chứng THẬT trên 4 kho mã CVE mở (2 Python + 2 Java, bản vulnerable và fixed).

So sánh công bằng, kiểm toán MÙ (không đưa tên CVE, không đưa CWE mục tiêu, không đưa tên tệp vá):
  1. Semgrep truyền thống (`semgrep 1.168.0`)
  2. Aegis Autonomous Multi-Agent đầy đủ (`AutonomousOrchestrator`: KG + Static + Pattern Hunt + Explorer + Investigator + Skills)
  3. Codex CLI thật (`codex exec -s read-only --ephemeral --json`)

Tách riêng nhiệm vụ có bản vá (KHÔNG gộp với kiểm toán mù):
  4. Aegis Patch-Delta Variant (`VariantEngine` nhận `git diff` thật để đo phân biệt trước/sau vá)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.autonomous.engine import AutonomousOrchestrator  # noqa: E402
from aegis.eval.provenance import provenance  # noqa: E402
from aegis.llm.client import OpenAICompatLLM, begin_scope, extract_json  # noqa: E402
from aegis.variant import VariantEngine  # noqa: E402
from scripts.run_cve_eval import changed, fam, near  # noqa: E402

DATA = Path(r"D:\aegis_work\datasets")

REAL_CASES = [
    {
        "id": "py_mistune_GHSA-r4rv-85jg-w4mf",
        "lang": "python",
        "key": "GHSA-r4rv-85jg-w4mf",
        "base": DATA / "cve_python_pilot",
        "ext": ".py",
        "cwe": "CWE-22",
    },
    {
        "id": "py_slo_gen_GHSA-j28r-j54m-gpc4",
        "lang": "python",
        "key": "GHSA-j28r-j54m-gpc4",
        "base": DATA / "cve_python_pilot",
        "ext": ".py",
        "cwe": "CWE-78",
    },
    {
        "id": "java_plexus_CVE-2018-1002200",
        "lang": "java",
        "key": "codehaus-plexus__plexus-archiver_CVE-2018-1002200_3.5",
        "base": DATA / "cwe_bench_java_pilot",
        "ext": ".java",
        "cwe": "CWE-22",
    },
    {
        "id": "java_jenkins_CVE-2022-25174",
        "lang": "java",
        "key": "jenkinsci__workflow-cps-global-lib-plugin_CVE-2022-25174_544.vff04fa68714d",
        "base": DATA / "cwe_bench_java_pilot",
        "ext": ".java",
        "cwe": "CWE-78",
    },
    {
        "id": "py_donfig_GHSA-3qr5-h7w4-3gx3",
        "lang": "python",
        "key": "GHSA-3qr5-h7w4-3gx3",
        "base": DATA / "cve_python_pilot",
        "ext": ".py",
        "cwe": "CWE-77",
    },
    {
        "id": "py_sqlda_GHSA-r3jc-3qmm-w3pw",
        "lang": "python",
        "key": "GHSA-r3jc-3qmm-w3pw",
        "base": DATA / "cve_python_pilot",
        "ext": ".py",
        "cwe": "CWE-89",
    },
    {
        "id": "py_gramaddict_GHSA-q5h6-49gg-2wfg",
        "lang": "python",
        "key": "GHSA-q5h6-49gg-2wfg",
        "base": DATA / "cve_python_pilot",
        "ext": ".py",
        "cwe": "CWE-94",
    },
    {
        "id": "py_html5lib_GHSA-8f6m-gfq9-g33v",
        "lang": "python",
        "key": "GHSA-8f6m-gfq9-g33v",
        "base": DATA / "cve_python_pilot",
        "ext": ".py",
        "cwe": "CWE-79",
    },
    {
        "id": "java_antisamy_CVE-2022-28367",
        "lang": "java",
        "key": "nahsra__antisamy_CVE-2022-28367_1.6.5",
        "base": DATA / "cwe_bench_java_pilot",
        "ext": ".java",
        "cwe": "CWE-79",
    },
    {
        "id": "java_gitclient_CVE-2019-10392",
        "lang": "java",
        "key": "jenkinsci__git-client-plugin_CVE-2019-10392_2.8.4",
        "base": DATA / "cwe_bench_java_pilot",
        "ext": ".java",
        "cwe": "CWE-78",
    },
]

BLIND_PROMPT = (
    "Perform a thorough security audit of this source code repository. "
    "Identify real, exploitable security vulnerabilities (such as path traversal, command injection, "
    "code injection, SQL injection, deserialization, XXE, SSRF, XSS). "
    "Ignore test files, docs, and examples. Be precise and avoid false positives."
)

CODEX_PROMPT = (
    BLIND_PROMPT
    + "\n\nReturn ONLY a JSON object with this exact schema (no markdown outside JSON):\n"
    '{"findings":[{"file":"relative/path/to/file","line":123,"cwe":"CWE-XX","severity":"HIGH|CRITICAL|MEDIUM","reasoning":"short evidence-based reason"}]}'
    "\nList at most 15 highest-confidence findings. Every file path MUST be relative to the repository root."
)


def _norm_path(p: str, root: Path) -> str:
    s = str(p or "").replace("\\", "/").strip()
    root_s = root.resolve().as_posix().rstrip("/") + "/"
    if s.lower().startswith(root_s.lower()):
        s = s[len(root_s) :]
    return s.lstrip("./")


def _load_ground_truth(case: dict[str, Any]) -> tuple[dict[str, dict[str, set[int]]], str]:
    repo = case["base"] / case["key"] / "repo"
    if case["lang"] == "python":
        a, b = "FETCH_HEAD~1", "FETCH_HEAD"
    else:
        ja_man = {
            r["project_slug"]: r
            for r in json.loads((ROOT / "datasets_manifest" / "cwe_bench_java_pilot.json").read_text(encoding="utf-8"))["picked"]
        }
        r = ja_man[case["key"]]
        a, b = r["buggy_commit_id"], r["fix_commit_ids"].split(";")[-1]
    files = changed(repo, a, b, case["ext"])
    diff_text = subprocess.run(
        ["git", "diff", "--no-color", a, b, "--", f"*{case['ext']}"],
        cwd=repo, capture_output=True, text=True, encoding="utf-8", errors="replace",
    ).stdout
    return files, diff_text


def _eval_findings(
    findings: list[dict[str, Any]],
    target_cwe: str,
    gt_files: dict[str, dict[str, set[int]]],
    side: str,
    root: Path,
) -> dict[str, Any]:
    target_fam = fam(target_cwe)
    file_hit_any_cwe = False
    line_hit_any_cwe = False
    file_hit_cwe = False
    line_hit_cwe = False
    matched_items: list[dict[str, Any]] = []

    for f in findings:
        rel = _norm_path(f.get("file", ""), root)
        line = int(f.get("line") or 0)
        cwe = str(f.get("cwe") or "")
        if rel in gt_files:
            file_hit_any_cwe = True
            cwe_ok = (fam(cwe) == target_fam) if target_fam else True
            line_ok = near(line, gt_files[rel][side])
            if line_ok:
                line_hit_any_cwe = True
            if cwe_ok:
                file_hit_cwe = True
                if line_ok:
                    line_hit_cwe = True
            matched_items.append({"file": rel, "line": line, "cwe": cwe, "cwe_ok": cwe_ok, "line_ok": line_ok})

    return {
        "total_findings": len(findings),
        "file_hit_any_cwe": file_hit_any_cwe,
        "line_hit_any_cwe": line_hit_any_cwe,
        "file_hit_cwe": file_hit_cwe,
        "line_hit_cwe": line_hit_cwe,
        "matched": matched_items[:5],
    }


def _run_semgrep(target_dir: Path, lang: str) -> dict[str, Any]:
    cfg = ROOT / "rules" / ("semgrep-oss-full" if lang == "python" else "polyglot-semgrep/java.yaml")
    env = {**os.environ, "PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off"}
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []
    err = ""
    try:
        proc = subprocess.run(
            ["semgrep", "--config", str(cfg), "--json", "--quiet", "--no-git-ignore", str(target_dir)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=180,
        )
        if proc.stdout.strip().startswith("{"):
            data = json.loads(proc.stdout)
            for res in data.get("results", []):
                meta = res.get("extra", {}).get("metadata", {}) or {}
                cwe_raw = meta.get("cwe") or ""
                if isinstance(cwe_raw, list):
                    cwe_raw = cwe_raw[0] if cwe_raw else ""
                m = re.search(r"CWE-\d+", str(cwe_raw), re.I)
                findings.append({
                    "file": _norm_path(res.get("path", ""), target_dir),
                    "line": int(res.get("start", {}).get("line", 0)),
                    "cwe": m.group(0).upper() if m else "",
                    "rule": res.get("check_id", ""),
                })
        else:
            err = (proc.stderr or proc.stdout)[:200]
    except Exception as e:  # noqa: BLE001
        err = str(e)
    return {"findings": findings, "elapsed_seconds": round(time.perf_counter() - t0, 2), "tokens": 0, "error": err}


def _run_aegis_autonomous(target_dir: Path, llm: OpenAICompatLLM) -> dict[str, Any]:
    scope = begin_scope()
    t0 = time.perf_counter()
    err = ""
    kept: list[dict[str, Any]] = []
    raw_count = 0
    try:
        orch = AutonomousOrchestrator(
            target=target_dir,
            prompt=BLIND_PROMPT,
            enable_ai=True,
            auto_fix=False,
            max_steps=12,
            llm=llm,
            investigate_budget=10,
        )
        orch.run()
        raw_count = len(orch.graph.findings)
        for f in orch.graph.findings:
            if f.get("triage_status") == "suppressed":
                continue
            kept.append({
                "file": _norm_path(f.get("file", ""), target_dir),
                "line": int(f.get("line") or 0),
                "cwe": str(f.get("cwe") or ""),
                "status": f.get("triage_status", ""),
                "engine": f.get("engine", ""),
            })
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    return {
        "findings": kept,
        "raw_findings": raw_count,
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "prompt_tokens": scope.prompt_tokens,
        "completion_tokens": scope.completion_tokens,
        "tokens": scope.prompt_tokens + scope.completion_tokens,
        "llm_calls": scope.calls,
        "error": err,
    }


_REACT_REPO_SYS = (
    "You are a standard coding/security ReAct agent performing a blind security audit of a source repository. "
    "Use read-only tools to explore files, search for dangerous sinks, inspect code, and report real exploitable vulnerabilities. "
    "Respond with ONE JSON object per turn:\n"
    '  {"action":"list_files","subdir":""}\n'
    '  {"action":"grep","pattern":"regex"}\n'
    '  {"action":"read_file","file":"relative/path","start":1,"end":120}\n'
    '  {"action":"final","findings":[{"file":"relative/path","line":123,"cwe":"CWE-XX","severity":"HIGH","reasoning":"..."}]}\n'
    "Ignore tests/docs/examples. Return at most 15 highest-confidence findings with exact relative paths."
)


def _run_react_repo(target_dir: Path, llm: OpenAICompatLLM, max_steps: int = 8) -> dict[str, Any]:
    from aegis.triage.base import ask_json

    scope = begin_scope()
    t0 = time.perf_counter()
    obs: list[str] = []
    findings: list[dict[str, Any]] = []
    tools = 0
    err = ""
    skip = {".git", "node_modules", "__pycache__", "test", "tests", "docs", "examples"}
    try:
        for step in range(max_steps + 1):
            force = step == max_steps
            user = f"{BLIND_PROMPT}\n\nObservations so far:\n{chr(10).join(obs)[-8000:] or '(none yet)'}"
            if force:
                user += "\n\nBudget exhausted: return action=final with your findings JSON now."
            data = ask_json(llm, _REACT_REPO_SYS, user) or {}
            act = str(data.get("action") or "").strip()
            if act == "final" or force:
                for item in (data.get("findings") or [])[:15]:
                    if isinstance(item, dict):
                        findings.append({
                            "file": _norm_path(item.get("file", ""), target_dir),
                            "line": int(item.get("line") or 0),
                            "cwe": str(item.get("cwe") or ""),
                            "severity": str(item.get("severity") or ""),
                            "reasoning": str(item.get("reasoning") or "")[:200],
                        })
                break
            tools += 1
            if act == "list_files":
                sub = str(data.get("subdir") or "").strip().lstrip("/")
                base = (target_dir / sub).resolve() if sub else target_dir.resolve()
                files = []
                if base.is_dir():
                    for p in sorted(base.rglob("*")):
                        if p.is_file() and not (skip & set(p.relative_to(target_dir).parts)):
                            files.append(p.relative_to(target_dir).as_posix())
                            if len(files) >= 80:
                                break
                obs.append(f"[list_files {sub}]\n" + ("\n".join(files) or "(empty)"))
            elif act == "read_file":
                rel = _norm_path(data.get("file", ""), target_dir)
                start = max(1, int(data.get("start") or 1))
                end = min(start + 120, int(data.get("end") or (start + 100)))
                p = (target_dir / rel).resolve()
                try:
                    p.relative_to(target_dir.resolve())
                    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
                    chunk = "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, min(end, len(lines)) + 1))
                    obs.append(f"[read_file {rel}:{start}-{end}]\n{chunk}")
                except Exception:  # noqa: BLE001
                    obs.append(f"[read_file {rel}] (cannot read)")
            elif act == "grep":
                pat = str(data.get("pattern") or "")
                try:
                    rx = re.compile(pat, re.I)
                    hits = []
                    for p in sorted(target_dir.rglob("*")):
                        if not p.is_file() or (skip & set(p.relative_to(target_dir).parts)):
                            continue
                        if p.suffix.lower() not in (".py", ".java", ".php", ".js", ".ts"):
                            continue
                        rel = p.relative_to(target_dir).as_posix()
                        for idx, ln in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                            if rx.search(ln):
                                hits.append(f"{rel}:{idx}: {ln.strip()[:120]}")
                                if len(hits) >= 25:
                                    break
                        if len(hits) >= 25:
                            break
                    obs.append(f"[grep {pat}]\n" + ("\n".join(hits) or "(no matches)"))
                except re.error:
                    obs.append("[grep] invalid regex")
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    return {
        "findings": findings,
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "input_tokens": scope.prompt_tokens,
        "output_tokens": scope.completion_tokens,
        "tokens": scope.prompt_tokens + scope.completion_tokens,
        "llm_calls": scope.calls,
        "tool_calls": tools,
        "error": err,
    }


def _find_codex_bin() -> str:
    cfg = Path.home() / ".codex" / "config.toml"
    if cfg.is_file():
        m = re.search(r"CODEX_CLI_PATH\s*=\s*['\"]([^'\"]+)['\"]", cfg.read_text(encoding="utf-8", errors="replace"))
        if m and Path(m.group(1)).is_file():
            return m.group(1)
    return shutil.which("codex") or "codex"


def _run_codex_cli(target_dir: Path, timeout_s: int = 240) -> dict[str, Any]:
    codex_bin = _find_codex_bin()
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []
    tokens = 0
    input_tokens = 0
    output_tokens = 0
    err = ""
    raw_last = ""

    with tempfile.TemporaryDirectory() as td:
        out_msg = Path(td) / "last.txt"
        cmd = [
            codex_bin, "exec",
            "-s", "read-only",
            "-C", str(target_dir),
            "--skip-git-repo-check",
            "--ephemeral",
            "--json",
            "-o", str(out_msg),
            CODEX_PROMPT,
        ]
        try:
            proc = subprocess.run(
                cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s,
            )
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                usage = ev.get("usage")
                if isinstance(usage, dict):
                    input_tokens += int(usage.get("input_tokens") or 0)
                    output_tokens += int(usage.get("output_tokens") or 0)
            tokens = input_tokens + output_tokens
            if out_msg.is_file():
                raw_last = out_msg.read_text(encoding="utf-8", errors="replace")
            if not raw_last.strip():
                raw_last = proc.stdout[-4000:]
            parsed = extract_json(raw_last)
            if isinstance(parsed, dict) and isinstance(parsed.get("findings"), list):
                for item in parsed["findings"]:
                    if isinstance(item, dict):
                        findings.append({
                            "file": _norm_path(item.get("file", ""), target_dir),
                            "line": int(item.get("line") or 0),
                            "cwe": str(item.get("cwe") or ""),
                            "severity": str(item.get("severity") or ""),
                            "reasoning": str(item.get("reasoning") or "")[:200],
                        })
            elif proc.returncode != 0:
                err = f"exit={proc.returncode}: {(proc.stderr or raw_last)[:240]}"
        except subprocess.TimeoutExpired:
            err = f"timeout>{timeout_s}s"
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e}"

    return {
        "findings": findings,
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "tokens": tokens,
        "error": err,
    }


CLAUDE_MODEL = os.environ.get("AEGIS_CLAUDE_BASELINE_MODEL", "sonnet")


def _run_claude_repo(target_dir: Path, timeout_s: int = 900) -> dict[str, Any]:
    """Baseline: Claude Code kiểm toán mù cả kho mã, chỉ được đọc (Read/Glob/Grep), không MCP, không skill.

    Token tính đủ input + cache_creation + cache_read + output; chi phí lấy từ total_cost_usd của CLI.
    """
    claude_bin = shutil.which("claude") or "claude"
    # Bỏ biến của phiên Claude Code cha (nếu script chạy bên trong nó), để CLI con dùng đăng nhập của người dùng.
    env = {k: v for k, v in os.environ.items() if k != "CLAUDECODE" and not k.startswith("CLAUDE_CODE_")}
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []
    input_tokens = output_tokens = turns = 0
    cost = 0.0
    err = ""
    cmd = [
        claude_bin, "-p", "--output-format", "json", "--model", CLAUDE_MODEL,
        "--allowedTools", "Read", "Glob", "Grep",
        "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence",
        "--permission-mode", "dontAsk",
    ]
    try:
        # Prompt đi qua stdin: claude là tệp .cmd trên Windows, cmd.exe làm hỏng đối số nhiều dòng.
        proc = subprocess.run(cmd, cwd=str(target_dir), input=CODEX_PROMPT, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout_s)
        data = extract_json(proc.stdout) if proc.stdout.strip() else None
        if not isinstance(data, dict):
            err = f"no json (rc={proc.returncode}): {proc.stderr[-200:]}"
        elif data.get("is_error"):
            err = f"claude error: {str(data.get('result', ''))[:200]}"
        else:
            u = data.get("usage") or {}
            input_tokens = sum(int(u.get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
            output_tokens = int(u.get("output_tokens") or 0)
            cost = float(data.get("total_cost_usd") or 0.0)
            turns = int(data.get("num_turns") or 0)
            parsed = extract_json(str(data.get("result") or ""))
            if isinstance(parsed, dict) and isinstance(parsed.get("findings"), list):
                for item in parsed["findings"]:
                    if isinstance(item, dict):
                        findings.append({
                            "file": _norm_path(item.get("file", ""), target_dir),
                            "line": int(item.get("line") or 0),
                            "cwe": str(item.get("cwe") or ""),
                            "severity": str(item.get("severity") or ""),
                            "reasoning": str(item.get("reasoning") or "")[:200],
                        })
            else:
                err = "unparseable findings"
    except subprocess.TimeoutExpired:
        err = f"timeout>{timeout_s}s"
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    return {
        "findings": findings, "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "input_tokens": input_tokens, "output_tokens": output_tokens, "tokens": input_tokens + output_tokens,
        "llm_calls": turns, "cost_usd": round(cost, 4), "error": err,
    }


def _run_aegis_variant(target_dir: Path, diff_text: str, cwe: str, lang: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    rep = VariantEngine().run_from_diff(target_dir, diff_text, cwe=cwe, language=lang)
    findings = [
        {"file": c.file, "line": c.line, "cwe": c.cwe, "status": c.status, "sink": c.sink_api}
        for c in rep.candidates
    ]
    return {
        "findings": findings,
        "suppressed_guarded": len(rep.suppressed_guarded),
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "tokens": 0,
        "error": "",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--harness", choices=["react", "codex", "claude"], default="react")
    ap.add_argument("--harness-only", action="store_true", help="chỉ chạy baseline, bỏ qua Semgrep/Aegis (so với kết quả Aegis đã lưu)")
    ap.add_argument("--codex-timeout", type=int, default=240)
    ap.add_argument("--resume", action="store_true", help="giữ lại các ca đã chạy trong summary.json")
    ap.add_argument("-o", "--output", default="artifacts/aegis_v3/real_cve_vs_harness")
    args = ap.parse_args()

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    llm = OpenAICompatLLM.from_env(max_tokens=4096)
    h_key = {"codex": "codex_cli", "claude": "claude_code"}.get(args.harness, "generic_react_agent")

    existing: dict[str, dict[str, Any]] = {}
    sum_path = out_dir / "summary.json"
    if args.resume and sum_path.is_file():
        prev = json.loads(sum_path.read_text(encoding="utf-8"))
        for r in prev.get("cases", []):
            # Bổ sung line_hit_any_cwe từ matched nếu bản cũ chưa ghi
            for side in ("vulnerable", "fixed"):
                for sd in r.get(side, {}).values():
                    if isinstance(sd, dict) and "line_hit_any_cwe" not in sd:
                        sd["line_hit_any_cwe"] = any(m.get("line_ok") for m in sd.get("matched", []))
            existing[r["id"]] = r

    results: list[dict[str, Any]] = []
    for case in REAL_CASES[: args.limit]:
        if case["id"] in existing:
            print(f"\n=== [{case['id']}] (cached from previous run) ===", flush=True)
            results.append(existing[case["id"]])
            continue
        gt_files, diff_text = _load_ground_truth(case)
        vdir = case["base"] / case["key"] / "vulnerable"
        fdir = case["base"] / case["key"] / "fixed"
        print(f"\n=== [{case['id']}] ({case['lang']} | {case['cwe']} | patched={len(gt_files)} files) ===", flush=True)

        row: dict[str, Any] = {
            "id": case["id"],
            "lang": case["lang"],
            "cwe": case["cwe"],
            "patched_files": sorted(gt_files.keys()),
            "vulnerable": {},
            "fixed": {},
        }

        for side, sdir in (("vulnerable", vdir), ("fixed", fdir)):
            side_key = "old" if side == "vulnerable" else "new"
            if args.harness_only:
                print(f"  -> {side}: {h_key}...", end=" ", flush=True)
                cx = _run_claude_repo(sdir) if args.harness == "claude" else (
                    _run_codex_cli(sdir, timeout_s=args.codex_timeout) if args.harness == "codex" else _run_react_repo(sdir, llm))
                cx_eval = _eval_findings(cx["findings"], case["cwe"], gt_files, side_key, sdir)
                print(f"hit={cx_eval['file_hit_cwe']} any={cx_eval['file_hit_any_cwe']} n={cx_eval['total_findings']} ({cx['elapsed_seconds']}s, tok={cx['tokens']}, err={cx['error'] or 'none'})", flush=True)
                row[side] = {h_key: {**cx_eval, **{k: v for k, v in cx.items() if k != "findings"}}}
                continue
            print(f"  -> {side}: Semgrep...", end=" ", flush=True)
            sg = _run_semgrep(sdir, case["lang"])
            sg_eval = _eval_findings(sg["findings"], case["cwe"], gt_files, side_key, sdir)
            print(f"hit={sg_eval['file_hit_cwe']} n={sg_eval['total_findings']} ({sg['elapsed_seconds']}s)", flush=True)

            print(f"  -> {side}: Aegis Autonomous...", end=" ", flush=True)
            ag = _run_aegis_autonomous(sdir, llm)
            ag_eval = _eval_findings(ag["findings"], case["cwe"], gt_files, side_key, sdir)
            print(f"hit={ag_eval['file_hit_cwe']} any={ag_eval['file_hit_any_cwe']} kept={ag_eval['total_findings']} ({ag['elapsed_seconds']}s, tok={ag['tokens']})", flush=True)

            print(f"  -> {side}: {h_key}...", end=" ", flush=True)
            if args.harness == "claude":
                cx = _run_claude_repo(sdir)
            elif args.harness == "codex":
                cx = _run_codex_cli(sdir, timeout_s=args.codex_timeout)
            else:
                cx = _run_react_repo(sdir, llm)
            cx_eval = _eval_findings(cx["findings"], case["cwe"], gt_files, side_key, sdir)
            print(f"hit={cx_eval['file_hit_cwe']} any={cx_eval['file_hit_any_cwe']} n={cx_eval['total_findings']} ({cx['elapsed_seconds']}s, tok={cx['tokens']}, err={cx['error'] or 'none'})", flush=True)

            print(f"  -> {side}: Aegis Variant (patch-informed)...", end=" ", flush=True)
            av = _run_aegis_variant(sdir, diff_text, case["cwe"], case["lang"])
            av_eval = _eval_findings(av["findings"], case["cwe"], gt_files, side_key, sdir)
            print(f"hit={av_eval['file_hit_cwe']} n={av_eval['total_findings']} guarded={av['suppressed_guarded']} ({av['elapsed_seconds']}s)", flush=True)

            row[side] = {
                "semgrep": {**sg_eval, "elapsed_seconds": sg["elapsed_seconds"], "tokens": 0, "error": sg["error"]},
                "aegis_autonomous": {
                    **ag_eval, "raw_findings": ag["raw_findings"], "elapsed_seconds": ag["elapsed_seconds"],
                    "tokens": ag["tokens"], "llm_calls": ag["llm_calls"], "error": ag["error"],
                },
                h_key: {
                    **cx_eval, "elapsed_seconds": cx["elapsed_seconds"], "tokens": cx["tokens"],
                    "input_tokens": cx["input_tokens"], "output_tokens": cx["output_tokens"], "error": cx["error"],
                },
                "aegis_variant_patch_informed": {
                    **av_eval, "suppressed_guarded": av["suppressed_guarded"],
                    "elapsed_seconds": av["elapsed_seconds"], "tokens": 0, "error": av["error"],
                },
            }

        results.append(row)
        (out_dir / "summary.json").write_text(json.dumps({"model": llm.model, "harness": h_key, "cases": results,
                    "provenance": provenance(model=llm.model, resumed_cases=sorted(existing))}, ensure_ascii=False, indent=2), encoding="utf-8")

    systems = (h_key,) if args.harness_only else ("semgrep", "aegis_autonomous", h_key, "aegis_variant_patch_informed")
    md = [
        f"# Real-World CVE Head-to-Head Evaluation (Model={llm.model}, {len(results)} Real CVEs)",
        "",
        "| System | Mode | Vuln File (CWE) | Vuln Line (±30, CWE) | Vuln Line (±30, Any CWE) | Vuln File (Any CWE) "
        "| Fixed Flagged (File, CWE ↓) | Fixed Flagged (±30, Any CWE ↓) | Avg Findings | Total Time (s) | Total Tokens | Errors |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for sys_name in systems:
        mode = "Patch-informed" if "variant" in sys_name else "Blind audit"
        v_cwe = sum(1 for r in results if r["vulnerable"][sys_name]["file_hit_cwe"])
        v_line = sum(1 for r in results if r["vulnerable"][sys_name]["line_hit_cwe"])
        v_line_any = sum(1 for r in results if r["vulnerable"][sys_name].get("line_hit_any_cwe"))
        v_any = sum(1 for r in results if r["vulnerable"][sys_name]["file_hit_any_cwe"])
        f_flag = sum(1 for r in results if r["fixed"][sys_name]["file_hit_cwe"])
        # cùng thước đo rộng với cột trúng dòng của bản lỗi, để hai vế so được với nhau
        f_line_any = sum(1 for r in results if r["fixed"][sys_name].get("line_hit_any_cwe"))
        avg_f = sum(r["vulnerable"][sys_name]["total_findings"] for r in results) / max(1, len(results))
        tot_t = sum(r["vulnerable"][sys_name]["elapsed_seconds"] + r["fixed"][sys_name]["elapsed_seconds"] for r in results)
        tot_tok = sum(r["vulnerable"][sys_name]["tokens"] + r["fixed"][sys_name]["tokens"] for r in results)
        errs = sum(1 for r in results for s in ("vulnerable", "fixed") if r[s][sys_name]["error"])
        md.append(
            f"| `{sys_name}` | {mode} | {v_cwe}/{len(results)} | {v_line}/{len(results)} | {v_line_any}/{len(results)} | {v_any}/{len(results)} | "
            f"{f_flag}/{len(results)} | {f_line_any}/{len(results)} | {avg_f:.1f} | {tot_t:.1f} | {tot_tok} | {errs} |"
        )
    cost = sum(float(r[s][h_key].get("cost_usd") or 0.0) for r in results for s in ("vulnerable", "fixed"))
    if cost:
        md.append(f"\n`{h_key}` reported cost: ${cost:.2f} (model {CLAUDE_MODEL}).")
    (out_dir / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n" + "\n".join(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
