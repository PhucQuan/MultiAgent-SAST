"""Run AI triage over an OWASP benchmark report with code-context enrichment.

The bridge benchmark reports only carry message/file/line (no code snippet),
which leaves the AI triage judge without evidence. This driver re-reads the
target source files, embeds a snippet around the flagged line into the
triage_input, runs the multi-agent debate triage in parallel, and merges the
AI verdicts back into a new report that can be scored with
`scripts/score_owasp_benchmark.py` (visible / high-confidence modes).

Examples:
  python scripts/run_ai_triage_benchmark.py \
    reports/benchmark/owasp/owasp_run_20261106_170048/aegis_sast_report.json \
    --output reports/benchmark/owasp/triaged_4fam/aegis_sast_report_triaged.json

  python scripts/run_ai_triage_benchmark.py <report> --limit 10   # smoke test

Resume: a JSONL log is written next to the output; re-running the same
command skips findings that already have a log entry.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Optional


SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[0]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aegis_sast.core.models import TriageStatus
from aegis_sast.triage import AITriageRunner


DEFAULT_FAMILIES = [
    "COMMAND_INJECTION",
    "PATH_TRAVERSAL",
    "INSECURE_DESERIALIZATION",
    "SQL_INJECTION",
]

_thread_local = threading.local()
_log_lock = threading.Lock()
_provider_config: dict[str, Any] = {}


def _build_response_provider(*, enable_thinking: bool, max_tokens: int) -> Any:
    """Build a response provider that talks to the configured endpoint.

    Unlike the shared default provider, this one can disable Qwen3-style
    thinking tokens and cap completion length, which is mandatory for
    benchmark-scale triage (a thinking response costs 50-100x latency).
    """
    from aegis_sast.core.config import AegisConfig
    from urllib import error, request

    config = AegisConfig.from_env()
    base_url = config.openai_compatible_base_url.rstrip("/")
    endpoint = (
        base_url
        if base_url.endswith("/chat/completions")
        else f"{base_url}/chat/completions"
    )
    model = config.openai_compatible_model
    api_key = (config.openai_compatible_api_key or "").strip()
    timeout = config.openai_compatible_timeout_seconds

    def provider(prompt: str) -> str:
        payload: dict[str, Any] = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a careful security triage assistant. "
                        "Return strict JSON when the prompt asks for JSON."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
            "max_tokens": max_tokens,
            "stream": False,
        }
        if not enable_thinking:
            payload["chat_template_kwargs"] = {"enable_thinking": False}
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        last_error: Optional[Exception] = None
        for attempt in range(3):
            http_request = request.Request(
                endpoint, data=json.dumps(payload).encode(),
                headers=headers, method="POST",
            )
            try:
                with request.urlopen(http_request, timeout=timeout) as response:
                    body = json.loads(response.read().decode("utf-8", errors="replace"))
                message = body.get("choices", [{}])[0].get("message", {})
                content = message.get("content")
                if not content:
                    raise RuntimeError("LLM response had no content field")
                return str(content)
            except error.HTTPError as exc:
                error_body = exc.read().decode("utf-8", errors="replace")
                last_error = RuntimeError(
                    f"OpenAI-compatible request failed with HTTP {exc.code}: {error_body}"
                )
            except Exception as exc:  # noqa: BLE001 - retried below
                last_error = exc
            time.sleep(2.0 * (2 ** attempt))
        raise RuntimeError(f"LLM request failed after retries: {last_error}")

    _provider_config["model"] = model
    _provider_config["endpoint"] = endpoint
    return provider


def _get_runner() -> AITriageRunner:
    """One LLM client per worker thread (clients are not thread-safe)."""
    runner = getattr(_thread_local, "runner", None)
    if runner is None:
        runner = AITriageRunner(
            response_provider=_provider_config["provider"],
            model_name=_provider_config.get("model"),
        )
        _thread_local.runner = runner
    return runner


def _coerce_status(value: Any) -> TriageStatus:
    normalized = str(value or "").strip().lower()
    for status in TriageStatus:
        if normalized == status.value:
            return status
    return TriageStatus.NEEDS_REVIEW


def _coerce_confidence(value: Any) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        parsed = 0.5
    return max(0.0, min(parsed, 1.0))


def _read_snippet(file_path: Any, line: Any, context_lines: int) -> Optional[str]:
    """Extract a numbered snippet around the flagged line when readable.

    Context strategy (fix for BenchmarkTest00667 false suppression, 2026-11-07):
    - short Python files (<=200 lines): include the whole file, so taint
      sources defined anywhere in the module (e.g. `param = request.args.get`)
      are visible to the judge;
    - long Python files: expand the window up to the nearest top-level
      (indent-0) def/class boundary instead of a fixed ±window;
    - other languages: fixed ±window.
    """
    if not file_path or not isinstance(line, int):
        return None
    try:
        path = Path(str(file_path))
        if not path.is_file():
            return None
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line < 1 or line > len(raw_lines):
            return None
        start = max(0, line - 1 - context_lines)
        end = min(len(raw_lines), line + context_lines)
        if path.suffix == ".py":
            if len(raw_lines) <= 200:
                start, end = 0, len(raw_lines)
            else:
                probe = start
                while probe > 0:
                    prev = raw_lines[probe - 1]
                    if prev.strip() and not prev[0].isspace():
                        probe -= 1  # top-level def/class line: include, stop
                        break
                    if not prev.strip():
                        break  # blank line: do not cross statement blocks
                    probe -= 1
                start = probe
        parts = []
        for offset in range(start, end):
            number = offset + 1
            marker = ">" if number == line else " "
            parts.append(f"{marker}{number:5d} {raw_lines[offset]}")
        return "\n".join(parts)
    except (OSError, ValueError):
        return None


def _build_triage_input(finding: dict[str, Any], snippet: Optional[str]) -> dict[str, Any]:
    """Build a triage_input payload enriched with source code context."""
    evidence = finding.get("evidence", {}) or {}
    return {
        "schema_version": "aegis-triage-input-benchmark-v1",
        "finding": {
            "id": finding.get("id"),
            "tool": finding.get("tool", "aegis-sast"),
            "rule_id": finding.get("rule_id", finding.get("type")),
            "type": finding.get("type"),
            "severity": finding.get("severity"),
            "triage_status": finding.get("triage_status", TriageStatus.NEEDS_REVIEW.value),
            "confidence": _coerce_confidence(finding.get("confidence", 0.5)),
            "file": finding.get("file"),
            "line": finding.get("line"),
            "message": finding.get("message"),
        },
        "evidence": {
            "source": evidence.get("source", {}),
            "sink": evidence.get("sink", {}),
            "intermediate_steps": evidence.get("intermediate_steps", []),
            "sanitizers": evidence.get("sanitizers", []),
            "path_summary": evidence.get("summary", {}).get("path_summary", []),
            "summary": {
                "path_length": evidence.get("summary", {}).get("path_length", 0),
                "intermediate_step_count": evidence.get("summary", {}).get(
                    "intermediate_step_count", 0
                ),
                "sanitizer_count": evidence.get("summary", {}).get("sanitizer_count", 0),
                "has_sanitizers": evidence.get("summary", {}).get("has_sanitizers", False),
            },
        },
        "code_context": {
            "file": finding.get("file"),
            "line": finding.get("line"),
            "snippet": snippet,
        },
        "guidance": {
            "explanation": finding.get("explanation"),
            "recommendation": finding.get("recommendation"),
        },
    }


def _finding_key(index: int, finding: dict[str, Any]) -> str:
    return (
        f"{index}|{finding.get('type')}|{finding.get('rule_id')}"
        f"|{finding.get('file')}|{finding.get('line')}"
    )


def _load_log(log_path: Path) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    if log_path.exists():
        for raw_line in log_path.read_text(encoding="utf-8").splitlines():
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                entry = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if entry.get("key"):
                entries[entry["key"]] = entry
    return entries


def _append_log(log_path: Path, entry: dict[str, Any]) -> None:
    with _log_lock:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _process_one(
    index: int,
    finding: dict[str, Any],
    *,
    context_lines: int,
) -> dict[str, Any]:
    key = _finding_key(index, finding)
    started = time.monotonic()
    snippet = _read_snippet(finding.get("file"), finding.get("line"), context_lines)
    triage_input = _build_triage_input(finding, snippet)
    decision = _get_runner().review_triage_input(
        triage_input,
        fallback_status=_coerce_status(finding.get("triage_status")),
        fallback_confidence=_coerce_confidence(finding.get("confidence", 0.5)),
        fallback_explanation=finding.get("explanation") or finding.get("message"),
        fallback_recommendation=finding.get("recommendation"),
    )
    decision_dict = decision.to_dict()
    return {
        "key": key,
        "index": index,
        "type": finding.get("type"),
        "file": finding.get("file"),
        "line": finding.get("line"),
        "rule_id": finding.get("rule_id"),
        "base_status": _coerce_status(finding.get("triage_status")).value,
        "base_confidence": _coerce_confidence(finding.get("confidence", 0.5)),
        "snippet_present": bool(snippet),
        "decision": decision_dict,
        "elapsed_sec": round(time.monotonic() - started, 1),
        "timestamp": datetime.now().isoformat(),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AI triage over an OWASP benchmark report (code-context enriched).",
    )
    parser.add_argument("report", help="Path to the Aegis JSON report to triage.")
    parser.add_argument("--output", required=True, help="Path for the triaged report JSON.")
    parser.add_argument(
        "--family",
        action="append",
        default=[],
        help="Repeatable family filter. Defaults to the 4 thesis families.",
    )
    parser.add_argument(
        "--all-families",
        action="store_true",
        help="Triage every finding in the report regardless of family.",
    )
    parser.add_argument("--workers", type=int, default=4,
                        help="Parallel LLM worker threads (default 4).")
    parser.add_argument("--context", type=int, default=15,
                        help="Context lines above/below the flagged line (default 15).")
    parser.add_argument("--limit", type=int, default=0,
                        help="Triage at most N findings (0 = no limit). Useful for smoke tests.")
    parser.add_argument("--thinking", action="store_true",
                        help="Enable Qwen3 thinking tokens (default off: 50-100x slower).")
    parser.add_argument("--max-tokens", type=int, default=3000,
                        help="Max completion tokens per triage call (default 3000).")
    parser.add_argument(
        "--log",
        default=None,
        help="JSONL log path (default: <output dir>/triage_log.jsonl).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    report_path = Path(args.report)
    if not report_path.is_absolute():
        report_path = (REPO_ROOT / report_path).resolve()
    output_path = Path(args.output)
    if not output_path.is_absolute():
        output_path = (REPO_ROOT / output_path).resolve()
    log_path = Path(args.log) if args.log else output_path.parent / "triage_log.jsonl"
    if not log_path.is_absolute():
        log_path = (REPO_ROOT / log_path).resolve()

    report = json.loads(report_path.read_text(encoding="utf-8"))
    if "findings" not in report:
        raise SystemExit(f"Unsupported report shape: {report_path}")

    _provider_config["provider"] = _build_response_provider(
        enable_thinking=args.thinking, max_tokens=args.max_tokens
    )

    families = (
        None
        if args.all_families
        else [f.upper().replace("-", "_") for f in args.family] or DEFAULT_FAMILIES
    )

    selected: list[tuple[int, dict[str, Any]]] = []
    for index, finding in enumerate(report.get("findings", [])):
        family = str(finding.get("type") or "").upper().replace("-", "_")
        if families is not None and family not in families:
            continue
        selected.append((index, finding))
    if args.limit > 0:
        selected = selected[: args.limit]

    log_entries = _load_log(log_path)
    pending = [
        item for item in selected if _finding_key(item[0], item[1]) not in log_entries
    ]

    print(f"Report: {report_path}")
    print(
        f"Findings in scope: {len(selected)} | already logged: "
        f"{len(selected) - len(pending)} | pending: {len(pending)} | workers: {args.workers}"
    )

    if pending:
        started = time.monotonic()
        done = 0
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futures = {
                pool.submit(_process_one, index, finding, context_lines=args.context): (index, finding)
                for index, finding in pending
            }
            for future in as_completed(futures):
                index, finding = futures[future]
                done += 1
                try:
                    entry = future.result()
                except Exception as exc:  # keep the run alive on single-finding crashes
                    entry = {
                        "key": _finding_key(index, finding),
                        "index": index,
                        "type": finding.get("type"),
                        "file": finding.get("file"),
                        "line": finding.get("line"),
                        "rule_id": finding.get("rule_id"),
                        "base_status": _coerce_status(finding.get("triage_status")).value,
                        "base_confidence": _coerce_confidence(finding.get("confidence", 0.5)),
                        "snippet_present": False,
                        "decision": {
                            "status": _coerce_status(finding.get("triage_status")).value,
                            "confidence": _coerce_confidence(finding.get("confidence", 0.5)),
                            "metadata": {"fallback_used": True, "error": f"worker-exception: {exc}"},
                        },
                        "elapsed_sec": 0.0,
                        "timestamp": datetime.now().isoformat(),
                    }
                _append_log(log_path, entry)
                decision = entry["decision"]
                fallback = (
                    " | fallback"
                    if decision.get("metadata", {}).get("fallback_used")
                    else ""
                )
                file_name = Path(str(entry.get("file") or "")).name or "unknown"
                print(
                    f"[{done}/{len(pending)}] {entry.get('type')} {file_name}:{entry.get('line')} "
                    f"-> {decision.get('status')} (conf {float(decision.get('confidence') or 0.0):.2f}, "
                    f"{entry.get('elapsed_sec', 0):.0f}s){fallback}",
                    flush=True,
                )
        elapsed = time.monotonic() - started
        print(
            f"Triage finished in {elapsed:.0f}s "
            f"({len(pending)} findings, {args.workers} workers)"
        )

    # Reload the log: the LLM phase above appended new entries to disk.
    log_entries = _load_log(log_path)

    # Merge decisions into a new report (all original findings preserved).
    status_counts: dict[str, int] = {}
    changed = 0
    fallbacks = 0
    selected_indexes = {index for index, _ in selected}
    triaged_findings = []
    for index, finding in enumerate(report.get("findings", [])):
        updated = dict(finding)
        entry = log_entries.get(_finding_key(index, finding))
        if entry is not None:
            decision = entry.get("decision", {})
            metadata = updated.setdefault("metadata", {})
            ai_block = metadata.setdefault("ai_triage", {})
            ai_block.update(
                {
                    "reviewer": decision.get("reviewer", "ai-triage-runner-v1"),
                    "status": decision.get("status"),
                    "confidence": decision.get("confidence"),
                    "fallback_used": bool(decision.get("metadata", {}).get("fallback_used")),
                    "model_used": decision.get("metadata", {}).get("model_used"),
                    "elapsed_sec": entry.get("elapsed_sec"),
                    "reviewed_at": entry.get("timestamp"),
                }
            )
            if decision.get("explanation"):
                ai_block["explanation"] = decision.get("explanation")
            if decision.get("recommendation"):
                ai_block["recommendation"] = decision.get("recommendation")
            if not decision.get("metadata", {}).get("fallback_used"):
                new_status = str(decision.get("status"))
                if str(finding.get("triage_status") or "") != new_status:
                    changed += 1
                updated["triage_status"] = new_status
                updated["confidence"] = decision.get("confidence")
                if decision.get("explanation"):
                    updated["explanation"] = decision.get("explanation")
                if decision.get("recommendation"):
                    updated["recommendation"] = decision.get("recommendation")
            else:
                fallbacks += 1
        status = str(updated.get("triage_status") or "unknown")
        status_counts[status] = status_counts.get(status, 0) + 1
        triaged_findings.append(updated)

    triaged_report = dict(report)
    triaged_report["findings"] = triaged_findings
    meta = triaged_report.setdefault("scan_metadata", {})
    meta["ai_triage"] = {
        "applied_at": datetime.now().isoformat(),
        "source_report": str(report_path),
        "families": families,
        "findings_triaged": len(selected_indexes),
        "status_changes": changed,
        "fallback_count": fallbacks,
        "status_counts_after": status_counts,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(triaged_report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"Log: {log_path}")
    print(f"Triaged report: {output_path}")
    print(f"Status changes: {changed} | fallbacks kept as-is: {fallbacks}")
    print(
        "Status counts after triage: "
        + ", ".join(f"{k}={v}" for k, v in sorted(status_counts.items()))
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


