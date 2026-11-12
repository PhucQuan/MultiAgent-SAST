"""
Run Active Discovery pipeline: Shannon Entropy → LLM Agent → New Findings.

Usage:
    python scripts/run_discovery.py <target_dir> [--top-k 5] [--output report.json]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegis_sast.analysis.entropy_scoring import compute_codebase_entropy


def call_llm(prompt: str, model: str, base_url: str, api_key: str,
             max_tokens: int = 4096, timeout: int = 120) -> tuple[str, int]:
    """Call OpenAI-compatible chat completions endpoint."""
    url = base_url.rstrip("/")
    if not url.endswith("/chat/completions"):
        url = f"{url}/chat/completions"
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content":
             "You are an expert security researcher. Find vulnerabilities "
             "that pattern-based tools miss. Return ONLY valid JSON."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
        "max_tokens": max_tokens,
        "stream": False,
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {api_key}"},
    )
    resp = urllib.request.urlopen(req, timeout=timeout)
    data = json.loads(resp.read())
    content = data["choices"][0]["message"]["content"] or ""
    tokens = data.get("usage", {}).get("total_tokens", 0)
    return content, tokens


def _parse_json_response(response: str):
    """Parse JSON from LLM response."""
    text = response.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    if fence:
        text = fence.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(0))
            except json.JSONDecodeError:
                pass
    return None


def run_discovery(target_dir: Path, top_k: int = 5,
                  base_url: str = "", api_key: str = "",
                  model: str = "") -> dict:
    """Run the full Shannon-Entropy-Guided Discovery pipeline."""
    # LLM config comes only from the environment (AEGIS_LLM_*).
    # Never hardcode an endpoint or an API key in the codebase.
    if not base_url:
        base_url = os.environ.get("AEGIS_LLM_BASE_URL", "")
    if not api_key:
        api_key = os.environ.get("AEGIS_LLM_API_KEY", "")
    if not model:
        model = os.environ.get("AEGIS_LLM_MODEL", "")
    if not base_url or not api_key:
        raise SystemExit(
            "LLM not configured: set AEGIS_LLM_BASE_URL / AEGIS_LLM_API_KEY "
            "(or pass --base-url / --api-key).")

    print(f"[1/3] Shannon entropy for {target_dir}...")
    t0 = time.time()
    report, targets = compute_codebase_entropy(target_dir, top_k=top_k)
    entropy_time = time.time() - t0
    print(f"      {report.metadata['total_files_scored']} files, "
          f"{report.metadata['total_functions']} fns, {entropy_time:.2f}s")

    if not targets:
        return {"status": "no_targets", "entropy_summary": {
            "files": report.metadata["total_files_scored"]}}

    print(f"\n[2/3] Top targets:")
    for i, t in enumerate(targets[:5], 1):
        print(f"  {i}. {t['function']} (risk={t['risk_score']})")

    all_findings, total_tokens, llm_time = [], 0, 0.0
    print(f"\n[3/3] Discovery Agent ({model})...")
    for i, target in enumerate(targets[:5], 1):
        fp, fn = target["file_path"], target["function"]
        ls, le = int(target.get("line_start", 0)), int(target.get("line_end", 0))
        risk = target["risk_score"]
        print(f"  [{i}/5] {fn} (risk={risk})...", end=" ", flush=True)
        try:
            path = Path(fp)
            if not path.exists():
                print("SKIP"); continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            code = "\n".join(lines[max(0, ls-4):min(len(lines), le+4)])
        except OSError:
            print("SKIP"); continue
        if len(code) > 3000:
            code = code[:3000] + "\n# ...truncated"

        prompt = (
            f"Find security vulnerabilities in this code that pattern-based "
            f"tools (Semgrep) would MISS. Focus: logic flaws, missing auth, "
            f"indirect taint, IDOR, race conditions, insecure defaults.\n\n"
            f"File: {fp}\nFunction: {fn}\nEntropy Risk: {risk}\n\n"
            f"```python\n{code}\n```\n\n"
            f'Return JSON: {{"vulnerabilities":[],"is_likely_secure":bool}}'
        )
        t1 = time.time()
        try:
            response, tokens = call_llm(prompt, model, base_url, api_key)
            llm_time += time.time() - t1
            total_tokens += tokens
        except Exception as e:
            print(f"ERROR: {e}"); continue

        parsed = _parse_json_response(response)
        if parsed and parsed.get("vulnerabilities"):
            vulns = parsed["vulnerabilities"]
            for v in vulns:
                v.update({"discovered_by": "entropy_agent",
                          "source_function": fn, "source_file": fp,
                          "entropy_score": risk})
            all_findings.extend(vulns)
            print(f"FOUND {len(vulns)} [{time.time()-t1:.1f}s]")
        else:
            secure = parsed.get("is_likely_secure", True) if parsed else "?"
            print(f"clean [{time.time()-t1:.1f}s]")

    return {
        "status": "completed", "target": str(target_dir),
        "entropy": {"files": report.metadata["total_files_scored"],
                    "functions": report.metadata["total_functions"],
                    "time": round(entropy_time, 3)},
        "discovery": {"analyzed": min(len(targets), 5),
                      "llm_time": round(llm_time, 2),
                      "tokens": total_tokens,
                      "findings": len(all_findings)},
        "targets": targets[:10],
        "findings": all_findings, "model": model,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Shannon-Entropy-Guided Active Discovery")
    parser.add_argument("target_dir", type=Path)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--base-url", default="")
    parser.add_argument("--api-key", default="")
    parser.add_argument("--model", default="")
    args = parser.parse_args()
    if not args.target_dir.exists():
        print(f"Not found: {args.target_dir}"); sys.exit(1)

    result = run_discovery(args.target_dir, top_k=args.top_k,
                           base_url=args.base_url, api_key=args.api_key,
                           model=args.model)
    d = result.get("discovery", {})
    e = result.get("entropy", {})
    print(f"\n{'='*50}\n  Files: {e.get('files',0)}, Fns: {e.get('functions',0)}")
    print(f"  Analyzed: {d.get('analyzed',0)}, "
          f"New findings: {d.get('findings',0)}")
    print(f"  Time: {d.get('llm_time',0)}s, Tokens: {d.get('tokens',0)}")
    if result.get("findings"):
        print(f"\n  VULNS FOUND:")
        for i, f in enumerate(result["findings"], 1):
            print(f"    {i}. [{f.get('severity','?')}] "
                  f"{f.get('type','?')} @ {f.get('source_function','?')}")
    out = args.output or Path(f"discovery_{args.target_dir.name}.json")
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False),
                   encoding="utf-8")
    print(f"\n  Saved: {out}")


if __name__ == "__main__":
    main()