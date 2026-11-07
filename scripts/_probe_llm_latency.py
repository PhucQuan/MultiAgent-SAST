"""Probe latency of the OpenAI-compatible triage endpoint (tiny prompts)."""
import json
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


BASE = "http://117.1.29.208:8236/llm3/v1/chat/completions"
MODEL = "Qwen/Qwen3.8-27B-FP8"


def load_key() -> str:
    for line in Path(".env.local").read_text(encoding="utf-8").splitlines():
        if line.startswith("OPENAI_COMPATIBLE_API_KEY="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("OPENAI_COMPATIBLE_API_KEY not found in .env.local")


KEY = load_key()



def call(prompt: str) -> tuple[float, str]:
    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.0,
        "max_tokens": 16,
        "stream": False,
    }
    req = urllib.request.Request(
        BASE,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {KEY}"},
        method="POST",
    )
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            body = json.loads(resp.read().decode())
        return time.monotonic() - t0, str(body.get("choices", [{}])[0].get("message", {}).get("content"))[:40]
    except Exception as exc:
        return time.monotonic() - t0, f"ERR: {exc}"


def main() -> None:
    print("== single small request ==")
    dt, content = call("Reply with the single word: OK")
    print(f"  {dt:.1f}s -> {content!r}")

    print("== 4 parallel small requests ==")
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: call("Reply with the single word: OK"), range(4)))
    for i, (dt, content) in enumerate(results):
        print(f"  [{i}] {dt:.1f}s -> {content!r}")

    print("== 4 parallel realistic-length prompts (~600 tokens in) ==")
    big = "Analyze this Python code for security issues and return JSON: " + ("line x = open(p)\n" * 40)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: call(big), range(4)))
    for i, (dt, content) in enumerate(results):
        print(f"  [{i}] {dt:.1f}s -> {content!r}")


if __name__ == "__main__":
    main()
