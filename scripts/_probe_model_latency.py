"""Quick latency benchmark of the two available vLLM models on a realistic
security-analysis prompt (3 runs each)."""
from __future__ import annotations

import json
import time
import urllib.request

KEY = "csk-adjadni1429y8y81h4ufq9n"
PROMPT = (
    "You are a security analyst. This Flask endpoint reads user input: "
    'param = request.args.get("q"); fileName = TESTFILES_DIR + param; open(fileName). '
    "Is this exploitable? Answer in 2 sentences and end with YES or NO."
)
CASES = [
    ("Qwen3.8-27B  @llm3", "http://117.1.29.208:8236/llm3/v1", "Qwen/Qwen3.8-27B-FP8"),
    ("Qwen3.6-35B-A3B @v1", "http://117.1.29.208:8236/v1", "Qwen/Qwen3.6-35B-A3B-FP8"),
]


def main() -> None:
    for label, base, model in CASES:
        times = []
        for i in range(3):
            body = json.dumps(
                {
                    "model": model,
                    "messages": [{"role": "user", "content": PROMPT}],
                    "max_tokens": 300,
                    "temperature": 0,
                }
            ).encode()
            req = urllib.request.Request(
                base + "/chat/completions",
                data=body,
                headers={
                    "Authorization": f"Bearer {KEY}",
                    "Content-Type": "application/json",
                },
            )
            t0 = time.time()
            try:
                d = json.loads(urllib.request.urlopen(req, timeout=300).read())
            except Exception as err:  # noqa: BLE001
                print(f"{label} run{i+1}: ERR {err}")
                continue
            dt = time.time() - t0
            times.append(dt)
            usage = d.get("usage", {})
            msg = (d.get("choices") or [{}])[0].get("message", {}) or {}
            content = msg.get("content") or ""
            extra = {k: (v[:60] if isinstance(v, str) else v) for k, v in msg.items() if k != "content"}
            print(
                f"{label} run{i+1}: {dt:.1f}s  "
                f"completion_tokens={usage.get('completion_tokens')}  "
                f"reply={content[:80]!r}" + (f"  extra={extra}" if extra else "")
            )
        if times:
            print(f"{label} avg: {sum(times) / len(times):.1f}s")


if __name__ == "__main__":
    main()
