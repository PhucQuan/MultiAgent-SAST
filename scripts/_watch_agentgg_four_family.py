"""Watch the sequential 4-family AgentGG benchmark run.

Usage: python scripts/_watch_agentgg_four_family.py
The sequential runner (run_four_family_seq.bat) logs everything to
four_family_seq.log with "[seq] chunkN" markers and "ALL DONE" at the end.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "reports/benchmark/agentgg"
SEQ_LOG = BASE / "four_family_seq.log"
CHUNKS = [f"four_family_target/chunk{n}" for n in range(3)]


def tail(path: Path, n: int) -> str:
    if not path.exists():
        return "<missing>"
    return "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[-n:])


def main() -> None:
    text = SEQ_LOG.read_text(encoding="utf-8", errors="replace") if SEQ_LOG.exists() else ""
    lines = text.splitlines()
    started = [name.rsplit("/", 1)[-1] for name in CHUNKS if f"[seq] {name.rsplit('/', 1)[-1]}" in text]
    all_done = "ALL DONE" in text
    print("== seq run ==")
    print("chunks started:", started or "none yet")
    print("ALL DONE marker:", all_done)
    print("\n== last 12 lines of four_family_seq.log ==")
    print("\n".join(lines[-12:]))
    print("\n== findings so far ==")
    for n in CHUNKS:
        d = BASE / f"four_family_out/chunk{n[-1]}_out/findings"
        count = len(list(d.glob("*.md"))) if d.exists() else 0
        print(f"  chunk{n[-1]}: {count} finding files")


if __name__ == "__main__":
    main()

