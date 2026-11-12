"""Build a small Flask target app from OWASP path-traversal benchmark files
for the Shannon dynamic pentest lane. Each benchmark module exposes init(app)."""
from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "reports/benchmark/agentgg/pilot5"
DST = ROOT / "reports/benchmark/shannon/target"

FILES = [
    "BenchmarkTest00001_TRUE.py",
    "BenchmarkTest00002_TRUE.py",
    "BenchmarkTest00003_TRUE.py",
    "BenchmarkTest00177_TRUE.py",
    "BenchmarkTest00006_FALSE.py",
]

APP = """\
# Flask target built from OWASP path-traversal benchmark files (Shannon lane).
from flask import Flask
import importlib
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))

app = Flask(__name__)

CASES = %s

for _mod in CASES:
    importlib.import_module(_mod[: -3]).init(app)
    print("registered", _mod)


@app.route("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8765)
""" % FILES


def main() -> None:
    DST.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        shutil.copy2(SRC / name, DST / name)
    (DST / "app.py").write_text(APP, encoding="utf-8")
    print("target app ready at", DST)


if __name__ == "__main__":
    main()
