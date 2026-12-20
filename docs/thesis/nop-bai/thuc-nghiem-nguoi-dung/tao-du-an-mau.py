"""Build the two study projects for the user study: 2 x 12 OWASP Benchmark Python test cases (6 real, 6 not each).

Usage:
    python -I -X utf8 tao-du-an-mau.py D:/BenchmarkPython D:/aegis_study

Writes:
    <out>/bo-1/, <out>/bo-2/  the code participants scan (no labels inside). Each participant does one set per
                              condition, so they never classify the same case twice.
    <out>/dap-an.csv          answer key (with a set column), kept OUTSIDE the scanned folders
Selection is deterministic (fixed seed) and uses only the held-out test split, so the study does not reuse
cases the team tuned on.
"""
from __future__ import annotations

import csv
import hashlib
import random
import shutil
import sys
from pathlib import Path


def _is_test_split(case_id: str) -> bool:
    # Same rule as the benchmark split in the product: hash(id) >= 0.3 -> test.
    h = int(hashlib.sha256(f"aegis-v3:{case_id}".encode()).hexdigest(), 16) % 1000 / 1000
    return h >= 0.3


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    bench, out = Path(sys.argv[1]), Path(sys.argv[2])
    rows = []
    with open(next(bench.glob("expectedresults*.csv")), encoding="utf-8") as fh:
        for r in csv.reader(fh):
            if not r or r[0].startswith("#"):
                continue
            rows.append({"id": r[0].strip(), "cat": r[1].strip(), "real": r[2].strip() == "true", "cwe": r[3].strip()})
    rows = [r for r in rows if _is_test_split(r["id"])]

    rng = random.Random(20261221)
    picked: list[dict] = []
    for want_real in (True, False):
        pool = [r for r in rows if r["real"] is want_real]
        rng.shuffle(pool)
        seen: set[str] = set()
        # Prefer category variety: first pass one case per category, second pass a second per category.
        for r in pool + pool:
            key = (r["cat"], sum(1 for p in picked if p["cat"] == r["cat"] and p["real"] is want_real))
            if r in picked or key in seen or key[1] > 1:
                continue
            picked.append(r)
            seen.add(key)
            if sum(1 for p in picked if p["real"] is want_real) == 12:
                break
    real = [r for r in picked if r["real"]]
    fake = [r for r in picked if not r["real"]]
    if len(real) < 12 or len(fake) < 12:
        print("not enough cases in the test split")
        return 1
    sets = {1: real[0::2] + fake[0::2], 2: real[1::2] + fake[1::2]}

    for n in sets:
        if (out / f"bo-{n}").exists():
            print(f"{out / f'bo-{n}'} already exists; delete it first so the sets are not mixed.")
            return 1
    for n, cases in sets.items():
        proj = out / f"bo-{n}"
        (proj / "testcode").mkdir(parents=True)
        shutil.copytree(bench / "helpers", proj / "helpers")
        for r in cases:
            shutil.copy2(bench / "testcode" / f"{r['id']}.py", proj / "testcode" / f"{r['id']}.py")
        print(f"set {n}: {len(cases)} cases -> {proj}")

    with open(out / "dap-an.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["set", "case_id", "category", "cwe", "real_vulnerability"])
        for n, cases in sets.items():
            for r in sorted(cases, key=lambda x: x["id"]):
                w.writerow([n, r["id"], r["cat"], r["cwe"], "true" if r["real"] else "false"])
    print(f"answer key -> {out / 'dap-an.csv'} (do not show participants)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
