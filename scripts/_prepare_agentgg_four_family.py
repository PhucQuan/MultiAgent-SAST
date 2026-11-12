"""Prepare the 4-family AgentGG benchmark target from the OWASP benchmark.

Copies all test files of the four core families (COMMAND_INJECTION,
PATH_TRAVERSAL, INSECURE_DESERIALIZATION, SQL_INJECTION) from
D:\\BenchmarkPython\\testcode into reports/benchmark/agentgg/four_family_target/
and splits them into N chunks so several AgentGG scans can run in parallel.
Writes a manifest JSON mapping chunk -> files -> case ids + family + truth.
"""
from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_ROOT = Path(r"D:\BenchmarkPython")
TESTCODE = BENCH_ROOT / "testcode"
EXPECTED_CSV = BENCH_ROOT / "expectedresults-0.1.csv"
OUT_DIR = REPO_ROOT / "reports/benchmark/agentgg/four_family_target"

CATEGORY_TO_FAMILY = {
    "cmdi": "COMMAND_INJECTION",
    "pathtraver": "PATH_TRAVERSAL",
    "deserialization": "INSECURE_DESERIALIZATION",
    "sqli": "SQL_INJECTION",
}
NUM_CHUNKS = 3


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    cases: list[dict] = []
    with EXPECTED_CSV.open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.reader(handle):
            if not row or row[0].strip().startswith("#"):
                continue
            case_id = row[0].strip()
            category = row[1].strip()
            family = CATEGORY_TO_FAMILY.get(category)
            if family is None:
                continue
            cases.append(
                {
                    "case_id": case_id,
                    "family": family,
                    "vulnerable": row[2].strip().lower() == "true",
                }
            )

    # Copy each file, remembering which chunk it belongs to (round-robin on
    # sorted case id keeps chunk sizes even and cases scattered, so every
    # chunk sees a representative mix of TRUE/FALSE per family).
    for chunk_dir in (OUT_DIR / f"chunk{i}" for i in range(NUM_CHUNKS)):
        if chunk_dir.exists():
            shutil.rmtree(chunk_dir)
        chunk_dir.mkdir(parents=True)

    manifest: dict[str, list[dict]] = {}
    missing: list[str] = []
    for index, case in enumerate(sorted(cases, key=lambda c: c["case_id"])):
        chunk = index % NUM_CHUNKS
        src = TESTCODE / f"{case['case_id']}.py"
        if not src.exists():
            missing.append(src.name)
            continue
        shutil.copy2(src, OUT_DIR / f"chunk{chunk}" / src.name)
        manifest.setdefault(f"chunk{chunk}", []).append(
            {**case, "file": src.name}
        )

    stats: dict[str, dict] = {}
    for name, entries in manifest.items():
        fams: dict[str, int] = {}
        for entry in entries:
            fams[entry["family"]] = fams.get(entry["family"], 0) + 1
        stats[name] = {
            "files": len(entries),
            "true": sum(1 for e in entries if e["vulnerable"]),
            "false": sum(1 for e in entries if not e["vulnerable"]),
            "families": fams,
        }

    (OUT_DIR / "manifest.json").write_text(
        json.dumps({"chunks": manifest, "stats": stats, "missing": missing}, indent=2),
        encoding="utf-8",
    )
    print(json.dumps(stats, indent=2))
    print("missing files:", len(missing))
    for name in missing[:10]:
        print("  -", name)


if __name__ == "__main__":
    main()
