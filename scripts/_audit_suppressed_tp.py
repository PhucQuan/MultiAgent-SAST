"""Audit which ground-truth TP cases lost all visible findings after AI triage.

Compares raw detection report vs triaged report against the OWASP expected
CSV, at case level, for the 4 thesis families.
"""

from __future__ import annotations

import csv
import json
import pathlib
from collections import defaultdict

EXP = pathlib.Path(r"D:\BenchmarkPython\expectedresults-0.1.csv")
RAW = pathlib.Path(r"reports/benchmark/owasp/owasp_run_20261106_170048/aegis_sast_report.json")
TRI = pathlib.Path(r"reports/benchmark/owasp/triaged_4fam/aegis_sast_report_triaged.json")
SCOPE = {"COMMAND_INJECTION", "PATH_TRAVERSAL", "INSECURE_DESERIALIZATION", "SQL_INJECTION"}
OWASP_CATEGORY_TO_FAMILY = {
    "cmdi": "COMMAND_INJECTION",
    "codeinj": "CODE_INJECTION",
    "deserialization": "INSECURE_DESERIALIZATION",
    "ldapi": "LDAP_INJECTION",
    "pathtraver": "PATH_TRAVERSAL",
    "redirect": "OPEN_REDIRECT",
    "sqli": "SQL_INJECTION",
    "ssrf": "SSRF",
    "xpathi": "XPATH_INJECTION",
    "xss": "XSS",
    "xxe": "XXE",
}


def case_of(finding: dict) -> str | None:
    f = finding.get("file") or finding.get("file_path") or ""
    name = pathlib.PurePosixPath(f.replace("\\", "/")).name
    if name.startswith("BenchmarkTest"):
        return name.split(".")[0]
    return None


def main() -> None:
    # ground truth: case -> family (vulnerable rows only)
    truth: dict[str, str] = {}
    with open(EXP, encoding="utf-8-sig") as fh:
        for row in csv.reader(fh):
            if len(row) < 3:
                continue
            name, cat, flag = row[0].strip(), row[1].strip(), row[2].strip()
            if name.startswith("#") or not name.startswith("BenchmarkTest"):
                continue
            fam = OWASP_CATEGORY_TO_FAMILY.get(cat)
            if fam and flag.lower() == "true":
                truth[name] = fam
    if not truth:
        raise SystemExit("no truth rows parsed — check CSV format")

    raw = json.loads(RAW.read_text(encoding="utf-8"))
    tri = json.loads(TRI.read_text(encoding="utf-8"))
    raw_fs = raw.get("findings", raw if isinstance(raw, list) else [])
    tri_fs = tri.get("findings", tri if isinstance(tri, list) else [])
    print(f"raw findings: {len(raw_fs)}  triaged findings: {len(tri_fs)}")

    raw_cases: dict[str, list[dict]] = defaultdict(list)
    for f in raw_fs:
        c = case_of(f)
        if c:
            raw_cases[c].append(f)
    tri_cases: dict[str, list[dict]] = defaultdict(list)
    for f in tri_fs:
        c = case_of(f)
        if c:
            tri_cases[c].append(f)

    lost: list[tuple[str, str, list[str]]] = []
    for case, fam in sorted(truth.items()):
        if fam not in SCOPE:
            continue
        if case not in raw_cases:
            continue  # raw FN, not an audit target
        visible = [
            f for f in tri_cases.get(case, [])
            if (f.get("triage_status") or f.get("status")) != "suppressed"
        ]
        if not visible:
            statuses = [f.get("triage_status") or f.get("status") for f in tri_cases.get(case, [])]
            lost.append((case, fam, statuses))

    print(f"\nTP cases in scope with raw findings: "
          f"{sum(1 for c in raw_cases if truth.get(c) in SCOPE)}")
    print(f"TP cases with NO visible finding after triage: {len(lost)}")
    for case, fam, statuses in lost:
        f0 = raw_cases[case][0]
        line = f0.get("line") or f0.get("line_number")
        print(f"  {case}  {fam}  line {line}  triaged statuses: {statuses}")


if __name__ == "__main__":
    main()
