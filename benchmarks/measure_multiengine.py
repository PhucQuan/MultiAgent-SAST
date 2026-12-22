"""One-off measurement: does adding Bandit to Semgrep raise recall on OWASP BenchmarkPython?

Counts, per engine and for the union, how many truly-vulnerable test cases get at least one
CWE-matching finding. Recall denominator = all real vulnerabilities in the suite.
Run: python -I -X utf8 benchmarks/measure_multiengine.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from aegis.detect.bandit import BanditDetector  # noqa: E402
from aegis.detect.sarif import parse_sarif  # noqa: E402
from aegis.eval.owasp import load_expected  # noqa: E402

ROOT = Path("D:/BenchmarkPython")
TESTCODE = ROOT / "testcode"
SARIF = REPO / "artifacts/aegis_v3/semgrep_owasp_py.sarif"


def test_name(path: str) -> str | None:
    m = re.search(r"(BenchmarkTest\d+)", path)
    return m.group(1) if m else None


def matched_pairs(findings, expected) -> set[tuple[str, str]]:
    """(test, CWE) pairs where a finding's CWE matches the case's expected CWE."""
    out = set()
    for f in findings:
        name = test_name(f.file)
        if not name or name not in expected:
            continue
        if f.cwe == expected[name]["cwe"]:
            out.add((name, f.cwe))
    return out


def main() -> int:
    expected = load_expected(next(ROOT.glob("expectedresults*.csv")))
    real_tests = {n for n, e in expected.items() if e["real"]}
    total_real = len(real_tests)

    sem = parse_sarif(json.loads(SARIF.read_text(encoding="utf-8")), "semgrep")
    sem_pairs = matched_pairs(sem, expected)
    sem_tp = {t for t, _ in sem_pairs if t in real_tests}

    print(f"Running Bandit on {TESTCODE} ...", flush=True)
    ban = BanditDetector().run(str(TESTCODE))
    ban_pairs = matched_pairs(ban, expected)
    ban_tp = {t for t, _ in ban_pairs if t in real_tests}

    union_tp = sem_tp | ban_tp
    new_from_bandit = ban_tp - sem_tp

    print(f"\nReal vulnerable test cases: {total_real}")
    print(f"Semgrep  CWE-matched findings: {len(sem_pairs)}; real vulns caught: {len(sem_tp)}  (recall {len(sem_tp)/total_real:.3f})")
    print(f"Bandit   CWE-matched findings: {len(ban_pairs)}; real vulns caught: {len(ban_tp)}  (recall {len(ban_tp)/total_real:.3f})")
    print(f"Union    real vulns caught: {len(union_tp)}  (recall {len(union_tp)/total_real:.3f})")
    print(f"NEW real vulns only Bandit caught: {len(new_from_bandit)}")
    # CWE breakdown of the new ones
    from collections import Counter
    cwe_new = Counter(c for t, c in ban_pairs if t in new_from_bandit)
    print(f"New-vuln CWE breakdown (Bandit-only): {dict(cwe_new)}")
    # total raw bandit findings for FP context
    print(f"Bandit total raw findings: {len(ban)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
