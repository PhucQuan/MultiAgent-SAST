"""Đo bước 1 và 2 của agent lần theo mã trên OWASP Python (không dùng LLM).

Một test case "được phủ" nếu có ít nhất một tuyến ở đúng tệp đó với đúng loại lỗi (CWE) của case.
Chạy `dev` để chỉnh danh mục. Chỉ chạy `test` một lần khi danh mục đã khóa.
  python scripts/eval_routes.py dev
  python scripts/eval_routes.py test
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.eval.metrics import split  # noqa: E402
from aegis.eval.owasp import build_cases, load_expected  # noqa: E402
from aegis.trace import Surface, generate_routes  # noqa: E402

BENCH = Path("D:/BenchmarkPython")


def main(which: str, max_hops: int = 4):
    expected = load_expected(next(BENCH.glob("expectedresults*.csv")))
    dev, test = split(sorted(expected))
    names = set(dev if which == "dev" else test)
    _, truth, _, _ = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", expected)
    semgrep_found = {i.split(":")[0] for i, r in truth.items() if r}

    surf = Surface(BENCH)
    routes = [r for r in generate_routes(surf, max_hops=max_hops) if r.file.startswith("testcode/")]
    by_file: dict[str, list] = defaultdict(list)
    for r in routes:
        m = re.search(r"(BenchmarkTest\d+)\.py$", r.file)
        if m:
            by_file[m.group(1)].append(r)

    cats = defaultdict(lambda: Counter())
    missed, extra = [], Counter()
    for n in sorted(names):
        e = expected[n]
        mine = [r for r in by_file.get(n, []) if r.cwe == e["cwe"]]
        top = [r for r in mine if r.tainted or not r.flow]          # lọc: chỉ giữ tuyến có dữ liệu nhiễm hoặc lỗi dùng API
        c = cats[e["category"]]
        k = "real" if e["real"] else "fake"
        c[f"{k}_n"] += 1
        c[f"{k}_cov"] += bool(mine)
        c[f"{k}_cov_top"] += bool(top)
        if e["real"]:
            c["semgrep_found"] += n in semgrep_found
            c["semgrep_missed_n"] += n not in semgrep_found
            c["semgrep_missed_cov"] += (n not in semgrep_found) and bool(mine)
            c["semgrep_missed_cov_top"] += (n not in semgrep_found) and bool(top)
            if not mine:
                missed.append((n, e["category"], e["cwe"]))
        extra["routes_other_cwe"] += sum(1 for r in by_file.get(n, []) if r.cwe != e["cwe"])
        extra["routes_same_cwe"] += len(mine)
        extra["files"] += 1
    tot = Counter()
    for c in cats.values():
        tot.update(c)
    f = lambda a, b: f"{a}/{b} ({a / b * 100:.0f}%)" if b else "0/0"  # noqa: E731
    print(f"== {which}: {tot['real_n'] + tot['fake_n']} case ({tot['real_n']} thật, {tot['fake_n']} giả), max_hops={max_hops}")
    print(f"{'loại':<16}{'thật được phủ':<18}{'(lọc nhiễm)':<16}{'giả có tuyến':<16}{'Semgrep bỏ sót được phủ':<26}")
    for cat, c in sorted(cats.items()):
        print(f"{cat:<16}{f(c['real_cov'], c['real_n']):<18}{f(c['real_cov_top'], c['real_n']):<16}{f(c['fake_cov'], c['fake_n']):<16}"
              f"{f(c['semgrep_missed_cov'], c['semgrep_missed_n']):<26}")
    print(f"{'TỔNG':<16}{f(tot['real_cov'], tot['real_n']):<18}{f(tot['real_cov_top'], tot['real_n']):<16}{f(tot['fake_cov'], tot['fake_n']):<16}"
          f"{f(tot['semgrep_missed_cov'], tot['semgrep_missed_n']):<26}")
    print(f"Semgrep bắt {f(tot['semgrep_found'], tot['real_n'])} lỗi thật; sau lọc nhiễm, tuyến phủ thêm {f(tot['semgrep_missed_cov_top'], tot['semgrep_missed_n'])} trong số bị bỏ sót")
    print(f"tuyến đúng loại lỗi mỗi tệp: {extra['routes_same_cwe'] / extra['files']:.2f}; tuyến loại lỗi khác mỗi tệp: {extra['routes_other_cwe'] / extra['files']:.2f}")
    out = ROOT / f"artifacts/aegis_v3/routes_{which}.json"
    out.write_text(json.dumps({"tot": dict(tot), "cats": {k: dict(v) for k, v in cats.items()}, "extra": dict(extra), "missed": missed,
                               "surface": surf.stats}, ensure_ascii=False, indent=1), encoding="utf-8")
    if which == "dev":
        print("thật nhưng không được phủ:", Counter(c for _, c, _ in missed).most_common())
        print("ví dụ:", missed[:12])


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 4)
