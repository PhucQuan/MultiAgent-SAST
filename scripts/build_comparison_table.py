"""Sinh bảng so sánh Aegis với các baseline trực tiếp từ các tệp summary.json đã lưu.

Không có con số nào gõ tay: mọi ô đều tính lại từ artifacts/aegis_v3/. Bảng gồm:
  1. OWASP (cùng 20 ca, seed 42): độ chính xác và token mỗi ca, so trên đúng các ca mà baseline chạy xong.
  2. 10 CVE thật (cùng mã nguồn, kiểm toán mù cả kho mã): khả năng khoanh vùng và token cho mỗi lần chạm đúng tệp.
Cột Claude Code tự xuất hiện khi có tệp kết quả của `--harness claude`.

    python scripts/build_comparison_table.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ART = ROOT / "artifacts" / "aegis_v3"
OUT = ART / "comparison_table.md"

OWASP_AEGIS = ART / "owasp_rerun_20261217" / "seed42" / "summary.json"
OWASP_BASELINES = {
    "codex_cli": ART / "owasp_vs_codex" / "summary.json",
    "claude_code": ART / "owasp_vs_claude" / "seed42" / "summary.json",
}
CVE_MAIN = ART / "real_cve_vs_harness" / "summary.json"
CVE_BASELINES = {
    "codex_cli": ART / "real_cve_vs_codex" / "summary.json",
    "claude_code": ART / "real_cve_vs_claude" / "summary.json",
}


def _load(p: Path) -> dict[str, Any] | None:
    if not p.is_file():
        return None
    data = json.loads(p.read_text(encoding="utf-8"))
    return data if data.get("cases") else None


def _rel(p: Path) -> str:
    return p.relative_to(ROOT).as_posix()


def _confusion(cases: list[dict[str, Any]], pred_of) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for c in cases:
        truth, pred = bool(c["expected_vulnerable"]), bool(pred_of(c))
        tp += truth and pred
        fn += truth and not pred
        fp += (not truth) and pred
        tn += (not truth) and not pred
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": prec, "recall": rec, "f1": f1}


def owasp_section() -> list[str]:
    aegis = _load(OWASP_AEGIS)
    if aegis is None:
        return ["_Không tìm thấy kết quả OWASP của Aegis._"]
    by_id = {c["id"]: c for c in aegis["cases"]}
    lines = [
        "## Bảng A — OWASP Benchmark, cùng 20 tệp (seed 42)",
        "",
        "So trên đúng các ca mà baseline chạy xong (ca baseline bị timeout hoặc lỗi được loại khỏi cả hai phía).",
        "",
        "| Đối chứng | Hệ thống | Mô hình | Số ca | TP | FP | TN | FN | Precision | Recall | F1 | Token / ca | Chi phí báo cáo |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    sources = [_rel(OWASP_AEGIS)]
    allc = aegis["cases"]
    for name, tok_key in (("aegis_grounded", "aegis"), ("generic_react_agent", "generic_react_agent")):
        m = _confusion(allc, lambda c, k=name: c["preds"][k])
        tok = sum(int(c[tok_key]["tokens"]) for c in allc)
        lines.append(
            f"| vs ReAct cùng mô hình (20/20 ca) | `{name}` | {aegis['model']} | {len(allc)} | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | "
            f"{m['precision']:.3f} | {m['recall']:.3f} | **{m['f1']:.3f}** | {tok // len(allc):,} | — |"
        )
    for key, path in OWASP_BASELINES.items():
        base = _load(path)
        if base is None:
            lines.append(f"| vs `{key}` | _chưa chạy_ | | | | | | | | | | | |")
            continue
        sources.append(_rel(path))
        ok = [c for c in base["cases"] if not c[key]["error"] and c["id"] in by_id]
        if not ok:
            lines.append(f"| vs `{key}` | _mọi ca đều lỗi_ | | | | | | | | | | | |")
            continue
        n = len(ok)
        rows = [
            ("aegis_grounded", aegis["model"], lambda c: by_id[c["id"]]["preds"]["aegis_grounded"],
             sum(by_id[c["id"]]["aegis"]["tokens"] for c in ok), None),
            (key, base.get("harness_model") or ("gpt-6.2-sol" if key == "codex_cli" else "?"),
             lambda c, k=key: c["preds"][k], sum(c[key]["tokens"] for c in ok),
             sum(float(c[key].get("cost_usd") or 0.0) for c in ok)),
        ]
        for name, model, pred, tok, cost in rows:
            m = _confusion(ok, pred)
            cost_s = f"${cost:.2f}" if cost else "—"
            lines.append(
                f"| vs `{key}` ({n}/{len(base['cases'])} ca) | `{name}` | {model} | {n} | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | "
                f"{m['precision']:.3f} | {m['recall']:.3f} | **{m['f1']:.3f}** | {tok // n:,} | {cost_s} |"
            )
    lines += ["", "Nguồn: " + ", ".join(f"`{s}`" for s in sources)]
    return lines


def _cve_row(name: str, cases: list[dict[str, Any]], key: str, note: str = "") -> str:
    v = [c["vulnerable"][key] for c in cases]
    f = [c["fixed"][key] for c in cases]
    n = len(cases)
    file_any = sum(bool(x["file_hit_any_cwe"]) for x in v)
    line_any = sum(bool(x.get("line_hit_any_cwe")) for x in v)
    line_cwe = sum(bool(x["line_hit_cwe"]) for x in v)
    fixed_line = sum(bool(x.get("line_hit_any_cwe")) for x in f)
    tok = sum(int(x.get("tokens") or 0) for x in v + f)
    tok_v = sum(int(x.get("tokens") or 0) for x in v)
    secs = sum(float(x.get("elapsed_seconds") or 0.0) for x in v + f)
    avg_findings = sum(int(x["total_findings"]) for x in v) / max(n, 1)
    errs = sum(1 for x in v + f if x.get("error"))
    cost = sum(float(x.get("cost_usd") or 0.0) for x in v + f)
    per_hit = f"{tok_v // file_any:,}" if file_any and tok_v else ("0" if not tok_v else "∞")
    cost_s = f"${cost:.2f}" if cost else "—"
    return (
        f"| `{name}`{note} | {file_any}/{n} | {line_any}/{n} | {line_cwe}/{n} | {fixed_line}/{n} | {avg_findings:.1f} | "
        f"{tok:,} | {per_hit} | {secs:,.0f} | {cost_s} | {errs} |"
    )


def cve_section() -> list[str]:
    main = _load(CVE_MAIN)
    if main is None:
        return ["_Không tìm thấy kết quả CVE thật._"]
    cases = main["cases"]
    lines = [
        f"## Bảng B — {len(cases)} kho mã CVE thật, cùng mã nguồn, kiểm toán mù",
        "",
        "| Hệ thống | Chạm đúng tệp vá | Trúng dòng ±30 (mọi CWE) | Trúng dòng ±30 (đúng CWE) | Bản `fixed` vẫn báo ±30 (↓) | Finding TB / repo | Tổng token | Token / lần chạm đúng tệp | Thời gian (s) | Chi phí báo cáo | Lỗi |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        _cve_row("semgrep", cases, "semgrep"),
        _cve_row("aegis_autonomous", cases, "aegis_autonomous", " (*)"),
        _cve_row("generic_react_agent", cases, "generic_react_agent"),
    ]
    sources = [_rel(CVE_MAIN)]
    ids = [c["id"] for c in cases]
    for key, path in CVE_BASELINES.items():
        base = _load(path)
        if base is None:
            lines.append(f"| `{key}` | _chưa chạy_ | | | | | | | | | |")
            continue
        by_id = {c["id"]: c for c in base["cases"]}
        same = [by_id[i] for i in ids if i in by_id]
        sources.append(_rel(path))
        lines.append(_cve_row(key, same, key, f" ({len(same)}/{len(cases)} repo)"))
    lines.append(_cve_row("aegis_variant_patch_informed", cases, "aegis_variant_patch_informed", " (có git diff)"))
    lines += [
        "",
        f"Mô hình của Aegis và agent ReAct: {main['model']}.",
        "(*) Token của `aegis_autonomous` là cận dưới: khi chạy lượt này, một lỗi đo đã làm mất phần token của các lần triage "
        "(lỗi đã sửa ngày 17/12/2026). Vì vậy token / lần chạm đúng tệp của Aegis thực tế có thể cao hơn số trong bảng.",
        "",
        "Nguồn: " + ", ".join(f"`{s}`" for s in sources),
    ]
    return lines


def main() -> int:
    md = ["# Bảng so sánh Aegis với các baseline (sinh tự động)", "", *owasp_section(), "", *cve_section(), ""]
    OUT.write_text("\n".join(md), encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(md))
    print(f"\n-> {_rel(OUT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
