"""Bộ điều phối Variant Analysis: Patch/Seed -> VariantSignature -> Sweep đa ngôn ngữ -> Xác minh có trích dẫn -> Hồ sơ."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..llm.client import LLM
from ..triage.base import ask_json
from .extractor import extract_signature_from_diff, extract_signature_from_seed
from .matcher import sweep_variants
from .models import VariantCandidate, VariantReport, VariantSignature

_VERIFY_SYSTEM = (
    "Bạn là chuyên gia kiểm toán mã nguồn xác minh ứng viên biến thể lỗ hổng (Variant Analysis). "
    "Dựa trên đặc trưng bản vá và đoạn mã thực tế, hãy đánh giá ứng viên có thực sự là biến thể chưa vá hay đã được chặn an toàn. "
    "Chỉ trả JSON: "
    '{"verdict":"confirmed_variant|incomplete_guard|false_positive|needs_review","confidence":0.0,"reasoning":"...","cited_refs":["file:a-b"]}. '
    "Quy tắc: chỉ được trả false_positive khi trích ref hợp lệ có sẵn và chỉ rõ cơ chế phòng vệ thực sự chặn đường đi."
)


class VariantEngine:
    """Thực thi quy trình săn biến thể có kiểm soát cho Python, Java và PHP."""

    def __init__(self, llm: LLM | None = None, *, verify_with_llm: bool = False, max_verify: int = 12):
        self.llm = llm
        self.verify_with_llm = verify_with_llm and (llm is not None)
        self.max_verify = max_verify

    def run_from_diff(
        self,
        root: str | Path,
        diff_text: str,
        *,
        name: str = "",
        cwe: str = "",
        language: str = "auto",
        enrich_signature: bool = False,
        max_depth: int = 6,
    ) -> VariantReport:
        sig = extract_signature_from_diff(
            diff_text,
            name=name,
            cwe=cwe,
            language=language,
            llm=self.llm if enrich_signature else None,
        )
        return self.run_with_signature(root, sig, max_depth=max_depth)

    def run_from_seed(
        self,
        root: str | Path,
        seed: dict[str, Any],
        *,
        max_depth: int = 6,
    ) -> VariantReport:
        sig = extract_signature_from_seed(seed)
        return self.run_with_signature(root, sig, max_depth=max_depth)

    def run_with_signature(
        self,
        root: str | Path,
        signature: VariantSignature,
        *,
        max_depth: int = 6,
    ) -> VariantReport:
        target = Path(root).resolve()
        active, guarded, scanned = sweep_variants(target, signature, include_guarded=True, max_depth=max_depth)

        if self.verify_with_llm and self.llm is not None:
            verified_active: list[VariantCandidate] = []
            for idx, cand in enumerate(active):
                if idx < self.max_verify:
                    cand = self._verify_candidate(cand, signature)
                    if cand.llm_verdict == "false_positive" and cand.cited_refs:
                        guarded.append(cand.model_copy(update={"status": "guarded"}))
                        continue
                verified_active.append(cand)
            active = verified_active

        stats = {
            "functions_scanned": scanned,
            "active_variants": len(active),
            "unpatched_variants": sum(1 for c in active if c.status == "unpatched_variant"),
            "incomplete_guard_variants": sum(1 for c in active if c.status == "incomplete_guard_variant"),
            "new_sibling_variants": sum(1 for c in active if not c.is_seed_file),
            "entry_reachable_variants": sum(1 for c in active if c.entry_reachable),
            "suppressed_guarded": len(guarded),
        }
        return VariantReport(
            target=str(target),
            signature=signature,
            total_functions_scanned=scanned,
            candidates=active,
            suppressed_guarded=guarded,
            stats=stats,
        )

    def _verify_candidate(self, cand: VariantCandidate, sig: VariantSignature) -> VariantCandidate:
        if self.llm is None:
            return cand
        ref = f"{cand.file}:{max(1, cand.line - 3)}-{cand.end_line}"
        user = (
            f"Đặc trưng biến thể: {sig.name} ({sig.cwe}, ngôn ngữ={sig.language})\n"
            f"Guard mong đợi từ bản vá: {sig.required_guards}\n"
            f"Ứng viên: {cand.file}:{cand.line} trong hàm {cand.function_qual}\n"
            f"Chuỗi gọi từ điểm vào: {' -> '.join(cand.call_chain) or '(không rõ)'}\n"
            f"Nhận định tĩnh: {cand.reasoning}\n\n"
            f"[code_slice @ {ref}]\n{cand.snippet}"
        )
        try:
            data = ask_json(self.llm, _VERIFY_SYSTEM, user) or {}
        except Exception:  # noqa: BLE001
            return cand
        verdict = str(data.get("verdict") or "needs_review").strip()
        raw_refs = data.get("cited_refs") or []
        valid_refs = [str(r) for r in raw_refs if str(r) == ref]
        # Grounding policy: bác bỏ (false_positive) bắt buộc phải trích dẫn ref hợp lệ đã cấp
        if verdict == "false_positive" and not valid_refs:
            verdict = "needs_review"
        reason = str(data.get("reasoning") or "").strip()
        try:
            conf = max(0.0, min(1.0, float(data.get("confidence", cand.confidence))))
        except (TypeError, ValueError):
            conf = cand.confidence
        return cand.model_copy(update={
            "llm_verdict": verdict,
            "confidence": round(conf, 2),
            "reasoning": f"{cand.reasoning} [LLM: {reason}]" if reason else cand.reasoning,
            "cited_refs": valid_refs,
        })


def write_variant_report(report: VariantReport, out_dir: str | Path) -> dict[str, Path]:
    """Xuất hồ sơ săn biến thể ra JSON và Markdown cho nhà nghiên cứu."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "variant_report.json"
    md_path = out / "variant_report.md"

    json_path.write_text(json.dumps(report.model_dump(), ensure_ascii=False, indent=2), encoding="utf-8")

    lines: list[str] = [
        f"# Aegis Variant Analysis Dossier: {report.signature.name}",
        "",
        f"- **Target:** `{report.target}`",
        f"- **CWE:** `{report.signature.cwe or 'N/A'}` | **Language:** `{report.signature.language}` | **Origin:** `{report.signature.origin}`",
        f"- **Functions scanned:** {report.stats.get('functions_scanned', 0)}",
        f"- **Active variants:** {report.stats.get('active_variants', 0)} "
        f"(unpatched: {report.stats.get('unpatched_variants', 0)}, "
        f"incomplete guard: {report.stats.get('incomplete_guard_variants', 0)}, "
        f"new sibling files: {report.stats.get('new_sibling_variants', 0)})",
        f"- **Suppressed (guarded / patched):** {report.stats.get('suppressed_guarded', 0)}",
        "",
        "## Signature",
        "",
        f"- **Sink patterns:** `{', '.join(report.signature.sink_patterns) or '(none)'}`",
        f"- **Required guards ({report.signature.guard_mode}):** `{', '.join(report.signature.required_guards) or '(none)'}`",
        f"- **Weak/bypassable guards:** `{', '.join(report.signature.weak_guards) or '(none)'}`",
        "",
        "## Ranked Variant Candidates",
        "",
    ]

    if not report.candidates:
        lines.append("_Không phát hiện biến thể chưa vá phù hợp đặc trưng._")
    else:
        for idx, c in enumerate(report.candidates, 1):
            tag = "SEED-FILE" if c.is_seed_file else "NEW-SIBLING"
            lines.extend([
                f"### {idx}. [{c.status}] `{c.file}:{c.line}` (`{c.function_qual}`) — {tag}",
                "",
                f"- **Language:** `{c.language}` | **Sink:** `{c.sink_api}` | **Confidence:** `{c.confidence}` | **Entry reachable:** `{c.entry_reachable}`",
                f"- **Call chain:** `{' -> '.join(c.call_chain) or c.function_qual}`",
                f"- **Missing guards:** `{', '.join(c.missing_guards) or 'none'}`",
                f"- **Reasoning:** {c.reasoning}",
                "",
                "```" + c.language,
                c.snippet,
                "```",
                "",
            ])

    if report.suppressed_guarded:
        lines.extend([
            "## Suppressed (Guarded / Patched Locations)",
            "",
        ])
        for g in report.suppressed_guarded:
            lines.append(f"- `{g.file}:{g.line}` (`{g.function_qual}`) — guards: `{', '.join(g.matched_guards)}`")
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return {"json": json_path, "markdown": md_path}
