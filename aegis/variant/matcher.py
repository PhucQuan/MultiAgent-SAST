"""Bộ quét biến thể đa ngôn ngữ (Python, Java, PHP) kết hợp đồ thị lời gọi ngược và kiểm tra guard từ PatchDelta."""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from pathlib import Path

from ..trace.multi_surface import MultiSurface
from ..trace.surface import Surface
from .models import VariantCandidate, VariantSignature


def _compile_list(patterns: list[str]) -> list[tuple[str, re.Pattern[str]]]:
    out: list[tuple[str, re.Pattern[str]]] = []
    for p in patterns:
        try:
            out.append((p, re.compile(p, re.I)))
        except re.error:
            continue
    return out


def _read_slice(root: Path, rel: str, start: int, end: int, max_lines: int = 35) -> str:
    try:
        lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    a = max(1, start)
    b = min(len(lines), end, a + max_lines - 1)
    return "\n".join(f"{i:>4}| {lines[i - 1]}" for i in range(a, b + 1))


def _py_backward_paths(surface: Surface, func_id: str, max_depth: int = 6, max_paths: int = 4) -> list[list[str]]:
    callers: dict[str, list[str]] = defaultdict(list)
    for fn in surface.funcs.values():
        for cs in fn.calls:
            for cid in cs.callees:
                if fn.id not in callers[cid]:
                    callers[cid].append(fn.id)
    found: list[list[str]] = []
    q: deque[list[str]] = deque([[func_id]])
    while q and len(found) < max_paths:
        path = q.popleft()
        head = surface.funcs.get(path[0])
        if head is None:
            continue
        if head.entry_kind or head.source_lines:
            found.append(path)
            continue
        if len(path) >= max_depth:
            continue
        for cid in callers.get(head.id, []):
            if cid not in path:
                q.append([cid, *path])
    return found


def _evaluate_guards(
    chain_code: str,
    required_guards: list[tuple[str, re.Pattern[str]]],
    guard_mode: str,
    weak_guards: list[tuple[str, re.Pattern[str]]],
) -> tuple[str, list[str], list[str], list[str]]:
    """Đánh giá guard trên toàn chuỗi gọi: phân biệt unpatched, incomplete_guard và guarded."""
    matched = [raw for raw, rx in required_guards if rx.search(chain_code)]
    missing = [raw for raw, rx in required_guards if not rx.search(chain_code)]
    weaks = [raw for raw, rx in weak_guards if rx.search(chain_code)]

    if not required_guards:
        status = "incomplete_guard_variant" if weaks else "unpatched_variant"
        return status, matched, missing, weaks

    if guard_mode == "all":
        if not missing:
            return "guarded", matched, [], weaks
        if matched or weaks:
            return "incomplete_guard_variant", matched, missing, weaks
        return "unpatched_variant", matched, missing, weaks

    # guard_mode == "any"
    if matched:
        return "guarded", matched, [], weaks
    if weaks:
        return "incomplete_guard_variant", matched, missing, weaks
    return "unpatched_variant", matched, missing, weaks


def _normalize_rel(p: str) -> str:
    return p.replace("\\", "/").lstrip("./")


def _candidate_id(lang: str, rel: str, line: int, sink_api: str) -> str:
    raw = f"{lang}|{rel}|{line}|{sink_api}"
    return "var-" + hashlib.sha1(raw.encode()).hexdigest()[:10]


def _score_candidate(status: str, entry_reachable: bool, is_seed_file: bool, cwe_match: bool) -> float:
    base = 0.55 if status == "unpatched_variant" else (0.50 if status == "incomplete_guard_variant" else 0.15)
    if entry_reachable:
        base += 0.25
    if cwe_match:
        base += 0.10
    if not is_seed_file and status != "guarded":
        base += 0.05  # ưu tiên nhẹ các biến thể mới ở tệp anh em ngoài tệp gốc của bản vá
    return round(min(0.98, base), 2)


def sweep_variants(
    root: str | Path,
    signature: VariantSignature,
    *,
    include_guarded: bool = True,
    max_depth: int = 6,
) -> tuple[list[VariantCandidate], list[VariantCandidate], int]:
    """Quét toàn kho mã theo VariantSignature.

    Trả về: (candidates_unpatched_or_incomplete, suppressed_guarded, total_functions_scanned).
    """
    root = Path(root).resolve()
    lang = signature.language.lower()
    sink_rxs = _compile_list(signature.sink_patterns)
    guard_rxs = _compile_list(signature.required_guards)
    weak_rxs = _compile_list(signature.weak_guards)
    seed_files_norm = {_normalize_rel(f) for f in signature.seed_files}

    active: list[VariantCandidate] = []
    guarded: list[VariantCandidate] = []
    scanned = 0

    # ---- 1. Quét Python ---------------------------------------------------------------------------------
    if lang in ("auto", "python"):
        py_surface = Surface(root)
        for fn in py_surface.funcs.values():
            if fn.name == "<module>":
                continue
            scanned += 1
            body = _read_slice(root, fn.file, fn.line, fn.end, max_lines=160)
            matched_line, sink_api, cwe_match = _match_sink_in_body(
                body, fn.line, sink_rxs, signature.cwe,
                [(sk.line, sk.api, sk.cwe) for sk in fn.sinks],
            )
            if matched_line is None:
                continue
            paths = _py_backward_paths(py_surface, fn.id, max_depth=max_depth)
            entry_reachable = bool(paths) or bool(fn.entry_kind or fn.source_lines)
            best_path = min(paths, key=len) if paths else [fn.id]
            chain_quals = [py_surface.funcs[fid].qual for fid in best_path if fid in py_surface.funcs]
            chain_code = "\n".join(
                _read_slice(root, py_surface.funcs[fid].file, py_surface.funcs[fid].line, py_surface.funcs[fid].end, max_lines=120)
                for fid in best_path if fid in py_surface.funcs
            )
            _record_candidate(
                active, guarded, root=root, language="python", file=fn.file, line=matched_line, end_line=fn.end,
                func_id=fn.id, func_qual=fn.qual, cwe=signature.cwe, sink_api=sink_api, cwe_match=cwe_match,
                entry_reachable=entry_reachable, call_chain=chain_quals, chain_code=chain_code,
                guard_rxs=guard_rxs, guard_mode=signature.guard_mode, weak_rxs=weak_rxs,
                seed_files_norm=seed_files_norm, include_guarded=include_guarded,
            )

    # ---- 2. Quét Java & PHP -----------------------------------------------------------------------------
    multi_langs: list[str] = []
    if lang in ("auto", "java"):
        multi_langs.append("java")
    if lang in ("auto", "php"):
        multi_langs.append("php")

    if multi_langs:
        ms = MultiSurface(root, languages=tuple(multi_langs))
        for fn in ms.funcs.values():
            scanned += 1
            matched_line, sink_api, cwe_match = _match_sink_in_body(
                fn.body, fn.line, sink_rxs, signature.cwe,
                [(sk.line, sk.api, sk.cwe) for sk in fn.sinks],
            )
            if matched_line is None:
                continue
            paths = ms.backward_paths_to_entry(fn.id, max_depth=max_depth)
            entry_reachable = bool(paths) or bool(fn.entry_kind or fn.source_lines)
            best_path = min(paths, key=len) if paths else [fn.id]
            chain_quals = [ms.funcs[fid].qual for fid in best_path if fid in ms.funcs]
            chain_code = "\n".join(ms.funcs[fid].body for fid in best_path if fid in ms.funcs)
            _record_candidate(
                active, guarded, root=root, language=fn.language, file=fn.file, line=matched_line, end_line=fn.end,
                func_id=fn.id, func_qual=fn.qual, cwe=signature.cwe, sink_api=sink_api, cwe_match=cwe_match,
                entry_reachable=entry_reachable, call_chain=chain_quals, chain_code=chain_code,
                guard_rxs=guard_rxs, guard_mode=signature.guard_mode, weak_rxs=weak_rxs,
                seed_files_norm=seed_files_norm, include_guarded=include_guarded,
            )

    active.sort(key=lambda c: (-c.confidence, c.is_seed_file, c.file, c.line))
    guarded.sort(key=lambda c: (c.file, c.line))
    return active, guarded, scanned


def _match_sink_in_body(
    body: str,
    start_line: int,
    sink_rxs: list[tuple[str, re.Pattern[str]]],
    sig_cwe: str,
    indexed_sinks: list[tuple[int, str, str]],
) -> tuple[int | None, str, bool]:
    """Khớp sink theo regex đặc trưng từ bản vá trước; nếu không có regex thì rơi về sink cùng CWE."""
    if sink_rxs:
        for offset, line_text in enumerate(body.splitlines()):
            for _raw, rx in sink_rxs:
                m = rx.search(line_text)
                if m:
                    lno = start_line + offset
                    cwe_hit = any(sk_cwe.upper() == sig_cwe.upper() for _, _, sk_cwe in indexed_sinks) if sig_cwe else False
                    return lno, m.group(0).strip().rstrip("("), cwe_hit
    if sig_cwe:
        for sk_line, sk_api, sk_cwe in indexed_sinks:
            if sk_cwe.upper() == sig_cwe.upper():
                return sk_line, sk_api, True
    return None, "", False


def _record_candidate(
    active: list[VariantCandidate],
    guarded: list[VariantCandidate],
    *,
    root: Path,
    language: str,
    file: str,
    line: int,
    end_line: int,
    func_id: str,
    func_qual: str,
    cwe: str,
    sink_api: str,
    cwe_match: bool,
    entry_reachable: bool,
    call_chain: list[str],
    chain_code: str,
    guard_rxs: list[tuple[str, re.Pattern[str]]],
    guard_mode: str,
    weak_rxs: list[tuple[str, re.Pattern[str]]],
    seed_files_norm: set[str],
    include_guarded: bool,
) -> None:
    status, matched, missing, weaks = _evaluate_guards(chain_code, guard_rxs, guard_mode, weak_rxs)
    rel = _normalize_rel(file)
    is_seed = rel in seed_files_norm or any(rel.endswith("/" + sf) or sf.endswith("/" + rel) for sf in seed_files_norm)
    conf = _score_candidate(status, entry_reachable, is_seed, cwe_match)

    if status == "guarded":
        reason = f"Đủ guard theo bản vá ({', '.join(matched)})."
    elif status == "incomplete_guard_variant":
        parts = []
        if weaks:
            parts.append(f"dùng guard yếu ({', '.join(weaks)})")
        if missing:
            parts.append(f"thiếu guard bắt buộc ({', '.join(missing)})")
        reason = "Phòng vệ chưa đầy đủ: " + "; ".join(parts) + "."
    else:
        reason = (
            f"Gọi sink `{sink_api}` mà không có guard từ bản vá ({', '.join(missing) or 'chưa có kiểm tra'})."
        )
    if entry_reachable and len(call_chain) > 1:
        reason += f" Có đường gọi từ điểm vào: {' -> '.join(call_chain)}."
    elif entry_reachable:
        reason += " Nằm trực tiếp trong điểm vào / hàm nhận dữ liệu người dùng."

    cand = VariantCandidate(
        id=_candidate_id(language, rel, line, sink_api),
        language=language,
        file=rel,
        line=line,
        end_line=end_line,
        function_id=func_id,
        function_qual=func_qual,
        cwe=cwe,
        sink_api=sink_api,
        status=status,  # type: ignore[arg-type]
        is_seed_file=is_seed,
        entry_reachable=entry_reachable,
        call_chain=call_chain,
        matched_guards=matched,
        missing_guards=missing,
        weak_guards_found=weaks,
        confidence=conf,
        snippet=_read_slice(root, rel, max(1, line - 3), min(end_line, line + 6), max_lines=12),
        reasoning=reason,
    )
    if status == "guarded":
        if include_guarded:
            guarded.append(cand)
    else:
        active.append(cand)
