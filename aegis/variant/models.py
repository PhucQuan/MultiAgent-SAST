"""Mô hình dữ liệu cho phân tích biến thể dựa trên sai khác bản vá (Patch-Delta Variant Analysis)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class PatchDelta(BaseModel):
    """Tóm tắt sai khác giữa phiên bản lỗi và phiên bản đã vá từ một unified diff."""

    source_files: list[str] = Field(default_factory=list)
    removed_lines: list[str] = Field(default_factory=list)
    added_lines: list[str] = Field(default_factory=list)
    inferred_language: str = "auto"
    inferred_cwe: str = ""
    sink_tokens: list[str] = Field(default_factory=list)
    guard_tokens: list[str] = Field(default_factory=list)
    bypassable_guard_tokens: list[str] = Field(default_factory=list)


class VariantSignature(BaseModel):
    """Đặc trưng biến thể có cấu trúc dùng để quét toàn kho mã (Python/Java/PHP)."""

    name: str
    cwe: str = ""
    language: str = "auto"  # auto | python | java | php
    description: str = ""
    sink_patterns: list[str] = Field(default_factory=list)            # regex khớp điểm nguy hiểm
    required_guards: list[str] = Field(default_factory=list)          # regex guard phải có đủ (AND theo nhóm hoặc ANY đủ mạnh)
    guard_mode: Literal["any", "all"] = "any"                         # any: chỉ cần 1 guard mạnh; all: phải đủ mọi guard (vd normalize + startsWith)
    weak_guards: list[str] = Field(default_factory=list)              # guard yếu/có thể vượt qua (vd str_replace("../", ""))
    source_hints: list[str] = Field(default_factory=list)             # dấu hiệu dữ liệu người dùng
    seed_files: list[str] = Field(default_factory=list)               # tệp gốc trong bản vá (để tách biệt vị trí gốc với biến thể mới)
    origin: Literal["patch_diff", "seed_spec", "llm_enriched"] = "patch_diff"
    patch_delta: PatchDelta | None = None


class VariantCandidate(BaseModel):
    """Một vị trí ứng viên biến thể tìm thấy trên kho mã mục tiêu."""

    id: str
    language: str
    file: str
    line: int
    end_line: int
    function_id: str
    function_qual: str
    cwe: str = ""
    sink_api: str = ""
    status: Literal["unpatched_variant", "incomplete_guard_variant", "guarded"] = "unpatched_variant"
    is_seed_file: bool = False
    entry_reachable: bool = False
    call_chain: list[str] = Field(default_factory=list)               # entry -> ... -> function_qual
    matched_guards: list[str] = Field(default_factory=list)
    missing_guards: list[str] = Field(default_factory=list)
    weak_guards_found: list[str] = Field(default_factory=list)
    confidence: float = 0.5
    snippet: str = ""
    reasoning: str = ""
    llm_verdict: str | None = None
    cited_refs: list[str] = Field(default_factory=list)


class VariantReport(BaseModel):
    """Hồ sơ kết quả săn biến thể cho nhà nghiên cứu bảo mật."""

    target: str
    signature: VariantSignature
    total_functions_scanned: int = 0
    candidates: list[VariantCandidate] = Field(default_factory=list)
    suppressed_guarded: list[VariantCandidate] = Field(default_factory=list)
    stats: dict[str, int] = Field(default_factory=dict)
