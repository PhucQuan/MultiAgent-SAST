"""Aegis Variant Analysis: khai thác đặc trưng lỗ hổng từ bản vá/advisory và săn biến thể đa ngôn ngữ."""
from __future__ import annotations

from .engine import VariantEngine, write_variant_report
from .extractor import extract_signature_from_diff, extract_signature_from_seed
from .matcher import sweep_variants
from .models import PatchDelta, VariantCandidate, VariantReport, VariantSignature

__all__ = [
    "PatchDelta",
    "VariantCandidate",
    "VariantEngine",
    "VariantReport",
    "VariantSignature",
    "extract_signature_from_diff",
    "extract_signature_from_seed",
    "sweep_variants",
    "write_variant_report",
]
