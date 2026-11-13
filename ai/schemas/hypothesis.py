"""StructuredHypothesis theo VulAgent Phase II (arXiv:2509.11523)."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator


class Assumption(BaseModel):
    id: str
    text: str
    status: Literal["plausible", "contradicted", "unknown"] = "unknown"
    evidence: str | None = None
    # claim_key chỉ chọn một nhận định chuẩn; không chứng minh lời mô hình.
    claim_key: Literal["sql_literal_or_local_literal_with_separate_argument"] | None = None
    verification_status: Literal["supported", "refuted", "unknown"] = "unknown"
    verified_evidence_ids: list[str] = Field(default_factory=list)


class TriggerPathNode(BaseModel):
    file: str
    line: int
    description: str


class Guard(BaseModel):
    file: str
    line: int
    kind: Literal[
        "sanitizer", "bounds_check", "null_check", "auth_check", "early_return", "other"
    ]
    description: str
    dominates_sink: bool = False


class StructuredHypothesis(BaseModel):
    """Theo VulAgent Phase II.

    HypothesisBuilder xây object này, TUYỆT ĐỐI không tự lọc/pruning.
    Filtering làm ở Judge.
    """

    assumptions: list[Assumption]
    trigger_path: list[TriggerPathNode]
    guards_on_path: list[Guard] = Field(default_factory=list)

    @field_validator("assumptions", mode="before")
    @classmethod
    def normalize_text_assumptions(cls, value):
        """Một số model trả chuỗi; giữ như giả thuyết chưa kiểm chứng."""
        if not isinstance(value, list):
            return value
        return [
            {"id": f"assumption_{index + 1}", "text": item, "status": "unknown"}
            if isinstance(item, str) else item
            for index, item in enumerate(value)
        ]
