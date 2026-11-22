"""Schema duy nhất của Aegis v3. Mọi tầng đều đọc/ghi các model này."""
from __future__ import annotations

import hashlib
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Label(str, Enum):
    TP = "true_positive"
    FP = "false_positive"
    ABSTAIN = "abstain"  # không đủ bằng chứng -> giữ lại cho người review


class Finding(BaseModel):
    id: str = ""
    engine: str = "unknown"          # semgrep | codeql | hunt | sca
    rule_id: str = ""
    cwe: str = ""                    # "CWE-89"
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    file: str
    line: int
    end_line: int | None = None
    message: str = ""
    origin: Literal["detector", "hunt", "sca", "trace"] = "detector"

    def model_post_init(self, _ctx) -> None:
        if not self.id:
            raw = f"{self.engine}|{self.rule_id}|{self.file}|{self.line}"
            self.id = hashlib.sha1(raw.encode()).hexdigest()[:12]


class Evidence(BaseModel):
    kind: str            # code_slice | call_path | sanitizer | cve | doc | poc
    ref: str             # vị trí kiểm chứng được, vd "app.py:12-20"
    content: str


class EvidencePack(BaseModel):
    finding_id: str
    items: list[Evidence] = Field(default_factory=list)

    def refs(self) -> set[str]:
        return {e.ref for e in self.items}

    def render(self, limit: int = 6000) -> str:
        out = "\n\n".join(f"[{e.kind} @ {e.ref}]\n{e.content}" for e in self.items)
        return out[:limit]


class Verdict(BaseModel):
    finding_id: str
    label: Label
    confidence: float = 0.5
    reasoning: str = ""
    cited_refs: list[str] = Field(default_factory=list)
    extra_refs: list[str] = Field(default_factory=list)  # evidence hợp lệ do tool thu thập
    strategy: str = ""
    policy_events: list[str] = Field(default_factory=list)
    transcript: list[dict] = Field(default_factory=list)  # biên bản tranh tụng
    prompt_tokens: int = 0
    completion_tokens: int = 0
    llm_calls: int = 0


# ---- Spec (hướng 3) -------------------------------------------------------
class CallEdge(BaseModel):
    caller: str
    callee_expr: str
    resolved: list[str] = Field(default_factory=list)
    source: Literal["static", "llm"] = "llm"


class TaintSpec(BaseModel):
    cwe: str
    sources: list[str] = Field(default_factory=list)      # pattern kiểu Semgrep
    sinks: list[str] = Field(default_factory=list)
    sanitizers: list[str] = Field(default_factory=list)
    language: str = "python"
    verified: bool = False
    verification_notes: str = ""
