"""Cấu hình OpenAI-compatible cho multi-agent layer của Aegis-SAST.

Đọc toàn bộ tham số từ biến môi trường / `.env`. Không hard-code API key,
không hard-code model name trong node code (Quy tắc 6, mục 0 của guide).
"""

import os
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# `.env` cạnh gốc repo, để import được từ bất kỳ CWD nào.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_REPO_ENV = _REPO_ROOT / ".env"
_REPO_LOCAL_ENV = _REPO_ROOT / ".env.local"


def _load_local_overrides() -> None:
    """Đưa `.env.local` lên trên `.env`, nhưng không đè biến của tiến trình.

    `AliasChoices` có thể chọn `OPENAI_API_KEY` trong `.env` trước
    `OPENAI_COMPATIBLE_API_KEY` ở file khác. Nạp file local vào môi trường giúp
    cấu hình riêng của máy có ưu tiên đúng; `setdefault` vẫn giữ quyền ưu tiên
    cao nhất cho CLI, CI và test đã truyền biến môi trường trực tiếp.
    """
    if not _REPO_LOCAL_ENV.exists():
        return
    try:
        lines = _REPO_LOCAL_ENV.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
    except OSError:
        return
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("'\""))


class Settings(BaseSettings):
    """Tham số runtime cho toàn bộ multi-agent workflow."""

    model_config = SettingsConfigDict(
        env_file=(".env", str(_REPO_ENV), ".env.local", str(_REPO_LOCAL_ENV)),
        env_file_encoding="utf-8",
        extra="ignore",           # .env còn chứa key của Core SAST (GEMINI_*, ...)
        populate_by_name=True,
        protected_namespaces=(),  # cho phép field bắt đầu bằng `model_`
    )

    api_key: str = Field(
        ...,
        validation_alias=AliasChoices(
            "OPENAI_COMPATIBLE_API_KEY",
            "OPENAI_API_KEY",
        ),
    )
    # Nhiều key trên cùng tài khoản để chia tải: 4 worker dội vào một key gây
    # 503 và xếp hàng phía server. Xoay vòng key giúp giãn tải.
    configured_api_keys: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        validation_alias=AliasChoices(
            "OPENAI_COMPATIBLE_API_KEYS",
            "OPENAI_API_KEYS",
        ),
    )
    base_url: str = Field(
        default="http://127.0.0.1:11434/v1",
        validation_alias=AliasChoices(
            "OPENAI_COMPATIBLE_BASE_URL",
            "OPENAI_BASE_URL",
        ),
    )

    model_hypothesis: str = Field(..., alias="AEGIS_MODEL_HYPOTHESIS")
    model_auditor: str = Field(..., alias="AEGIS_MODEL_AUDITOR")
    model_skeptic: str = Field(..., alias="AEGIS_MODEL_SKEPTIC")
    model_judge: str = Field(..., alias="AEGIS_MODEL_JUDGE")
    # NoDecode: chuỗi phân tách bằng dấu phẩy, không phải JSON array.
    model_fallback: Annotated[list[str], NoDecode] = Field(
        ..., alias="AEGIS_MODEL_FALLBACK"
    )

    temp_hypothesis: float = Field(0.5, alias="AEGIS_TEMP_HYPOTHESIS")
    temp_auditor: float = Field(0.3, alias="AEGIS_TEMP_AUDITOR")
    temp_skeptic: float = Field(0.0, alias="AEGIS_TEMP_SKEPTIC")
    temp_judge: float = Field(0.0, alias="AEGIS_TEMP_JUDGE")

    max_tokens: int = Field(2048, alias="AEGIS_MAX_TOKENS")
    disable_thinking: bool = Field(False, alias="AEGIS_DISABLE_THINKING")
    # Seed cố định cho suy luận. Temperature 0 KHÔNG đủ để tái lập: đo ngày
    # 2026-09-10, hai lần chạy temp=0 chỉ trùng 8/12 vì quỹ đạo tool-use phân kỳ.
    seed: int | None = Field(None, alias="AEGIS_SEED")
    timeout_sec: int = Field(60, alias="AEGIS_TIMEOUT_SEC")
    # Trần tổng thời gian LLM cho MỘT finding. Không có trần, một model bị
    # xếp hàng phía server có thể đốt hàng giờ cho một finding duy nhất.
    finding_budget_sec: int = Field(600, alias="AEGIS_FINDING_BUDGET_SEC")
    max_retries: int = Field(3, alias="AEGIS_MAX_RETRIES")
    debate_round_max: int = Field(3, alias="AEGIS_DEBATE_ROUND_MAX")
    # Bỏ qua Skeptic khi Auditor tự tin hơn ngưỡng này. Đo thực tế cho thấy
    # confidence LLM tự chấm gần như là hằng số 0.95, nên ngưỡng 0.8 của bản
    # guide khiến Skeptic không bao giờ chạy. Mặc định 0.99 = gần như luôn chạy.
    skip_skeptic_confidence: float = Field(
        0.99, alias="AEGIS_SKIP_SKEPTIC_CONFIDENCE"
    )
    cache_dir: str = Field("./cache/llm", alias="AEGIS_CACHE_DIR")

    # ------------------------------------------------------------------
    # Chế độ chạy tầng AI (mục 3.2 của kế hoạch nâng cấp).
    # API/model là tài nguyên có chi phí: mặc định KHÔNG phải
    # `active`, để không bao giờ vô tình đốt quota cho toàn bộ finding.
    #   disabled    - không gọi LLM, chỉ static SAST
    #   heuristic   - chỉ chạy Skeptic/filter tất định, không tốn API
    #   shadow      - chạy AI nhưng KHÔNG đổi output chính, chỉ ghi log
    #   review-only - AI tóm tắt evidence, không tự gắn verdict
    #   active      - AI được gắn verdict theo policy
    # ------------------------------------------------------------------
    ai_mode: Literal[
        "disabled", "heuristic", "shadow", "review-only", "active"
    ] = Field("shadow", alias="AEGIS_AI_MODE")

    # ---- Eligibility gate: chặn trước khi tốn một token nào -----------
    min_severity_for_llm: Literal["low", "medium", "high", "critical"] = Field(
        "medium", alias="AEGIS_MIN_SEVERITY_FOR_LLM"
    )
    max_llm_findings_per_scan: int = Field(
        20, alias="AEGIS_MAX_LLM_FINDINGS_PER_SCAN"
    )
    max_llm_findings_per_file: int = Field(
        3, alias="AEGIS_MAX_LLM_FINDINGS_PER_FILE"
    )
    # Evidence tối thiểu: dưới ngưỡng này thì tool static còn rẻ hơn LLM.
    min_evidence_quality_for_llm: float = Field(
        0.3, alias="AEGIS_MIN_EVIDENCE_QUALITY_FOR_LLM"
    )

    # ---- Budget cho MỘT finding ---------------------------------------
    tool_call_budget: int = Field(4, alias="AEGIS_TOOL_CALL_BUDGET")
    token_budget: int = Field(3500, alias="AEGIS_TOKEN_BUDGET")

    # ---- Policy chống suppress sai (mục 9.2) --------------------------
    # Verdict TP/FP không trích được evidence nào thì bị hạ xuống needs-review.
    require_evidence_citations: bool = Field(
        True, alias="AEGIS_REQUIRE_EVIDENCE_CITATIONS"
    )
    # FP chỉ hợp lệ khi validator tất định xác nhận, không tin lời LLM.
    require_static_validation_for_false_positive: bool = Field(
        True, alias="AEGIS_REQUIRE_STATIC_VALIDATION_FOR_FP"
    )
    # Không bao giờ auto-suppress High/Critical trừ khi bật tường minh.
    high_critical_auto_suppress: bool = Field(
        False, alias="AEGIS_HIGH_CRITICAL_AUTO_SUPPRESS"
    )

    # ---- Provenance: đưa vào cache key để đổi version là cache chết ----
    prompt_version: str = Field("2026.09.1", alias="AEGIS_PROMPT_VERSION")
    graph_version: str = Field("2026.09.1", alias="AEGIS_GRAPH_VERSION")
    knowledge_version: str = Field("3.0.0", alias="AEGIS_KNOWLEDGE_VERSION")
    policy_version: str = Field("2026.09.1", alias="AEGIS_POLICY_VERSION")

    @property
    def llm_enabled(self) -> bool:
        """LLM chỉ được gọi ở 3 mode này."""
        return self.ai_mode in ("shadow", "review-only", "active")

    @property
    def verdict_applies_to_output(self) -> bool:
        """Chỉ `active` mới được ghi verdict của AI vào output chính."""
        return self.ai_mode == "active"

    @field_validator("api_key")
    @classmethod
    def validate_key(cls, v: str) -> str:
        """API key phải có giá trị nhưng không áp đặt định dạng nhà cung cấp."""
        if not v.strip():
            raise ValueError("OPENAI_COMPATIBLE_API_KEY không được để trống")
        return v.strip()

    @field_validator("configured_api_keys", mode="before")
    @classmethod
    def parse_keys(cls, v):
        """Danh sách API key được phân tách bằng dấu phẩy."""
        if isinstance(v, str):
            return [k.strip() for k in v.split(",") if k.strip()]
        return v or []

    @field_validator("configured_api_keys")
    @classmethod
    def validate_keys(cls, v: list[str]) -> list[str]:
        for k in v:
            if not k.strip():
                raise ValueError("API key bổ sung không được để trống")
        return [k.strip() for k in v]

    @property
    def api_keys(self) -> list[str]:
        """Danh sách key thực dùng: key pool nếu có, không thì key đơn."""
        return self.configured_api_keys or [self.api_key]

    @field_validator("model_fallback", mode="before")
    @classmethod
    def parse_fallback(cls, v):
        """`AEGIS_MODEL_FALLBACK` là chuỗi phân tách bằng dấu phẩy."""
        if isinstance(v, str):
            return [m.strip() for m in v.split(",") if m.strip()]
        return v


_cached: Settings | None = None


def get_settings(reload: bool = False) -> Settings:
    """Trả về `Settings` singleton, khởi tạo lần đầu khi thực sự cần."""
    global _cached
    if _cached is None or reload:
        _load_local_overrides()
        _cached = Settings()
    return _cached


def reset_settings() -> None:
    """Xoá cache settings (dùng trong test khi đổi biến môi trường)."""
    global _cached
    _cached = None


class _LazySettings:
    """Proxy để `from ai.config import settings` không nổ lúc import.

    Settings chỉ được validate ở lần truy cập thuộc tính đầu tiên, nhờ vậy
    `import ai...` vẫn chạy được trên máy chưa cấu hình API key.
    """

    def __getattr__(self, name: str):
        return getattr(get_settings(), name)

    def __repr__(self) -> str:
        return f"<LazySettings loaded={_cached is not None}>"


settings = _LazySettings()
