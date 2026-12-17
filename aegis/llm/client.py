"""LLM client: 1 interface, cache theo hash, đếm token an toàn đa luồng, có bản giả cho test."""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

_tls = threading.local()


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    calls: int = 0
    cache_hits: int = 0

    def add(self, p: int, c: int) -> None:
        self.prompt_tokens += p
        self.completion_tokens += c
        self.calls += 1


def begin_scope(nested: bool = False) -> Usage:
    """Bắt đầu đo usage trên luồng hiện tại (an toàn khi chạy song song).

    `nested=True` dùng cho phép đo bên trong một phép đo khác (ví dụ mỗi lần triage bên trong một ca benchmark):
    token vẫn được cộng lên phép đo bên ngoài. Trước đây phép đo bên trong thay thế phép đo bên ngoài,
    làm bộ chạy benchmark ghi 0 token cho Aegis dù mô hình có được gọi.
    """
    parent = getattr(_tls, "scope", None) if nested else None
    _tls.scope = Usage()
    _tls.scope_parent = getattr(_tls, "scope_parent", {}) if nested else {}
    if parent is not None:
        _tls.scope_parent[id(_tls.scope)] = parent
    return _tls.scope


def _record(p: int, c: int, hit: bool = False) -> None:
    s = getattr(_tls, "scope", None)
    parents = getattr(_tls, "scope_parent", {})
    while s is not None:
        if hit:
            s.cache_hits += 1
        s.add(p, c)
        s = parents.get(id(s))


class LLM(Protocol):
    usage: Usage

    def chat(self, system: str, user: str, *, temperature: float = 0.0) -> str: ...


def extract_json(text: str):
    """Lấy JSON đầu tiên trong câu trả lời (chịu được ```json ... ``` và khối <think>)."""
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S).strip()
    m = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if m:
        text = m.group(1).strip()
    # Thử cấu trúc xuất hiện sớm nhất trước, để "[{...}]" ra list chứ không ra object bên trong.
    pairs = sorted((("{", "}"), ("[", "]")), key=lambda p: text.find(p[0]) if p[0] in text else len(text) + 1)
    for start, end in pairs:
        i, j = text.find(start), text.rfind(end)
        if i != -1 and j > i:
            try:
                return json.loads(text[i : j + 1])
            except json.JSONDecodeError:
                continue
    return None


def with_output_language(system: str) -> str:
    """Append an output-language rule when AEGIS_OUTPUT_LANGUAGE is set (the web server sets English).

    Unset means the prompt is sent byte-for-byte as before, so benchmark caches and results are unchanged.
    """
    lang = os.environ.get("AEGIS_OUTPUT_LANGUAGE", "").strip()
    if not lang:
        return system
    return (f"{system}\n\nWrite every free-text field (reasoning, explanation, summary, thought, notes) in {lang}, "
            "unless an instruction above says to answer in the user's own language. Keep JSON keys and enum values unchanged.")


def estimate_tokens(s: str) -> int:
    return max(1, len(s) // 4)


def _safe_error_message(error: Exception, api_key: str | None) -> str:
    message = str(error)
    if api_key and api_key != "x":
        message = message.replace(api_key, "[REDACTED]")
    return re.sub(r"(?i)(api[_ -]?key\s*[:=]\s*)['\"]?[^,\s'\"}]+", r"\1[REDACTED]", message)


def _retry_delay(error: Exception, attempt: int) -> float:
    response = getattr(error, "response", None)
    headers = getattr(response, "headers", {}) or {}
    retry_after = headers.get("retry-after")
    if retry_after:
        try:
            return min(120.0, max(0.0, float(retry_after)))
        except (TypeError, ValueError):
            pass
    status = getattr(error, "status_code", None)
    message = str(error)
    reset = re.search(r"Limit resets at:\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC", message)
    if reset:
        try:
            reset_at = datetime.strptime(reset.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            return min(120.0, max(1.0, (reset_at - datetime.now(timezone.utc)).total_seconds() + 1.0))
        except ValueError:
            pass
    if status == 429 or "rate limit" in message.lower() or "429" in message:
        return min(30.0, 5.0 * (attempt + 1))
    if status == 503 or "no_available_workers" in message:
        return min(30.0, 3.0 * (2 ** attempt))
    return min(15.0, float(2 ** attempt))


def load_env(*files: str) -> dict[str, str]:
    """Đọc .env rồi .env.local (file sau ghi đè), cuối cùng biến môi trường thật ghi đè tất cả."""
    env: dict[str, str] = {}
    for fn in files:
        p = Path(fn)
        if p.is_file():
            for line in p.read_text(encoding="utf-8").splitlines():
                m = re.match(r"\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$", line)
                if m and not line.lstrip().startswith("#"):
                    env[m.group(1)] = m.group(2).strip("\"'")
    env.update({k: v for k, v in os.environ.items() if k.startswith(("OPENAI_COMPATIBLE", "AEGIS_"))})
    return env


class OpenAICompatLLM:
    """OpenAI-compatible (vLLM, Ollama, LM Studio, OpenAI). Cache đĩa => chạy lại tái lập được."""

    def __init__(self, model: str, base_url: str | None = None, api_key: str = "x",
                 cache_dir: str | Path | None = "auto", max_tokens: int = 2048,
                 timeout: float = 180, retries: int = 5, min_request_interval: float = 0.75):
        from openai import OpenAI  # import trễ: không bắt buộc khi test

        self.model, self.max_tokens, self.retries = model, max_tokens, retries
        self.client = OpenAI(base_url=base_url, api_key=api_key, timeout=timeout, max_retries=0)
        self.usage = Usage()
        self._lock = threading.Lock()
        self._rate_limit_lock = threading.Lock()
        self._next_request_at = 0.0
        self._min_request_interval = max(0.0, min_request_interval)
        if cache_dir == "auto":
            from ..workdir import cache_dir as _auto_cache  # theo AEGIS_WORK nếu có

            cache_dir = _auto_cache()
        self.cache_dir = Path(cache_dir) if cache_dir else None
        if self.cache_dir:
            try:
                self.cache_dir.mkdir(parents=True, exist_ok=True)
            except OSError:  # không tạo được thư mục đệm thì chạy không có đệm, không dừng
                self.cache_dir = None

    @classmethod
    def from_env(cls, *env_files: str, **kw) -> OpenAICompatLLM:
        env = load_env(*(env_files or (".env", ".env.local")))
        return cls(model=kw.pop("model", None) or env["OPENAI_COMPATIBLE_MODEL"],
                   base_url=env["OPENAI_COMPATIBLE_BASE_URL"],
                   api_key=env.get("OPENAI_COMPATIBLE_API_KEY", "x"), **kw)

    def chat(self, system: str, user: str, *, temperature: float = 0.0) -> str:
        return self._chat(system, user, temperature=temperature)

    def chat_json(self, system: str, user: str, *, temperature: float = 0.0) -> str:
        """Gọi chế độ JSON của máy chủ tương thích OpenAI để ép khuôn dạng đầu ra."""
        return self._chat(system, user, temperature=temperature, response_format={"type": "json_object"})

    def _chat(self, system: str, user: str, *, temperature: float = 0.0,
              response_format: dict | None = None) -> str:
        system = with_output_language(system)
        key_data = [self.model, system, user, temperature, self.max_tokens]
        if response_format is not None:
            key_data.append(response_format)
        key = hashlib.sha256(json.dumps(key_data).encode()).hexdigest()
        path = self.cache_dir / f"{key}.json" if self.cache_dir else None
        if path and path.exists():
            d = json.loads(path.read_text(encoding="utf-8"))
            with self._lock:
                self.usage.cache_hits += 1
            _record(d.get("p", 0), d.get("c", 0), hit=True)  # cache hit vẫn tính token để so sánh chi phí
            return d["text"]
        last: Exception | None = None
        for attempt in range(self.retries):
            try:
                with self._rate_limit_lock:
                    now = time.monotonic()
                    delay = max(0.0, self._next_request_at - now)
                    self._next_request_at = max(now, self._next_request_at) + self._min_request_interval
                if delay:
                    time.sleep(delay)
                request = {
                    "model": self.model,
                    "temperature": temperature,
                    "max_tokens": self.max_tokens,
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                }
                if response_format is not None:
                    request["response_format"] = response_format
                r = self.client.chat.completions.create(**request)
                text = r.choices[0].message.content or ""
                u = r.usage
                p = getattr(u, "prompt_tokens", None) or estimate_tokens(system + user)
                c = getattr(u, "completion_tokens", None) or estimate_tokens(text)
                with self._lock:
                    self.usage.add(p, c)
                _record(p, c)
                truncated = getattr(r.choices[0], "finish_reason", None) == "length"
                if path and not truncated:  # câu trả lời bị cắt không được lưu đệm, lần sau gọi lại
                    try:
                        path.write_text(json.dumps({"text": text, "p": p, "c": c}), encoding="utf-8")
                    except OSError:  # đĩa đầy hoặc không ghi được: vẫn trả câu trả lời đã có, chỉ mất bộ nhớ đệm
                        pass
                return text
            except Exception as e:  # noqa: BLE001 - mọi lỗi mạng/rate-limit đều retry
                last = e
                status = getattr(e, "status_code", None)
                if isinstance(status, int) and 400 <= status < 500 and status != 429:
                    raise RuntimeError(f"LLM rejected the request: {_safe_error_message(e, getattr(self.client, 'api_key', None))}") from None
                if attempt + 1 < self.retries:
                    time.sleep(_retry_delay(e, attempt))
        raise RuntimeError(f"LLM failed after {self.retries} attempts: {_safe_error_message(last or RuntimeError('unknown error'), getattr(self.client, 'api_key', None))}")


@dataclass
class ScriptedLLM:
    """LLM giả cho test: handler(system, user) -> str."""
    handler: Callable[[str, str], str]
    usage: Usage = field(default_factory=Usage)
    log: list[tuple[str, str]] = field(default_factory=list)

    def chat(self, system: str, user: str, *, temperature: float = 0.0) -> str:
        self.log.append((system, user))
        out = self.handler(system, user)
        p, c = estimate_tokens(system + user), estimate_tokens(out)
        self.usage.add(p, c)
        _record(p, c)
        return out
