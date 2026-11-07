"""Tầng LLM: client cho endpoint OpenAI-compatible."""

from .openai_compatible_client import OpenAICompatibleLLMClient, llm_client

__all__ = ["OpenAICompatibleLLMClient", "llm_client"]
