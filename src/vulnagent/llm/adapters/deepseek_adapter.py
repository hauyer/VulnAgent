"""DeepSeek LLM adapter.

Implements the BaseLLM interface for DeepSeek API.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["LLMResponse", "DeepSeekAdapter"]


@dataclass(frozen=True, slots=True)
class LLMResponse:
    content: str
    tokens_used: int
    latency_ms: float
    model: str = "deepseek-chat"


class DeepSeekAdapter:
    """Adapter for DeepSeek API (Mock for testing)."""

    def __init__(self, api_key: str | None = None, mock: bool = True):
        self.api_key = api_key
        self.mock = mock

    def generate(self, prompt: str, system: str = "", temperature: float = 0.7) -> LLMResponse:
        """Generate a completion from the LLM."""
        if self.mock:
            return LLMResponse(
                content=f"Mock response to: {prompt[:50]}",
                tokens_used=len(prompt) // 4,
                latency_ms=50.0,
            )
        # Real implementation would call DeepSeek API via httpx
        raise NotImplementedError("Real DeepSeek API requires network access")

    def generate_script(self, hypothesis_desc: str, target_api: str) -> str:
        """Generate a Python input script (convenience method)."""
        resp = self.generate(f"Write a Python input generator for {target_api}. Hypothesis: {hypothesis_desc}")
        return resp.content
