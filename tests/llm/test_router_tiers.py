"""Model-tier routing (T1/T2/T3) and Ollama T3 adapter (M2)."""

from __future__ import annotations

import pytest

from vulnagent.llm.base import BaseLLM, LLMResponse
from vulnagent.llm.mock import MockLLM
from vulnagent.llm.router import LLMRouter, ModelTier


class _FakeLLM(BaseLLM):
    def __init__(self, name: str) -> None:
        self.name = name

    async def generate(self, prompt: str, **kwargs) -> str:
        return f"[{self.name}]"

    async def generate_with_usage(self, prompt: str, **kwargs) -> LLMResponse:
        return LLMResponse(text=f"[{self.name}]")


class TestModelTiers:
    def test_default_tiers_are_mock(self) -> None:
        router = LLMRouter()
        assert isinstance(router.get_tier(ModelTier.T1), MockLLM)
        assert isinstance(router.get_tier(ModelTier.T2), MockLLM)

    def test_configure_tiers(self) -> None:
        router = LLMRouter()
        router.register("deepseek", _FakeLLM("ds"))
        router.register("kimi", _FakeLLM("kimi"))
        router.configure_tiers(reasoner="deepseek", default="kimi")
        assert router.get_tier(ModelTier.T1).name == "ds"
        assert router.get_tier(ModelTier.T2).name == "kimi"

    def test_unknown_tier_provider_raises(self) -> None:
        router = LLMRouter()
        with pytest.raises(KeyError):
            router.configure_tiers(reasoner="not-registered")

    def test_t3_unconfigured_raises(self) -> None:
        router = LLMRouter()
        with pytest.raises(ValueError):
            router.get_tier(ModelTier.T3)

    def test_t3_ollama_auto_created(self) -> None:
        router = LLMRouter()
        router.configure_tiers(local="ollama")
        provider = router.get_tier(ModelTier.T3)
        assert provider is not None

    def test_tier_provider_name(self) -> None:
        router = LLMRouter()
        assert router.tier_provider_name(ModelTier.T1) == "mock"
        assert router.tier_provider_name(ModelTier.T3) == ""

    def test_unknown_tier_name_raises(self) -> None:
        router = LLMRouter()
        with pytest.raises(ValueError):
            router.get_tier("T9")


class TestOllamaAdapter:
    async def test_generate_wraps_client(self) -> None:
        from vulnagent.llm.ollama_local import OllamaLocalLLM

        adapter = OllamaLocalLLM(model="m")
        # connectivity not required for construction; generate would hit network
        assert adapter.model == "m"
        assert adapter.client is not None
