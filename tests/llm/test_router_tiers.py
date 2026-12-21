"""Model-tier routing (T1/T2/T3) and Ollama T3 adapter (M2)."""

from __future__ import annotations

import pytest

from vulnagent.llm.base import BaseLLM, LLMResponse
from vulnagent.llm.mock import MockLLM
from vulnagent.llm.router import LLMRouter, ModelTier
from vulnagent.settings import Settings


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

    def test_deepseek_uses_dedicated_reasoning_timeout(self) -> None:
        from vulnagent.llm.openai_compatible import DeepSeekAdapter

        settings = Settings(
            _env_file=None,
            deepseek_api_key="test-key",
            llm_timeout_seconds=30.0,
            deepseek_timeout_seconds=240.0,
            llm_max_concurrency=2,
            llm_circuit_failure_threshold=3,
            llm_circuit_cooldown_seconds=12.0,
        )
        provider = LLMRouter.from_settings(settings).get("deepseek")

        assert isinstance(provider, DeepSeekAdapter)
        assert provider.timeout_seconds == 240.0
        assert provider.max_concurrency == 2
        assert provider.circuit_failure_threshold == 3
        assert provider.circuit_cooldown_seconds == 12.0


class TestOllamaAdapter:
    async def test_generate_wraps_client(self) -> None:
        from vulnagent.llm.ollama_local import OllamaLocalLLM

        adapter = OllamaLocalLLM(model="m")
        # connectivity not required for construction; generate would hit network
        assert adapter.model == "m"
        assert adapter.client is not None

    def test_formal_research_critic_uses_configured_local_model(self) -> None:
        from vulnagent.llm.ollama_local import OllamaLocalLLM

        settings = Settings(
            _env_file=None,
            research_critic_enabled=True,
            research_assistant_model="qwen2.5:7b-instruct-q4_K_M",
            research_assistant_base_url="http://127.0.0.1:11435",
            research_assistant_timeout_seconds=23.0,
        )
        provider = LLMRouter.from_settings(settings).get("research-assistant")

        assert isinstance(provider, OllamaLocalLLM)
        assert provider.model == "qwen2.5:7b-instruct-q4_K_M"
        assert provider.client.base_url == "http://127.0.0.1:11435"
        assert provider.client.timeout_seconds == 23.0

    def test_legacy_assistant_flag_does_not_register_an_unconsumed_role(self) -> None:
        settings = Settings(
            _env_file=None,
            research_assistant_enabled=True,
            research_critic_enabled=False,
        )

        with pytest.raises(KeyError, match="Unknown LLM provider"):
            LLMRouter.from_settings(settings).get("research-assistant")

    def test_fact_and_critic_roles_use_separate_bounded_local_models(self) -> None:
        from vulnagent.llm.ollama_local import OllamaLocalLLM

        settings = Settings(
            _env_file=None,
            research_critic_enabled=True,
            research_assistant_model="qwen2.5:7b-instruct-q4_K_M",
            research_assistant_base_url="http://127.0.0.1:11435",
            research_assistant_timeout_seconds=45,
            research_fact_enabled=True,
            research_fact_model="qwen2.5:3b-instruct-q4_K_M",
            research_fact_timeout_seconds=60,
            research_helper_cpu_threads=3,
            research_helper_num_gpu=-1,
        )
        router = LLMRouter.from_settings(settings)
        critic = router.get("research-assistant")
        facts = router.get("research-fact")

        assert isinstance(critic, OllamaLocalLLM)
        assert isinstance(facts, OllamaLocalLLM)
        assert critic.model == "qwen2.5:7b-instruct-q4_K_M"
        assert facts.model == "qwen2.5:3b-instruct-q4_K_M"
        assert critic.client.base_url == facts.client.base_url == "http://127.0.0.1:11435"
        assert critic.client.timeout_seconds == 45
        assert facts.client.timeout_seconds == 60
        assert facts.client.num_thread == critic.client.num_thread == 3
        assert facts.client.num_gpu == critic.client.num_gpu == -1

    def test_research_helpers_default_to_ollama_auto_gpu_and_allow_cpu_override(self) -> None:
        assert Settings(_env_file=None).research_helper_num_gpu == -1
        assert Settings(_env_file=None, research_helper_num_gpu=0).research_helper_num_gpu == 0
        assert Settings(_env_file=None).research_fact_timeout_seconds == 60
        with pytest.raises(ValueError, match="research_helper_num_gpu must be -1..256"):
            Settings(_env_file=None, research_helper_num_gpu=-2)

    def test_research_assistant_endpoint_remains_loopback_only(self) -> None:
        with pytest.raises(ValueError, match="research_assistant_base_url"):
            Settings(
                _env_file=None,
                research_assistant_base_url="https://example.com",
            )


def test_escalation_provider_is_registered_with_its_own_budget_scope() -> None:
    """Wave L4: strong reasoner is a distinct provider and a distinct ledger scope."""
    from vulnagent.llm.openai_compatible import OpenAICompatibleLLM

    settings = Settings(
        _env_file=None,
        escalation_api_key="test-escalation-key",
        escalation_base_url="http://127.0.0.1:9911/v1",
        escalation_model="strong-reasoner",
        escalation_token_budget=123456,
        escalation_request_budget=7,
    )
    router = LLMRouter.from_settings(settings)
    provider = router.get("escalation")
    assert isinstance(provider, OpenAICompatibleLLM)
    assert provider.model == "strong-reasoner"
    assert provider.base_url.rstrip("/") == "http://127.0.0.1:9911/v1"
    assert "escalation:strong-reasoner" in provider.spend_scopes


def test_deepseek_escalation_uses_enable_thinking_switch_on_off_effort() -> None:
    from vulnagent.llm.openai_compatible import DeepSeekAdapter
    from vulnagent.llm.effort import ReasoningEffort

    settings = Settings(
        _env_file=None,
        escalation_api_key="test-escalation-key",
        escalation_base_url="https://gateway.invalid/v1",
        escalation_model="deepseek-v4.1-flash",
        escalation_token_budget=123456,
        escalation_request_budget=7,
    )
    provider = LLMRouter.from_settings(settings).get("escalation")
    assert isinstance(provider, DeepSeekAdapter)
    payload = provider._build_base_payload(
        messages=[{"role": "user", "content": "hi"}],
        max_tokens=64,
        temperature=0.0,
        response_format=None,
        thinking=None,
        reasoning_effort=ReasoningEffort.OFF.value,
    )
    assert payload["enable_thinking"] is False


def test_escalation_provider_requires_key_model_and_base_url() -> None:
    settings = Settings(_env_file=None, escalation_api_key="only-key")
    with pytest.raises(KeyError, match="Unknown LLM provider"):
        LLMRouter.from_settings(settings).get("escalation")
