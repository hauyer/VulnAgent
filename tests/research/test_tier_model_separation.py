"""Regression: T1 reasoner and T2 standard must stay on their own models.

When REASONER_PROVIDER and LLM_PROVIDER name the same provider, the router
holds a single registered adapter. The driver used to overwrite that
instance's model with the reasoner model, which silently made the T2
structured-JSON tier call deepseek-reasoner too (intermittent JSON parse
failures). The driver now pins a dedicated reasoner adapter alias.
"""

from __future__ import annotations

import json

import httpx
import pytest

from vulnagent.contracts.research import Budget
from vulnagent.llm.openai_compatible import DeepSeekAdapter
from vulnagent.llm.router import LLMRouter, ModelTier
from vulnagent.research.driver import ResearchDriver
from vulnagent.research.loop import ResearchLoop
from vulnagent.settings import get_settings


@pytest.fixture
def tier_settings(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("REASONER_PROVIDER", "deepseek")
    monkeypatch.setenv("REASONER_MODEL", "deepseek-reasoner")
    monkeypatch.setenv("DEEPSEEK_MODEL", "deepseek-v4-flash")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-secret")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_shared_provider_tiers_use_distinct_model_pinned_instances(tier_settings) -> None:
    router = ResearchDriver._default_router()
    t1 = router.get_tier(ModelTier.T1)
    t2 = router.get_tier(ModelTier.T2)

    assert t1 is not t2
    assert t1.model == "deepseek-reasoner"
    assert t2.model == "deepseek-v4-flash"


def test_tier_provider_name_records_reasoner_alias(tier_settings) -> None:
    router = ResearchDriver._default_router()
    assert router.tier_provider_name(ModelTier.T1) == "deepseek-reasoner"
    assert router.tier_provider_name(ModelTier.T2) == "deepseek"


@pytest.mark.asyncio
async def test_t2_structured_ask_disables_reasoning_to_emit_json() -> None:
    """The T2 structuring tier must not burn its budget on reasoning.

    A reasoning-capable standard model (deepseek-v4-flash) spent all 16000
    tokens on reasoning_tokens and returned empty content (finish_reason=
    length), failing the JSON parse. The driver's _ask_json disables
    thinking for providers that accept the switch and forces json_object.
    """
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["payload"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({"cwe_id": "CWE-125", "a": 1}),
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"total_tokens": 105},
            },
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-v4-flash",
        transport=httpx.MockTransport(handler),
    )
    router = LLMRouter()
    router.register("deepseek", adapter)
    router.configure_tiers(reasoner="deepseek", default="deepseek")
    loop = ResearchLoop(
        task_id="t2-thinking", budget=Budget(wallclock_s=30, kernel_actions=5, tokens_total=10000)
    )
    driver = ResearchDriver(loop, router=router, target_context="x")
    data = await driver._ask_json(adapter, "produce JSON")

    assert data == {"cwe_id": "CWE-125", "a": 1}
    payload = captured["payload"]
    assert payload["response_format"] == {"type": "json_object"}
    assert payload["thinking"] == {"type": "disabled"}
