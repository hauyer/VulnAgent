"""Wave 3: DeepSeek adapter sends the real ``enable_thinking`` switch."""

from __future__ import annotations

import json

import httpx
import pytest

from vulnagent.llm.openai_compatible import DeepSeekAdapter


def _adapter(extra_body: dict | None = None):
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["payload"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "ok"}}]},
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-v4-flash",
        transport=httpx.MockTransport(handler),
        extra_body=extra_body,
    )
    return adapter, captured


@pytest.mark.asyncio
async def test_deepseek_off_effort_sets_enable_thinking_false() -> None:
    adapter, captured = _adapter()

    await adapter.generate("hello", reasoning_effort="off")

    payload = captured["payload"]
    assert isinstance(payload, dict)
    assert payload["enable_thinking"] is False
    assert payload["reasoning_effort"] == "none"


@pytest.mark.asyncio
@pytest.mark.parametrize("effort", ["low", "medium", "high", "max"])
async def test_deepseek_thinking_efforts_do_not_force_enable_thinking_false(
    effort: str,
) -> None:
    adapter, captured = _adapter()

    await adapter.generate("hello", reasoning_effort=effort)

    payload = captured["payload"]
    assert isinstance(payload, dict)
    assert "enable_thinking" not in payload
    assert payload["reasoning_effort"] == effort


@pytest.mark.asyncio
async def test_call_level_extra_body_overrides_enable_thinking_default() -> None:
    adapter, captured = _adapter()

    await adapter.generate(
        "hello",
        reasoning_effort="off",
        extra_body={"enable_thinking": True},
    )

    payload = captured["payload"]
    assert isinstance(payload, dict)
    assert payload["enable_thinking"] is True
    # The generic mapping is still present; only the provider switch is owned
    # by the caller's explicit extra_body.
    assert payload["reasoning_effort"] == "none"


@pytest.mark.asyncio
async def test_adapter_level_extra_body_is_not_clobbered_by_off_default() -> None:
    adapter, captured = _adapter(extra_body={"enable_thinking": True})

    await adapter.generate("hello", reasoning_effort="off")

    payload = captured["payload"]
    assert isinstance(payload, dict)
    assert payload["enable_thinking"] is True


@pytest.mark.asyncio
async def test_chat_with_tools_off_effort_sets_enable_thinking_false() -> None:
    from vulnagent.llm.base import LLMMessage

    adapter, captured = _adapter()

    await adapter.chat_with_tools(
        [LLMMessage(role="user", content="hello")],
        max_tokens=256,
        tool_choice="auto",
        reasoning_effort="off",
    )

    payload = captured["payload"]
    assert isinstance(payload, dict)
    assert payload["enable_thinking"] is False
    assert payload["reasoning_effort"] == "none"