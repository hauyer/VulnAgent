"""Wave 1 Stage 1: deepseek-v4.1 reasoning max_tokens ladder + probe guards.

Offline only: the adapter uses ``httpx.MockTransport`` and the probe script is
tested with a fake adapter / refused policies. No remote request is made.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import sys
from pathlib import Path

import httpx
import pytest

from vulnagent.llm.base import LLMResponse, LLMToolCall, LLMUsage
from vulnagent.llm.openai_compatible import DeepSeekAdapter, LLMProviderError
from vulnagent.llm.remote_policy import RemoteCallPolicy
from vulnagent.llm.spend_ledger import SpendLedger, SpendQuota
from vulnagent.settings import Settings


def _reasoning_only_response(text: str = "private reasoning body") -> httpx.Response:
    return httpx.Response(200, json={
        "choices": [{
            "message": {
                "content": "",
                "reasoning_content": text,
            },
            "finish_reason": "length",
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
    })


def _content_response(text: str = "final answer") -> httpx.Response:
    return httpx.Response(
        200,
        headers={"x-request-id": "req-ok-1"},
        json={
            "choices": [{
                "message": {"content": text},
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        },
    )


def _adapter(handler, **kwargs) -> DeepSeekAdapter:
    return DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://gateway.invalid/v1",
        model="deepseek-v4.1-flash",
        transport=httpx.MockTransport(handler),
        **kwargs,
    )


@pytest.mark.asyncio
async def test_reasoning_length_truncation_escalates_4096_to_8192_to_16384() -> None:
    budgets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        budgets.append(payload["max_tokens"])
        if len(budgets) < 3:
            return _reasoning_only_response()
        return _content_response("structured answer")

    adapter = _adapter(handler)
    response = await adapter.generate_with_usage("notes", max_tokens=4096)

    assert budgets == [4096, 8192, 16384]
    assert isinstance(response, LLMResponse)
    assert response.text == "structured answer"
    assert response.reasoning_token_escalation == 2
    assert adapter.reasoning_token_escalations == 2
    assert "private reasoning body" not in json.dumps(
        dataclasses.asdict(response.usage))


@pytest.mark.asyncio
async def test_reasoning_escalation_is_bounded_and_never_repeats_budget() -> None:
    budgets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        budgets.append(payload["max_tokens"])
        return _reasoning_only_response()

    adapter = _adapter(handler)
    with pytest.raises(LLMProviderError) as caught:
        await adapter.generate_with_usage("notes", max_tokens=4096)

    assert budgets == [4096, 8192, 16384]
    assert all(a != b for a, b in zip(budgets, budgets[1:]))
    assert caught.value.category == "empty_final_content"
    assert caught.value.reasoning_token_escalation == 2
    assert caught.value.finish_reason == "length"
    assert adapter.reasoning_token_escalations == 2
    assert "private reasoning body" not in str(caught.value)


@pytest.mark.asyncio
async def test_reasoning_length_at_ceiling_never_retries_same_budget() -> None:
    budgets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        budgets.append(payload["max_tokens"])
        return _reasoning_only_response()

    adapter = _adapter(handler)
    with pytest.raises(LLMProviderError) as caught:
        await adapter.generate_with_usage("notes", max_tokens=16_384)

    assert budgets == [16_384]
    assert caught.value.category == "empty_final_content"
    assert adapter.reasoning_token_escalations == 0


@pytest.mark.asyncio
async def test_non_length_reasoning_only_does_not_escalate() -> None:
    budgets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        budgets.append(payload["max_tokens"])
        return httpx.Response(200, json={
            "choices": [{
                "message": {"content": "", "reasoning_content": "thought"},
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        })

    adapter = _adapter(handler)
    with pytest.raises(LLMProviderError) as caught:
        await adapter.generate_with_usage("notes", max_tokens=4096)
    assert budgets == [4096]
    assert caught.value.category == "empty_final_content"
    assert adapter.reasoning_token_escalations == 0


@pytest.mark.asyncio
async def test_length_finish_with_final_content_does_not_escalate() -> None:
    budgets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        budgets.append(payload["max_tokens"])
        return _content_response("content even when truncated")

    adapter = _adapter(handler)
    response = await adapter.generate_with_usage("notes", max_tokens=4096)
    assert budgets == [4096]
    assert response.text == "content even when truncated"
    assert response.reasoning_token_escalation == 0


@pytest.mark.asyncio
async def test_each_escalated_attempt_is_reserved_and_settled_separately(
    tmp_path: Path,
) -> None:
    budgets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        budgets.append(payload["max_tokens"])
        if len(budgets) < 3:
            return _reasoning_only_response()
        return _content_response("done")

    ledger = SpendLedger(tmp_path / "ledger.sqlite3")
    ledger.ensure_scopes([SpendQuota("account:test", 5, 1_000_000)])
    adapter = _adapter(
        handler,
        remote_policy=RemoteCallPolicy.permissive(),
        spend_ledger=ledger,
        spend_scopes=("account:test",),
        require_usage_reporting=True,
    )
    response = await adapter.generate_with_usage(
        "notes", max_tokens=4096, contains_source=False)

    assert response.reasoning_token_escalation == 2
    attempts = ledger.attempts()
    assert len(attempts) == 3
    assert {row["state"] for row in attempts} == {"settled"}
    assert ledger.snapshot()["quotas"][0]["calls_left"] == 2
    assert [row.attempt for row in response.provider_attempts
            if row.attempt > 0] == [1, 2, 3]
    ledger.close()


# --------------------------------------------------------------- probe script
def _load_probe_module():
    root = Path(__file__).resolve().parents[2]
    path = root / "scripts" / "probe_gateway_models.py"
    spec = importlib.util.spec_from_file_location(
        "_probe_gateway_models_under_test", path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_probe_refuses_without_allow_remote_and_creates_no_ledger(
    tmp_path: Path,
) -> None:
    module = _load_probe_module()
    settings = Settings(
        _env_file=None,
        deepseek_api_key="sk-test",
        model_spend_ledger_path=str(tmp_path / "ledger.sqlite3"),
        remote_model_calls_enabled=True,
    )
    code, report = __import__("asyncio").run(module.run_gateway_probe(
        allow_remote=False,
        model="deepseek-v4.1-flash",
        out_path=tmp_path / "probe.json",
        settings=settings,
    ))
    assert code == 2
    assert report["refused"] == "allow_remote_flag_missing"
    assert not (tmp_path / "ledger.sqlite3").exists()
    assert not (tmp_path / "probe.json").exists()


def test_probe_refuses_when_remote_chat_policy_is_closed(tmp_path: Path) -> None:
    module = _load_probe_module()
    settings = Settings(
        _env_file=None,
        deepseek_api_key="sk-test",
        model_spend_ledger_path=str(tmp_path / "ledger.sqlite3"),
        remote_model_calls_enabled=False,
    )
    code, report = __import__("asyncio").run(module.run_gateway_probe(
        allow_remote=True,
        model="deepseek-v4.1-flash",
        out_path=tmp_path / "probe.json",
        settings=settings,
    ))
    assert code == 2
    assert report["refused"] == "remote_chat_not_authorized"
    assert not (tmp_path / "ledger.sqlite3").exists()


def test_probe_caps_requests_and_never_persists_reasoning_or_prompt(
    tmp_path: Path,
) -> None:
    module = _load_probe_module()
    calls: list[dict] = []

    class _FakeAdapter:
        def __init__(self, **_kwargs) -> None:
            self.reasoning_token_escalations = 0

        async def generate_with_usage(self, prompt: str, **kwargs):
            calls.append({"prompt": prompt, **kwargs})
            return LLMResponse(
                text="OK",
                usage=LLMUsage(prompt_tokens=5, completion_tokens=2, total_tokens=7),
                finish_reason="stop",
            )

        async def chat_with_tools(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return LLMResponse(
                text="",
                usage=LLMUsage(prompt_tokens=5, completion_tokens=2, total_tokens=7),
                finish_reason="stop",
                tool_calls=(LLMToolCall(
                    id="call_1", name="submit_probe", arguments={"ok": True}),),
            )

    module.DeepSeekAdapter = _FakeAdapter  # type: ignore[assignment]
    settings = Settings(
        _env_file=None,
        deepseek_api_key="sk-test",
        model_spend_ledger_path=str(tmp_path / "ledger.sqlite3"),
        remote_model_calls_enabled=True,
        model_daily_request_budget=10,
        model_daily_token_budget=50_000,
        model_account_token_budget=50_000,
    )
    out = tmp_path / "probe.json"
    code, report = __import__("asyncio").run(module.run_gateway_probe(
        allow_remote=True,
        model="deepseek-v4.1-flash",
        out_path=out,
        settings=settings,
    ))
    assert code == 0
    assert len(calls) == module.MAX_REQUESTS_HARD_CAP == 3
    assert report["summary"]["probes_sent"] == 3
    assert report["summary"]["total_tokens_reported"] == 21
    written = json.loads(out.read_text(encoding="utf-8"))
    dumped = json.dumps(written)
    assert "Reply with the single word OK." not in dumped
    assert "Call submit_probe" not in dumped
    assert "private reasoning" not in dumped
    assert written["probes"][0]["accepted"] is True
    assert written["probes"][0]["has_final_content"] is True