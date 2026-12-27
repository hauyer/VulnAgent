"""P0-01/02/03: the chat provider must sit behind the same gate as retrieval."""

from __future__ import annotations

import httpx
import pytest

from vulnagent.llm.openai_compatible import DeepSeekAdapter, LLMProviderError
from vulnagent.llm.remote_policy import RemoteCallDenied, RemoteCallPolicy
from vulnagent.llm.spend_ledger import SpendBlocked, SpendLedger, SpendQuota, day_scope


def _chat_body(*, usage: dict | None = None) -> dict:
    body = {
        "id": "chatcmpl-test",
        "model": "deepseek-chat",
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "ok"},
             "finish_reason": "stop"},
        ],
    }
    if usage is not None:
        body["usage"] = usage
    return body


def _adapter(handler, **kwargs) -> tuple[DeepSeekAdapter, list[int]]:
    calls: list[int] = []

    def counting(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return handler(request)

    adapter = DeepSeekAdapter(
        api_key="test-key",
        base_url="https://gateway.invalid",
        model="deepseek-chat",
        transport=httpx.MockTransport(counting),
        **kwargs,
    )
    return adapter, calls


@pytest.mark.asyncio
async def test_master_switch_off_sends_no_chat_request() -> None:
    adapter, calls = _adapter(
        lambda request: httpx.Response(200, json=_chat_body()),
        remote_policy=RemoteCallPolicy())

    with pytest.raises(RemoteCallDenied) as excinfo:
        await adapter.generate("hello")

    assert excinfo.value.reason == "remote_calls_disabled"
    assert calls == [], "a disabled master switch must not reach the network"


@pytest.mark.asyncio
async def test_router_assembled_chat_sends_nothing_while_master_is_off(
    tmp_path,
) -> None:
    """The exact reproduction: production router, master OFF, zero requests."""

    from vulnagent.llm.router import LLMRouter
    from vulnagent.settings import Settings

    calls: list[int] = []

    def counting(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, json=_chat_body())

    adapter = LLMRouter.from_settings(Settings(
        deepseek_api_key="test-key",
        model_spend_ledger_path=str(tmp_path / "ledger.sqlite3"),
    )).get("deepseek")
    adapter._transport = httpx.MockTransport(counting)  # noqa: SLF001

    with pytest.raises(RemoteCallDenied):
        await adapter.generate("hello")
    assert calls == []


def test_production_router_attaches_a_closed_policy_and_ledger(tmp_path) -> None:
    from vulnagent.llm.router import LLMRouter
    from vulnagent.settings import Settings

    closed = Settings(
        deepseek_api_key="test-key",
        model_spend_ledger_path=str(tmp_path / "ledger.sqlite3"),
    )
    adapter = LLMRouter.from_settings(closed).get("deepseek")
    assert adapter.remote_policy is not None
    assert adapter.remote_policy.enabled is False
    assert adapter.spend_ledger is None, "no spend database is opened while closed"
    assert not (tmp_path / "ledger.sqlite3").exists()

    enabled = Settings(
        deepseek_api_key="test-key",
        model_spend_ledger_path=str(tmp_path / "ledger.sqlite3"),
        remote_model_calls_enabled=True,
        remote_code_upload_enabled=True,
    )
    adapter = LLMRouter.from_settings(enabled).get("deepseek")
    assert adapter.spend_ledger is not None
    assert adapter.require_usage_reporting is True
    assert "account:local-gateway" in adapter.spend_scopes


@pytest.mark.asyncio
async def test_chat_requires_source_upload_authorization() -> None:
    policy = RemoteCallPolicy(
        enabled=True, allow_chat=True, allow_source_upload=False)
    adapter, calls = _adapter(
        lambda request: httpx.Response(200, json=_chat_body()), remote_policy=policy)

    with pytest.raises(RemoteCallDenied) as excinfo:
        await adapter.generate("inspect this file")
    assert excinfo.value.reason == "source_upload_disabled"
    assert calls == []

    # An explicitly public prompt is allowed by the same policy.
    body = await adapter.generate("summarize public advisory", contains_source=False)
    assert body == "ok"
    assert len(calls) == 1


def _ledger(tmp_path, *, token_budget: int) -> SpendLedger:
    ledger = SpendLedger(tmp_path / "spend.sqlite3")
    ledger.ensure_scopes([
        SpendQuota("account:local-gateway", 100, 10_000_000, token_budget),
        SpendQuota(day_scope(), 100, 10_000_000, token_budget),
    ])
    return ledger


@pytest.mark.asyncio
async def test_chat_usage_settles_and_blocks_the_next_request(tmp_path) -> None:
    policy = RemoteCallPolicy.permissive()
    ledger = _ledger(tmp_path, token_budget=50)
    adapter, calls = _adapter(
        lambda request: httpx.Response(
            200, json=_chat_body(usage={"prompt_tokens": 80, "total_tokens": 90})),
        remote_policy=policy, spend_ledger=ledger,
        spend_scopes=["account:local-gateway", day_scope()],
        spend_metadata={"model": "deepseek-chat", "operation": "chat"},
    )

    await adapter.generate("first")
    quotas = {row["scope"]: row for row in ledger.snapshot()["quotas"]}
    assert quotas[day_scope()]["tokens_left"] == 50 - 90

    with pytest.raises(SpendBlocked):
        await adapter.generate("second")
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_missing_usage_stops_further_spend_when_metering_is_required(
    tmp_path,
) -> None:
    policy = RemoteCallPolicy.permissive()
    ledger = _ledger(tmp_path, token_budget=1_000)
    adapter, calls = _adapter(
        lambda request: httpx.Response(200, json=_chat_body()),
        remote_policy=policy, spend_ledger=ledger,
        spend_scopes=["account:local-gateway", day_scope()],
        require_usage_reporting=True,
    )

    await adapter.generate("first")
    with pytest.raises(SpendBlocked) as excinfo:
        await adapter.generate("second")
    assert excinfo.value.reason == "usage_unresolved"
    assert len(calls) == 1

    # Reconciling the pending attempt re-opens the scope.
    pending = [
        row for row in ledger.attempts() if row["state"] == "settled_unmetered"]
    assert pending
    assert ledger.reconcile(pending[0]["id"], tokens=None) is True
    await adapter.generate("third")
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_timeout_keeps_the_reservation_pending(tmp_path) -> None:
    policy = RemoteCallPolicy.permissive()
    ledger = _ledger(tmp_path, token_budget=1_000)

    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    adapter, _calls = _adapter(timeout, remote_policy=policy, spend_ledger=ledger,
                               spend_scopes=["account:local-gateway", day_scope()])
    with pytest.raises(LLMProviderError):
        await adapter.generate("hello")

    states = [row["state"] for row in ledger.attempts()]
    assert states == ["pending_reconciliation"]


@pytest.mark.asyncio
async def test_chat_records_task_and_run_identity_in_the_same_metadata(tmp_path) -> None:
    """P1: a task-scoped chat call must be attributable to that task and run."""

    from vulnagent.llm.call_context import (
        agent_scope,
        run_scope,
        task_spend_scopes,
    )

    ledger = _ledger(tmp_path, token_budget=1_000)
    ledger.ensure_scopes([
        SpendQuota("task:demo", 10, 10_000_000, 100),
    ])
    adapter, _calls = _adapter(
        lambda request: httpx.Response(
            200, json=_chat_body(usage={"prompt_tokens": 3, "total_tokens": 4})),
        remote_policy=RemoteCallPolicy.permissive(), spend_ledger=ledger,
        spend_scopes=["account:local-gateway", day_scope()],
    )
    with run_scope("run-1"), task_spend_scopes(("task:demo",)), agent_scope("planner"):
        await adapter.generate("hello")

    row = ledger.attempts()[0]
    assert row["metadata"]["run_id"] == "run-1"
    assert row["metadata"]["task_scope"] == "demo"
    assert row["metadata"]["agent"] == "planner"
    quotas = {quota["scope"]: quota for quota in ledger.snapshot()["quotas"]}
    assert quotas["task:demo"]["tokens_left"] == 96

    # Without a run context the identity is explicit, never guessed.
    await adapter.generate("second")
    assert ledger.attempts()[1]["metadata"]["run_id"] == "unattributed"


@pytest.mark.asyncio
async def test_chat_spend_is_attributed_to_the_running_agent(tmp_path) -> None:
    """P1: the ledger records which Agent issued the call, or ``unattributed``."""

    from vulnagent.llm.call_context import agent_scope

    ledger = _ledger(tmp_path, token_budget=1_000)
    adapter, _calls = _adapter(
        lambda request: httpx.Response(
            200, json=_chat_body(usage={"prompt_tokens": 3, "total_tokens": 5})),
        remote_policy=RemoteCallPolicy.permissive(), spend_ledger=ledger,
        spend_scopes=["account:local-gateway", day_scope()],
    )

    with agent_scope("planner"):
        await adapter.generate("first")
    await adapter.generate("second")

    agents = [row["metadata"].get("agent") for row in ledger.attempts()]
    assert agents == ["planner", "unattributed"]

    from vulnagent.llm.refusals import classify_refusal

    refusal = classify_refusal(SpendBlocked("usage_unresolved"))
    assert refusal is not None and refusal["code"] == "usage_unresolved"
    assert classify_refusal(ValueError("boom")) is None


def test_agent_scope_is_restored_after_the_block() -> None:
    from vulnagent.llm.call_context import agent_scope, current_agent

    assert current_agent() is None
    with agent_scope("reviewer"):
        assert current_agent() == "reviewer"
    assert current_agent() is None
