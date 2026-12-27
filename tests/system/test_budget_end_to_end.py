"""Budget accounting end to end: reservation, settlement, reconciliation.

These tests use a temporary SQLite ledger and a mock HTTP transport only. They
exist because three accounting defects survived the unit suite: a settled call
was charged twice, a zero balance still allowed the next paid request, and two
processes could reconcile the same attempt at once.
"""

from __future__ import annotations

import httpx
import pytest

from vulnagent.llm.openai_compatible import DeepSeekAdapter
from vulnagent.llm.remote_policy import RemoteCallPolicy
from vulnagent.llm.spend_ledger import SpendBlocked, SpendLedger, SpendQuota, day_scope


def _ledger(tmp_path, *, tokens: int, calls: int = 100) -> SpendLedger:
    ledger = SpendLedger(tmp_path / "spend.sqlite3")
    ledger.ensure_scopes([SpendQuota("account:local-gateway", calls, 10_000, tokens),
                          SpendQuota(day_scope(), calls, 10_000, tokens)])
    return ledger


def _token_balance(ledger: SpendLedger, scope: str = "account:local-gateway") -> int | None:
    rows = {row["scope"]: row for row in ledger.snapshot()["quotas"]}
    return rows[scope]["tokens_left"]


def test_e03_settlement_charges_only_the_reported_usage(tmp_path) -> None:
    """Reserve 10, provider reports 7: the balance must end at 93, not 83."""

    ledger = _ledger(tmp_path, tokens=100)
    assert ledger.reserve("a-1", ["account:local-gateway"], 10, tokens=10) is True
    assert _token_balance(ledger) == 90

    assert ledger.settle("a-1", tokens=7) is True
    assert _token_balance(ledger) == 93


def test_e02_a_zero_token_balance_blocks_the_next_paid_request(tmp_path) -> None:
    """A quota of exactly 5 consumed by exactly 5 must not allow another call."""

    ledger = _ledger(tmp_path, tokens=5)
    assert ledger.reserve("b-1", ["account:local-gateway"], 1) is True
    assert ledger.settle("b-1", tokens=5) is True
    assert _token_balance(ledger) == 0

    with pytest.raises(SpendBlocked):
        ledger.reserve("b-2", ["account:local-gateway"], 1)


def test_e05_repeated_settlement_and_release_do_not_double_charge(tmp_path) -> None:
    ledger = _ledger(tmp_path, tokens=100)
    assert ledger.reserve("c-1", ["account:local-gateway"], 1, tokens=10)
    assert ledger.settle("c-1", tokens=7) is True
    assert ledger.settle("c-1", tokens=7) is False
    assert ledger.release("c-1") is False
    assert _token_balance(ledger) == 93


def test_e04_two_instances_cannot_reconcile_the_same_attempt(tmp_path) -> None:
    """Only one reconciliation may win; the loser performs no second adjustment."""

    first = _ledger(tmp_path, tokens=100)
    assert first.reserve("d-1", ["account:local-gateway"], 1, tokens=10) is True
    assert first.mark_pending("d-1", "timeout") is True

    second = SpendLedger(tmp_path / "spend.sqlite3")
    try:
        outcomes = [first.reconcile("d-1", tokens=7),
                    second.reconcile("d-1", tokens=7)]
    finally:
        second.close()

    assert sorted(outcomes) == [False, True]
    assert _token_balance(first) == 93


def test_e17_a_long_lived_client_refreshes_the_day_scope(tmp_path) -> None:
    """A client built yesterday must spend from today's quota."""

    from vulnagent.llm.call_context import task_spend_scopes
    from vulnagent.settings import Settings

    ledger = SpendLedger.from_settings(Settings(
        model_spend_ledger_path=str(tmp_path / "spend.sqlite3"),
        model_daily_request_budget=100,
        model_daily_token_budget=100,
    ))
    stale = "day:1999-01-01"

    with task_spend_scopes(()):
        adapter = DeepSeekAdapter(
            api_key="k", base_url="https://gateway.invalid", model="m",
            transport=httpx.MockTransport(lambda request: httpx.Response(
                200, json={"choices": [{"message": {"content": "ok"}}]})),
            remote_policy=RemoteCallPolicy.permissive(),
            spend_ledger=ledger, spend_scopes=[stale],
        )
        import asyncio

        asyncio.run(adapter.generate("hello"))

    scopes = ledger.attempts()[0]["scopes"]
    assert stale not in scopes
    assert day_scope() in scopes


def test_e05b_two_instances_settle_one_attempt_once(tmp_path) -> None:
    """Settlement is the same conditional transition as reconciliation."""

    first = _ledger(tmp_path, tokens=100)
    assert first.reserve("f-1", ["account:local-gateway"], 1)
    second = SpendLedger(tmp_path / "spend.sqlite3")
    try:
        outcomes = [first.settle("f-1", tokens=7),
                    second.settle("f-1", tokens=7)]
    finally:
        second.close()
    assert sorted(outcomes) == [False, True]
    assert _token_balance(first) == 93


def test_e04b_the_reconcile_api_reports_a_conflict_instead_of_success(tmp_path) -> None:
    """The HTTP layer must not claim success when the ledger refused the write."""

    from fastapi.testclient import TestClient

    from vulnagent.api.app import create_app
    from vulnagent.settings import Settings

    path = tmp_path / "spend.sqlite3"
    ledger = _ledger(tmp_path, tokens=100)
    assert ledger.reserve("e-1", ["account:local-gateway"], 1)
    assert ledger.mark_pending("e-1", "timeout")
    ledger.close()

    client = TestClient(create_app(settings=Settings(
        model_spend_ledger_path=str(path))))
    first = client.post("/api/usage/reconcile",
                        json={"attempt_id": "e-1", "tokens": 7})
    second = client.post("/api/usage/reconcile",
                         json={"attempt_id": "e-1", "tokens": 7})
    assert first.status_code == 200
    assert second.status_code == 409
    assert second.json()["detail"].startswith("attempt_")


def test_e02b_chat_is_blocked_by_an_exhausted_task_scope(tmp_path) -> None:
    """The chat boundary must honour the per-task budget, not only account/day."""

    ledger = SpendLedger(tmp_path / "spend.sqlite3")
    ledger.ensure_scopes([
        SpendQuota("account:local-gateway", 100, 10_000, 1_000),
        SpendQuota(day_scope(), 100, 10_000, 1_000),
        SpendQuota("task:demo", 1, 10_000, 100),
    ])
    adapter = DeepSeekAdapter(
        api_key="k", base_url="https://gateway.invalid", model="m",
        transport=httpx.MockTransport(lambda request: httpx.Response(
            200, json={
                "choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": 2, "total_tokens": 3},
            })),
        remote_policy=RemoteCallPolicy.permissive(),
        spend_ledger=ledger,
        spend_scopes=["account:local-gateway", day_scope()],
    )

    from vulnagent.llm.call_context import task_spend_scopes
    import asyncio

    with task_spend_scopes(("task:demo",)):
        asyncio.run(adapter.generate("first"))
        with pytest.raises(SpendBlocked):
            asyncio.run(adapter.generate("second"))

    assert ledger.attempts()[0]["scopes"] == [
        "account:local-gateway", day_scope(), "task:demo"]
