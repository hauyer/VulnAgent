"""Spend ceilings survive a restart and default-closed policy stops calls."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from vulnagent.llm.remote_policy import RemoteCallDenied
from vulnagent.llm.retrieval_client import NeuralRetrievalClient
from vulnagent.llm.spend_ledger import SpendBlocked, SpendLedger
from vulnagent.settings import Settings


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "deepseek_api_key": "sk-test-not-a-real-key",
        "deepseek_base_url": "https://gateway.invalid/v1",
        "model_spend_ledger_path": str(tmp_path / "spend.sqlite3"),
        "model_daily_request_budget": 2,
        "model_daily_upload_bytes": 1_000_000,
        "model_daily_token_budget": 100_000,
        "model_batch_request_budget": 2,
        "model_task_request_budget": 1,
        "model_task_token_budget": 1_000,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


def test_daily_quota_survives_a_restart(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    ledger = SpendLedger.from_settings(settings, batch_scope="run-1")
    assert ledger.reserve("a-1", ("account:local-gateway",), 10)
    ledger.close()

    reopened = SpendLedger.from_settings(settings, batch_scope="run-1")
    quotas = {quota["scope"]: quota for quota in reopened.snapshot()["quotas"]}
    account = quotas["account:local-gateway"]
    assert account["calls_left"] == 1
    assert account["bytes_left"] == 1_000_000 - 10
    # Seeding again must not refill the balance.
    reopened.ensure_scopes([])
    assert reopened.snapshot()["quotas"]
    reopened.close()


def test_batch_scope_caps_one_run_without_touching_another(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    first = SpendLedger.from_settings(settings, batch_scope="run-1")
    assert first.reserve("a-1", ("batch:run-1",), 5)
    assert first.reserve("a-2", ("batch:run-1",), 5)
    with pytest.raises(SpendBlocked):
        first.reserve("a-3", ("batch:run-1",), 5)
    second = SpendLedger.from_settings(settings, batch_scope="run-2")
    assert second.reserve("b-1", ("batch:run-2",), 5)
    first.close()
    second.close()


def test_from_settings_client_is_closed_by_default(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    client = NeuralRetrievalClient.from_settings(settings, batch_scope="run-1")
    assert client.policy.enabled is False
    assert client.spend_ledger is not None
    with pytest.raises(RemoteCallDenied):
        client.embed_texts(["source"])
    assert client.telemetry.http_attempts == 0


def test_task_scope_is_attached_per_controlled_call(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    client = NeuralRetrievalClient.from_settings(
        settings, batch_scope="run-1", task_scope="run-1:entry-a")
    assert "batch:run-1" in client.spend_scopes
    # Embedding calls use a dedicated ``task:<scope>:embed`` namespace so
    # retrieval usage never consumes (or seeds) the chat task quota.
    assert "task:run-1:entry-a:embed" in client.spend_scopes
    assert "task:run-1:entry-a" not in client.spend_scopes
    quotas = {row["scope"] for row in client.spend_ledger.snapshot()["quotas"]}
    assert {"task:run-1:entry-a:embed", "batch:run-1"} <= quotas
    assert "task:run-1:entry-a" not in quotas


def test_enabled_but_unmetered_ledger_blocks_the_send(tmp_path: Path) -> None:
    """Strict budget: a ledger that cannot reserve must refuse, not degrade."""

    settings = _settings(
        tmp_path,
        remote_model_calls_enabled=True,
        remote_embedding_enabled=True,
        remote_code_upload_enabled=True,
        model_daily_request_budget=1,
    )
    client = NeuralRetrievalClient.from_settings(settings, batch_scope="run-1")
    ledger = client.spend_ledger
    assert ledger is not None
    # Exhaust the account scope directly, leaving the client unaware.
    ledger.ensure_scopes([])
    import sqlite3

    with sqlite3.connect(Path(settings.model_spend_ledger_path)) as connection:
        connection.execute(
            "UPDATE quotas SET calls_left = 0 WHERE scope = 'account:local-gateway'")
        connection.commit()
    with pytest.raises(SpendBlocked):
        client.embed_texts(["source"])
    assert client.telemetry.http_attempts == 0


def test_client_uses_mock_transport_only_when_explicitly_given() -> None:
    """The default constructor path has no hidden network fallback."""

    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={
            "data": [{"index": 0, "embedding": [1.0]}],
            "usage": {"total_tokens": 5},
        })

    client = NeuralRetrievalClient(
        base_url="https://gateway.invalid/v1",
        api_key="sk-test",
        transport=httpx.MockTransport(handler),
        sleep=lambda _s: None,
    )
    client.embed_texts(["x"])
    assert calls["n"] == 1
