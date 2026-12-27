"""Retrieval HTTP attempts are authorized, reserved and accounted (COST-01/05/06/07)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from vulnagent.llm.remote_policy import RemoteCallDenied, RemoteCallPolicy
from vulnagent.llm.retrieval_client import NeuralRetrievalClient, RetrievalError
from vulnagent.llm.spend_ledger import SpendBlocked, SpendLedger, SpendQuota
from vulnagent.settings import Settings

SECRET_MARKER = "sk-live-must-never-appear"


def _client(handler, **kwargs) -> NeuralRetrievalClient:
    return NeuralRetrievalClient(
        base_url="https://gateway.invalid/v1",
        api_key=SECRET_MARKER,
        timeout_seconds=5.0,
        transport=httpx.MockTransport(handler),
        sleep=lambda _seconds: None,
        **kwargs,
    )


def _ledger(path: Path, *, calls: int = 10) -> SpendLedger:
    ledger = SpendLedger(path)
    ledger.ensure_scopes([SpendQuota("account:test", calls, 1_000_000)])
    return ledger


def _ok(usage: dict | None = None) -> httpx.Response:
    payload: dict = {
        "data": [{"index": 0, "embedding": [1.0, 0.0]}],
    }
    if usage is not None:
        payload["usage"] = usage
    return httpx.Response(200, json=payload)


def test_denied_operation_sends_nothing() -> None:
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:  # pragma: no cover
        calls["n"] += 1
        return _ok({"total_tokens": 1})

    client = _client(handler, policy=RemoteCallPolicy())
    with pytest.raises(RemoteCallDenied):
        client.embed_texts(["source chunk"])
    assert calls["n"] == 0
    assert client.telemetry.http_attempts == 0
    assert client.telemetry.denied_attempts == 1


def test_source_upload_denied_but_public_query_allowed() -> None:
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return _ok({"total_tokens": 3})

    policy = RemoteCallPolicy(
        enabled=True, allow_embedding=True, allow_source_upload=False)
    client = _client(handler, policy=policy)
    with pytest.raises(RemoteCallDenied):
        client.embed_texts(["def secret(): pass"], contains_source=True)
    assert calls["n"] == 0
    assert client.embed_texts(["public advisory"], contains_source=False)
    assert calls["n"] == 1


def test_exhausted_ledger_blocks_before_http(tmp_path: Path) -> None:
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:  # pragma: no cover
        calls["n"] += 1
        return _ok({"total_tokens": 1})

    ledger = _ledger(tmp_path / "spend.sqlite3", calls=0)
    client = _client(
        handler, spend_ledger=ledger, spend_scopes=("account:test",))
    with pytest.raises(SpendBlocked):
        client.embed_texts(["x"])
    assert calls["n"] == 0
    assert client.telemetry.http_attempts == 0
    assert client.telemetry.blocked_attempts == 1


def test_missing_usage_is_unknown_not_zero() -> None:
    client = _client(lambda _request: _ok())
    assert client.embed_texts(["x"]) == [[1.0, 0.0]]
    telemetry = client.telemetry_snapshot()
    assert telemetry["known_total_tokens"] == 0
    assert telemetry["reported_tokens"] is None
    assert telemetry["unknown_usage_responses"] == 1
    assert telemetry["usage_complete"] is False
    assert telemetry["usage_state"] == "partial"


def test_explicit_zero_usage_is_reported_zero() -> None:
    client = _client(lambda _request: _ok({"total_tokens": 0}))
    client.embed_texts(["x"])
    telemetry = client.telemetry_snapshot()
    assert telemetry["known_total_tokens"] == 0
    assert telemetry["reported_tokens"] == 0
    assert telemetry["usage_complete"] is True
    assert telemetry["usage_state"] == "complete"


def test_input_tokens_only_is_partial() -> None:
    client = _client(lambda _request: _ok({"input_tokens": 32}))
    client.embed_texts(["x"])
    telemetry = client.telemetry_snapshot()
    assert telemetry["reported_tokens"] is None
    assert telemetry["unknown_usage_responses"] == 1


def test_rate_limit_and_server_error_share_one_attempt_ceiling() -> None:
    statuses = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        statuses["n"] += 1
        return httpx.Response(429 if statuses["n"] == 1 else 502, text="limit")

    client = _client(handler, max_retries=5, max_rate_limit_waits=5,
                     max_total_http_attempts=2)
    with pytest.raises(RetrievalError) as excinfo:
        client.embed_texts(["x"])
    assert statuses["n"] == 2
    assert client.telemetry.http_attempts == 2
    assert client.telemetry.http_4xx == 1
    assert client.telemetry.http_5xx == 1
    assert client.telemetry.retry_attempts == 1
    assert excinfo.value.category == "bad_gateway"


def test_error_body_never_reaches_telemetry() -> None:
    leak = "code snippet: SECRET_INTERNAL_TOKEN=abc /srv/private/path"

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text=leak)

    client = _client(handler, max_retries=0)
    with pytest.raises(RetrievalError) as excinfo:
        client.embed_texts(["x"])
    assert leak not in str(excinfo.value)
    assert leak.split()[2] not in json.dumps(client.telemetry_snapshot())
    error = client.telemetry.errors[-1]
    assert error["category"] == "invalid_request"
    assert "detail" in error and error["detail"] == ""
    assert SECRET_MARKER not in json.dumps(client.telemetry_snapshot())


def test_each_attempt_is_reserved_and_settled(tmp_path: Path) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return _ok({"total_tokens": 12})

    ledger = _ledger(tmp_path / "spend.sqlite3")
    client = _client(
        handler, spend_ledger=ledger, spend_scopes=("account:test",))
    client.embed_texts(["a", "b"], batch_size=1)
    snapshot = ledger.snapshot()
    assert snapshot["quotas"][0]["calls_left"] == 8
    assert snapshot["attempt_states"] == {"settled": 2}
    assert snapshot["reported_tokens_by_state"] == {"settled": 24}


def test_reported_tokens_drive_the_token_quota(tmp_path: Path) -> None:
    """P0-02: the token budget is a hard cap, not a decorative number."""

    def handler(_request: httpx.Request) -> httpx.Response:
        return _ok({"total_tokens": 101})

    ledger = SpendLedger(tmp_path / "spend.sqlite3")
    ledger.ensure_scopes([
        SpendQuota("account:test", 10, 1_000_000, 5)])
    client = _client(
        handler, spend_ledger=ledger, spend_scopes=("account:test",))
    client.embed_texts(["a"])

    quota = ledger.snapshot()["quotas"][0]
    assert quota["tokens_left"] == 5 - 101

    with pytest.raises(SpendBlocked):
        client.embed_texts(["b"])
    assert client.telemetry.http_attempts == 1


def test_missing_usage_pauses_the_scope_when_metering_is_required(
    tmp_path: Path,
) -> None:
    """P0-03: unknown usage stops the next paid request until reconciled."""

    def handler(_request: httpx.Request) -> httpx.Response:
        return _ok()

    ledger = _ledger(tmp_path / "spend.sqlite3")
    client = _client(
        handler, spend_ledger=ledger, spend_scopes=("account:test",),
        require_usage_reporting=True)
    client.embed_texts(["a"])
    assert ledger.snapshot()["attempt_states"] == {"settled_unmetered": 1}

    with pytest.raises(SpendBlocked) as excinfo:
        client.embed_texts(["b"])
    assert excinfo.value.reason == "usage_unresolved"
    assert client.telemetry.http_attempts == 1

    pending = [
        row for row in ledger.attempts() if row["state"] == "settled_unmetered"]
    assert ledger.reconcile(pending[0]["id"], tokens=7) is True
    assert ledger.snapshot()["quotas"][0]["calls_left"] == 9


def test_timeout_is_parked_not_refunded(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    ledger = _ledger(tmp_path / "spend.sqlite3")
    client = _client(
        handler, spend_ledger=ledger, spend_scopes=("account:test",),
        max_retries=0)
    with pytest.raises(RetrievalError):
        client.embed_texts(["x"])
    snapshot = ledger.snapshot()
    assert snapshot["quotas"][0]["calls_left"] == 9
    assert snapshot["attempt_states"] == {"pending_reconciliation": 1}
    assert client.telemetry.usage_complete() is False


def test_malformed_payload_still_keeps_reported_usage(tmp_path: Path) -> None:
    """T16: a bad body must not erase the tokens the provider did report."""

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"usage": {"total_tokens": 42}})

    ledger = _ledger(tmp_path / "spend.sqlite3")
    client = _client(
        handler, spend_ledger=ledger, spend_scopes=("account:test",),
        max_retries=0)
    with pytest.raises(RetrievalError):
        client.embed_texts(["x"])
    telemetry = client.telemetry_snapshot()
    assert telemetry["known_total_tokens"] == 42
    assert telemetry["metered_responses"] == 1
    assert telemetry["parse_failures"] == 1
    assert telemetry["usage_complete"] is False
    # The parse failure happened after the response arrived: it is settled,
    # not parked.
    assert ledger.snapshot()["attempt_states"] == {"settled": 1}
    assert ledger.snapshot()["reported_tokens_by_state"] == {"settled": 42}


class _Cancelled(BaseException):
    """Stand-in for ``asyncio.CancelledError`` / ``KeyboardInterrupt``."""


def test_cancellation_is_not_retried_and_not_refunded(tmp_path: Path) -> None:
    """T20: a cancelled send stops the loop and stays parked for reconciliation."""

    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise _Cancelled("cancelled")

    ledger = _ledger(tmp_path / "spend.sqlite3")
    client = _client(
        handler, spend_ledger=ledger, spend_scopes=("account:test",),
        max_retries=5, max_rate_limit_waits=5, max_total_http_attempts=5)
    with pytest.raises(_Cancelled):
        client.embed_texts(["x"])
    assert calls["n"] == 1
    assert client.telemetry.http_attempts == 1
    assert client.telemetry.retry_attempts == 0
    assert client.telemetry.timeout_attempts == 0
    snapshot = ledger.snapshot()
    assert snapshot["quotas"][0]["calls_left"] == 9
    assert snapshot["attempt_states"] == {"pending_reconciliation": 1}


def _retrieval_settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "deepseek_api_key": "sk-test-not-a-real-key",
        "deepseek_base_url": "https://gateway.invalid/v1",
        "model_spend_ledger_path": str(tmp_path / "spend.sqlite3"),
        "remote_model_calls_enabled": True,
        "remote_embedding_enabled": True,
        "remote_rerank_enabled": True,
        "remote_code_upload_enabled": True,
        "model_require_usage_reporting": True,
        "model_daily_request_budget": 50,
        "model_daily_token_budget": 10_000,
        "model_batch_request_budget": 50,
        "model_task_request_budget": 10,
        "model_task_token_budget": 10_000,
        "model_task_embed_token_budget": 1_000,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


def _rerank_ok() -> httpx.Response:
    return httpx.Response(200, json={
        "results": [{"index": 0, "relevance_score": 0.9}],
    })


def test_rerank_uses_isolated_task_scope_and_default_still_blocks_twice(
    tmp_path: Path,
) -> None:
    """Default false keeps strict blocking, but never locks embedding."""

    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path.endswith("/rerank"):
            return _rerank_ok()
        return _ok({"total_tokens": 3})

    settings = _retrieval_settings(tmp_path)
    assert settings.rerank_allow_unmetered_usage is False
    client = NeuralRetrievalClient.from_settings(
        settings, batch_scope="run-1", task_scope="run-1:entry-a")
    client._transport = httpx.MockTransport(handler)
    client._sleep = lambda _seconds: None
    ledger = client.spend_ledger
    assert ledger is not None
    quotas = {row["scope"]: row for row in ledger.snapshot()["quotas"]}
    assert "task:run-1:entry-a:embed" in quotas
    assert "task:run-1:entry-a:rerank" in quotas
    assert quotas["task:run-1:entry-a:rerank"]["tokens_left"] == 1_000

    client.embed_texts(["semantic source"])
    assert client.rerank("q", ["doc"]) == [(0, 0.9)]
    with pytest.raises(SpendBlocked) as excinfo:
        client.rerank("q", ["doc"])
    assert excinfo.value.reason == "usage_unresolved"
    assert excinfo.value.scope == "task:run-1:entry-a:rerank"
    # The unmetered rerank is isolated: the second semantic embedding works.
    client.embed_texts(["second semantic search source"])

    assert calls == ["/v1/embeddings", "/v1/rerank", "/v1/embeddings"]
    rows = ledger.attempts()
    rerank_rows = [
        row for row in rows
        if row["metadata"].get("operation") == "rerank"
    ]
    embed_rows = [
        row for row in rows
        if row["metadata"].get("operation") == "embedding"
    ]
    assert len(rerank_rows) == 1 and len(embed_rows) == 2
    assert "task:run-1:entry-a:rerank" in rerank_rows[0]["scopes"]
    assert "task:run-1:entry-a:embed" not in rerank_rows[0]["scopes"]
    assert rerank_rows[0]["state"] == "settled_unmetered"
    assert rerank_rows[0]["tokens_reported"] is None
    for row in embed_rows:
        assert "task:run-1:entry-a:embed" in row["scopes"]
        assert "task:run-1:entry-a:rerank" not in row["scopes"]
    client.spend_ledger.close()


def test_rerank_allow_unmetered_usage_keeps_reported_null_and_unblocks_rerank(
    tmp_path: Path,
) -> None:
    """Opt-in true: repeated /rerank + second semantic.search both succeed."""

    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path.endswith("/rerank"):
            return _rerank_ok()  # provider omits usage intentionally
        return _ok({"total_tokens": 3})

    settings = _retrieval_settings(
        tmp_path, rerank_allow_unmetered_usage=True)
    client = NeuralRetrievalClient.from_settings(
        settings, batch_scope="run-1", task_scope="run-1:entry-a")
    client._transport = httpx.MockTransport(handler)
    client._sleep = lambda _seconds: None
    ledger = client.spend_ledger
    assert ledger is not None

    # First semantic.search embedding -> first neural_rerank -> second
    # neural_rerank (same scope) -> second semantic.search embedding.
    assert client.embed_texts(["first semantic source"]) == [[1.0, 0.0]]
    assert client.rerank("q", ["doc"]) == [(0, 0.9)]
    assert client.rerank("q", ["doc"]) == [(0, 0.9)]
    assert client.embed_texts(["second semantic source"]) == [[1.0, 0.0]]

    assert calls == ["/v1/embeddings", "/v1/rerank", "/v1/rerank", "/v1/embeddings"]
    telemetry = client.telemetry_snapshot()
    assert telemetry["rerank_http_attempts"] == 2
    assert telemetry["rerank_http_successes"] == 2
    assert telemetry["unknown_usage_responses"] == 2
    assert telemetry["known_total_tokens"] == 6
    assert telemetry["reported_tokens"] is None
    assert telemetry["usage_complete"] is False

    rows = ledger.attempts()
    rerank_rows = [
        row for row in rows
        if row["metadata"].get("operation") == "rerank"
    ]
    assert len(rerank_rows) == 2
    for row in rerank_rows:
        assert row["state"] == "settled_unmetered"
        assert row["tokens_reported"] is None  # never fabricated as 0
        assert "task:run-1:entry-a:rerank" in row["scopes"]
        assert "task:run-1:entry-a:embed" not in row["scopes"]
    embed_rows = [
        row for row in rows
        if row["metadata"].get("operation") == "embedding"
    ]
    assert len(embed_rows) == 2 and all(
        row["state"] == "settled" and row["tokens_reported"] == 3
        for row in embed_rows
    )
    # Embedding quota paid 6 tokens; rerank quota stayed untouched (0 reserved).
    quotas = {row["scope"]: row for row in ledger.snapshot()["quotas"]}
    assert quotas["task:run-1:entry-a:embed"]["tokens_left"] == 1_000 - 6
    assert quotas["task:run-1:entry-a:rerank"]["tokens_left"] == 1_000
    client.spend_ledger.close()
