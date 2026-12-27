"""Offline tests for the gateway retrieval client.

Everything here runs against ``httpx.MockTransport``: the suite must never
touch the real BUPT gateway, and it must prove the failure paths (timeout,
4xx, malformed payload) degrade with a *classified* error instead of raising
something opaque or leaking the API key.
"""

from __future__ import annotations

import json

import httpx
import pytest

from vulnagent.llm.retrieval_client import (
    MAX_EMBED_CHARS,
    NeuralRetrievalClient,
    RetrievalError,
)


def _client(handler, **kwargs) -> NeuralRetrievalClient:
    return NeuralRetrievalClient(
        base_url="https://gateway.invalid/v1",
        api_key="sk-test-secret-value",
        timeout_seconds=5.0,
        transport=httpx.MockTransport(handler),
        sleep=lambda _seconds: None,
        **kwargs,
    )


def test_embed_batches_and_truncates() -> None:
    calls: list[list[str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode())
        calls.append(payload["input"])
        return httpx.Response(
            200,
            json={
                "data": [
                    {"index": i, "embedding": [float(len(text)), 1.0]}
                    for i, text in enumerate(payload["input"])
                ],
                "usage": {"prompt_tokens": 10, "total_tokens": 10},
            },
        )

    client = _client(handler)
    texts = ["a" * (MAX_EMBED_CHARS + 500)] + [f"text-{i}" for i in range(69)]
    vectors = client.embed_texts(texts, batch_size=32)

    assert len(vectors) == 70
    assert [len(batch) for batch in calls] == [32, 32, 6]
    # Every text is clipped to the embedding budget before it leaves the process.
    assert all(len(text) <= MAX_EMBED_CHARS for batch in calls for text in batch)
    assert client.telemetry.embed_calls == 3
    assert client.telemetry.embed_texts == 70
    assert client.telemetry.prompt_tokens == 30


def test_embed_empty_input_makes_no_call() -> None:
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("no HTTP call expected for empty input")

    assert _client(handler).embed_texts([]) == []


def test_rerank_sorts_descending_and_respects_top_n() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode())
        assert payload["model"] == "bge-reranker-v2-m3"
        return httpx.Response(200, json={
            "results": [
                {"index": 0, "relevance_score": 0.11},
                {"index": 1, "relevance_score": 0.93},
                {"index": 2, "relevance_score": 0.42},
            ]
        })

    client = _client(handler)
    order = client.rerank("query", ["a", "b", "c"])
    assert order == [(1, 0.93), (2, 0.42), (0, 0.11)]
    assert client.rerank("query", ["a", "b", "c"], top_n=2) == [(1, 0.93), (2, 0.42)]
    assert client.telemetry.rerank_calls == 2


def test_rerank_empty_documents_is_a_noop() -> None:
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("no HTTP call expected without documents")

    client = _client(handler)
    assert client.rerank("q", []) == []
    assert client.rerank("", ["doc"]) == []


def test_timeout_is_classified_and_retried_then_fail_open() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        raise httpx.ConnectTimeout("boom", request=request)

    client = _client(handler, max_retries=2)
    with pytest.raises(RetrievalError) as excinfo:
        client.embed_texts(["x"])
    assert excinfo.value.reason == "timeout"
    assert attempts["n"] == 3  # 1 attempt + 2 retries
    assert client.telemetry.embed_retries == 2
    assert client.telemetry.errors[0]["stage"] == "embed"
    # The secret must never travel inside the exception text.
    assert "sk-test-secret-value" not in str(excinfo.value)


def test_server_error_retries_once_then_raises() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        return httpx.Response(503, text="upstream unavailable")

    client = _client(handler, max_retries=1)
    with pytest.raises(RetrievalError) as excinfo:
        client.rerank("q", ["doc"])
    assert excinfo.value.reason == "server_error"
    assert excinfo.value.status == 503
    assert attempts["n"] == 2


def test_client_error_is_not_retried() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        return httpx.Response(403, text="key not allowed to access model")

    client = _client(handler, max_retries=2)
    with pytest.raises(RetrievalError) as excinfo:
        client.embed_texts(["x"])
    assert excinfo.value.reason == "client_error"
    assert excinfo.value.status == 403
    assert attempts["n"] == 1


def test_malformed_payload_is_rejected() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": [{"index": 0}]})

    with pytest.raises(RetrievalError) as excinfo:
        _client(handler).embed_texts(["x"])
    assert excinfo.value.reason == "bad_embeddings"


def test_rerank_payload_rejects_out_of_range_index() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": [{"index": 9, "relevance_score": 0.5}]})

    with pytest.raises(RetrievalError) as excinfo:
        _client(handler).rerank("q", ["only-one-doc"])
    assert excinfo.value.reason == "bad_rerank"


def test_similarity_is_cosine() -> None:
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("similarity is local arithmetic")

    client = _client(handler)
    assert client.similarity([1.0, 0.0], [2.0, 0.0]) == pytest.approx(1.0)
    assert client.similarity([1.0, 0.0], [0.0, 3.0]) == pytest.approx(0.0)
    assert client.similarity([0.0, 0.0], [1.0, 1.0]) == 0.0


def test_rerank_splits_pools_above_the_gateway_batch_limit() -> None:
    """40 candidates must become two calls, with indices mapped back exactly."""
    sizes: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode())
        batch = payload["documents"]
        sizes.append(len(batch))
        # Score = position within the *original* pool encoded in the text.
        return httpx.Response(200, json={
            "results": [
                {"index": i, "relevance_score": float(doc.split("-")[-1])}
                for i, doc in enumerate(batch)
            ]
        })

    client = _client(handler)
    docs = [f"doc-{i}" for i in range(40)]
    order = client.rerank("query", docs, top_n=3)
    assert sizes == [32, 8]
    assert order == [(39, 39.0), (38, 38.0), (37, 37.0)]
    assert client.telemetry.rerank_calls == 2
    assert client.telemetry.rerank_docs == 40


def test_settings_defaults_keep_retrieval_off() -> None:
    from vulnagent.settings import Settings

    settings = Settings()
    assert settings.semantic_retrieval_enabled is False
    assert settings.embedding_model == "bge-m3"
    assert settings.rerank_model == "bge-reranker-v2-m3"
    assert settings.semantic_index_max_chunks == 4000


def test_rate_limited_response_is_retried_with_server_hint() -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "0"},
                                  text="Limit type: requests")
        return httpx.Response(200, json={"data": [{"index": 0, "embedding": [1.0, 0.0]}]})

    client = _client(handler, max_retries=0, max_rate_limit_waits=2)
    assert client.embed_texts(["x"]) == [[1.0, 0.0]]
    assert attempts["n"] == 2
    assert client.telemetry.embed_retries == 1


def test_rate_limit_exhaustion_is_classified_not_raised_raw() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, text="Limit resets at: 2030-01-01 00:00:00 UTC")

    client = _client(handler, max_rate_limit_waits=1)
    with pytest.raises(RetrievalError) as excinfo:
        client.embed_texts(["x"])
    assert excinfo.value.reason == "rate_limited"
    assert client.telemetry.errors[-1]["status"] == 429


def test_client_paces_requests_below_the_window_budget() -> None:
    sleeps: list[float] = []
    clock = {"now": 0.0}

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode())
        return httpx.Response(
            200,
            json={"data": [{"index": i, "embedding": [1.0]} for i, _ in enumerate(payload["input"])]},
        )

    client = NeuralRetrievalClient(
        base_url="https://gateway.invalid/v1",
        api_key="sk-test-secret-value",
        timeout_seconds=5.0,
        transport=httpx.MockTransport(handler),
        requests_per_window=2,
        rate_limit_window_seconds=60.0,
        sleep=lambda seconds: sleeps.append(seconds),
        monotonic=lambda: clock["now"],
    )
    client.embed_texts(["a"])  # call 1
    client.embed_texts(["b"])  # call 2
    assert sleeps == []
    client.embed_texts(["c"])  # call 3 must wait out the window
    assert len(sleeps) == 1 and sleeps[0] > 0