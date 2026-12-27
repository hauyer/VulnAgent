"""Provider adapters and bounded LLM planning advisory behavior."""

import asyncio
import json
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import httpx
import pytest

from vulnagent.agents.planner_agent import PlannerAgent
from vulnagent.contracts import AnalysisContext, Target, TargetType, Task
from vulnagent.llm.base import BaseLLM, LLMPricing
from vulnagent.core.checkpoint import component_fingerprint
from vulnagent.llm.openai_compatible import (
    DeepSeekAdapter,
    GLMAdapter,
    KimiAdapter,
    LLMProviderError,
    _httpx_environment_options,
    _parse_usage,
    _rate_limit_delay,
)
from vulnagent.llm.ollama_local import OllamaLocalError, OllamaLocalLLM
from vulnagent.llm.router import LLMRouter
from vulnagent.llm.router import _deepseek_pricing
from vulnagent.llm.task_deadline import task_deadline_scope
from vulnagent.settings import Settings


def test_checkpoint_model_identity_is_stable_and_omits_provider_secrets() -> None:
    first = DeepSeekAdapter(
        api_key="test-key-do-not-persist",
        base_url="https://api.deepseek.test/v1",
        model="deepseek-v4-flash",
    )
    same = DeepSeekAdapter(
        api_key="rotated-key-do-not-persist",
        base_url="https://api.deepseek.test/v1",
        model="deepseek-v4-flash",
    )
    changed_model = DeepSeekAdapter(
        api_key="test-key-do-not-persist",
        base_url="https://api.deepseek.test/v1",
        model="deepseek-v4-reasoner",
    )

    first_fingerprint = component_fingerprint(first)
    assert first_fingerprint["complete"] is True
    assert first_fingerprint == component_fingerprint(same)
    assert first_fingerprint["digest"] != component_fingerprint(changed_model)["digest"]
    serialized = json.dumps(first.checkpoint_identity(), sort_keys=True)
    assert "test-key-do-not-persist" not in serialized
    assert "https://api.deepseek.test/v1" not in serialized


def test_httpx_environment_proxy_options_accept_no_proxy_cidr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CIDR bypass entries must not break HTTPX client construction."""
    proxy = "http://proxy.example.test:7890"
    monkeypatch.setattr(
        "vulnagent.llm.openai_compatible.getproxies",
        lambda: {"https": proxy, "no": "localhost,10.0.0.0/8,192.168.0.0/16"},
    )
    monkeypatch.setattr(
        "vulnagent.llm.openai_compatible.proxy_bypass",
        lambda host: False,
    )

    options = _httpx_environment_options(
        "https://api.deepseek.test", transport=None,
    )

    assert options["trust_env"] is False
    assert options["proxy"] == proxy
    # Constructing the configured client used to parse the workstation's
    # CIDR-rich NO_PROXY list and fail before making any provider request.
    client = httpx.AsyncClient(**options)
    import asyncio

    asyncio.run(client.aclose())


def test_httpx_environment_proxy_options_respect_destination_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    monkeypatch.setattr(
        "vulnagent.llm.openai_compatible.getproxies",
        lambda: {"https": "http://proxy.example.test:7890"},
    )
    monkeypatch.setattr(
        "vulnagent.llm.openai_compatible.proxy_bypass",
        lambda host: host == "internal.example.test",
    )

    options = _httpx_environment_options(
        "https://internal.example.test/api", transport=None,
    )

    assert options == {"trust_env": False}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("adapter_type", "base_url", "model", "token_field"),
    [
        (DeepSeekAdapter, "https://api.deepseek.test", "deepseek-v4-flash", "max_tokens"),
        (GLMAdapter, "https://glm.test/api/paas/v4", "glm-5.2", "max_tokens"),
        (KimiAdapter, "https://api.moonshot.test/v1", "kimi-k3", "max_completion_tokens"),
    ],
)
async def test_provider_adapter_uses_bearer_chat_completion_contract(
    adapter_type,
    base_url: str,
    model: str,
    token_field: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert str(request.url) == f"{base_url}/chat/completions"
        assert request.headers["Authorization"] == "Bearer test-secret"
        assert payload["model"] == model
        assert payload["messages"][-1] == {"role": "user", "content": "hello"}
        assert payload["stream"] is False
        assert payload[token_field] == 512
        if adapter_type is KimiAdapter:
            # Kimi K3 fixes temperature/top_p server-side and replaces the
            # thinking switch with reasoning_effort, so both are omitted.
            assert "temperature" not in payload
            assert "thinking" not in payload
        else:
            assert payload["temperature"] == 0.0
            assert payload["thinking"] == {"type": "disabled"}
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "safe answer"}}]},
        )

    adapter = adapter_type(
        api_key="test-secret",
        base_url=base_url,
        model=model,
        transport=httpx.MockTransport(handler),
    )

    assert await adapter.generate(
        "hello", thinking={"type": "disabled"}, temperature=0.0
    ) == "safe answer"


@pytest.mark.asyncio
async def test_provider_error_does_not_leak_key_or_response_body() -> None:
    adapter = DeepSeekAdapter(
        api_key="never-expose-me",
        base_url="https://api.deepseek.test",
        model="deepseek-v4-flash",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(401, text="sensitive vendor body")
        ),
    )

    with pytest.raises(LLMProviderError) as captured:
        await adapter.generate("hello")

    assert "401" in str(captured.value)
    assert "never-expose-me" not in str(captured.value)
    assert "sensitive vendor body" not in str(captured.value)


@pytest.mark.asyncio
async def test_reasoner_only_response_is_rejected_without_exposing_reasoning() -> None:
    """Reasoning-only output is not a usable final answer and must not escape."""

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"x-request-id": "req-reasoning-only-42"},
            json={
                "choices": [
                    {
                        "message": {
                            "content": "",
                            "reasoning_content": "hypothesis: reachable OOB read in parser",
                        },
                        "finish_reason": "length",
                    }
                ],
                "usage": {"prompt_tokens": 12, "completion_tokens": 30, "total_tokens": 42},
            },
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-reasoner",
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(LLMProviderError) as caught:
        await adapter.generate_with_usage("notes")
    assert caught.value.category == "empty_final_content"
    assert "reachable OOB read" not in str(caught.value)
    assert caught.value.usage is not None
    assert caught.value.usage.total_tokens == 42
    assert caught.value.request_id == "req-reasoning-only-42"
    assert caught.value.finish_reason == "length"


@pytest.mark.asyncio
async def test_reasoner_empty_content_and_empty_reasoning_raises() -> None:
    """When both ``content`` and the reasoning fields are empty, the adapter
    must still fail loudly rather than return an empty string."""

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": None, "reasoning_content": ""}}]},
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-reasoner",
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(LLMProviderError) as captured:
        await adapter.generate("notes")
    assert "empty content" in str(captured.value)


@pytest.mark.asyncio
async def test_reasoner_prefers_content_when_both_present() -> None:
    """A non-empty ``content`` is the final answer and must win over the
    reasoning trace, so normal T2 chat replies are unaffected."""

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": "structured answer",
                            "reasoning_content": "long internal chain of thought",
                        }
                    }
                ]
            },
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-reasoner",
        transport=httpx.MockTransport(handler),
    )

    assert await adapter.generate("notes") == "structured answer"


def test_with_model_pins_independent_instance_without_mutating_original() -> None:
    """T1/T2 that share a provider must get separate model-pinned instances.

    ``with_model`` returns a new adapter of the same provider with the new
    model and leaves the original instance's model/config untouched, so a
    reasoner model override cannot clobber the standard tier.
    """
    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-v4-flash",
        timeout_seconds=30.0,
    )
    reasoner = adapter.with_model("deepseek-reasoner", timeout_seconds=120.0)

    assert type(reasoner) is DeepSeekAdapter
    assert reasoner is not adapter
    assert reasoner.model == "deepseek-reasoner"
    assert reasoner.timeout_seconds == 120.0
    assert reasoner.request_deadline_seconds == 120.0
    assert reasoner.read_timeout_seconds == 120.0
    assert reasoner.circuit_failure_threshold == adapter.circuit_failure_threshold
    assert reasoner.circuit_cooldown_seconds == adapter.circuit_cooldown_seconds
    assert reasoner.base_url == adapter.base_url
    # The original standard-tier instance is untouched.
    assert adapter.model == "deepseek-v4-flash"
    assert adapter.timeout_seconds == 30.0
    # Kimi subclass keeps its class-level wire quirks through with_model.
    kimi = KimiAdapter(
        api_key="k",
        base_url="https://api.moonshot.test/v1",
        model="kimi-k3",
    )
    kimi_alt = kimi.with_model("kimi-k3-reasoner")
    assert type(kimi_alt) is KimiAdapter
    assert kimi_alt.max_tokens_field == "max_completion_tokens"
    assert kimi_alt.omit_temperature is True


@pytest.mark.asyncio
async def test_kimi_retries_rate_limit_without_reading_error_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    delays: list[float] = []

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(
                429,
                headers={"Retry-After": "2"},
                text="private provider detail",
            )
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "safe answer"}}]},
        )

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    monkeypatch.setattr("vulnagent.llm.openai_compatible.asyncio.sleep", fake_sleep)
    adapter = KimiAdapter(
        api_key="test-secret",
        base_url="https://api.moonshot.test/v1",
        model="kimi-k3",
        transport=httpx.MockTransport(handler),
    )
    adapter.min_request_interval_seconds = 0.0

    assert await adapter.generate("hello") == "safe answer"
    assert calls == 2
    assert delays == [2.0]


@pytest.mark.asyncio
async def test_rate_limit_without_retry_after_uses_provider_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    delays: list[float] = []

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "recovered"}}]},
        )

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    monkeypatch.setattr("vulnagent.llm.openai_compatible.asyncio.sleep", fake_sleep)
    adapter = KimiAdapter(
        api_key="test-secret", base_url="https://api.moonshot.test/v1",
        model="kimi-k3", transport=httpx.MockTransport(handler),
    )
    adapter.rate_limit_retry_delays = (0.25,)
    adapter.min_request_interval_seconds = 0.0

    assert await adapter.generate("hello") == "recovered"
    assert calls == 2
    assert delays == [0.25]


def test_retry_after_http_date_is_parsed_and_bounded() -> None:
    retry_at = datetime.now(timezone.utc) + timedelta(seconds=8)
    value = format_datetime(retry_at, usegmt=True)

    delay = _rate_limit_delay(value, fallback=20.0, maximum=60.0)

    assert delay == pytest.approx(8.0, abs=1.0)


@pytest.mark.asyncio
async def test_server_errors_retry_with_bounded_attempt_telemetry() -> None:
    calls = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls < 3:
            return httpx.Response(503, text="private body")
        return httpx.Response(
            200,
            headers={"x-request-id": "req-123"},
            json={"choices": [{"message": {"content": "safe answer"}}]},
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", timeout_seconds=2.0,
        request_deadline_seconds=3.0, transport=httpx.MockTransport(handler),
    )
    adapter.transient_retry_delays = (0.0, 0.0)
    response = await adapter.generate_with_usage("hello")

    assert calls == 3
    assert response.text == "safe answer"
    assert response.request_id == "req-123"
    assert [attempt.status for attempt in response.provider_attempts] == [
        "server_error_retry", "server_error_retry", "response_received",
    ]
    assert [attempt.status_code for attempt in response.provider_attempts] == [
        503, 503, 200,
    ]


@pytest.mark.asyncio
async def test_connect_error_retries_are_bounded_and_do_not_leak_details() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("private connection detail", request=request)

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", transport=httpx.MockTransport(handler),
    )
    adapter.transient_retry_delays = (0.0, 0.0)

    with pytest.raises(LLMProviderError) as captured:
        await adapter.generate("hello")

    assert calls == 3
    assert captured.value.category == "transient_transport"
    assert len(captured.value.attempts) == 3
    assert "private connection detail" not in str(captured.value)
    assert captured.value.remote_outcome_unknown is False


@pytest.mark.asyncio
async def test_read_timeout_is_not_retried_and_marks_remote_outcome_unknown() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ReadTimeout("private timeout", request=request)

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", transport=httpx.MockTransport(handler),
    )

    with pytest.raises(LLMProviderError) as captured:
        await adapter.generate("hello")

    assert calls == 1
    assert captured.value.category == "timeout"
    assert captured.value.remote_outcome_unknown is True
    assert captured.value.attempts[0].status == "remote_outcome_unknown"


@pytest.mark.asyncio
async def test_openai_compatible_request_is_clamped_to_active_task_deadline() -> None:
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.5)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "too late"}}]},
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", timeout_seconds=5.0,
        request_deadline_seconds=5.0,
        transport=httpx.MockTransport(handler),
    )
    deadline = (datetime.now(timezone.utc) + timedelta(milliseconds=80)).isoformat()
    started = asyncio.get_running_loop().time()

    with task_deadline_scope({"deadline_at": deadline}):
        with pytest.raises(LLMProviderError) as captured:
            await adapter.generate("bounded request")

    assert asyncio.get_running_loop().time() - started < 0.45
    assert calls == 1
    assert captured.value.category == "deadline_exceeded"
    assert captured.value.remote_outcome_unknown is True
    assert captured.value.attempts[0].status == "cancelled_remote_outcome_unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status_code", "category"),
    [
        (401, "auth_or_quota"), (403, "auth_or_quota"),
        (402, "auth_or_quota"), (404, "model_not_found"),
        (400, "unsupported_capability"), (413, "request_too_large"),
        (422, "unsupported_capability"),
    ],
)
async def test_non_retryable_provider_errors_are_classified(
    status_code: int, category: str,
) -> None:
    calls = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(status_code, text="private auth response")

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", transport=httpx.MockTransport(handler),
    )

    with pytest.raises(LLMProviderError) as captured:
        await adapter.generate("hello")

    assert calls == 1
    assert captured.value.category == category
    assert captured.value.status_code == status_code
    assert "private auth response" not in str(captured.value)


@pytest.mark.asyncio
async def test_remote_protocol_error_is_not_retried_and_marks_unknown() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.RemoteProtocolError("private protocol detail", request=request)

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", transport=httpx.MockTransport(handler),
    )

    with pytest.raises(LLMProviderError) as captured:
        await adapter.generate("hello")

    assert calls == 1
    assert captured.value.category == "transient_transport"
    assert captured.value.remote_outcome_unknown is True
    assert captured.value.attempts[0].status == "remote_outcome_unknown"
    assert "private protocol detail" not in str(captured.value)


@pytest.mark.asyncio
async def test_invalid_json_is_classified_without_retry_and_usage_stays_unknown() -> None:
    calls = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, content=b"not-json")

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", transport=httpx.MockTransport(handler),
    )

    with pytest.raises(LLMProviderError) as captured:
        await adapter.generate("hello")

    assert calls == 1
    assert captured.value.category == "invalid_response"
    assert captured.value.attempts[0].status == "invalid_response"

    successful = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash",
        transport=httpx.MockTransport(lambda _: httpx.Response(
            200, json={"choices": [{"message": {"content": "safe"}}]},
        )),
    )
    response = await successful.generate_with_usage("hello")
    assert response.usage.available is False


@pytest.mark.asyncio
async def test_request_deadline_cancels_inflight_request_and_preserves_attempt() -> None:
    started = asyncio.Event()

    async def handler(_: httpx.Request) -> httpx.Response:
        started.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", timeout_seconds=2.0,
        request_deadline_seconds=0.05,
        circuit_failure_threshold=1,
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(LLMProviderError) as captured:
        await adapter.generate("hello")

    assert started.is_set()
    assert captured.value.category == "deadline_exceeded"
    assert captured.value.remote_outcome_unknown is True
    assert captured.value.attempts[-1].status == "cancelled_remote_outcome_unknown"
    assert adapter._circuit_failures == 1


@pytest.mark.asyncio
async def test_local_request_queue_deadline_does_not_open_provider_circuit() -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "safe"}}]},
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", timeout_seconds=1.0,
        request_deadline_seconds=0.05, max_concurrency=1,
        circuit_failure_threshold=1,
        transport=httpx.MockTransport(handler),
    )
    await adapter._request_semaphore.acquire()
    try:
        with pytest.raises(LLMProviderError) as captured:
            await adapter.generate("hello")
    finally:
        adapter._request_semaphore.release()

    assert captured.value.category == "deadline_exceeded"
    assert captured.value.remote_outcome_unknown is False
    assert captured.value.attempts == ()
    assert adapter._circuit_failures == 0
    assert adapter._circuit_open_until == 0.0

    assert await adapter.generate("hello") == "safe"
    assert paths == ["/chat/completions"]


@pytest.mark.asyncio
async def test_external_cancellation_propagates_with_partial_attempt_metadata() -> None:
    started = asyncio.Event()

    async def handler(_: httpx.Request) -> httpx.Response:
        started.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", request_deadline_seconds=10.0,
        transport=httpx.MockTransport(handler),
    )
    task = asyncio.create_task(adapter.generate("hello"))
    await started.wait()
    task.cancel()

    with pytest.raises(asyncio.CancelledError) as captured:
        await task

    attempts = captured.value.provider_attempts
    assert len(attempts) == 1
    assert attempts[0].status == "cancelled_remote_outcome_unknown"


@pytest.mark.asyncio
async def test_missing_local_ollama_model_is_reported_without_download() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(404, text="model not found; secret detail")

    llm = OllamaLocalLLM(
        model="missing:7b", transport=httpx.MockTransport(handler),
    )

    with pytest.raises(OllamaLocalError) as captured:
        await llm.generate_with_usage("hello")

    assert seen == ["/api/chat"]
    assert captured.value.category == "model_not_found"
    assert captured.value.attempts[0].status_code == 404
    assert "secret detail" not in str(captured.value)


@pytest.mark.asyncio
async def test_ollama_model_inventory_preserves_unknown_manifest_fields() -> None:
    from vulnagent.llm.ollama_local import OllamaLocalClient

    digest = "a" * 64

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/api/tags"
        return httpx.Response(200, json={"models": [
            {"name": "qwen:7b", "digest": digest.upper(), "size": 4_000_000},
            {"name": "qwen:3b", "digest": "not-a-digest", "size": -1},
            {"name": "ignored", "digest": digest, "size": True},
        ]})

    client = OllamaLocalClient(transport=httpx.MockTransport(handler))
    inventory = await client.list_model_inventory()

    assert [item.name for item in inventory] == ["ignored", "qwen:3b", "qwen:7b"]
    assert inventory[0].digest == f"sha256:{digest}"
    assert inventory[0].size_bytes is None
    assert inventory[1].digest is None
    assert inventory[1].size_bytes is None
    assert inventory[2].digest == f"sha256:{digest}"
    assert inventory[2].size_bytes == 4_000_000


@pytest.mark.asyncio
async def test_ollama_helper_bounds_cpu_gpu_and_serializes_local_inference() -> None:
    from vulnagent.llm.ollama_local import OllamaLocalClient

    active = 0
    max_active = 0
    seen_options: list[dict[str, object]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        payload = json.loads(request.content)
        seen_options.append(payload["options"])
        await asyncio.sleep(0.01)
        active -= 1
        return httpx.Response(
            200,
            json={
                "message": {"content": "{}"},
                "prompt_eval_count": 12,
                "eval_count": 2,
            },
        )

    transport = httpx.MockTransport(handler)
    first = OllamaLocalClient(
        base_url="http://127.0.0.1:11435", num_gpu=0, num_thread=3,
        transport=transport,
    )
    second = OllamaLocalClient(
        base_url="http://127.0.0.1:11435", num_gpu=0, num_thread=3,
        transport=transport,
    )
    await asyncio.gather(
        first.generate(model="qwen3b", system_prompt="", prompt="a"),
        second.generate(model="qwen7b", system_prompt="", prompt="b"),
    )

    assert max_active == 1
    assert len(seen_options) == 2
    assert all(options["num_gpu"] == 0 for options in seen_options)
    assert all(options["num_thread"] == 3 for options in seen_options)


@pytest.mark.asyncio
async def test_ollama_request_is_clamped_to_active_task_deadline() -> None:
    calls = 0

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.5)
        return httpx.Response(200, json={"message": {"content": "too late"}})

    llm = OllamaLocalLLM(
        timeout_seconds=5.0,
        transport=httpx.MockTransport(handler),
    )
    deadline = (datetime.now(timezone.utc) + timedelta(milliseconds=80)).isoformat()
    started = asyncio.get_running_loop().time()

    with task_deadline_scope({"deadline_at": deadline}):
        with pytest.raises(OllamaLocalError) as captured:
            await llm.generate("bounded local request")

    assert asyncio.get_running_loop().time() - started < 0.45
    assert calls == 1
    assert captured.value.category == "task_deadline_exceeded"
    assert captured.value.remote_outcome_unknown is True
    assert captured.value.attempts[0].status == "remote_outcome_unknown"


@pytest.mark.asyncio
async def test_ollama_forwards_strict_json_schema_to_native_format_field() -> None:
    seen_payload: dict[str, object] = {}
    schema = {
        "type": "object",
        "properties": {"selected": {"type": "array"}},
        "required": ["selected"],
        "additionalProperties": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        seen_payload.update(json.loads(request.content))
        return httpx.Response(
            200, json={"message": {"content": '{"selected": []}'}},
        )

    llm = OllamaLocalLLM(transport=httpx.MockTransport(handler))
    assert llm.capabilities.structured_json is True
    result = await llm.generate_with_usage(
        "choose facts", response_format=schema,
    )

    assert result.text == '{"selected": []}'
    assert seen_payload["format"] == schema
    assert seen_payload["stream"] is False


@pytest.mark.asyncio
async def test_ollama_translates_json_object_format_to_native_json_mode() -> None:
    seen_payload: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_payload.update(json.loads(request.content))
        return httpx.Response(200, json={"message": {"content": "{}"}})

    llm = OllamaLocalLLM(transport=httpx.MockTransport(handler))
    await llm.generate("json", response_format={"type": "json_object"})

    assert seen_payload["format"] == "json"


@pytest.mark.asyncio
async def test_provider_circuit_opens_then_uses_one_short_health_probe() -> None:
    paths: list[str] = []
    failed = True

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal failed
        paths.append(request.url.path)
        if request.url.path == "/models":
            return httpx.Response(200, json={"data": []})
        if failed:
            failed = False
            return httpx.Response(503)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "recovered"}}]},
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", timeout_seconds=1.0,
        request_deadline_seconds=1.0, circuit_failure_threshold=1,
        circuit_cooldown_seconds=0.02,
        transport=httpx.MockTransport(handler),
    )
    adapter.transient_retry_delays = ()

    with pytest.raises(LLMProviderError) as first:
        await adapter.generate("hello")
    assert first.value.category == "server_error"
    with pytest.raises(LLMProviderError) as open_circuit:
        await adapter.generate("hello")
    assert open_circuit.value.category == "provider_circuit_open"
    assert paths == ["/chat/completions"]

    await asyncio.sleep(0.03)
    recovered = await adapter.generate_with_usage("hello")

    assert recovered.text == "recovered"
    assert paths == ["/chat/completions", "/models", "/chat/completions"]
    assert recovered.provider_attempts[0].status == "health_probe_succeeded"


@pytest.mark.asyncio
async def test_provider_concurrency_is_bounded_per_configured_adapter() -> None:
    active = 0
    maximum_active = 0

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal active, maximum_active
        active += 1
        maximum_active = max(maximum_active, active)
        await asyncio.sleep(0.01)
        active -= 1
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "safe answer"}}]},
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret", base_url="https://api.deepseek.test",
        model="deepseek-v4-flash", max_concurrency=1,
        transport=httpx.MockTransport(handler),
    )
    await asyncio.gather(
        adapter.generate("first"), adapter.generate("second"),
    )

    assert maximum_active == 1


@pytest.mark.asyncio
async def test_provider_usage_is_normalized_and_cost_is_estimated() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "safe answer"}}],
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 50,
                    "total_tokens": 150,
                    "prompt_cache_hit_tokens": 40,
                },
                "system_fingerprint": "deepseek-backend-2026-10-a1b2",
            },
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-flash",
        transport=httpx.MockTransport(handler),
        pricing=LLMPricing(
            input_per_million=10,
            cached_input_per_million=2,
            output_per_million=20,
            currency="USD",
        ),
    )

    response = await adapter.generate_with_usage("hello")

    assert response.text == "safe answer"
    assert response.usage.prompt_tokens == 100
    assert response.usage.completion_tokens == 50
    assert response.usage.total_tokens == 150
    assert response.usage.cached_prompt_tokens == 40
    assert response.usage.cost == pytest.approx(0.00168)
    assert response.usage.currency == "USD"
    assert response.usage.cost_is_estimate is True
    assert response.provider_fingerprint == "deepseek-backend-2026-10-a1b2"


def test_kimi_cached_token_usage_shape_is_normalized() -> None:
    usage = _parse_usage(
        {
            "prompt_tokens": 80,
            "completion_tokens": 20,
            "total_tokens": 100,
            "cached_tokens": 32,
        }
    )

    assert usage.prompt_tokens == 80
    assert usage.completion_tokens == 20
    assert usage.total_tokens == 100
    assert usage.cached_prompt_tokens == 32


def test_deepseek_pricing_selects_documented_utc_time_tier() -> None:
    settings = Settings(_env_file=None, deepseek_model="deepseek-v4-flash")
    peak = _deepseek_pricing(
        settings,
        now=datetime(2026, 9, 11, 3, 30, tzinfo=timezone.utc),
    )
    off_peak = _deepseek_pricing(
        settings,
        now=datetime(2026, 9, 11, 5, 30, tzinfo=timezone.utc),
    )

    assert peak is not None and peak.rate_label == "weekday_peak"
    assert peak.input_per_million == 0.30
    assert off_peak is not None and off_peak.rate_label == "off_peak"
    assert off_peak.input_per_million == 0.15


def test_router_supports_three_configured_real_providers() -> None:
    router = LLMRouter.from_settings(
        Settings(
            deepseek_api_key="deepseek-key",
            glm_api_key="glm-key",
            kimi_api_key="kimi-key",
        )
    )

    assert isinstance(router.get("deepseek"), DeepSeekAdapter)
    assert isinstance(router.get("glm"), GLMAdapter)
    assert isinstance(router.get("kimi"), KimiAdapter)
    assert router.get("deepseek").pricing.currency == "USD"
    assert router.get("glm").pricing.currency == "CNY"
    assert router.get("kimi").pricing.currency == "CNY"


def test_selected_provider_without_key_fails_fast() -> None:
    with pytest.raises(ValueError, match="DEEPSEEK_API_KEY"):
        LLMRouter.from_settings(Settings(_env_file=None)).get("deepseek")

    with pytest.raises(ValueError, match="KIMI_API_KEY"):
        LLMRouter.from_settings(Settings(_env_file=None)).get("kimi")


class AdvisoryLLM(BaseLLM):
    async def generate(self, prompt: str, **kwargs) -> str:
        assert "deterministic supervisor remains route authority" in prompt
        assert kwargs["response_format"] == {"type": "json_object"}
        assert kwargs["thinking"] == {"type": "disabled"}
        return json.dumps(
            {
                "rationale_summary": "Prioritize tainted input to dangerous sinks.",
                "risk_focus": ["CWE-78", "taint-path"],
            }
        )


@pytest.mark.asyncio
async def test_planner_accepts_public_advice_without_delegating_route_authority() -> None:
    task = Task(
        task_id="task",
        target=Target(
            target_id="target",
            path="private/path/is/not/sent",
            target_type=TargetType.SOURCE,
            language="python",
        ),
    )

    result = await PlannerAgent(AdvisoryLLM()).run(
        task,
        AnalysisContext(task=task),
    )
    payload = result.messages[0].payload

    assert payload["rationale_summary"].startswith("Prioritize")
    assert payload["metadata"]["llm_advisory"]["status"] == "accepted"
    assert payload["metadata"]["llm_advisory"]["risk_focus"] == [
        "CWE-78",
        "taint-path",
    ]
    assert payload["metadata"]["routing_authority"] == "deterministic_supervisor"


class FailingLLM(BaseLLM):
    async def generate(self, prompt: str, **kwargs) -> str:
        raise RuntimeError("provider unavailable")


@pytest.mark.asyncio
async def test_planner_falls_back_without_failing_the_pipeline() -> None:
    task = Task(
        task_id="task",
        target=Target(
            target_id="target",
            path="fixture",
            target_type=TargetType.BINARY,
        ),
    )

    result = await PlannerAgent(FailingLLM()).run(
        task,
        AnalysisContext(task=task),
    )

    advisory = result.messages[0].payload["metadata"]["llm_advisory"]
    assert advisory["status"] == "fallback"
    assert advisory["error_type"] == "RuntimeError"
    assert result.messages[0].payload["selected_agents"][0] == "binary_analysis"


@pytest.mark.asyncio
async def test_unknown_thinking_field_is_dropped_once_after_http_400() -> None:
    """A gateway that rejects ``enable_thinking`` must be retried without it."""
    seen: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        seen.append(payload)
        if "enable_thinking" in payload:
            return httpx.Response(
                400, json={"error": {"message": "unknown field enable_thinking"}}
            )
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "ok"}}]}
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-v4-flash",
        transport=httpx.MockTransport(handler),
        extra_body={"enable_thinking": False},
    )

    assert await adapter.generate("hello") == "ok"
    assert seen[0]["enable_thinking"] is False
    assert "enable_thinking" not in seen[1]
    # the degradation is remembered: the next call never sends it again
    assert await adapter.generate("again") == "ok"
    assert "enable_thinking" not in seen[2]


@pytest.mark.asyncio
async def test_accepted_extra_body_field_is_sent_verbatim() -> None:
    payloads: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payloads.append(json.loads(request.content))
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "ok"}}]}
        )

    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-v4-flash",
        transport=httpx.MockTransport(handler),
        extra_body={"thinking": {"type": "disabled"}},
    )

    assert await adapter.generate("hello") == "ok"
    assert payloads[0]["thinking"] == {"type": "disabled"}

