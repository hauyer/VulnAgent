"""Small provider adapters for OpenAI-compatible chat-completion APIs."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
import hashlib
import json
import logging
import os
import random
import re
import ssl
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from time import monotonic
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse
from urllib.request import getproxies, proxy_bypass

import httpx

from vulnagent.llm.base import (
    BaseLLM,
    LLMCapabilities,
    LLMMessage,
    LLMProviderAttempt,
    LLMPricing,
    LLMResponse,
    LLMToolCall,
    LLMToolDefinition,
    LLMUsage,
)
from vulnagent.llm.call_context import (
    current_agent,
    current_run_id,
    current_task_spend_scopes,
)
from vulnagent.llm.effort import ReasoningEffort
from vulnagent.llm.remote_policy import RemoteCallPolicy
from vulnagent.llm.spend_ledger import (
    SpendBlocked,
    SpendLedger,
    inflight_backoff_delays,
    is_inflight_block,
    new_attempt_id,
)
from vulnagent.llm.task_deadline import (
    remaining_model_budget_seconds,
    remaining_request_budget_seconds,
)
from vulnagent.llm.usage_accounting import reported_tokens


LOGGER = logging.getLogger(__name__)


class LLMProviderError(RuntimeError):
    """Credential-safe classified failure raised by a model adapter."""

    def __init__(
        self,
        message: str,
        *,
        category: str = "provider_error",
        status_code: int | None = None,
        retryable: bool = False,
        remote_outcome_unknown: bool = False,
        attempts: tuple[LLMProviderAttempt, ...] = (),
        usage: LLMUsage | None = None,
        request_id: str | None = None,
        finish_reason: str | None = None,
        reasoning_token_escalation: int = 0,
    ) -> None:
        super().__init__(message)
        self.category = category
        self.status_code = status_code
        self.retryable = retryable
        self.remote_outcome_unknown = remote_outcome_unknown
        self.attempts = attempts
        self.usage = usage
        self.request_id = (
            request_id
            if isinstance(request_id, str)
            and len(request_id) <= 200
            and re.fullmatch(r"[A-Za-z0-9._:/-]+", request_id)
            else None
        )
        self.finish_reason = (
            finish_reason
            if isinstance(finish_reason, str)
            and len(finish_reason) <= 64
            and re.fullmatch(r"[A-Za-z0-9_.:-]+", finish_reason)
            else None
        )
        self.reasoning_token_escalation = max(0, int(reasoning_token_escalation))


class OpenAICompatibleLLM(BaseLLM):
    """Call one configured provider without leaking vendor details to Agents."""

    provider = "openai-compatible"
    max_tokens_field = "max_tokens"
    fixed_temperature: float | None = None
    # Some providers fix ``temperature`` server-side and reject explicit values.
    omit_temperature: bool = False
    # Some providers replace the ``thinking`` switch with their own reasoning
    # controls and reject the cross-provider ``thinking`` field entirely.
    omit_thinking: bool = False
    # Providers with native reasoning-effort controls expose the wire field
    # name here; others map the graded knob onto the ``thinking`` switch.
    reasoning_effort_field: str | None = None
    reasoning_effort_off_value: str | None = None
    rate_limit_retry_delays: tuple[float, ...] = ()
    transient_retry_delays: tuple[float, ...] = (0.25, 0.75)
    min_request_interval_seconds = 0.0
    retry_jitter_fraction = 0.2
    max_retry_delay_seconds = 120.0
    max_total_retry_delay_seconds = 120.0
    max_request_concurrency = 4
    supports_native_tools: bool = True
    # A reasoning model that burns the whole output budget on reasoning_content
    # returns finish_reason=length with empty content. Retrying with the same
    # max_tokens just burns another paid attempt; escalate on this bounded
    # ladder instead (at most two upgrades, capped at 16384 output tokens).
    reasoning_escalation_max_upgrades = 2
    reasoning_escalation_max_tokens_ceiling = 16_384

    @property
    def capabilities(self) -> LLMCapabilities:
        """Describe wire-level JSON, tool-calling, and reasoning controls for policy routing."""
        if self.reasoning_effort_field is not None:
            efforts = frozenset({"off", "low", "medium", "high", "max"})
        elif self.omit_thinking:
            efforts = frozenset({"off"})
        else:
            # The legacy thinking field is binary; map enabled to the lowest
            # non-off profile and let ModelPolicy report higher requests as
            # a capability downgrade.
            efforts = frozenset({"off", "low"})
        return LLMCapabilities(
            structured_json=True,
            reasoning_efforts=efforts,
            local_only=False,
            native_tool_calling=self.supports_native_tools,
        )

    def checkpoint_identity(self) -> dict[str, Any]:
        """Expose non-secret request semantics for durable task recovery."""
        return {
            "provider": self.provider,
            "model": self.model,
            # Retain endpoint identity without persisting a raw URL or key.
            "endpoint_sha256": hashlib.sha256(
                self.base_url.encode("utf-8")
            ).hexdigest(),
            "timeout_seconds": self.timeout_seconds,
            "request_deadline_seconds": self.request_deadline_seconds,
            "connect_timeout_seconds": self.connect_timeout_seconds,
            "read_timeout_seconds": self.read_timeout_seconds,
            "write_timeout_seconds": self.write_timeout_seconds,
            "pool_timeout_seconds": self.pool_timeout_seconds,
            "max_concurrency": self.max_concurrency,
            "circuit_failure_threshold": self.circuit_failure_threshold,
            "circuit_cooldown_seconds": self.circuit_cooldown_seconds,
            "capabilities": {
                "structured_json": self.capabilities.structured_json,
                "reasoning_efforts": sorted(self.capabilities.reasoning_efforts or ()),
                "local_only": self.capabilities.local_only,
                "native_tool_calling": self.capabilities.native_tool_calling,
            },
        }

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str,
        model: str,
        timeout_seconds: float = 30.0,
        request_deadline_seconds: float | None = None,
        connect_timeout_seconds: float | None = None,
        read_timeout_seconds: float | None = None,
        write_timeout_seconds: float | None = None,
        pool_timeout_seconds: float | None = None,
        max_concurrency: int | None = None,
        circuit_failure_threshold: int = 5,
        circuit_cooldown_seconds: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
        pricing: LLMPricing | None = None,
        extra_body: Mapping[str, Any] | None = None,
        degradable_fields: Sequence[str] | None = None,
        remote_policy: RemoteCallPolicy | None = None,
        spend_ledger: SpendLedger | None = None,
        spend_scopes: Sequence[str] = (),
        spend_metadata: Mapping[str, Any] | None = None,
        require_usage_reporting: bool = False,
        chat_contains_source: bool = True,
    ) -> None:
        if not api_key.strip():
            raise ValueError(f"{self.provider} API key is required")
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("LLM base URL must be an absolute HTTP(S) URL")
        if not model.strip():
            raise ValueError("LLM model name is required")
        if timeout_seconds <= 0:
            raise ValueError("LLM timeout must be positive")
        deadline = (
            request_deadline_seconds
            if request_deadline_seconds is not None else timeout_seconds
        )
        if deadline <= 0:
            raise ValueError("LLM request deadline must be positive")
        timeouts = {
            "connect": connect_timeout_seconds,
            "read": read_timeout_seconds,
            "write": write_timeout_seconds,
            "pool": pool_timeout_seconds,
        }
        for name, value in timeouts.items():
            if value is not None and value <= 0:
                raise ValueError(f"LLM {name} timeout must be positive")
        concurrency = (
            max_concurrency if max_concurrency is not None
            else self.max_request_concurrency
        )
        if (
            isinstance(concurrency, bool)
            or not isinstance(concurrency, int)
            or concurrency < 1
        ):
            raise ValueError("LLM max concurrency must be a positive integer")
        if (
            isinstance(circuit_failure_threshold, bool)
            or not isinstance(circuit_failure_threshold, int)
            or circuit_failure_threshold < 0
        ):
            raise ValueError("LLM circuit failure threshold must be non-negative")
        if circuit_cooldown_seconds <= 0:
            raise ValueError("LLM circuit cooldown must be positive")
        self._api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        # Backend-reported model for the latest successful request. Used by
        # startup preflight to record what the provider actually served.
        self.last_response_model: str | None = None
        self.timeout_seconds = timeout_seconds
        self.request_deadline_seconds = deadline
        self.connect_timeout_seconds = connect_timeout_seconds or timeout_seconds
        self.read_timeout_seconds = read_timeout_seconds or timeout_seconds
        self.write_timeout_seconds = write_timeout_seconds or timeout_seconds
        self.pool_timeout_seconds = pool_timeout_seconds or timeout_seconds
        self.max_concurrency = concurrency
        self.circuit_failure_threshold = circuit_failure_threshold
        self.circuit_cooldown_seconds = circuit_cooldown_seconds
        self._transport = transport
        self.pricing = pricing
        # Provider-specific thinking switches (e.g. Qwen's
        # ``enable_thinking: false`` or ``thinking: {"type": "disabled"}"``)
        # that the OpenAI-compatible schema does not standardise. They are sent
        # verbatim and, when the server rejects them with HTTP 400, dropped
        # once and remembered so the same call never fails twice.
        self.extra_body: dict[str, Any] = dict(extra_body or {})
        self.degradable_fields: tuple[str, ...] = tuple(
            degradable_fields
            if degradable_fields is not None
            else tuple(self.extra_body) + ("thinking", "reasoning_effort"))
        self._degraded_payload_fields: set[str] = set()
        self._request_slot_lock = asyncio.Lock()
        self._request_semaphore = asyncio.Semaphore(concurrency)
        self._last_request_started = 0.0
        self._circuit_lock = asyncio.Lock()
        self._circuit_failures = 0
        self._circuit_open_until = 0.0
        self._circuit_probe_in_progress = False
        # Authorization and spend control live at the final send boundary: every
        # HTTP attempt (including retries and degraded retries) is checked and
        # reserved here. ``None`` keeps a direct, explicitly-constructed adapter
        # usable in unit tests; production construction goes through
        # ``LLMRouter.from_settings`` which passes a configured policy.
        self.remote_policy = remote_policy
        self.spend_ledger = spend_ledger
        self.spend_scopes = tuple(dict.fromkeys(str(s) for s in spend_scopes if s))
        self.spend_metadata = dict(spend_metadata or {})
        self.require_usage_reporting = bool(require_usage_reporting)
        # Chat prompts in this system routinely embed repository excerpts, so the
        # default treats a chat request as potential source export; callers that
        # only send public advisory text may pass ``contains_source=False``.
        self.chat_contains_source = bool(chat_contains_source)
        # Operational counter only; reasoning_content itself is never retained.
        self.reasoning_token_escalations = 0

    def with_model(
        self,
        model: str,
        *,
        timeout_seconds: float | None = None,
    ) -> "OpenAICompatibleLLM":
        """Return a new adapter of the same provider with identical config
        but pinned to a different model.

        Tiers T1/T2 must be independent instances: when the reasoner tier and
        the standard tier share a provider but use different models, mutating
        the single registered instance's ``model`` clobbers the other tier.
        """
        if not model.strip():
            raise ValueError("model name is required")
        effective_timeout = (
            timeout_seconds if timeout_seconds is not None else self.timeout_seconds
        )
        deadline = self.request_deadline_seconds
        if self.request_deadline_seconds == self.timeout_seconds:
            deadline = effective_timeout

        def preserve_custom_timeout(value: float) -> float:
            return effective_timeout if value == self.timeout_seconds else value

        return type(self)(
            api_key=self._api_key,
            base_url=self.base_url,
            model=model,
            timeout_seconds=effective_timeout,
            request_deadline_seconds=deadline,
            connect_timeout_seconds=preserve_custom_timeout(
                self.connect_timeout_seconds,
            ),
            read_timeout_seconds=preserve_custom_timeout(self.read_timeout_seconds),
            write_timeout_seconds=preserve_custom_timeout(self.write_timeout_seconds),
            pool_timeout_seconds=preserve_custom_timeout(self.pool_timeout_seconds),
            max_concurrency=self.max_concurrency,
            circuit_failure_threshold=self.circuit_failure_threshold,
            circuit_cooldown_seconds=self.circuit_cooldown_seconds,
            transport=self._transport,
            pricing=self.pricing,
            extra_body=self.extra_body,
            degradable_fields=self.degradable_fields,
            remote_policy=self.remote_policy,
            spend_ledger=self.spend_ledger,
            spend_scopes=self.spend_scopes,
            spend_metadata=self.spend_metadata,
            require_usage_reporting=self.require_usage_reporting,
            chat_contains_source=self.chat_contains_source,
        )

    async def _wait_for_request_slot(self) -> None:
        """Serialize and pace calls for providers with low entry-tier RPM."""

        async with self._request_slot_lock:
            remaining = (
                self.min_request_interval_seconds
                - (monotonic() - self._last_request_started)
            )
            if remaining > 0:
                await asyncio.sleep(remaining)
            self._last_request_started = monotonic()

    @staticmethod
    def _request_id(headers: httpx.Headers) -> str | None:
        """Read a bounded, safe correlation ID from response headers."""
        for name in ("x-request-id", "request-id", "x-correlation-id"):
            value = headers.get(name)
            if value and len(value) <= 200 and re.fullmatch(
                    r"[A-Za-z0-9._:/-]+", value):
                return value
        return None

    def _degrade_payload_fields(self, payload: dict[str, Any]) -> list[str]:
        """Drop one round of optional fields after an HTTP 400.

        Bounded to two rounds so a genuinely malformed request still fails with
        the provider's error instead of being retried forever.
        """
        if len(self._degraded_payload_fields) >= 2:
            return []
        dropped = [
            name for name in self.degradable_fields
            if name in payload and name not in self._degraded_payload_fields
        ]
        if not dropped:
            return []
        for name in dropped:
            payload.pop(name, None)
            self._degraded_payload_fields.add(name)
        LOGGER.info(
            "%s gateway rejected optional payload fields %s; retrying without "
            "them", self.provider, dropped)
        return dropped

    @staticmethod
    def _record_attempt(
        attempts: list[LLMProviderAttempt], *, attempt: int, status: str,
        started_at: str, started: float, status_code: int | None = None,
        error_category: str | None = None, retry_delay: float | None = None,
        request_id: str | None = None,
    ) -> None:
        attempts.append(LLMProviderAttempt(
            attempt=attempt,
            status=status,
            started_at=started_at,
            ended_at=datetime.now(timezone.utc).isoformat(),
            duration_ms=max(0, int((monotonic() - started) * 1000)),
            status_code=status_code,
            error_category=error_category,
            retry_delay_ms=(
                max(0, int(retry_delay * 1000))
                if retry_delay is not None else None
            ),
            request_id=request_id,
        ))

    async def _begin_after_circuit_check(
        self,
        client: httpx.AsyncClient,
        attempts: list[LLMProviderAttempt],
    ) -> None:
        """Reject an open provider or run one short half-open health probe."""
        if self.circuit_failure_threshold == 0:
            return
        async with self._circuit_lock:
            if self._circuit_open_until <= 0:
                return
            if monotonic() < self._circuit_open_until:
                raise LLMProviderError(
                    f"{self.provider} provider circuit is open",
                    category="provider_circuit_open", retryable=False,
                )
            if self._circuit_probe_in_progress:
                raise LLMProviderError(
                    f"{self.provider} provider circuit probe is in progress",
                    category="provider_circuit_open", retryable=False,
                )
            self._circuit_probe_in_progress = True

        started = monotonic()
        started_at = datetime.now(timezone.utc).isoformat()
        try:
            response = await client.get(
                f"{self.base_url}/models",
                headers={"Authorization": f"Bearer {self._api_key}"},
                timeout=min(
                    3.0, self.connect_timeout_seconds, self.read_timeout_seconds,
                ),
            )
            request_id = self._request_id(response.headers)
            if 200 <= response.status_code < 300:
                try:
                    payload = response.json()
                except ValueError:
                    payload = None
                if isinstance(payload, dict):
                    self._record_attempt(
                        attempts, attempt=0, status="health_probe_succeeded",
                        started_at=started_at, started=started,
                        status_code=response.status_code, request_id=request_id,
                    )
                    async with self._circuit_lock:
                        self._circuit_failures = 0
                        self._circuit_open_until = 0.0
                        self._circuit_probe_in_progress = False
                    return
                category = "invalid_response"
            else:
                category = _http_status_category(response.status_code)
            self._record_attempt(
                attempts, attempt=0, status="health_probe_failed",
                started_at=started_at, started=started,
                status_code=response.status_code, error_category=category,
                request_id=request_id,
            )
            if category == "auth_or_quota":
                await self._reset_circuit()
                raise LLMProviderError(
                    f"{self.provider} health probe failed with HTTP {response.status_code}",
                    category=category, status_code=response.status_code,
                    attempts=tuple(attempts),
                )
            raise LLMProviderError(
                f"{self.provider} provider health probe failed",
                category="provider_circuit_open", retryable=False,
                attempts=tuple(attempts),
            )
        except asyncio.CancelledError:
            self._record_attempt(
                attempts, attempt=0, status="health_probe_cancelled",
                started_at=started_at, started=started,
                error_category="cancelled",
            )
            raise
        except LLMProviderError:
            raise
        except httpx.HTTPError as exc:
            self._record_attempt(
                attempts, attempt=0, status="health_probe_failed",
                started_at=started_at, started=started,
                error_category="health_probe_transport_error",
            )
            raise LLMProviderError(
                f"{self.provider} provider health probe failed",
                category="provider_circuit_open", retryable=False,
                attempts=tuple(attempts),
            ) from exc
        finally:
            async with self._circuit_lock:
                if self._circuit_probe_in_progress:
                    self._circuit_probe_in_progress = False
                    if self._circuit_open_until <= monotonic():
                        self._circuit_open_until = (
                            monotonic() + self.circuit_cooldown_seconds
                        )

    async def _reset_circuit(self) -> None:
        async with self._circuit_lock:
            self._circuit_failures = 0
            self._circuit_open_until = 0.0
            self._circuit_probe_in_progress = False

    async def _record_circuit_result(
        self, *, category: str | None,
        remote_outcome_unknown: bool = False,
    ) -> None:
        """Open after repeated provider outages; close on a healthy response."""
        if self.circuit_failure_threshold == 0:
            return
        if category == "provider_circuit_open":
            return
        # The outer deadline also covers local semaphore/connection-pool
        # waiting. A timeout before dispatch is not evidence that the provider
        # is unhealthy; preserve circuit state until a real request fails or
        # a provider response proves the service reachable.
        if category == "deadline_exceeded" and not remote_outcome_unknown:
            return
        outage_categories = {
            "server_error", "transient_transport", "timeout",
            "deadline_exceeded", "provider_transport_error",
            "local_pool_timeout",
        }
        async with self._circuit_lock:
            if category not in outage_categories:
                self._circuit_failures = 0
                self._circuit_open_until = 0.0
                self._circuit_probe_in_progress = False
                return
            self._circuit_failures += 1
            self._circuit_probe_in_progress = False
            if self._circuit_failures >= self.circuit_failure_threshold:
                self._circuit_open_until = (
                    monotonic() + self.circuit_cooldown_seconds
                )

    # ------------------------------------------------ chat remote control
    def _authorize_chat(self, contains_source: bool) -> None:
        """Deny a chat request before any byte leaves when policy forbids it."""

        if self.remote_policy is None:
            return
        self.remote_policy.require("chat", contains_source=contains_source)

    def _effective_spend_scopes(self) -> list[str]:
        """Base scopes plus today's day scope and the active task scopes."""

        scopes = list(self.spend_scopes)
        if self.spend_ledger is not None:
            scopes = self.spend_ledger.effective_scopes(scopes)
        for scope in current_task_spend_scopes():
            if scope not in scopes:
                scopes.append(scope)
        return scopes

    def _reserve_chat_attempt(
        self, attempt_id: str, body_bytes: int, logical_call_id: str,
    ) -> None:
        if self.spend_ledger is None:
            return
        # Budget scopes and attribution come from the same context, so a task
        # that is charged is always the task that is reported.
        task_scopes = current_task_spend_scopes()
        task_scope = next(
            (scope[len("task:"):] for scope in task_scopes
             if scope.startswith("task:")),
            "unattributed",
        )
        try:
            self.spend_ledger.reserve(
                attempt_id,
                self._effective_spend_scopes(),
                body_bytes,
                metadata={
                    **self.spend_metadata,
                    "agent": current_agent() or "unattributed",
                    "run_id": current_run_id() or "unattributed",
                    "task_scope": task_scope or "unattributed",
                    "operation": "chat",
                    "model": self.model,
                    "provider": self.provider,
                    "logical_call_id": logical_call_id,
                },
                block_on_unresolved=self.require_usage_reporting,
            )
        except SpendBlocked:
            raise
        except Exception as exc:  # pragma: no cover - defensive
            raise SpendBlocked(
                f"ledger_unavailable:{type(exc).__name__}") from exc

    def _settle_chat_attempt(
        self, attempt_id: str, tokens: int | None, *, state: str = "settled",
    ) -> None:
        if self.spend_ledger is None:
            return
        try:
            self.spend_ledger.settle(attempt_id, tokens=tokens, state=state)
        except Exception:  # pragma: no cover - accounting must not break a call
            LOGGER.warning("spend ledger settlement failed", exc_info=True)

    def _park_chat_attempt(self, attempt_id: str, reason: str) -> None:
        """Keep the reservation when the remote side may have executed it."""

        if self.spend_ledger is None:
            return
        try:
            self.spend_ledger.mark_pending(attempt_id, reason)
        except Exception:  # pragma: no cover - defensive
            LOGGER.warning("spend ledger parking failed", exc_info=True)

    async def _post_with_retries(
        self, client: httpx.AsyncClient, payload: dict[str, Any], *,
        attempts: list[LLMProviderAttempt], started: float,
        contains_source: bool | None = None,
        deadline_seconds: float | None = None,
        attempt_offset: int = 0,
    ) -> tuple[dict[str, Any], str | None]:
        """Issue bounded, classified retries for a pure model request.

        Every attempt is a paid request: authorization and budget are checked and
        reserved at this boundary, and each outcome settles exactly that attempt.
        """

        export_source = (
            self.chat_contains_source if contains_source is None else contains_source
        )
        logical_call_id = new_attempt_id("chat-logical")

        maximum_attempts = 1 + len(self.rate_limit_retry_delays) + len(
            self.transient_retry_delays
        ) + (1 if self.degradable_fields else 0)
        rate_retries = 0
        transient_retries = 0
        total_retry_delay = 0.0

        def retry_fits(delay: float) -> bool:
            deadline = (
                float(deadline_seconds)
                if deadline_seconds is not None
                else float(self.request_deadline_seconds)
            )
            remaining = deadline - (monotonic() - started)
            return (
                delay <= remaining
                and total_retry_delay + delay <= self.max_total_retry_delay_seconds
            )

        for attempt_no in range(1, maximum_attempts + 1):
            recorded_attempt = int(attempt_offset) + attempt_no
            await self._wait_for_request_slot()
            attempt_started_at = datetime.now(timezone.utc).isoformat()
            attempt_started = monotonic()
            body_bytes = len(
                json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            self._authorize_chat(export_source)
            attempt_id = new_attempt_id("chat")
            # A transient ``inflight_limit`` collision (another attempt in the
            # same scope is in flight) is retried with a bounded jittered wait
            # instead of surfacing as a terminal budget refusal.
            inflight_waits = 0
            while True:
                try:
                    self._reserve_chat_attempt(
                        attempt_id, body_bytes, logical_call_id)
                    break
                except SpendBlocked as exc:
                    if not is_inflight_block(exc):
                        raise
                    delays = inflight_backoff_delays()
                    if inflight_waits >= len(delays):
                        raise
                    delay = delays[inflight_waits]
                    inflight_waits += 1
                    await asyncio.sleep(delay)
            try:
                response = await client.post(
                    f"{self.base_url}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self._api_key}",
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
            except asyncio.CancelledError:
                self._park_chat_attempt(attempt_id, "cancelled")
                self._record_attempt(
                    attempts, attempt=recorded_attempt,
                    status="cancelled_remote_outcome_unknown",
                    started_at=attempt_started_at, started=attempt_started,
                    error_category="cancelled", request_id=None,
                )
                raise
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                # The request never reached the server, so the reservation is
                # closed with no usage instead of being left pending.
                self._settle_chat_attempt(attempt_id, None)
                category = "transient_transport"
                can_retry = (
                    transient_retries < len(self.transient_retry_delays)
                    and attempt_no < maximum_attempts
                )
                delay = (
                    _transient_retry_delay(
                        self.transient_retry_delays[transient_retries],
                        jitter_fraction=self.retry_jitter_fraction,
                        maximum=self.max_retry_delay_seconds,
                    ) if can_retry else None
                )
                can_retry = bool(delay is not None and retry_fits(delay))
                self._record_attempt(
                    attempts, attempt=recorded_attempt,
                    status="transient_transport_retry" if can_retry else "failed",
                    started_at=attempt_started_at, started=attempt_started,
                    error_category=category,
                    retry_delay=delay if can_retry else None,
                )
                if can_retry and delay is not None:
                    transient_retries += 1
                    total_retry_delay += delay
                    await asyncio.sleep(delay)
                    continue
                raise LLMProviderError(
                    f"{self.provider} request failed: {type(exc).__name__}",
                    category=category, retryable=True,
                    remote_outcome_unknown=False, attempts=tuple(attempts),
                ) from exc
            except (
                httpx.ReadTimeout, httpx.WriteTimeout, httpx.ReadError,
                httpx.WriteError, httpx.RemoteProtocolError,
            ) as exc:
                category = (
                    "timeout" if isinstance(exc, (httpx.ReadTimeout, httpx.WriteTimeout))
                    else "transient_transport"
                )
                self._park_chat_attempt(attempt_id, category)
                self._record_attempt(
                    attempts, attempt=recorded_attempt, status="remote_outcome_unknown",
                    started_at=attempt_started_at, started=attempt_started,
                    error_category=category,
                )
                raise LLMProviderError(
                    f"{self.provider} request failed: {type(exc).__name__}",
                    category=category, retryable=False,
                    remote_outcome_unknown=True, attempts=tuple(attempts),
                ) from exc
            except httpx.PoolTimeout as exc:
                self._settle_chat_attempt(attempt_id, None)
                self._record_attempt(
                    attempts, attempt=recorded_attempt, status="failed",
                    started_at=attempt_started_at, started=attempt_started,
                    error_category="local_pool_timeout",
                )
                raise LLMProviderError(
                    f"{self.provider} request failed: PoolTimeout",
                    category="local_pool_timeout", attempts=tuple(attempts),
                ) from exc
            except httpx.HTTPError as exc:
                self._park_chat_attempt(attempt_id, "provider_transport_error")
                self._record_attempt(
                    attempts, attempt=recorded_attempt, status="failed",
                    started_at=attempt_started_at, started=attempt_started,
                    error_category="provider_transport_error",
                )
                raise LLMProviderError(
                    f"{self.provider} request failed: {type(exc).__name__}",
                    category="provider_transport_error", attempts=tuple(attempts),
                ) from exc

            request_id = self._request_id(response.headers)
            status_code = response.status_code
            if status_code == 429:
                self._settle_chat_attempt(attempt_id, None)
                can_retry = (
                    rate_retries < len(self.rate_limit_retry_delays)
                    and attempt_no < maximum_attempts
                )
                fallback = self.rate_limit_retry_delays[rate_retries] if can_retry else 0.0
                delay = _rate_limit_delay(
                    response.headers.get("Retry-After"), fallback=fallback,
                    maximum=self.max_retry_delay_seconds,
                ) if can_retry else None
                can_retry = bool(delay is not None and retry_fits(delay))
                self._record_attempt(
                    attempts, attempt=recorded_attempt,
                    status="rate_limited_retry" if can_retry else "rate_limited",
                    started_at=attempt_started_at, started=attempt_started,
                    status_code=status_code, error_category="rate_limited",
                    retry_delay=delay if can_retry else None,
                    request_id=request_id,
                )
                if can_retry and delay is not None:
                    rate_retries += 1
                    total_retry_delay += delay
                    await asyncio.sleep(delay)
                    continue
                raise LLMProviderError(
                    f"{self.provider} request failed with HTTP 429",
                    category="rate_limited", status_code=429,
                    retryable=True, attempts=tuple(attempts),
                )

            if status_code == 400:
                self._settle_chat_attempt(attempt_id, None)
                # A thinking switch the gateway does not know (Qwen
                # ``enable_thinking`` / ``thinking``), or a ``reasoning_effort``
                # value it cannot parse, comes back as HTTP 400. Drop the
                # offending optional field once, remember it, and retry; if the
                # 400 persists it is a real request error and surfaces below.
                dropped = self._degrade_payload_fields(payload)
                if dropped:
                    self._record_attempt(
                        attempts, attempt=recorded_attempt, status="degraded_retry",
                        started_at=attempt_started_at, started=attempt_started,
                        status_code=status_code,
                        error_category="unsupported_payload_field",
                        request_id=request_id,
                    )
                    continue

            if 500 <= status_code <= 599:
                self._settle_chat_attempt(attempt_id, None)
                can_retry = (
                    transient_retries < len(self.transient_retry_delays)
                    and attempt_no < maximum_attempts
                )
                delay = (
                    _transient_retry_delay(
                        self.transient_retry_delays[transient_retries],
                        jitter_fraction=self.retry_jitter_fraction,
                        maximum=self.max_retry_delay_seconds,
                    ) if can_retry else None
                )
                can_retry = bool(delay is not None and retry_fits(delay))
                self._record_attempt(
                    attempts, attempt=recorded_attempt,
                    status="server_error_retry" if can_retry else "failed",
                    started_at=attempt_started_at, started=attempt_started,
                    status_code=status_code, error_category="server_error",
                    retry_delay=delay if can_retry else None,
                    request_id=request_id,
                )
                if can_retry and delay is not None:
                    transient_retries += 1
                    total_retry_delay += delay
                    await asyncio.sleep(delay)
                    continue
                raise LLMProviderError(
                    f"{self.provider} request failed with HTTP {status_code}",
                    category="server_error", status_code=status_code,
                    retryable=True, attempts=tuple(attempts),
                )

            try:
                response.raise_for_status()
                data = response.json()
            except httpx.HTTPStatusError as exc:
                self._settle_chat_attempt(
                    attempt_id, None,
                    state=(
                        "settled_unmetered" if status_code == 408 else "settled"),
                )
                category = _http_status_category(status_code)
                self._record_attempt(
                    attempts, attempt=recorded_attempt, status="failed",
                    started_at=attempt_started_at, started=attempt_started,
                    status_code=status_code, error_category=category,
                    request_id=request_id,
                )
                raise LLMProviderError(
                    f"{self.provider} request failed with HTTP {status_code}",
                    category=category, status_code=status_code,
                    remote_outcome_unknown=(status_code == 408),
                    attempts=tuple(attempts),
                ) from exc
            except ValueError as exc:
                self._settle_chat_attempt(
                    attempt_id, None, state="settled_unmetered")
                self._record_attempt(
                    attempts, attempt=recorded_attempt, status="invalid_response",
                    started_at=attempt_started_at, started=attempt_started,
                    status_code=status_code, error_category="invalid_response",
                    request_id=request_id,
                )
                raise LLMProviderError(
                    f"{self.provider} returned an invalid chat-completion response",
                    category="invalid_response", status_code=status_code,
                    attempts=tuple(attempts),
                ) from exc

            if not isinstance(data, dict):
                self._settle_chat_attempt(
                    attempt_id, None, state="settled_unmetered")
                self._record_attempt(
                    attempts, attempt=recorded_attempt, status="invalid_response",
                    started_at=attempt_started_at, started=attempt_started,
                    status_code=status_code, error_category="invalid_response",
                    request_id=request_id,
                )
                raise LLMProviderError(
                    f"{self.provider} returned an invalid chat-completion response",
                    category="invalid_response", status_code=status_code,
                    attempts=tuple(attempts),
                )
            self._record_attempt(
                attempts, attempt=recorded_attempt, status="response_received",
                started_at=attempt_started_at, started=attempt_started,
                status_code=status_code, request_id=request_id,
            )
            backend_model = data.get("model")
            if isinstance(backend_model, str) and backend_model.strip():
                self.last_response_model = backend_model.strip()
            tokens, _usage_status = reported_tokens(data.get("usage"))
            self._settle_chat_attempt(
                attempt_id, tokens,
                state="settled" if tokens is not None else "settled_unmetered")
            return data, request_id

        raise LLMProviderError(
            f"{self.provider} request retry budget exhausted",
            category="retry_budget_exhausted", retryable=False,
            attempts=tuple(attempts),
        )

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        """Return non-streaming assistant text from a bounded chat request."""
        return (await self.generate_with_usage(prompt, **kwargs)).text

    async def generate_with_usage(
        self, prompt: str, **kwargs: Any
    ) -> LLMResponse:
        """Return assistant text and provider-reported token usage."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("prompt must be a non-empty string")
        allowed = {
            "system_prompt",
            "max_tokens",
            "temperature",
            "response_format",
            "thinking",
            "reasoning_effort",
            "extra_body",
            "contains_source",
        }
        unexpected = sorted(set(kwargs).difference(allowed))
        if unexpected:
            raise ValueError(f"unsupported LLM options: {', '.join(unexpected)}")
        messages: list[dict[str, Any]] = []
        system_prompt = kwargs.get("system_prompt")
        if system_prompt:
            messages.append({"role": "system", "content": str(system_prompt)})
        messages.append({"role": "user", "content": prompt})
        payload = self._build_base_payload(
            messages=messages,
            max_tokens=int(kwargs.get("max_tokens", 512)),
            temperature=float(kwargs.get("temperature", 0.0)),
            response_format=kwargs.get("response_format"),
            thinking=kwargs.get("thinking"),
            reasoning_effort=kwargs.get("reasoning_effort"),
        )
        call_extra = kwargs.get("extra_body")
        if isinstance(call_extra, Mapping):
            for key, value in call_extra.items():
                if key not in self._degraded_payload_fields:
                    payload[str(key)] = value
        return await self._dispatch_chat_payload(
            payload,
            wire_to_logical=None,
            allow_tool_calls_without_text=False,
            contains_source=kwargs.get("contains_source"),
        )

    async def chat_with_tools(
        self,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolDefinition] = (),
        max_tokens: int = 1024,
        temperature: float = 0.0,
        response_format: dict[str, Any] | None = None,
        tool_choice: str | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        """Execute a native multi-turn chat-completion request with OpenAI tools[].

        Maps dotted logical tool names (e.g. ``code.read_symbol``) bijectively
        onto provider-valid wire names (``code__read_symbol``) and serializes
        tool schemas and historical tool-call arguments deterministically
        (sorted keys) so prefix KV-cache remains byte-identical across turns.
        """
        if not messages:
            raise ValueError("messages must be non-empty")
        allowed = {"thinking", "reasoning_effort", "extra_body"}
        unexpected = sorted(set(kwargs).difference(allowed))
        if unexpected:
            raise ValueError(f"unsupported LLM options: {', '.join(unexpected)}")

        logical_to_wire: dict[str, str] = {}
        wire_to_logical: dict[str, str] = {}
        wire_tools: list[dict[str, Any]] = []
        for td in sorted(tools, key=lambda item: item.name):
            w_name = _to_wire_tool_name(td.name)
            if w_name in wire_to_logical and wire_to_logical[w_name] != td.name:
                suffix = hashlib.sha256(td.name.encode("utf-8")).hexdigest()[:6]
                w_name = f"{w_name[:57]}_{suffix}"
            logical_to_wire[td.name] = w_name
            wire_to_logical[w_name] = td.name
            wire_tools.append({
                "type": "function",
                "function": {
                    "name": w_name,
                    "description": td.description,
                    "parameters": td.parameters,
                },
            })

        wire_messages: list[dict[str, Any]] = []
        for msg in messages:
            if msg.role in {"system", "user"}:
                wire_messages.append({"role": msg.role, "content": msg.content})
            elif msg.role == "assistant":
                entry: dict[str, Any] = {"role": "assistant", "content": msg.content}
                if msg.tool_calls:
                    entry["tool_calls"] = [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": logical_to_wire.get(tc.name, _to_wire_tool_name(tc.name)),
                                "arguments": (
                                    tc.raw_arguments
                                    if tc.raw_arguments
                                    else json.dumps(
                                        tc.arguments,
                                        ensure_ascii=False,
                                        sort_keys=True,
                                    )
                                ),
                            },
                        }
                        for tc in msg.tool_calls
                    ]
                wire_messages.append(entry)
            elif msg.role == "tool":
                wire_messages.append({
                    "role": "tool",
                    "tool_call_id": str(msg.tool_call_id or ""),
                    "content": msg.content,
                })

        # Some OpenAI-compatible endpoints reject combining response_format with tools.
        effective_rf = response_format if not wire_tools else None
        payload = self._build_base_payload(
            messages=wire_messages,
            max_tokens=int(max_tokens),
            temperature=float(temperature),
            response_format=effective_rf,
            thinking=kwargs.get("thinking"),
            reasoning_effort=kwargs.get("reasoning_effort"),
        )
        call_extra = kwargs.get("extra_body")
        if isinstance(call_extra, Mapping):
            for key, value in call_extra.items():
                if key not in self._degraded_payload_fields:
                    payload[str(key)] = value
        if wire_tools:
            payload["tools"] = wire_tools
            if tool_choice:
                if (
                    isinstance(tool_choice, Mapping)
                    and tool_choice.get("type") == "function"
                    and isinstance(tool_choice.get("function"), Mapping)
                    and tool_choice["function"].get("name")
                ):
                    fn_name = str(tool_choice["function"]["name"])
                    payload["tool_choice"] = {
                        "type": "function",
                        "function": {
                            "name": logical_to_wire.get(fn_name, _to_wire_tool_name(fn_name)),
                        },
                    }
                else:
                    payload["tool_choice"] = tool_choice

        return await self._dispatch_chat_payload(
            payload,
            wire_to_logical=wire_to_logical,
            allow_tool_calls_without_text=bool(wire_tools),
        )

    def _build_base_payload(
        self,
        *,
        messages: list[dict[str, Any]],
        max_tokens: int,
        temperature: float,
        response_format: dict[str, Any] | None,
        thinking: Any,
        reasoning_effort: Any,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
        }
        if not self.omit_temperature:
            payload["temperature"] = (
                self.fixed_temperature
                if self.fixed_temperature is not None
                else temperature
            )
        payload[self.max_tokens_field] = int(max_tokens)
        if response_format is not None:
            payload["response_format"] = response_format
        if thinking is not None and not self.omit_thinking:
            if (
                not isinstance(thinking, dict)
                or thinking.get("type") not in {"enabled", "disabled"}
                or set(thinking) != {"type"}
            ):
                raise ValueError(
                    "thinking must be {'type': 'enabled'} or {'type': 'disabled'}"
                )
            payload["thinking"] = {"type": thinking["type"]}
        # P0-1: the graded reasoning knob.  When supplied explicitly it wins
        # over any legacy thinking switch: providers with a native effort
        # field receive the value directly, the others map it onto the
        # cross-provider thinking switch.
        if reasoning_effort is not None:
            effort = ReasoningEffort.parse(reasoning_effort)
            if self.reasoning_effort_field is not None:
                payload[self.reasoning_effort_field] = (
                    self.reasoning_effort_off_value
                    if effort is ReasoningEffort.OFF
                    and self.reasoning_effort_off_value is not None
                    else effort.provider_value()
                )
                payload.pop("thinking", None)
            elif self.omit_thinking:
                raise ValueError(
                    f"{self.provider} exposes no thinking or reasoning_effort control"
                )
            else:
                payload["thinking"] = effort.as_thinking()
        # Provider-specific switches last, so an explicit ``extra_body`` wins
        # over the generic mapping above (that is its whole purpose).
        for key, value in self.extra_body.items():
            if key in self._degraded_payload_fields:
                continue
            payload[key] = value
        return payload

    def _reasoning_only_length_truncation(
        self,
        data: Any,
        *,
        wire_to_logical: Mapping[str, str] | None,
        allow_tool_calls_without_text: bool,
    ) -> bool:
        """True when the response spent its whole budget on reasoning.

        Only ``finish_reason == "length"`` with reasoning text and neither final
        content nor (when allowed) a valid tool call qualifies. The reasoning
        text itself is inspected in memory and never logged or persisted.
        """

        if not isinstance(data, dict):
            return False
        try:
            choice = data["choices"][0]
            message = choice["message"]
        except (KeyError, IndexError, TypeError):
            return False
        if not isinstance(choice, dict) or not isinstance(message, dict):
            return False
        if choice.get("finish_reason") != "length":
            return False
        content = message.get("content")
        if isinstance(content, str) and content.strip():
            return False
        if allow_tool_calls_without_text and _parse_tool_calls(
            message.get("tool_calls"), wire_to_logical=wire_to_logical,
        ):
            return False
        return any(
            isinstance(message.get(field), str) and bool(message[field].strip())
            for field in ("reasoning_content", "reasoning")
        )

    def _escalation_time_allows(self, started: float, deadline: float) -> bool:
        """Remaining request/task wall-clock guard before another paid send."""

        if deadline - (monotonic() - started) <= 0.25:
            return False
        for remaining in (
            remaining_model_budget_seconds(),
            remaining_request_budget_seconds(),
        ):
            if remaining is not None and remaining <= 0:
                return False
        return True

    async def _dispatch_chat_payload(
        self,
        payload: dict[str, Any],
        *,
        wire_to_logical: Mapping[str, str] | None,
        allow_tool_calls_without_text: bool,
        contains_source: bool | None = None,
    ) -> LLMResponse:
        attempts: list[LLMProviderAttempt] = []
        call_started = monotonic()
        request_id: str | None = None
        task_remaining = remaining_model_budget_seconds()
        if task_remaining is not None and task_remaining <= 0:
            raise LLMProviderError(
                f"{self.provider} request skipped because the Task budget is exhausted",
                category="task_budget_exhausted",
                retryable=False,
            )
        request_remaining = remaining_request_budget_seconds()
        if request_remaining is not None and request_remaining <= 0:
            raise LLMProviderError(
                f"{self.provider} request skipped because the branch request "
                "deadline is exhausted",
                category="request_deadline_exhausted",
                retryable=False,
            )
        deadline_candidates = [self.request_deadline_seconds]
        if task_remaining is not None:
            deadline_candidates.append(task_remaining)
        if request_remaining is not None:
            deadline_candidates.append(request_remaining)
        effective_deadline = min(deadline_candidates)
        timeout = httpx.Timeout(
            min(self.timeout_seconds, effective_deadline),
            connect=min(self.connect_timeout_seconds, effective_deadline),
            read=min(self.read_timeout_seconds, effective_deadline),
            write=min(self.write_timeout_seconds, effective_deadline),
            pool=min(self.pool_timeout_seconds, effective_deadline),
        )
        escalations = 0
        try:
            client_options = _httpx_environment_options(
                self.base_url, transport=self._transport,
            )
            async with asyncio.timeout(effective_deadline):
                async with self._request_semaphore:
                    async with httpx.AsyncClient(
                        timeout=timeout,
                        transport=self._transport,
                        **client_options,
                    ) as client:
                        await self._begin_after_circuit_check(client, attempts)
                        while True:
                            data, request_id = await self._post_with_retries(
                                client, payload, attempts=attempts,
                                started=call_started,
                                contains_source=contains_source,
                                deadline_seconds=effective_deadline,
                                attempt_offset=sum(
                                    1 for item in attempts if item.attempt > 0
                                ),
                            )
                            if not self._reasoning_only_length_truncation(
                                data,
                                wire_to_logical=wire_to_logical,
                                allow_tool_calls_without_text=(
                                    allow_tool_calls_without_text),
                            ):
                                break
                            current_budget = int(
                                payload.get(self.max_tokens_field) or 0)
                            if (
                                escalations >= self.reasoning_escalation_max_upgrades
                                or current_budget <= 0
                                or current_budget >= (
                                    self.reasoning_escalation_max_tokens_ceiling)
                            ):
                                break
                            next_budget = min(
                                current_budget * 2,
                                self.reasoning_escalation_max_tokens_ceiling,
                            )
                            if next_budget <= current_budget:
                                break
                            if not self._escalation_time_allows(
                                call_started, effective_deadline):
                                break
                            payload[self.max_tokens_field] = next_budget
                            escalations += 1
                            self.reasoning_token_escalations += 1
                            # Counts and budgets only; never the reasoning text.
                            LOGGER.info(
                                "%s reasoning-only response hit "
                                "finish_reason=length at %s=%d; retrying with "
                                "%s=%d (%d/%d)",
                                self.provider, self.max_tokens_field,
                                current_budget, self.max_tokens_field,
                                next_budget, escalations,
                                self.reasoning_escalation_max_upgrades,
                            )
            await self._record_circuit_result(category=None)
        except LLMProviderError as exc:
            await self._record_circuit_result(
                category=exc.category,
                remote_outcome_unknown=exc.remote_outcome_unknown,
            )
            raise
        except TimeoutError as exc:
            remote_unknown = bool(
                attempts
                and attempts[-1].status == "cancelled_remote_outcome_unknown"
            )
            error = LLMProviderError(
                f"{self.provider} request deadline exceeded",
                category="deadline_exceeded", retryable=False,
                remote_outcome_unknown=remote_unknown,
                attempts=tuple(attempts),
            )
            await self._record_circuit_result(
                category=error.category,
                remote_outcome_unknown=error.remote_outcome_unknown,
            )
            raise error from exc
        except asyncio.CancelledError as exc:
            # Preserve cancellation semantics while exposing safe attempt data
            # to a caller that records partial work before finalizing a Task.
            try:
                exc.provider_attempts = tuple(attempts)
            except (AttributeError, TypeError):
                pass
            raise

        try:
            choice = data["choices"][0]
            message = choice["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMProviderError(
                f"{self.provider} returned an invalid chat-completion response",
                category="invalid_response", attempts=tuple(attempts),
                request_id=request_id,
            ) from exc
        usage = _parse_usage(data.get("usage"))
        finish_reason = (
            choice.get("finish_reason") if isinstance(choice, dict) else None
        )
        if (
            not isinstance(finish_reason, str)
            or len(finish_reason) > 64
            or not re.fullmatch(r"[A-Za-z0-9_.:-]+", finish_reason)
        ):
            finish_reason = None
        if self.pricing is not None:
            estimate = self.pricing.estimate(usage)
            if estimate is not None:
                usage = LLMUsage(
                    prompt_tokens=usage.prompt_tokens,
                    completion_tokens=usage.completion_tokens,
                    total_tokens=usage.total_tokens,
                    cached_prompt_tokens=usage.cached_prompt_tokens,
                    cost=estimate,
                    currency=self.pricing.currency.upper(),
                    cost_is_estimate=True,
                )

        parsed_tool_calls = _parse_tool_calls(
            message.get("tool_calls") if isinstance(message, dict) else None,
            wire_to_logical=wire_to_logical,
        )
        content = message.get("content") if isinstance(message, dict) else None
        has_text = isinstance(content, str) and bool(content.strip())
        if not has_text and not (allow_tool_calls_without_text and parsed_tool_calls):
            has_reasoning_only_content = isinstance(message, dict) and any(
                isinstance(message.get(field), str)
                and bool(message[field].strip())
                for field in ("reasoning_content", "reasoning")
            )
            if has_reasoning_only_content:
                LOGGER.warning(
                    "%s returned a reasoning-only response; rejecting it "
                    "because final content is required",
                    self.provider,
                )
            category = (
                "empty_final_content" if has_reasoning_only_content
                else "empty_response"
            )
            message_text = (
                f"{self.provider} returned no final content"
                if has_reasoning_only_content
                else f"{self.provider} returned empty content"
            )
            raise LLMProviderError(
                message_text, category=category, attempts=tuple(attempts),
                usage=usage, request_id=request_id,
                finish_reason=finish_reason,
                reasoning_token_escalation=escalations,
            )
        provider_fingerprint = data.get("system_fingerprint")
        if (not isinstance(provider_fingerprint, str)
                or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", provider_fingerprint)):
            provider_fingerprint = None
        return LLMResponse(
            text=content if isinstance(content, str) else "",
            usage=usage,
            request_id=request_id,
            provider_attempts=tuple(attempts),
            provider_fingerprint=provider_fingerprint,
            finish_reason=finish_reason,
            tool_calls=parsed_tool_calls,
            reasoning_token_escalation=escalations,
        )


def _httpx_environment_options(
    base_url: str,
    *,
    transport: httpx.AsyncBaseTransport | None,
) -> dict[str, Any]:
    """Resolve proxy and CA settings without HTTPX parsing ``NO_PROXY`` CIDRs.

    HTTPX currently converts CIDR entries from ``NO_PROXY`` into URL patterns,
    which can raise ``InvalidURL`` while constructing an AsyncClient. Resolve
    the destination's proxy through urllib first, then give HTTPX an explicit
    proxy with environment discovery disabled. This preserves the configured
    proxy and bypass behavior while avoiding the unsupported CIDR patterns.
    Injected transports remain isolated from workstation proxy settings.
    """

    options: dict[str, Any] = {"trust_env": False}
    if transport is not None:
        return options

    destination = urlparse(base_url)
    host = destination.hostname
    if host and not proxy_bypass(host):
        proxies = getproxies()
        proxy = proxies.get(destination.scheme) or proxies.get("all")
        if proxy:
            options["proxy"] = proxy

    ca_file = os.environ.get("SSL_CERT_FILE")
    ca_dir = os.environ.get("SSL_CERT_DIR")
    if ca_file or ca_dir:
        options["verify"] = ssl.create_default_context(
            cafile=ca_file or None,
            capath=ca_dir or None,
        )
    return options


def _non_negative_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def _rate_limit_delay(
    value: str | None, *, fallback: float, maximum: float = 120.0,
) -> float:
    """Parse delta-seconds or HTTP-date Retry-After with a bounded fallback."""

    parsed: float | None = None
    if value is not None:
        try:
            parsed = float(value.strip())
        except (TypeError, ValueError):
            try:
                retry_at = parsedate_to_datetime(value)
                if retry_at.tzinfo is None:
                    retry_at = retry_at.replace(tzinfo=timezone.utc)
                parsed = (retry_at - datetime.now(timezone.utc)).total_seconds()
            except (TypeError, ValueError, OverflowError):
                parsed = None
    if parsed is None:
        parsed = fallback
    return min(max(parsed, 0.0), maximum)


def _transient_retry_delay(
    base: float, *, jitter_fraction: float, maximum: float,
) -> float:
    """Apply bounded multiplicative jitter to one short backoff interval."""

    bounded = min(max(base, 0.0), maximum)
    fraction = min(max(jitter_fraction, 0.0), 1.0)
    return min(
        maximum,
        max(0.0, bounded * random.uniform(1.0 - fraction, 1.0 + fraction)),
    )


def _http_status_category(status_code: int) -> str:
    """Classify safe HTTP status categories without reading response bodies."""

    if status_code in {401, 403, 402}:
        return "auth_or_quota"
    if status_code == 404:
        return "model_not_found"
    if status_code == 413:
        return "request_too_large"
    if status_code in {400, 422}:
        return "unsupported_capability"
    if status_code == 408:
        return "timeout"
    if 400 <= status_code <= 499:
        return "provider_rejected"
    return "provider_error"


def _to_wire_tool_name(name: str) -> str:
    """Convert dotted logical tool name into provider-safe ``^[A-Za-z0-9_-]{1,64}$``."""
    wire = name.replace(".", "__")
    wire = re.sub(r"[^A-Za-z0-9_-]", "_", wire)
    if not wire:
        wire = "tool"
    return wire[:64]


def _parse_tool_calls(
    raw_calls: Any,
    *,
    wire_to_logical: Mapping[str, str] | None = None,
) -> tuple[LLMToolCall, ...]:
    """Parse OpenAI-compatible ``message.tool_calls`` into logical ``LLMToolCall`` objects."""
    if not isinstance(raw_calls, list):
        return ()
    parsed: list[LLMToolCall] = []
    for idx, item in enumerate(raw_calls):
        if not isinstance(item, Mapping):
            continue
        fn = item.get("function")
        if not isinstance(fn, Mapping):
            continue
        wire_name = str(fn.get("name") or "").strip()
        if not wire_name:
            continue
        logical_name = (
            wire_to_logical.get(wire_name, wire_name)
            if wire_to_logical
            else wire_name
        )
        raw_args = fn.get("arguments")
        raw_str = raw_args if isinstance(raw_args, str) else ""
        args_dict: dict[str, Any] = {}
        if isinstance(raw_args, Mapping):
            args_dict = dict(raw_args)
            raw_str = json.dumps(args_dict, ensure_ascii=False, sort_keys=True)
        elif raw_str.strip():
            try:
                loaded = json.loads(raw_str)
                if isinstance(loaded, dict):
                    args_dict = loaded
            except ValueError:
                args_dict = {}
        call_id = str(item.get("id") or f"call_{idx}")[:64]
        parsed.append(
            LLMToolCall(
                id=call_id,
                name=logical_name,
                arguments=args_dict,
                raw_arguments=raw_str,
            )
        )
    return tuple(parsed)


def _parse_usage(value: Any) -> LLMUsage:
    """Normalize common OpenAI-compatible usage shapes without private CoT."""

    if not isinstance(value, dict):
        return LLMUsage()
    prompt = _non_negative_int(value.get("prompt_tokens", value.get("input_tokens")))
    completion = _non_negative_int(
        value.get("completion_tokens", value.get("output_tokens"))
    )
    total = _non_negative_int(value.get("total_tokens"))
    cached_candidates = [
        value.get("cached_tokens"),
        value.get("prompt_cache_hit_tokens"),
    ]
    details = value.get("prompt_tokens_details")
    if isinstance(details, dict):
        cached_candidates.append(details.get("cached_tokens"))
    cached = next(
        (
            parsed
            for item in cached_candidates
            if (parsed := _non_negative_int(item)) is not None
        ),
        None,
    )
    if total is None and prompt is not None and completion is not None:
        total = prompt + completion
    # One shared interpretation across every client: a contradicting or
    # malformed usage block must not silently become a smaller "total".
    shared_total, shared_status = reported_tokens(value)
    if shared_status in {"reported", "derived"}:
        total = shared_total
    elif shared_status in {"invalid", "inconsistent"}:
        total = None
    return LLMUsage(
        prompt_tokens=prompt,
        completion_tokens=completion,
        total_tokens=total,
        cached_prompt_tokens=cached,
    )


class DeepSeekAdapter(OpenAICompatibleLLM):
    """DeepSeek chat-completion adapter."""

    provider = "deepseek"
    reasoning_effort_field = "reasoning_effort"
    reasoning_effort_off_value = "none"

    def _build_base_payload(self, **kwargs: Any) -> dict[str, Any]:
        payload = super()._build_base_payload(**kwargs)
        # The local DeepSeek gateway checks ``enable_thinking`` and may ignore
        # ``reasoning_effort="none"``, leaving hidden thinking enabled. When the
        # logical effort is explicitly off, send the provider's real switch
        # unless the adapter or per-call extra_body already owns it. Call-level
        # extra_body is applied later and therefore still wins over this default.
        reasoning_effort = kwargs.get("reasoning_effort")
        if reasoning_effort is not None:
            if ReasoningEffort.parse(reasoning_effort) is ReasoningEffort.OFF:
                if (
                    "enable_thinking" not in self.extra_body
                    and "enable_thinking" not in self._degraded_payload_fields
                ):
                    payload["enable_thinking"] = False
        return payload


class GLMAdapter(OpenAICompatibleLLM):
    """Zhipu GLM chat-completion adapter."""

    provider = "glm"


class KimiAdapter(OpenAICompatibleLLM):
    """Moonshot Kimi K3 chat-completion adapter.

    Kimi K3 (platform.kimi.com, ``api.moonshot.cn/v1``) fixes ``temperature``
    at 1.0 and ``top_p`` at 0.95, and replaces the older ``thinking`` switch
    with the ``reasoning_effort`` control while keeping preserved thinking
    always on.  This adapter therefore omits both fields instead of sending
    the cross-provider benchmark's temperature=0 / thinking-disabled values,
    which K3 would otherwise reject.  The P0-1 graded knob maps onto the
    native ``reasoning_effort`` field.
    """

    provider = "kimi"
    max_tokens_field = "max_completion_tokens"
    omit_temperature = True
    omit_thinking = True
    reasoning_effort_field = "reasoning_effort"
    # Entry-tier Moonshot accounts may expose a low requests-per-minute limit.
    # Honor Retry-After when present and otherwise use bounded backoff.
    rate_limit_retry_delays = (20.0, 40.0, 60.0)
    min_request_interval_seconds = 21.0


__all__ = [
    "DeepSeekAdapter",
    "GLMAdapter",
    "KimiAdapter",
    "LLMProviderError",
    "OpenAICompatibleLLM",
    "_rate_limit_delay",
    "_parse_usage",
]
