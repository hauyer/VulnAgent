"""Neural retrieval adapters (dense embedding + cross-encoder rerank).

VulnGym localisation on multi-thousand-file monorepos fails for a structural
reason: ``grep`` needs the right token, and the agent does not know it yet.
This module gives the research stack two cheap, gateway-hosted primitives that
do not depend on guessing identifiers:

* ``embed_texts`` — dense vectors (``bge-m3``, 1024-dim) for function-level
  code chunks, used for first-stage cosine recall;
* ``rerank`` — a cross-encoder (``bge-reranker-v2-m3``) that scores
  ``(query, document)`` pairs jointly, which is what actually fixes Top-5
  ordering when many plausible chunks exist.

Design rules taken from ``AGENTS.md``:

* configuration comes from :class:`vulnagent.settings.Settings` (no ad-hoc
  ``os.environ`` reads, no second HTTP client stack);
* every call is bounded (batch size, per-text truncation, retry budget) and
  failures are **fail-open**: callers get a typed :class:`RetrievalError` with
  a machine-readable reason and the run continues on its heuristic path;
* telemetry records counts/timings/status only — never prompts, never the API
  key, never response bodies that could carry credentials.

Cost governance (2026-12-12 audit)
----------------------------------
Every HTTP attempt is an accountable event:

* :class:`vulnagent.llm.remote_policy.RemoteCallPolicy` is checked immediately
  before the request leaves the process, per operation and per data kind;
* when a :class:`vulnagent.llm.spend_ledger.SpendLedger` is configured, the
  attempt reserves its request slot and payload bytes atomically *before* the
  send, and is settled/parked afterwards;
* one attempt cap (``max_total_http_attempts``) replaces the old
  ``1 + max_retries + max_rate_limit_waits`` hidden ceiling, so a call cannot
  silently cost six requests;
* a provider response without ``usage`` is recorded as *unknown*, never zero,
  and error responses are reduced to a status category — the response body is
  parsed only in-process (for a retry hint) and never copied into telemetry.

The client is synchronous because every caller already runs inside
``asyncio.to_thread`` (code browser tools) or a sync indexing pass. Keeping it
sync avoids a second concurrency model in the retrieval path.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

import httpx

from vulnagent.llm.call_context import current_agent, current_task_spend_scopes
from vulnagent.llm.remote_policy import RemoteCallDenied, RemoteCallPolicy
from vulnagent.llm.spend_ledger import (
    SpendBlocked,
    SpendLedger,
    day_scope,
    inflight_backoff_delays,
    is_inflight_block,
    new_attempt_id,
)
from vulnagent.llm.usage_accounting import reported_tokens, usage_state
from vulnagent.settings import Settings

LOGGER = logging.getLogger(__name__)

# A single code chunk is capped before embedding: bge-m3 truncates at 8192
# tokens, and 2000 characters is well inside that while keeping batches cheap.
MAX_EMBED_CHARS = 2000
# Cross-encoder input: qwen-style rerankers are quadratic in sequence length, so
# the card budget stays small enough to score 30-40 documents in one call.
MAX_RERANK_DOC_CHARS = 2000
DEFAULT_BATCH_SIZE = 32
# Both gateway endpoints hard-cap 32 inputs per request ("batch size N > maximum
# allowed batch size 32", HTTP 413). Recall pools are larger, so they are split.
MAX_RERANK_BATCH = 32
# The BUPT gateway enforces a per-user request budget (30 requests / ~60 s at the
# time of writing). Indexing a monorepo needs ~40-120 embedding calls, so the
# client paces itself *before* hitting the limit and still honours a 429 if one
# slips through. Both knobs are conservative defaults, not deployment values.
DEFAULT_REQUESTS_PER_WINDOW = 24
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = 60.0
MAX_RATE_LIMIT_SLEEP = 30.0

#: Status-code -> stable, body-free category for logs and manifests.
HTTP_ERROR_CATEGORIES: dict[int, str] = {
    400: "invalid_request",
    401: "authentication_failed",
    403: "permission_denied",
    404: "endpoint_unavailable",
    408: "request_timeout",
    413: "payload_too_large",
    429: "rate_limited",
    500: "provider_internal_error",
    502: "bad_gateway",
    503: "service_unavailable",
    504: "gateway_timeout",
}


def safe_http_error(status_code: int | None) -> str:
    """Map a status code to a category; the response body is never included."""

    if status_code is None:
        return "provider_http_error"
    return HTTP_ERROR_CATEGORIES.get(int(status_code), "provider_http_error")


class RetrievalError(RuntimeError):
    """A retrieval call failed in a classified, non-fatal way."""

    def __init__(
        self,
        reason: str,
        detail: str = "",
        *,
        status: int | None = None,
        category: str | None = None,
    ):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail
        self.status = status
        self.category = category

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"reason": self.reason, "detail": self.detail}
        if self.status is not None:
            payload["status"] = self.status
        if self.category is not None:
            payload["category"] = self.category
        return payload


@dataclass
class RetrievalTelemetry:
    """Counters for one run; projected into traces and manifests verbatim."""

    # Legacy counters: kept so existing traces keep parsing.
    embed_calls: int = 0
    embed_texts: int = 0
    embed_chars: int = 0
    embed_seconds: float = 0.0
    embed_retries: int = 0
    rerank_calls: int = 0
    rerank_docs: int = 0
    rerank_seconds: float = 0.0
    rerank_retries: int = 0
    prompt_tokens: int = 0
    total_tokens: int = 0

    # Actual network accounting: one entry per HTTP attempt, including retries.
    http_attempts: int = 0
    http_successes: int = 0
    http_4xx: int = 0
    http_5xx: int = 0
    embed_http_attempts: int = 0
    embed_http_successes: int = 0
    rerank_http_attempts: int = 0
    rerank_http_successes: int = 0
    timeout_attempts: int = 0
    transport_failures: int = 0
    retry_attempts: int = 0
    denied_attempts: int = 0
    blocked_attempts: int = 0
    # Transient ``inflight_limit`` collisions absorbed by bounded backoff.
    inflight_backoff_waits: int = 0

    # Usage accounting: unknown is not zero.
    known_total_tokens: int = 0
    metered_responses: int = 0
    unknown_usage_responses: int = 0
    invalid_usage_responses: int = 0
    parse_failures: int = 0

    errors: list[dict[str, Any]] = field(default_factory=list)

    def record_error(self, stage: str, exc: RetrievalError) -> None:
        if len(self.errors) < 12:
            self.errors.append({"stage": stage, **exc.as_dict()})

    def record_denied(self, stage: str, reason: str) -> None:
        self.denied_attempts += 1
        if len(self.errors) < 12:
            self.errors.append({"stage": stage, "reason": reason, "category": "denied"})

    def record_blocked(self, stage: str, reason: str) -> None:
        self.blocked_attempts += 1
        if len(self.errors) < 12:
            self.errors.append({"stage": stage, "reason": reason, "category": "budget"})

    @property
    def unresolved_attempts(self) -> int:
        return self.timeout_attempts + self.transport_failures

    def usage_complete(self) -> bool:
        """True only when every attempt produced an accountable total."""

        return (
            self.unknown_usage_responses == 0
            and self.invalid_usage_responses == 0
            and self.timeout_attempts == 0
            and self.transport_failures == 0
            and self.parse_failures == 0
            and self.http_attempts == self.metered_responses
            and self.http_attempts == self.http_successes
        )

    def usage_state(self) -> str:
        return usage_state(
            known_total_tokens=self.known_total_tokens,
            metered_responses=self.metered_responses,
            unknown_usage_responses=self.unknown_usage_responses,
            invalid_usage_responses=self.invalid_usage_responses,
            unresolved_attempts=self.unresolved_attempts,
        )

    def as_dict(self) -> dict[str, Any]:
        complete = self.usage_complete()
        return {
            # Legacy fields (integer zero here still means "known zero").
            "embed_calls": self.embed_calls,
            "embed_texts": self.embed_texts,
            "embed_chars": self.embed_chars,
            "embed_seconds": round(self.embed_seconds, 3),
            "embed_retries": self.embed_retries,
            "rerank_calls": self.rerank_calls,
            "rerank_docs": self.rerank_docs,
            "rerank_seconds": round(self.rerank_seconds, 3),
            "rerank_retries": self.rerank_retries,
            "prompt_tokens": self.prompt_tokens,
            "total_tokens": self.total_tokens,
            # Network truth.
            "http_attempts": self.http_attempts,
            "http_successes": self.http_successes,
            "http_4xx": self.http_4xx,
            "http_5xx": self.http_5xx,
            "embed_http_attempts": self.embed_http_attempts,
            "embed_http_successes": self.embed_http_successes,
            "rerank_http_attempts": self.rerank_http_attempts,
            "rerank_http_successes": self.rerank_http_successes,
            "timeout_attempts": self.timeout_attempts,
            "transport_failures": self.transport_failures,
            "retry_attempts": self.retry_attempts,
            "denied_attempts": self.denied_attempts,
            "blocked_attempts": self.blocked_attempts,
            "inflight_backoff_waits": self.inflight_backoff_waits,
            # Usage truth.
            "known_total_tokens": self.known_total_tokens,
            "reported_tokens": self.known_total_tokens if complete else None,
            "metered_responses": self.metered_responses,
            "unknown_usage_responses": self.unknown_usage_responses,
            "invalid_usage_responses": self.invalid_usage_responses,
            "parse_failures": self.parse_failures,
            "usage_complete": complete,
            "usage_state": self.usage_state(),
            "errors": list(self.errors),
        }


class RequestPacer:
    """Sliding-window pacing, shareable by every client of one gateway.

    A per-instance list meant two clients (or two tasks) each believed they had
    the whole window; sharing the pacer keeps the process under one budget.
    """

    def __init__(
        self,
        requests_per_window: int,
        window_seconds: float,
        *,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.requests_per_window = max(0, int(requests_per_window))
        self.window_seconds = max(0.0, float(window_seconds))
        self._sleep = sleep
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._call_times: list[float] = []

    def acquire(self) -> None:
        if self.requests_per_window <= 0 or self.window_seconds <= 0:
            return
        with self._lock:
            now = self._monotonic()
            horizon = now - self.window_seconds
            self._call_times = [stamp for stamp in self._call_times if stamp > horizon]
            if len(self._call_times) >= self.requests_per_window:
                wait = min(
                    self.window_seconds,
                    self._call_times[0] + self.window_seconds - now + 0.1,
                )
                if wait > 0:
                    self._sleep(wait)
                    now = self._monotonic()
                    horizon = now - self.window_seconds
                    self._call_times = [
                        s for s in self._call_times if s > horizon]
            self._call_times.append(now)

    def reset(self) -> None:
        with self._lock:
            self._call_times.clear()


_PACERS: dict[tuple[str, int, float], RequestPacer] = {}
_PACERS_LOCK = threading.Lock()


def shared_pacer(
    key: str,
    requests_per_window: int,
    window_seconds: float,
    *,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> RequestPacer:
    """Process-wide pacer per ``(gateway, window)``; safe to call repeatedly."""

    slot = (str(key), int(requests_per_window), float(window_seconds))
    with _PACERS_LOCK:
        pacer = _PACERS.get(slot)
        if pacer is None:
            pacer = RequestPacer(
                requests_per_window, window_seconds,
                sleep=sleep, monotonic=monotonic)
            _PACERS[slot] = pacer
        return pacer


class NeuralRetrievalClient:
    """Bounded client for an OpenAI-compatible embeddings + rerank gateway.

    ``transport`` exists so offline tests can inject ``httpx.MockTransport``;
    production code never passes it, and ``from_settings`` is the only
    production constructor.

    A directly constructed client is treated as explicit authorization
    (:meth:`RemoteCallPolicy.permissive`); ``from_settings`` always goes through
    the closed-by-default configured policy.
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        embedding_model: str = "bge-m3",
        rerank_model: str = "bge-reranker-v2-m3",
        model_deployment: str = "",
        timeout_seconds: float = 60.0,
        max_retries: int = 2,
        backoff_seconds: float = 0.5,
        max_rate_limit_waits: int = 3,
        requests_per_window: int = DEFAULT_REQUESTS_PER_WINDOW,
        rate_limit_window_seconds: float = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
        trust_env: bool = False,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
        policy: RemoteCallPolicy | None = None,
        spend_ledger: SpendLedger | None = None,
        spend_scopes: Sequence[str] | None = None,
        spend_metadata: dict[str, Any] | None = None,
        max_total_http_attempts: int | None = None,
        pacer: RequestPacer | None = None,
        require_usage_reporting: bool = False,
        rerank_allow_unmetered_usage: bool = False,
        inflight_retry_delays: Sequence[float] | None = None,
    ) -> None:
        if not str(base_url or "").strip():
            raise ValueError("retrieval base_url is required")
        if not str(embedding_model or "").strip():
            raise ValueError("embedding_model is required")
        if timeout_seconds <= 0:
            raise ValueError("retrieval timeout must be positive")
        self.base_url = str(base_url).rstrip("/")
        # Kept private: error messages and telemetry must never echo it.
        self._api_key = str(api_key or "")
        self.embedding_model = str(embedding_model)
        self.rerank_model = str(rerank_model)
        # Model *name* is not a deployment version; empty means unknown.
        self.model_deployment = str(model_deployment or "").strip() or "unknown"
        self.deployment_identity = self.model_deployment
        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = max(0, int(max_retries))
        self.backoff_seconds = max(0.0, float(backoff_seconds))
        self.max_rate_limit_waits = max(0, int(max_rate_limit_waits))
        self.requests_per_window = max(0, int(requests_per_window))
        self.rate_limit_window_seconds = max(0.0, float(rate_limit_window_seconds))
        self.trust_env = bool(trust_env)
        self._transport = transport
        self._sleep = sleep
        self._monotonic = monotonic
        self._pacer = pacer or RequestPacer(
            self.requests_per_window,
            self.rate_limit_window_seconds,
            sleep=sleep,
            monotonic=monotonic,
        )
        self.policy = policy or RemoteCallPolicy.permissive()
        self.spend_ledger = spend_ledger
        self.spend_scopes = tuple(spend_scopes or ())
        self.spend_metadata = dict(spend_metadata or {})
        self.require_usage_reporting = bool(require_usage_reporting)
        # Conservative default: unmetered /rerank still blocks by default.
        # When explicitly opted in, HTTP-200 rerank without usage is parked as
        # settled_unmetered (reported_tokens stays null, never 0) and only its
        # own task:<scope>:rerank quota is exempted from the unresolved-usage
        # guard. Chat and embedding keep enforcing MODEL_REQUIRE_USAGE_REPORTING.
        self.rerank_allow_unmetered_usage = bool(rerank_allow_unmetered_usage)
        # Bounded jittered waits before giving up on a transient inflight_limit
        # collision (<= 3 waits, <= 6 s total by default).
        self.inflight_retry_delays: tuple[float, ...] = (
            tuple(float(delay) for delay in inflight_retry_delays)
            if inflight_retry_delays is not None
            else inflight_backoff_delays()
        )
        self.max_total_http_attempts = (
            None if max_total_http_attempts is None
            else max(1, int(max_total_http_attempts))
        )
        self.telemetry = RetrievalTelemetry()

    # ------------------------------------------------------------------ setup
    @classmethod
    def from_settings(
        cls,
        settings: Settings | None = None,
        *,
        policy: RemoteCallPolicy | None = None,
        spend_ledger: SpendLedger | None = None,
        batch_scope: str | None = None,
        task_scope: str | None = None,
        spend_metadata: dict[str, Any] | None = None,
    ) -> "NeuralRetrievalClient":
        """Build from :class:`Settings`; raises ``ValueError`` when unusable.

        The configured policy is attached here, which is what makes the default
        (everything false) actually stop requests instead of merely hiding the
        menu entry that would have enabled them.
        """

        cfg = settings
        if cfg is None:
            from vulnagent.settings import get_settings

            cfg = get_settings()
        api_key = str(getattr(cfg, "deepseek_api_key", "") or "")
        if not api_key.strip():
            raise ValueError("DEEPSEEK_API_KEY is not configured")
        effective_policy = policy or RemoteCallPolicy.from_settings(cfg)
        ledger = spend_ledger
        if ledger is None and bool(getattr(cfg, "model_budget_enforced", True)):
            # The task scope is seeded below as an *embedding* quota
            # (``task:<scope>:embed``), never as the chat ``task:<scope>`` one.
            ledger = SpendLedger.from_settings(cfg, batch_scope=batch_scope)
        scopes: list[str] = []
        if ledger is not None:
            scopes = ["account:local-gateway", day_scope()]
            if batch_scope:
                scopes.append(f"batch:{batch_scope}")
            if task_scope:
                embed_scope = ledger.ensure_embed_task_scope(task_scope)
                scopes.append(embed_scope or f"task:{task_scope}:embed")
                # Seed the isolated rerank quota now; _reserve_attempt maps
                # task:*:embed -> task:*:rerank for /rerank attempts so an
                # unmetered reranker never locks semantic embeddings.
                ledger.ensure_rerank_task_scope(task_scope)
        pacer = shared_pacer(
            f"{cfg.deepseek_base_url}|{getattr(cfg, 'embedding_model', 'bge-m3')}",
            int(getattr(cfg, "embedding_requests_per_window",
                        DEFAULT_REQUESTS_PER_WINDOW)),
            DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
        )
        return cls(
            base_url=cfg.deepseek_base_url,
            api_key=api_key,
            embedding_model=getattr(cfg, "embedding_model", "bge-m3"),
            rerank_model=getattr(cfg, "rerank_model", "bge-reranker-v2-m3"),
            model_deployment=getattr(cfg, "embedding_model_deployment", ""),
            timeout_seconds=float(getattr(cfg, "embedding_timeout_seconds", 60.0)),
            requests_per_window=int(getattr(cfg, "embedding_requests_per_window",
                                             DEFAULT_REQUESTS_PER_WINDOW)),
            policy=effective_policy,
            spend_ledger=ledger,
            spend_scopes=scopes,
            spend_metadata=spend_metadata,
            max_total_http_attempts=int(
                getattr(cfg, "embedding_max_total_http_attempts", 2)),
            pacer=pacer,
            require_usage_reporting=bool(
                getattr(cfg, "model_require_usage_reporting", True)),
            rerank_allow_unmetered_usage=bool(
                getattr(cfg, "rerank_allow_unmetered_usage", False)),
        )

    @property
    def model_tag(self) -> str:
        """Stable cache-key component (model name only, no endpoint/secret)."""
        return self.embedding_model.replace("/", "_").replace(":", "_")

    def telemetry_snapshot(self) -> dict[str, Any]:
        return self.telemetry.as_dict()

    # ------------------------------------------------------------------- HTTP
    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout_seconds,
            trust_env=self.trust_env,
            transport=self._transport,
            headers={"Authorization": f"Bearer {self._api_key}"},
        )

    def _post(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        stage: str,
        contains_source: bool = False,
    ) -> dict[str, Any]:
        """POST with authorization, reservation, bounded retries, accounting.

        Authorization and budget run *inside* the attempt loop: a retry is a new
        paid request and must be re-checked, and a policy denial is raised as
        :class:`RemoteCallDenied` (never converted into a retry).
        """

        operation = "embedding" if stage == "embed" else "rerank"
        body_bytes = len(
            json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        normal_retries = 0
        rate_waits = 0
        attempts = 0
        logical_call_id = new_attempt_id(f"{operation}-{stage}-logical")
        last: RetrievalError | None = None
        while True:
            if (
                self.max_total_http_attempts is not None
                and attempts >= self.max_total_http_attempts
            ):
                # The ceiling stopped a retry, not the request itself: report
                # the real cause when one exists.
                if last is not None:
                    raise last
                raise RetrievalError(
                    "attempt_budget_exhausted",
                    f"limit={self.max_total_http_attempts}",
                )
            # A retry is only counted when it is actually issued.
            if attempts > 0:
                self.telemetry.retry_attempts += 1
                self._bump_retry(stage)
            # 1. Authorization is decided from the real payload, not metadata.
            self.policy.require(operation, contains_source=contains_source)
            # 2. Reserve request/bytes atomically before anything leaves.
            #    A transient ``inflight_limit`` collision is retried with a
            #    bounded jittered wait instead of failing the call as blocked.
            attempt_id = new_attempt_id(f"{operation}-{stage}")
            inflight_waits = 0
            while True:
                try:
                    self._reserve_attempt(
                        attempt_id, body_bytes, operation,
                        logical_call_id=logical_call_id)
                    break
                except SpendBlocked as exc:
                    if (
                        not is_inflight_block(exc)
                        or inflight_waits >= len(self.inflight_retry_delays)
                    ):
                        raise
                    delay = self.inflight_retry_delays[inflight_waits]
                    inflight_waits += 1
                    self.telemetry.inflight_backoff_waits += 1
                    self._sleep(delay)
            attempts += 1
            self.telemetry.http_attempts += 1
            if stage == "embed":
                self.telemetry.embed_http_attempts += 1
            else:
                self.telemetry.rerank_http_attempts += 1
            self._pace()
            try:
                with self._client() as client:
                    response = client.post(path, json=payload)
            except httpx.TimeoutException as exc:
                self.telemetry.timeout_attempts += 1
                # A timeout does not prove the server did nothing: keep the
                # reservation pending reconciliation instead of refunding it.
                self._settle_attempt(
                    attempt_id, tokens=None, state="pending_reconciliation")
                last = RetrievalError("timeout", type(exc).__name__)
            except httpx.HTTPError as exc:
                self.telemetry.transport_failures += 1
                self._settle_attempt(
                    attempt_id, tokens=None, state="pending_reconciliation")
                # ``str(exc)`` on httpx errors includes the URL, never headers,
                # so the bearer token cannot leak here.
                last = RetrievalError("transport_error", type(exc).__name__)
            except BaseException:
                # Cancellation (task/thread teardown) must not be retried and
                # must not refund: the request may already have reached the
                # gateway. Park it for reconciliation, then let it propagate.
                self._settle_attempt(
                    attempt_id, tokens=None, state="pending_reconciliation")
                raise
            else:
                handled = self._handle_response(
                    response, attempt_id=attempt_id, rate_waits=rate_waits,
                    stage=stage)
                if handled is not None:
                    return handled
                if response.status_code == 429:
                    rate_waits += 1
                    waited = _rate_limit_wait(response)
                    LOGGER.warning(
                        "retrieval gateway rate limited; sleeping %.1fs", waited)
                    self._sleep(waited)
                    self._pacer.reset()
                    continue
                last = RetrievalError(
                    "server_error", "",
                    status=response.status_code,
                    category=safe_http_error(response.status_code),
                )
            if normal_retries >= self.max_retries:
                raise last
            normal_retries += 1
            self._sleep(self.backoff_seconds * (2 ** (normal_retries - 1)))

    def _handle_response(
        self,
        response: httpx.Response,
        *,
        attempt_id: str,
        rate_waits: int,
        stage: str,
    ) -> dict[str, Any] | None:
        """Classify one response. Returns parsed data for 2xx, else ``None``."""

        status = response.status_code
        if status == 429:
            self.telemetry.http_4xx += 1
            self._settle_attempt(attempt_id, tokens=None)
            if rate_waits >= self.max_rate_limit_waits:
                raise RetrievalError(
                    "rate_limited", "", status=429,
                    category=safe_http_error(429))
            return None
        if status >= 500:
            self.telemetry.http_5xx += 1
            self._settle_attempt(attempt_id, tokens=None)
            return None
        if status >= 400:
            self.telemetry.http_4xx += 1
            self._settle_attempt(attempt_id, tokens=None)
            # 4xx is a configuration/model error: retrying wastes budget.
            raise RetrievalError(
                "client_error", "", status=status,
                category=safe_http_error(status))
        self.telemetry.http_successes += 1
        if stage == "embed":
            self.telemetry.embed_http_successes += 1
        else:
            self.telemetry.rerank_http_successes += 1
        try:
            data = response.json()
        except ValueError as exc:
            self.telemetry.parse_failures += 1
            self._settle_attempt(attempt_id, tokens=None)
            raise RetrievalError("bad_json", type(exc).__name__) from None
        if not isinstance(data, dict):
            self.telemetry.parse_failures += 1
            self._settle_attempt(attempt_id, tokens=None)
            raise RetrievalError("bad_payload", "response is not a JSON object")
        total = self._record_usage(data.get("usage"))
        self._settle_attempt(
            attempt_id, tokens=total,
            state="settled" if total is not None else "settled_unmetered")
        return data

    def _record_usage(self, usage: object) -> int | None:
        """Account one response's usage; unknown stays unknown, never zero."""

        total, status = reported_tokens(usage)
        if isinstance(usage, dict):
            for key, attr in (
                ("prompt_tokens", "prompt_tokens"),
                ("total_tokens", "total_tokens"),
            ):
                value = usage.get(key)
                if type(value) is int and value >= 0:
                    setattr(
                        self.telemetry, attr,
                        getattr(self.telemetry, attr) + value)
        if status == "invalid":
            self.telemetry.invalid_usage_responses += 1
        elif total is None:
            self.telemetry.unknown_usage_responses += 1
        else:
            self.telemetry.metered_responses += 1
            self.telemetry.known_total_tokens += total
        return total

    # -------------------------------------------------------- spend ledger
    def _reserve_attempt(
        self,
        attempt_id: str,
        body_bytes: int,
        operation: str,
        *,
        logical_call_id: str,
    ) -> None:
        if self.spend_ledger is None:
            return
        model = (
            self.embedding_model if operation == "embedding" else self.rerank_model
        )
        try:
            scopes = list(self.spend_scopes)
            if operation == "rerank":
                scopes = [
                    (
                        f"{scope[:-len(':embed')]}:rerank"
                        if scope.startswith("task:") and scope.endswith(":embed")
                        else scope
                    )
                    for scope in scopes
                ]
            if self.spend_ledger is not None:
                scopes = self.spend_ledger.effective_scopes(scopes)
            # A retrieval client constructed with its own task scope already
            # owns an isolated ``task:<scope>:embed`` / ``task:<scope>:rerank``
            # quota.  Do not also charge the ambient chat task scope: an
            # unmetered rerank response would otherwise be recorded against
            # the chat task and block its next turn.
            has_own_task_scope = any(
                str(scope).startswith("task:") for scope in scopes)
            if not has_own_task_scope:
                for scope in current_task_spend_scopes():
                    if scope not in scopes:
                        scopes.append(scope)
            block_on_unresolved = self.require_usage_reporting
            if operation == "rerank" and self.rerank_allow_unmetered_usage:
                # Explicit operator opt-in: the configured reranker omits
                # usage on HTTP 200.  Its own isolated scope stays usable, while
                # account/day quotas and all chat/embedding guards still apply.
                block_on_unresolved = False
            self.spend_ledger.reserve(
                attempt_id,
                scopes,
                body_bytes,
                metadata={
                    "agent": current_agent() or "unattributed",
                    **self.spend_metadata,
                    "operation": operation,
                    "model": model,
                    "logical_call_id": logical_call_id,
                },
                block_on_unresolved=block_on_unresolved,
            )
        except SpendBlocked:
            raise
        except Exception as exc:  # pragma: no cover - defensive
            raise SpendBlocked(
                f"ledger_unavailable:{type(exc).__name__}") from exc

    def _settle_attempt(
        self, attempt_id: str, *, tokens: int | None, state: str = "settled"
    ) -> None:
        if self.spend_ledger is None:
            return
        try:
            self.spend_ledger.settle(attempt_id, tokens=tokens, state=state)
        except Exception:  # pragma: no cover - accounting must not break a call
            LOGGER.warning("spend ledger settlement failed", exc_info=True)

    def _bump_retry(self, stage: str) -> None:
        if stage == "embed":
            self.telemetry.embed_retries += 1
        else:
            self.telemetry.rerank_retries += 1

    def _pace(self) -> None:
        """Sleep so that at most ``requests_per_window`` calls leave per window."""
        self._pacer.acquire()

    # -------------------------------------------------------------- embedding
    def embed_texts(
        self,
        texts: Sequence[str],
        *,
        batch_size: int = DEFAULT_BATCH_SIZE,
        contains_source: bool = True,
    ) -> list[list[float]]:
        """Embed ``texts`` in bounded batches; order matches the input exactly.

        ``contains_source`` defaults to ``True``: an embedding call is treated as
        source export unless the caller explicitly says the payload is public
        advisory text. A conservative default cannot leak code by omission.
        """
        items = [str(text or "")[:MAX_EMBED_CHARS] for text in texts]
        if not items:
            return []
        size = max(1, int(batch_size))
        vectors: list[list[float]] = []
        for start in range(0, len(items), size):
            batch = items[start : start + size]
            payload = {"model": self.embedding_model, "input": batch}
            began = time.perf_counter()
            try:
                data = self._post(
                    "/embeddings", payload, stage="embed",
                    contains_source=contains_source)
            except RemoteCallDenied as exc:
                self.telemetry.record_denied("embed", exc.reason)
                raise
            except SpendBlocked as exc:
                self.telemetry.record_blocked("embed", exc.reason)
                raise
            except RetrievalError as exc:
                self.telemetry.record_error("embed", exc)
                raise
            finally:
                self.telemetry.embed_seconds += time.perf_counter() - began
            self.telemetry.embed_calls += 1
            self.telemetry.embed_texts += len(batch)
            self.telemetry.embed_chars += sum(len(text) for text in batch)
            try:
                vectors.extend(_parse_embeddings(data, expected=len(batch)))
            except RetrievalError as exc:
                self.telemetry.parse_failures += 1
                self.telemetry.record_error("embed", exc)
                raise
        return vectors

    # ------------------------------------------------------------------ rerank
    def rerank(
        self,
        query: str,
        documents: Sequence[str],
        *,
        top_n: int | None = None,
        batch_size: int | None = None,
        contains_source: bool = True,
    ) -> list[tuple[int, float]]:
        """Score ``documents`` against ``query``; returns ``(index, score)`` desc.

        The gateway rejects more than :data:`MAX_RERANK_BATCH` documents per
        call, so a larger candidate pool is scored in several calls and the
        scores are merged by *original* index — order and indices stay exact.
        """
        docs = [str(doc or "")[:MAX_RERANK_DOC_CHARS] for doc in documents]
        text = str(query or "").strip()
        if not docs or not text:
            return []
        limit = min(MAX_RERANK_BATCH, max(1, int(batch_size or MAX_RERANK_BATCH)))
        scored: list[tuple[int, float]] = []
        for start in range(0, len(docs), limit):
            window = docs[start : start + limit]
            payload: dict[str, Any] = {
                "model": self.rerank_model,
                "query": text[:MAX_EMBED_CHARS],
                "documents": window,
            }
            began = time.perf_counter()
            try:
                data = self._post(
                    "/rerank", payload, stage="rerank",
                    contains_source=contains_source)
            except RemoteCallDenied as exc:
                self.telemetry.record_denied("rerank", exc.reason)
                raise
            except SpendBlocked as exc:
                self.telemetry.record_blocked("rerank", exc.reason)
                raise
            except RetrievalError as exc:
                self.telemetry.record_error("rerank", exc)
                raise
            finally:
                self.telemetry.rerank_seconds += time.perf_counter() - began
            self.telemetry.rerank_calls += 1
            self.telemetry.rerank_docs += len(window)
            try:
                rows = _parse_rerank(data, upper=len(window), top_n=None)
            except RetrievalError as exc:
                self.telemetry.parse_failures += 1
                self.telemetry.record_error("rerank", exc)
                raise
            for index, score in rows:
                scored.append((start + index, score))
        scored.sort(key=lambda item: (-item[1], item[0]))
        if top_n is not None and int(top_n) > 0:
            return scored[: int(top_n)]
        return scored

    # -------------------------------------------------------------- utilities
    def similarity(self, left: Sequence[float], right: Sequence[float]) -> float:
        """Cosine similarity for vectors that may not be unit-length."""
        dot = 0.0
        norm_l = 0.0
        norm_r = 0.0
        for a, b in zip(left, right):
            dot += float(a) * float(b)
            norm_l += float(a) * float(a)
            norm_r += float(b) * float(b)
        if norm_l <= 0.0 or norm_r <= 0.0:
            return 0.0
        return dot / ((norm_l ** 0.5) * (norm_r ** 0.5))


_RESET_HINT = re.compile(
    r"resets at:?\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s*UTC", re.I)


def _rate_limit_wait(response: httpx.Response) -> float:
    """Seconds to wait before retrying a 429, clamped to ``MAX_RATE_LIMIT_SLEEP``.

    The body is read *only* here, in-process, to find the gateway's reset hint;
    it is never copied into telemetry or an exception.
    """
    header = ""
    try:
        header = response.headers.get("retry-after", "") or ""
    except Exception:  # pragma: no cover - defensive
        header = ""
    wait: float | None = None
    if header.strip():
        try:
            wait = float(header.strip())
        except ValueError:
            wait = None
    if wait is None:
        body = ""
        try:
            body = response.text or ""
        except Exception:  # pragma: no cover - defensive
            body = ""
        match = _RESET_HINT.search(body)
        if match:
            from datetime import datetime, timezone

            try:
                reset = datetime.strptime(
                    match.group(1), "%Y-%m-%d %H:%M:%S").replace(
                        tzinfo=timezone.utc)
                wait = (reset - datetime.now(timezone.utc)).total_seconds() + 0.5
            except ValueError:
                wait = None
    if wait is None:
        wait = 2.0
    return max(0.2, min(MAX_RATE_LIMIT_SLEEP, float(wait)))


def _parse_embeddings(data: dict[str, Any], *, expected: int) -> list[list[float]]:
    """Accept the OpenAI shape plus tolerant gateway variants."""
    rows = data.get("data")
    if rows is None:
        rows = data.get("embeddings")
    if isinstance(rows, dict):  # some gateways key by input index
        rows = [rows[key] for key in sorted(rows, key=lambda k: int(k))]
    if not isinstance(rows, list) or len(rows) != expected:
        raise RetrievalError(
            "bad_embeddings",
            f"expected {expected} vectors, got {len(rows) if isinstance(rows, list) else type(rows).__name__}",
        )
    vectors: list[list[float]] = []
    for row in rows:
        if isinstance(row, dict):
            row = row.get("embedding")
        if not isinstance(row, list) or not row:
            raise RetrievalError("bad_embeddings", "vector is not a non-empty list")
        try:
            vectors.append([float(value) for value in row])
        except (TypeError, ValueError):
            raise RetrievalError("bad_embeddings", "vector held a non-numeric value") from None
    return vectors


def _parse_rerank(
    data: dict[str, Any], *, upper: int, top_n: int | None
) -> list[tuple[int, float]]:
    rows = data.get("results")
    if rows is None:
        rows = data.get("data")
    if not isinstance(rows, list):
        raise RetrievalError("bad_rerank", "results is not a list")
    scored: list[tuple[int, float]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        index = row.get("index")
        score = row.get("relevance_score", row.get("score"))
        if isinstance(index, bool) or not isinstance(index, int):
            continue
        if not 0 <= index < upper:
            continue
        try:
            value = float(score)
        except (TypeError, ValueError):
            continue
        scored.append((index, value))
    if not scored:
        raise RetrievalError("bad_rerank", "no usable (index, score) rows")
    scored.sort(key=lambda item: (-item[1], item[0]))
    if top_n is not None and int(top_n) > 0:
        return scored[: int(top_n)]
    return scored


__all__ = [
    "HTTP_ERROR_CATEGORIES",
    "MAX_EMBED_CHARS",
    "MAX_RERANK_BATCH",
    "MAX_RERANK_DOC_CHARS",
    "NeuralRetrievalClient",
    "RequestPacer",
    "RetrievalError",
    "RetrievalTelemetry",
    "safe_http_error",
    "shared_pacer",
]
