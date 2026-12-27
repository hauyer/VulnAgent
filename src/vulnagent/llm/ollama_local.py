"""Credential-free Ollama adapter for the loopback-only course laboratory."""

from __future__ import annotations

import asyncio
import hashlib
import re
import threading
import time
import weakref
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

from vulnagent.llm.base import (
    BaseLLM, LLMCapabilities, LLMProviderAttempt, LLMResponse, LLMUsage,
)
from vulnagent.llm.task_deadline import remaining_model_budget_seconds


DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_ENDPOINT_SEMAPHORES: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_ENDPOINT_SEMAPHORE_LOCK = threading.Lock()


def _endpoint_semaphore(base_url: str) -> asyncio.Semaphore:
    """Serialize local inference per event loop and endpoint to bound memory."""
    loop = asyncio.get_running_loop()
    with _ENDPOINT_SEMAPHORE_LOCK:
        endpoints = _ENDPOINT_SEMAPHORES.setdefault(loop, {})
        semaphore = endpoints.get(base_url)
        if semaphore is None:
            semaphore = asyncio.Semaphore(1)
            endpoints[base_url] = semaphore
        return semaphore


class OllamaLocalError(RuntimeError):
    """A sanitized local Ollama failure with safe recovery metadata."""

    def __init__(
        self,
        message: str,
        *,
        category: str = "local_model_unavailable",
        status_code: int | None = None,
        remote_outcome_unknown: bool = False,
        attempts: tuple[LLMProviderAttempt, ...] = (),
    ) -> None:
        super().__init__(message)
        self.category = category
        self.status_code = status_code
        self.remote_outcome_unknown = remote_outcome_unknown
        self.attempts = attempts


def validate_ollama_base_url(value: str) -> str:
    """Return a normalized URL, rejecting every non-loopback destination."""

    normalized = value.strip().rstrip("/")
    parsed = urlsplit(normalized)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in _LOOPBACK_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "Ollama URL must use credential-free HTTP on 127.0.0.1, localhost, or ::1"
        )
    return normalized


@dataclass(frozen=True, slots=True)
class OllamaGeneration:
    """Provider-neutral response returned to the scanner business layer."""

    text: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    request_id: str | None = None
    provider_attempts: tuple[LLMProviderAttempt, ...] = ()


@dataclass(frozen=True, slots=True)
class OllamaModelInfo:
    """Identity and storage size reported by the local Ollama model store."""

    name: str
    digest: str | None
    size_bytes: int | None


class OllamaLocalClient:
    """Small async adapter around Ollama's local tags and chat endpoints."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_OLLAMA_BASE_URL,
        timeout_seconds: float = 90.0,
        response_limit: int = 6000,
        num_gpu: int = 0,
        num_thread: int = 0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = validate_ollama_base_url(base_url)
        self.timeout_seconds = timeout_seconds
        self.response_limit = response_limit
        self.num_gpu = num_gpu
        self.num_thread = num_thread
        self._transport = transport

    async def list_models(self) -> list[str]:
        """List actual locally installed model names from ``/api/tags``."""

        payload = await self._request("GET", "/api/tags")
        models = payload.get("models")
        if not isinstance(models, list):
            return []
        names: list[str] = []
        for item in models:
            if not isinstance(item, dict):
                continue
            name = item.get("name") or item.get("model")
            if isinstance(name, str) and name.strip():
                names.append(name.strip())
        return sorted(set(names), key=str.casefold)

    async def list_model_inventory(self) -> list[OllamaModelInfo]:
        """Return installed model tags with manifest digests and sizes.

        This is a local-only inventory read. Missing digest/size stays unknown
        so callers cannot mistake a mutable model tag for a content identity.
        """
        payload = await self._request("GET", "/api/tags")
        models = payload.get("models")
        if not isinstance(models, list):
            raise OllamaLocalError(
                "Local Ollama returned an invalid model inventory",
                category="invalid_response",
            )
        inventory: list[OllamaModelInfo] = []
        for item in models:
            if not isinstance(item, dict):
                continue
            name = item.get("name") or item.get("model")
            if not isinstance(name, str) or not name.strip():
                continue
            raw_digest = item.get("digest")
            digest: str | None = None
            if isinstance(raw_digest, str):
                normalized_digest = raw_digest.strip().casefold()
                if normalized_digest.startswith("sha256:"):
                    normalized_digest = normalized_digest.removeprefix("sha256:")
                if re.fullmatch(r"[0-9a-f]{64}", normalized_digest):
                    digest = f"sha256:{normalized_digest}"
            raw_size = item.get("size")
            size_bytes = (
                raw_size
                if type(raw_size) is int and raw_size >= 0
                else None
            )
            inventory.append(OllamaModelInfo(
                name=name.strip(), digest=digest, size_bytes=size_bytes,
            ))
        return sorted(inventory, key=lambda entry: entry.name.casefold())

    async def generate(
        self,
        *,
        model: str,
        system_prompt: str,
        prompt: str,
        max_tokens: int = 192,
        temperature: float = 0.0,
        response_format: dict[str, Any] | str | None = None,
    ) -> OllamaGeneration:
        """Generate one bounded response through Ollama's local chat API.

        The native endpoint lets the course configuration explicitly select
        CPU mode when the host CUDA runtime is unhealthy.  Its message shape
        remains equivalent to the OpenAI-compatible chat boundary exposed to
        the scanner.
        """

        payload: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "think": False,
            "options": {
                "temperature": temperature,
                "num_predict": max_tokens,
                "num_gpu": self.num_gpu,
                "num_thread": self.num_thread,
            },
        }
        ollama_format = _ollama_response_format(response_format)
        if ollama_format is not None:
            payload["format"] = ollama_format

        async with _endpoint_semaphore(self.base_url):
            payload, attempt = await self._request_with_attempt(
                "POST",
                "/api/chat",
                json=payload,
            )
        try:
            text = payload["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise OllamaLocalError("Local Ollama returned an invalid chat response") from exc
        if not isinstance(text, str):
            raise OllamaLocalError("Local Ollama returned a non-text chat response")
        return OllamaGeneration(
            text=text[: self.response_limit],
            prompt_tokens=_optional_int(payload.get("prompt_eval_count")),
            completion_tokens=_optional_int(payload.get("eval_count")),
            request_id=attempt.request_id,
            provider_attempts=(attempt,),
        )
    async def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload, _ = await self._request_with_attempt(method, path, json=json)
        return payload

    async def _request_with_attempt(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], LLMProviderAttempt]:
        """Make one loopback request and preserve a safe attempt record."""
        started = time.monotonic()
        started_at = datetime.now(timezone.utc).isoformat()
        response: httpx.Response | None = None

        def record(
            status: str,
            *,
            category: str | None = None,
            status_code: int | None = None,
            request_id: str | None = None,
        ) -> LLMProviderAttempt:
            return LLMProviderAttempt(
                attempt=1,
                status=status,
                started_at=started_at,
                ended_at=datetime.now(timezone.utc).isoformat(),
                duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                status_code=status_code,
                error_category=category,
                request_id=request_id,
            )

        deadline_limited = False
        request_dispatched = False
        try:
            task_remaining = remaining_model_budget_seconds()
            if task_remaining is not None and task_remaining <= 0:
                raise OllamaLocalError(
                    "Local Ollama request skipped because the Task budget is exhausted",
                    category="task_budget_exhausted",
                )
            effective_timeout = (
                min(self.timeout_seconds, task_remaining)
                if task_remaining is not None
                else self.timeout_seconds
            )
            deadline_limited = effective_timeout < self.timeout_seconds
            request_dispatched = False
            async with httpx.AsyncClient(
                base_url=self.base_url,
                timeout=effective_timeout,
                transport=self._transport,
                trust_env=False,
            ) as client:
                request_dispatched = True
                async with asyncio.timeout(effective_timeout):
                    response = await client.request(method, path, json=json)
                response.raise_for_status()
                payload = response.json()
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            attempt = record("failed", category="local_model_unavailable")
            raise OllamaLocalError(
                "Unable to communicate with local Ollama",
                category="local_model_unavailable", attempts=(attempt,),
            ) from exc
        except httpx.TimeoutException as exc:
            attempt = record(
                "remote_outcome_unknown" if method == "POST" else "failed",
                category="local_model_timeout",
            )
            raise OllamaLocalError(
                "Local Ollama request timed out", category="local_model_timeout",
                remote_outcome_unknown=(method == "POST"), attempts=(attempt,),
            ) from exc
        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code
            category = _local_http_category(status_code)
            request_id = _local_request_id(exc.response.headers)
            attempt = record(
                "failed", category=category, status_code=status_code,
                request_id=request_id,
            )
            raise OllamaLocalError(
                f"Local Ollama returned HTTP {status_code}",
                category=category, status_code=status_code,
                remote_outcome_unknown=(method == "POST" and status_code == 408),
                attempts=(attempt,),
            ) from exc
        except (httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError) as exc:
            attempt = record(
                "remote_outcome_unknown" if method == "POST" else "failed",
                category="local_transport_error",
            )
            raise OllamaLocalError(
                "Unable to communicate with local Ollama",
                category="local_transport_error",
                remote_outcome_unknown=(method == "POST"), attempts=(attempt,),
            ) from exc
        except httpx.PoolTimeout as exc:
            attempt = record("failed", category="local_pool_timeout")
            raise OllamaLocalError(
                "Local Ollama request queue timed out",
                category="local_pool_timeout", attempts=(attempt,),
            ) from exc
        except TimeoutError as exc:
            category = (
                "task_deadline_exceeded"
                if deadline_limited
                else "local_model_timeout"
            )
            attempt = record(
                "remote_outcome_unknown"
                if method == "POST" and request_dispatched
                else "failed",
                category=category,
            )
            raise OllamaLocalError(
                "Local Ollama request deadline exceeded",
                category=category,
                remote_outcome_unknown=(method == "POST" and request_dispatched),
                attempts=(attempt,),
            ) from exc
        except httpx.HTTPError as exc:
            attempt = record("failed", category="local_transport_error")
            raise OllamaLocalError(
                "Unable to communicate with local Ollama",
                category="local_transport_error", attempts=(attempt,),
            ) from exc
        except ValueError as exc:
            attempt = record(
                "invalid_response", category="invalid_response",
                status_code=response.status_code if response else None,
                request_id=_local_request_id(response.headers) if response else None,
            )
            raise OllamaLocalError(
                "Local Ollama returned an invalid response",
                category="invalid_response", attempts=(attempt,),
            ) from exc
        if not isinstance(payload, dict):
            attempt = record(
                "invalid_response", category="invalid_response",
                status_code=response.status_code if response else None,
                request_id=_local_request_id(response.headers) if response else None,
            )
            raise OllamaLocalError(
                "Local Ollama returned an invalid JSON document",
                category="invalid_response", attempts=(attempt,),
            )
        attempt = record(
            "response_received", status_code=response.status_code if response else None,
            request_id=_local_request_id(response.headers) if response else None,
        )
        return payload, attempt


def _ollama_response_format(
    response_format: dict[str, Any] | str | None,
) -> dict[str, Any] | str | None:
    """Translate common chat JSON formats to Ollama's native ``format`` field."""
    if response_format is None:
        return None
    if isinstance(response_format, str):
        if response_format.casefold() == "json":
            return "json"
        raise ValueError("Ollama response format string must be 'json'")
    if not isinstance(response_format, dict):
        raise ValueError("Ollama response format must be a JSON object or 'json'")
    if response_format == {"type": "json_object"}:
        return "json"
    # Ollama accepts a JSON Schema object directly.  A defensive copy avoids
    # mutating ModelRequest data and makes unsupported format wrappers explicit.
    if response_format.get("type") == "object" and "properties" in response_format:
        return dict(response_format)
    if response_format.get("type") == "json_schema":
        schema = response_format.get("json_schema")
        if isinstance(schema, dict) and isinstance(schema.get("schema"), dict):
            return dict(schema["schema"])
    raise ValueError("Unsupported Ollama response format")


def _optional_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class OllamaLocalLLM(BaseLLM):
    """T3 tier adapter: OllamaLocalClient behind the provider-neutral boundary."""

    provider = "ollama"

    def __init__(
        self,
        *,
        model: str = "deepseek-r1:1.5b",
        base_url: str = DEFAULT_OLLAMA_BASE_URL,
        timeout_seconds: float = 90.0,
        response_limit: int = 6000,
        num_gpu: int = 0,
        num_thread: int = 0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.model = model
        self.num_gpu = num_gpu
        self.num_thread = num_thread
        self.client = OllamaLocalClient(
            base_url=base_url,
            timeout_seconds=timeout_seconds,
            response_limit=response_limit,
            num_gpu=num_gpu,
            num_thread=num_thread,
            transport=transport,
        )

    @property
    def capabilities(self) -> LLMCapabilities:
        """Expose only controls actually forwarded to the local runner."""
        return LLMCapabilities(
            structured_json=True,
            reasoning_efforts=frozenset({"off"}),
            local_only=True,
        )

    def checkpoint_identity(self) -> dict[str, Any]:
        """Expose local model and generation settings without raw endpoint data."""
        return {
            "provider": "ollama",
            "model": self.model,
            "endpoint_sha256": hashlib.sha256(
                self.client.base_url.encode("utf-8")
            ).hexdigest(),
            "timeout_seconds": self.client.timeout_seconds,
            "response_limit": self.client.response_limit,
            "num_gpu": self.num_gpu,
            "num_thread": self.num_thread,
            "capabilities": {
                "structured_json": self.capabilities.structured_json,
                "reasoning_efforts": sorted(self.capabilities.reasoning_efforts or ()),
                "local_only": self.capabilities.local_only,
            },
        }

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        system_prompt = str(kwargs.pop("system_prompt", ""))
        max_tokens = int(kwargs.pop("max_tokens", 192))
        temperature = float(kwargs.pop("temperature", 0.0))
        response_format = kwargs.pop("response_format", None)
        generation = await self.client.generate(
            model=self.model,
            system_prompt=system_prompt,
            prompt=prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            response_format=response_format,
        )
        return generation.text

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        system_prompt = str(kwargs.pop("system_prompt", ""))
        max_tokens = int(kwargs.pop("max_tokens", 192))
        temperature = float(kwargs.pop("temperature", 0.0))
        response_format = kwargs.pop("response_format", None)
        generation = await self.client.generate(
            model=self.model,
            system_prompt=system_prompt,
            prompt=prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            response_format=response_format,
        )
        return LLMResponse(
            text=generation.text,
            usage=LLMUsage(
                prompt_tokens=generation.prompt_tokens,
                completion_tokens=generation.completion_tokens,
            ),
            request_id=generation.request_id,
            provider_attempts=generation.provider_attempts,
        )


def _local_http_category(status_code: int) -> str:
    if status_code == 404:
        return "model_not_found"
    if status_code in {401, 403, 402}:
        return "auth_or_quota"
    if status_code == 429:
        return "rate_limited"
    if status_code == 408:
        return "timeout"
    if 500 <= status_code <= 599:
        return "server_error"
    if 400 <= status_code <= 499:
        return "provider_rejected"
    return "local_model_unavailable"


def _local_request_id(headers: httpx.Headers) -> str | None:
    for name in ("x-request-id", "request-id", "x-correlation-id"):
        value = headers.get(name)
        if value and re.fullmatch(r"[A-Za-z0-9._:/-]{1,200}", value):
            return value
    return None


__all__ = [
    "DEFAULT_OLLAMA_BASE_URL",
    "OllamaGeneration",
    "OllamaLocalClient",
    "OllamaLocalError",
    "OllamaModelInfo",
    "OllamaLocalLLM",
    "validate_ollama_base_url",
]
