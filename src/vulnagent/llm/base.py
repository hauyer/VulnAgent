"""Provider-neutral LLM interface and public metering values."""

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, ClassVar


@dataclass(frozen=True, slots=True)
class LLMUsage:
    """Provider-reported token counts plus an optional cost estimate."""

    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    cached_prompt_tokens: int | None = None
    cost: float | None = None
    currency: str | None = None
    cost_is_estimate: bool = False

    @property
    def available(self) -> bool:
        """Return whether the provider supplied any standard token count."""

        return any(
            value is not None
            for value in (
                self.prompt_tokens,
                self.completion_tokens,
                self.total_tokens,
            )
        )


@dataclass(frozen=True, slots=True)
class LLMProviderAttempt:
    """Safe operational record for one HTTP request attempt."""

    attempt: int
    status: str
    started_at: str
    ended_at: str
    duration_ms: int
    status_code: int | None = None
    error_category: str | None = None
    retry_delay_ms: int | None = None
    request_id: str | None = None


def provider_attempt_dicts(attempts: Any) -> list[dict[str, Any]]:
    """Serialize real provider-attempt records without inventing outcomes.

    Accepts ``LLMProviderAttempt`` dataclasses (or already-serialized mappings)
    and returns plain dictionaries safe for public traces and the runner's
    attempt counter. Missing/unknown data stays an empty list so callers can
    distinguish "no attempt evidence" from a synthesized successful attempt.
    """

    records: list[dict[str, Any]] = []
    for item in attempts or ():
        if isinstance(item, dict):
            records.append(dict(item))
        elif hasattr(item, "__dataclass_fields__"):
            records.append(asdict(item))
    return records


@dataclass(frozen=True, slots=True)
class LLMToolCall:
    """One structured tool invocation requested by the model."""

    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    raw_arguments: str = ""


@dataclass(frozen=True, slots=True)
class LLMToolDefinition:
    """Provider-neutral JSON-schema definition for one callable tool."""

    name: str
    description: str
    parameters: dict[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}},
    )


@dataclass(frozen=True, slots=True)
class LLMMessage:
    """One append-only chat message for native multi-turn sessions."""

    role: str
    content: str = ""
    tool_calls: tuple[LLMToolCall, ...] = ()
    tool_call_id: str | None = None
    name: str | None = None

    def __post_init__(self) -> None:
        if self.role not in {"system", "user", "assistant", "tool"}:
            raise ValueError(f"unsupported LLMMessage role: {self.role!r}")


@dataclass(frozen=True, slots=True)
class LLMCapabilities:
    """Declared model controls used by internal purpose-aware routing."""

    structured_json: bool | None = None
    reasoning_efforts: frozenset[str] | None = None
    local_only: bool | None = None
    native_tool_calling: bool | None = None


@dataclass(frozen=True, slots=True)
class LLMResponse:
    """Assistant text paired with non-sensitive operational metadata."""

    text: str
    usage: LLMUsage = LLMUsage()
    request_id: str | None = None
    provider_attempts: tuple[LLMProviderAttempt, ...] = ()
    content_is_final: bool = True
    # Provider-reported backend configuration fingerprint, when available.
    # This is not a model-weight digest and must never be stored as one.
    provider_fingerprint: str | None = None
    finish_reason: str | None = None
    tool_calls: tuple[LLMToolCall, ...] = ()
    #: Number of bounded ``max_tokens`` upgrades issued because a reasoning
    #: model hit ``finish_reason=length`` before emitting final content.
    reasoning_token_escalation: int = 0


@dataclass(frozen=True, slots=True)
class LLMPricing:
    """Versioned per-million-token rates used only for cost estimates."""

    input_per_million: float
    output_per_million: float
    currency: str
    cached_input_per_million: float | None = None
    source_url: str | None = None
    effective_date: str | None = None
    rate_label: str | None = None

    def __post_init__(self) -> None:
        rates = (
            self.input_per_million,
            self.output_per_million,
            self.cached_input_per_million,
        )
        if any(rate is not None and rate < 0 for rate in rates):
            raise ValueError("LLM pricing rates must be non-negative")
        if not self.currency.strip():
            raise ValueError("LLM pricing currency is required")

    def estimate(self, usage: LLMUsage) -> float | None:
        """Estimate one call cost; return unavailable for incomplete usage."""

        if usage.prompt_tokens is None or usage.completion_tokens is None:
            return None
        cached = min(
            usage.cached_prompt_tokens or 0,
            usage.prompt_tokens,
        )
        uncached = usage.prompt_tokens - cached
        cached_rate = (
            self.cached_input_per_million
            if self.cached_input_per_million is not None
            else self.input_per_million
        )
        return (
            uncached * self.input_per_million
            + cached * cached_rate
            + usage.completion_tokens * self.output_per_million
        ) / 1_000_000


class BaseLLM(ABC):
    """Provider-independent language model interface."""

    # Stable, credential-free provider identity for run manifests and audit
    # records. Concrete adapters override this rather than exposing a class name.
    provider: ClassVar[str] = "unknown"

    @abstractmethod
    async def generate(self, prompt: str, **kwargs: Any) -> str: ...

    @property
    def capabilities(self) -> LLMCapabilities:
        """Return declared capabilities, unknown for legacy injected adapters."""
        return LLMCapabilities()

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        """Generate text with a backward-compatible unavailable-usage value."""

        return LLMResponse(text=await self.generate(prompt, **kwargs))

    async def chat_with_tools(
        self,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolDefinition] = (),
        max_tokens: int = 1024,
        temperature: float = 0.0,
        response_format: dict[str, Any] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        """Native multi-turn chat with tool definitions; falls back to single-prompt."""
        sys_parts: list[str] = []
        body_parts: list[str] = []
        for msg in messages:
            if msg.role == "system":
                if msg.content:
                    sys_parts.append(msg.content)
            elif msg.role == "tool":
                label = msg.name or msg.tool_call_id or "tool"
                body_parts.append(f"[TOOL RESULT {label}]\n{msg.content}")
            else:
                if msg.content:
                    body_parts.append(f"[{msg.role.upper()}]\n{msg.content}")
        call_kwargs: dict[str, Any] = {
            "max_tokens": max_tokens,
            "temperature": temperature,
            **kwargs,
        }
        if sys_parts:
            call_kwargs["system_prompt"] = "\n\n".join(sys_parts)
        if response_format is not None:
            call_kwargs["response_format"] = response_format
        prompt_text = "\n\n".join(body_parts).strip() or "Proceed."
        return await self.generate_with_usage(prompt_text, **call_kwargs)


_PROVIDER_IDENTITY_ALIASES = {
    "deepseekadapter": "deepseek",
    "glmadapter": "glm",
    "kimiadapter": "kimi",
    "ollamalocalllm": "ollama",
    "ollama-light": "ollama",
}


def normalize_provider_identity(value: str | None) -> str:
    """Normalize provider aliases and legacy adapter class names for records."""

    normalized = str(value or "").strip().casefold().replace("_", "-")
    return _PROVIDER_IDENTITY_ALIASES.get(normalized, normalized)


def llm_provider_identity(model: BaseLLM | None) -> str:
    """Return the configured provider key without exposing endpoint secrets."""

    if model is None:
        return "unavailable"
    provider = normalize_provider_identity(getattr(model, "provider", ""))
    if provider and provider != "unknown":
        return provider
    return normalize_provider_identity(type(model).__name__) or "unknown"
