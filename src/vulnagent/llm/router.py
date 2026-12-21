"""LLM provider registry with research model tiers (section 6.6)."""

from datetime import datetime, timezone

from vulnagent.llm.base import BaseLLM, LLMPricing
from vulnagent.llm.mock import MockLLM
from vulnagent.llm.ollama_local import OllamaLocalLLM
from vulnagent.llm.openai_compatible import (
    DeepSeekAdapter,
    GLMAdapter,
    KimiAdapter,
    OpenAICompatibleLLM,
)
from vulnagent.llm.remote_policy import RemoteCallPolicy
from vulnagent.llm.spend_ledger import SpendLedger, SpendQuota, day_scope
from vulnagent.settings import Settings


class ModelTier(str):
    """Research model tiers (section 6.6): T1 reasoner, T2 standard, T3 local."""

    T1 = "T1"
    T2 = "T2"
    T3 = "T3"


class LLMRouter:
    """Resolve configured providers without exposing vendors to business code."""

    def __init__(self) -> None:
        self._providers: dict[str, BaseLLM] = {"mock": MockLLM()}
        self._required_settings = {
            "deepseek": "DEEPSEEK_API_KEY",
            "glm": "GLM_API_KEY",
            "kimi": "KIMI_API_KEY",
        }
        self._reasoner: str = "mock"
        self._default: str = "mock"
        self._local: str | None = None

    @classmethod
    def from_settings(cls, settings: Settings) -> "LLMRouter":
        """Register configured providers while keeping missing keys explicit.

        Every remote provider is created with the configured authorization policy
        and the persistent spend ledger, so a disabled master switch or an
        exhausted budget stops the request at the adapter's send boundary instead
        of only hiding the menu entry that would have enabled it.
        """
        router = cls()
        policy = RemoteCallPolicy.from_settings(settings)
        ledger: SpendLedger | None = None
        scopes: list[str] = []
        # With every remote operation closed no request can be sent, so opening
        # (and thereby creating) a spend database at startup would be noise.
        remote_possible = any(bool(getattr(settings, name, False)) for name in (
            "remote_model_calls_enabled",
            "remote_embedding_enabled",
            "remote_rerank_enabled",
        )) or bool(settings.escalation_api_key)
        escalation_scope = "escalation:strong-reasoner"
        if remote_possible and bool(getattr(settings, "model_budget_enforced", True)):
            ledger = SpendLedger.from_settings(settings)
            scopes = ["account:local-gateway", day_scope()]
            if settings.escalation_api_key:
                ledger.ensure_quota(SpendQuota(
                    scope=escalation_scope,
                    calls=settings.escalation_request_budget,
                    bytes=None,
                    tokens=settings.escalation_token_budget,
                ))
        remote_controls = {
            "remote_policy": policy,
            "spend_ledger": ledger,
            "spend_scopes": scopes,
            "spend_metadata": {"component": "llm_router"},
            "require_usage_reporting": bool(
                getattr(settings, "model_require_usage_reporting", True)),
        }
        if settings.deepseek_api_key:
            router.register(
                "deepseek",
                DeepSeekAdapter(
                    api_key=settings.deepseek_api_key,
                    base_url=settings.deepseek_base_url,
                    model=settings.deepseek_model,
                    timeout_seconds=settings.deepseek_timeout_seconds,
                    max_concurrency=settings.llm_max_concurrency,
                    circuit_failure_threshold=settings.llm_circuit_failure_threshold,
                    circuit_cooldown_seconds=settings.llm_circuit_cooldown_seconds,
                    pricing=_deepseek_pricing(settings),
                    **remote_controls,
                ),
            )
        if settings.glm_api_key:
            router.register(
                "glm",
                GLMAdapter(
                    api_key=settings.glm_api_key,
                    base_url=settings.glm_base_url,
                    model=settings.glm_model,
                    timeout_seconds=settings.llm_timeout_seconds,
                    max_concurrency=settings.llm_max_concurrency,
                    circuit_failure_threshold=settings.llm_circuit_failure_threshold,
                    circuit_cooldown_seconds=settings.llm_circuit_cooldown_seconds,
                    pricing=_pricing(
                        input_rate=settings.glm_input_cost_per_million,
                        cached_rate=settings.glm_cached_input_cost_per_million,
                        output_rate=settings.glm_output_cost_per_million,
                        currency=settings.glm_cost_currency,
                        source_url="https://docs.bigmodel.cn/cn/guide/start/pricing",
                        rate_label="standard_pay_as_you_go",
                    ),
                    **remote_controls,
                ),
            )
        if settings.kimi_api_key:
            router.register(
                "kimi",
                KimiAdapter(
                    api_key=settings.kimi_api_key,
                    base_url=settings.kimi_base_url,
                    model=settings.kimi_model,
                    timeout_seconds=settings.llm_timeout_seconds,
                    max_concurrency=settings.llm_max_concurrency,
                    circuit_failure_threshold=settings.llm_circuit_failure_threshold,
                    circuit_cooldown_seconds=settings.llm_circuit_cooldown_seconds,
                    pricing=_pricing(
                        input_rate=settings.kimi_input_cost_per_million,
                        cached_rate=settings.kimi_cached_input_cost_per_million,
                        output_rate=settings.kimi_output_cost_per_million,
                        currency=settings.kimi_cost_currency,
                        source_url="https://platform.kimi.com/docs/pricing/chat",
                        rate_label="standard_pay_as_you_go",
                    ),
                    **remote_controls,
                ),
            )
        if settings.escalation_api_key and settings.escalation_model and settings.escalation_base_url:
            # A DeepSeek-family escalation model on an OpenAI-compatible
            # gateway needs the same real ``enable_thinking`` switch as the
            # primary DeepSeek adapter; the generic base class only sends
            # ``thinking``/``reasoning_effort``, which this gateway ignores for
            # ``deepseek-v4.1-flash`` and leaves hidden thinking enabled.
            escalation_cls = (
                DeepSeekAdapter
                if str(settings.escalation_model).strip().lower().startswith("deepseek")
                else OpenAICompatibleLLM
            )
            router.register(
                "escalation",
                escalation_cls(
                    api_key=settings.escalation_api_key,
                    base_url=settings.escalation_base_url,
                    model=settings.escalation_model,
                    timeout_seconds=settings.escalation_timeout_seconds,
                    max_concurrency=settings.llm_max_concurrency,
                    circuit_failure_threshold=settings.llm_circuit_failure_threshold,
                    circuit_cooldown_seconds=settings.llm_circuit_cooldown_seconds,
                    remote_policy=policy,
                    spend_ledger=ledger,
                    spend_scopes=[*scopes, escalation_scope],
                    spend_metadata={"component": "escalation"},
                    require_usage_reporting=bool(
                        getattr(settings, "model_require_usage_reporting", True)),
                ),
            )
        # P2: register loopback Ollama providers whenever the active tier names
        # them. No API key is used. Two local sizes are supported so a beefier
        # model can take T1/T2 reasoning and a smaller one T3 triage without
        # paying for a hosted provider:
        #   "ollama"       -> reasoner_model (heavy, e.g. qwen2.5:7b)
        #   "ollama-light"-> ollama_qwen_model (light, e.g. qwen2.5:3b)
        active = {settings.llm_provider, settings.reasoner_provider, settings.local_model_provider}

        def _mk_local(
            model: str, *, timeout_seconds: float | None = None,
            base_url: str | None = None, helper: bool = False,
        ) -> OllamaLocalLLM:
            return OllamaLocalLLM(
                model=model,
                base_url=base_url or settings.ollama_base_url,
                timeout_seconds=(
                    timeout_seconds or settings.ollama_scan_timeout_seconds
                ),
                response_limit=settings.ollama_scan_response_limit,
                num_gpu=(
                    settings.research_helper_num_gpu
                    if helper else settings.ollama_scan_num_gpu
                ),
                num_thread=(
                    settings.research_helper_cpu_threads if helper else 0
                ),
            )

        if "ollama" in active:
            router.register(
                "ollama",
                _mk_local(settings.reasoner_model or settings.ollama_qwen_model),
            )
        if "ollama-light" in active:
            router.register(
                "ollama-light",
                _mk_local(settings.ollama_qwen_model),
            )
        if settings.research_critic_enabled:
            router.register(
                "research-assistant",
                _mk_local(
                    settings.research_assistant_model,
                    timeout_seconds=settings.research_assistant_timeout_seconds,
                    base_url=(settings.research_assistant_base_url or None),
                    helper=True,
                ),
            )
        if settings.research_fact_enabled:
            router.register(
                "research-fact",
                _mk_local(
                    settings.research_fact_model,
                    timeout_seconds=settings.research_fact_timeout_seconds,
                    base_url=(
                        settings.research_fact_base_url
                        or settings.research_assistant_base_url or None
                    ),
                    helper=True,
                ),
            )
        return router

    def register(self, name: str, provider: BaseLLM) -> None:
        self._providers[name] = provider

    def configure_tiers(
        self,
        *,
        reasoner: str = "mock",
        default: str = "mock",
        local: str | None = None,
    ) -> None:
        """Map research tiers to registered provider names (section 6.6).

        ``local`` may be a provider name (an OllamaLocalLLM instance) or
        the literal "ollama" to auto-create a local provider if available.
        """
        self._reasoner = self._resolve_tier(reasoner)
        self._default = self._resolve_tier(default)
        if local:
            if local == "ollama":
                self._local = "ollama"
                self._providers.setdefault("ollama", OllamaLocalLLM())
            else:
                self._local = self._resolve_tier(local)

    def _resolve_tier(self, name: str) -> str:
        normalized = name.strip().casefold()
        if normalized not in self._providers:
            raise KeyError(
                f"tier provider {name!r} is not registered; "
                f"available: {sorted(self._providers)}"
            )
        return normalized

    def get_tier(self, tier: str) -> BaseLLM:
        """Resolve a tier name (T1/T2/T3) to a concrete provider."""
        if tier == ModelTier.T1:
            return self.get(self._reasoner)
        if tier == ModelTier.T2:
            return self.get(self._default)
        if tier == ModelTier.T3:
            if self._local is None:
                raise ValueError(
                    "T3 (local) tier is not configured; set local_model_provider"
                )
            return self.get(self._local)
        raise ValueError(f"unknown tier {tier!r}")

    def tier_provider_name(self, tier: str) -> str:
        if tier == ModelTier.T1:
            return self._reasoner
        if tier == ModelTier.T2:
            return self._default
        if tier == ModelTier.T3:
            return self._local or ""
        raise ValueError(f"unknown tier {tier!r}")

    def get(self, name: str) -> BaseLLM:
        normalized = name.strip().casefold()
        try:
            return self._providers[normalized]
        except KeyError as exc:
            required = self._required_settings.get(normalized)
            if required is not None:
                raise ValueError(
                    f"LLM provider {normalized!r} is not configured; set {required}"
                ) from exc
            raise KeyError(f"Unknown LLM provider: {name}") from exc


def _pricing(
    *,
    input_rate: float | None,
    cached_rate: float | None,
    output_rate: float | None,
    currency: str,
    source_url: str,
    rate_label: str | None = None,
) -> LLMPricing | None:
    """Build pricing only when both billable standard rates are configured."""

    if input_rate is None or output_rate is None:
        return None
    return LLMPricing(
        input_per_million=input_rate,
        cached_input_per_million=cached_rate,
        output_per_million=output_rate,
        currency=currency,
        source_url=source_url,
        effective_date="2026-09-11",
        rate_label=rate_label,
    )


def _deepseek_pricing(
    settings: Settings, *, now: datetime | None = None
) -> LLMPricing | None:
    """Resolve DeepSeek pricing for the configured model family."""

    explicit = (
        settings.deepseek_input_cost_per_million,
        settings.deepseek_cached_input_cost_per_million,
        settings.deepseek_output_cost_per_million,
    )
    if any(value is not None for value in explicit):
        if explicit[0] is None or explicit[2] is None:
            raise ValueError(
                "custom DeepSeek pricing requires input and output rates"
            )
        return _pricing(
            input_rate=explicit[0],
            cached_rate=explicit[1],
            output_rate=explicit[2],
            currency=settings.deepseek_cost_currency,
            source_url="https://api-docs.deepseek.com/quick_start/pricing",
            rate_label="custom",
        )
    model_key = settings.deepseek_model.casefold().strip()
    if model_key in {"deepseek-chat", "deepseek-v3", "deepseek-v3.2"}:
        return LLMPricing(
            input_per_million=0.28,
            cached_input_per_million=0.028,
            output_per_million=0.42,
            currency="USD",
            source_url="https://api-docs.deepseek.com/quick_start/pricing",
            effective_date="2026-09-11",
            rate_label="deepseek_chat_standard",
        )
    if model_key in {"deepseek-reasoner", "deepseek-r1"}:
        return LLMPricing(
            input_per_million=0.55,
            cached_input_per_million=0.14,
            output_per_million=2.19,
            currency="USD",
            source_url="https://api-docs.deepseek.com/quick_start/pricing",
            effective_date="2026-09-11",
            rate_label="deepseek_reasoner_standard",
        )
    if model_key not in {
        "deepseek-flash",
        "deepseek-v4-flash",
        "deepseek-v4-flash-vision-exp",
    }:
        return None
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    peak = current.weekday() < 5 and (
        1 <= current.hour < 4 or 6 <= current.hour < 10
    )
    return LLMPricing(
        input_per_million=0.30 if peak else 0.15,
        cached_input_per_million=0.006 if peak else 0.003,
        output_per_million=1.20 if peak else 0.60,
        currency="USD",
        source_url="https://api-docs.deepseek.com/quick_start/pricing",
        effective_date="2026-09-11",
        rate_label="weekday_peak" if peak else "off_peak",
    )
