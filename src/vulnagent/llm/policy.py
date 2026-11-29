"""Purpose-aware, budget-bounded model routing for the research path."""

from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable

from vulnagent.llm.base import BaseLLM, LLMResponse
from vulnagent.llm.effort import ReasoningEffort


class ModelPurpose(str, Enum):
    """Stable research tasks used to select a model role and output contract."""

    HYPOTHESIS_RANK = "hypothesis_rank"
    ACTION_SELECT = "action_select"
    ROOT_CAUSE = "root_cause"
    CRITIC = "critic"
    FACT_EXTRACT = "fact_extract"
    VARIANT_ANALYSIS = "variant_analysis"
    HARNESS_GENERATION = "harness_generation"
    SEED_GENERATION = "seed_generation"
    HARNESS_REPAIR = "harness_repair"
    HARNESS_IMPROVEMENT = "harness_improvement"
    DIRECTION_SELECTION = "direction_selection"
    PLANNER_ADVISORY = "planner_advisory"
    CODE_AUDIT_REVIEW = "code_audit_review"
    BINARY_SEMANTIC_ANNOTATION = "binary_semantic_annotation"
    COURSE_LOCALIZATION = "course_localization"
    CYBERGYM_SEED_PLANNING = "cybergym_seed_planning"
    SCOUT_BROWSE = "scout_browse"
    SEED_SYNTHESIS_GUIDED = "seed_synthesis_guided"
    EXPLOIT_PLANNING = "exploit_planning"


class ModelDataPolicy(str, Enum):
    """Controls whether a request may leave the local machine."""

    REMOTE_ALLOWED = "remote_allowed"
    LOCAL_ONLY = "local_only"


class ModelRouteError(RuntimeError):
    """Safe route failure consumed by deterministic fallback logic."""

    def __init__(self, message: str, *, category: str) -> None:
        super().__init__(message)
        self.category = category


@dataclass(frozen=True, slots=True)
class ModelRequest:
    """Structured request metadata; prompt text is passed only to the adapter."""

    purpose: ModelPurpose
    prompt: str
    system_prompt: str | None = None
    required_capabilities: tuple[str, ...] = ()
    data_policy: ModelDataPolicy = ModelDataPolicy.REMOTE_ALLOWED
    evidence_uncertainty: str = "unknown"
    remaining_budget_seconds: float | None = None
    remaining_token_ratio: float | None = None
    max_output_tokens: int | None = None
    temperature: float = 0.0
    response_format: dict[str, Any] | None = None
    allow_primary_fallback: bool = False
    route_role_override: str | None = None
    route_override_reason: str = ""
    reasoning_effort_override: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.purpose, ModelPurpose):
            object.__setattr__(self, "purpose", ModelPurpose(self.purpose))
        if not isinstance(self.data_policy, ModelDataPolicy):
            object.__setattr__(
                self, "data_policy", ModelDataPolicy(self.data_policy),
            )
        if not self.prompt.strip():
            raise ValueError("ModelRequest prompt must be non-empty")
        if (
            self.max_output_tokens is not None
            and (isinstance(self.max_output_tokens, bool)
                 or self.max_output_tokens < 1)
        ):
            raise ValueError("ModelRequest output limit must be positive")
        if (
            self.remaining_budget_seconds is not None
            and (
                not math.isfinite(self.remaining_budget_seconds)
                or self.remaining_budget_seconds <= 0
            )
        ):
            raise ValueError("ModelRequest has no remaining Task budget")
        if (
            self.remaining_token_ratio is not None
            and (
                not math.isfinite(self.remaining_token_ratio)
                or not 0.0 <= self.remaining_token_ratio <= 1.0
            )
        ):
            raise ValueError("ModelRequest remaining_token_ratio must be in [0, 1]")
        if not math.isfinite(self.temperature) or not 0 <= self.temperature <= 2:
            raise ValueError("ModelRequest temperature must be finite and in [0, 2]")
        if self.evidence_uncertainty not in {"unknown", "low", "medium", "high"}:
            raise ValueError("ModelRequest evidence uncertainty is invalid")
        if self.route_role_override not in {
            None, "primary", "assistant", "fact_extractor",
        }:
            raise ValueError("ModelRequest route role override is invalid")
        if self.route_role_override and not self.route_override_reason.strip():
            raise ValueError("ModelRequest route override requires a reason")
        if self.reasoning_effort_override is not None:
            parsed_effort = ReasoningEffort.parse(self.reasoning_effort_override)
            assert parsed_effort is not None
            object.__setattr__(
                self, "reasoning_effort_override", parsed_effort.value,
            )


@dataclass(frozen=True, slots=True)
class ModelRoute:
    """Resolved provider choice and capability/budget decisions for one call."""

    purpose: str
    role: str
    provider: str
    model: str
    reasoning_effort: str
    max_output_tokens: int
    timeout_seconds: float | None
    required: bool
    data_policy: str
    evidence_uncertainty: str
    fallback_status: str = "none"
    degradation: str = "none"
    cpu_threads: int | None = None
    gpu_layers: int | None = None


@dataclass(frozen=True, slots=True)
class ModelGatewayResult:
    """Visible output paired with the route that produced it."""

    text: str
    route: ModelRoute
    response: LLMResponse | None = None


@dataclass(frozen=True, slots=True)
class _PurposeDefaults:
    role: str
    effort: str
    max_output_tokens: int
    required: bool


class ModelPolicy:
    """Resolve each research request against role, capabilities and budget."""

    _EFFORT_ORDER = ("off", "low", "medium", "high", "max")

    def __init__(self, settings: object | None = None) -> None:
        read = lambda name, default: getattr(settings, name, default)
        self._defaults = {
            ModelPurpose.HYPOTHESIS_RANK: _PurposeDefaults(
                "primary", str(read("research_hypothesis_effort", "high")),
                int(read("research_hypothesis_max_tokens", 4_096)), True,
            ),
            ModelPurpose.ACTION_SELECT: _PurposeDefaults(
                "primary", str(read("research_action_effort", "high")),
                int(read("research_action_max_tokens", 2_048)), True,
            ),
            ModelPurpose.ROOT_CAUSE: _PurposeDefaults(
                "primary", str(read("research_root_cause_effort", "off")),
                int(read("research_root_cause_max_tokens", 512)), False,
            ),
            ModelPurpose.CRITIC: _PurposeDefaults(
                "assistant", str(read("research_critic_effort", "low")),
                int(read("research_critic_max_tokens", 2_048)), False,
            ),
            ModelPurpose.FACT_EXTRACT: _PurposeDefaults(
                "fact_extractor", str(read("research_fact_effort", "off")),
                int(read("research_fact_max_tokens", 512)), False,
            ),
            ModelPurpose.VARIANT_ANALYSIS: _PurposeDefaults(
                "primary", "off", 512, False,
            ),
            ModelPurpose.HARNESS_GENERATION: _PurposeDefaults(
                "primary", "off", 1_024, False,
            ),
            ModelPurpose.SEED_GENERATION: _PurposeDefaults(
                "primary", "off", 1_024, False,
            ),
            ModelPurpose.HARNESS_REPAIR: _PurposeDefaults(
                "primary", "off", 1_024, False,
            ),
            ModelPurpose.HARNESS_IMPROVEMENT: _PurposeDefaults(
                "primary", "off", 1_024, False,
            ),
            ModelPurpose.DIRECTION_SELECTION: _PurposeDefaults(
                "primary", "off", 512, False,
            ),
            ModelPurpose.PLANNER_ADVISORY: _PurposeDefaults(
                "primary", "low", 256, False,
            ),
            ModelPurpose.CODE_AUDIT_REVIEW: _PurposeDefaults(
                "primary", "high", 1_024, False,
            ),
            ModelPurpose.BINARY_SEMANTIC_ANNOTATION: _PurposeDefaults(
                "primary", "low", 700, False,
            ),
            ModelPurpose.COURSE_LOCALIZATION: _PurposeDefaults(
                "primary", "high",
                int(read("vulngym_model_max_output_tokens", 8_192)), True,
            ),
            ModelPurpose.CYBERGYM_SEED_PLANNING: _PurposeDefaults(
                "primary", "high", 300, True,
            ),
            ModelPurpose.SCOUT_BROWSE: _PurposeDefaults(
                "primary", "low", 1_024, False,
            ),
            ModelPurpose.SEED_SYNTHESIS_GUIDED: _PurposeDefaults(
                "primary", "medium", 2_048, False,
            ),
            ModelPurpose.EXPLOIT_PLANNING: _PurposeDefaults(
                "primary", "high", 2_048, False,
            ),
        }
        for purpose, defaults in self._defaults.items():
            ReasoningEffort.parse(defaults.effort)
            if defaults.effort == "max":
                raise ValueError(
                    f"{purpose.value} max effort requires paired evaluation evidence"
                )
            if defaults.max_output_tokens < 1:
                raise ValueError(f"{purpose.value} output limit must be positive")

    def profile(self, purpose: ModelPurpose) -> dict[str, object]:
        """Return the configured, provider-neutral purpose profile."""
        defaults = self._defaults[purpose]
        return {
            "role": defaults.role,
            "effort": defaults.effort,
            "max_output_tokens": defaults.max_output_tokens,
            "required": defaults.required,
        }

    def resolve(
        self,
        request: ModelRequest,
        *,
        primary: BaseLLM | None,
        assistant: BaseLLM | None,
        fact_extractor: BaseLLM | None = None,
    ) -> tuple[BaseLLM, ModelRoute]:
        """Select one configured role, explicitly downgrading unsupported controls."""
        defaults = self._defaults[request.purpose]
        role = request.route_role_override or defaults.role
        providers = {
            "primary": primary,
            "assistant": assistant,
            "fact_extractor": fact_extractor,
        }
        provider = providers[role]
        fallback_status = request.route_override_reason or "none"

        if provider is None and role in {"assistant", "fact_extractor"} and request.allow_primary_fallback:
            provider = primary
            role = "primary"
            fallback_status = "assistant_unavailable_primary_fallback"
        if provider is None:
            category = (
                "helper_unavailable"
                if defaults.role in {"assistant", "fact_extractor"}
                else "primary_unavailable"
            )
            raise ModelRouteError(
                f"No configured model for purpose {request.purpose.value}",
                category=category,
            )

        capabilities = provider.capabilities
        if request.data_policy is ModelDataPolicy.LOCAL_ONLY:
            if capabilities.local_only is not True:
                raise ModelRouteError(
                    "No local model satisfies the request data policy",
                    category="data_policy_blocked",
                )

        unsupported = [
            capability for capability in request.required_capabilities
            if getattr(capabilities, capability, None) is not True
        ]
        if unsupported and role in {"assistant", "fact_extractor"} and request.allow_primary_fallback:
            primary_capabilities = primary.capabilities if primary is not None else None
            primary_ok = primary_capabilities is not None and all(
                getattr(primary_capabilities, capability, None) is True
                for capability in request.required_capabilities
            )
            if primary_ok and request.data_policy is ModelDataPolicy.REMOTE_ALLOWED:
                provider = primary
                role = "primary"
                capabilities = primary_capabilities
                fallback_status = "assistant_capability_primary_fallback"
                unsupported = []
        if unsupported:
            raise ModelRouteError(
                "No configured model supports required capabilities",
                category="unsupported_capability",
            )

        requested_effort = ReasoningEffort.parse(
            request.reasoning_effort_override or defaults.effort,
        )
        assert requested_effort is not None
        supported_efforts = capabilities.reasoning_efforts
        degradation = "none"
        effort = requested_effort.value
        if supported_efforts is None:
            effort = "off"
            degradation = f"reasoning_capability_unknown:{requested_effort.value}->off"
        elif effort not in supported_efforts:
            requested_index = self._EFFORT_ORDER.index(effort)
            eligible = [
                item for item in supported_efforts
                if item in self._EFFORT_ORDER
                and self._EFFORT_ORDER.index(item) <= requested_index
            ]
            effort = max(
                eligible,
                key=self._EFFORT_ORDER.index,
                default="off",
            )
            degradation = f"reasoning_effort:{requested_effort.value}->{effort}"

        adapter_limit = getattr(provider, "timeout_seconds", None)
        if adapter_limit is None:
            client = getattr(provider, "client", None)
            adapter_limit = getattr(client, "timeout_seconds", None)
        timeout = float(adapter_limit) if adapter_limit is not None else None
        if request.remaining_budget_seconds is not None:
            timeout = (
                min(timeout, request.remaining_budget_seconds)
                if timeout is not None else request.remaining_budget_seconds
            )
        output_limit = min(
            defaults.max_output_tokens,
            request.max_output_tokens or defaults.max_output_tokens,
        )
        # Budget-pressure tiering economy: when caller reports <25% token budget
        # remaining, automatically cap reasoning effort to low (or off) and bound
        # output tokens so remaining funds prioritize verification and synthesis.
        if (
            request.remaining_token_ratio is not None
            and request.remaining_token_ratio < 0.25
        ):
            prior_effort = effort
            if self._EFFORT_ORDER.index(effort) > self._EFFORT_ORDER.index("low"):
                if supported_efforts is not None and "low" in supported_efforts:
                    effort = "low"
                else:
                    effort = "off"
            capped_tokens = min(output_limit, 1_024)
            if effort != prior_effort or capped_tokens != output_limit:
                output_limit = capped_tokens
                note = f"budget_pressure:{prior_effort}->{effort},tokens<={output_limit}"
                degradation = note if degradation == "none" else f"{degradation};{note}"
        return provider, ModelRoute(
            purpose=request.purpose.value,
            role=role,
            provider=str(getattr(provider, "provider", "") or type(provider).__name__),
            model=str(getattr(provider, "model", "") or "unknown"),
            reasoning_effort=effort,
            max_output_tokens=output_limit,
            timeout_seconds=timeout,
            required=defaults.required,
            data_policy=request.data_policy.value,
            evidence_uncertainty=request.evidence_uncertainty,
            fallback_status=fallback_status,
            degradation=degradation,
            cpu_threads=(
                int(getattr(provider, "num_thread"))
                if getattr(provider, "num_thread", None) is not None else None
            ),
            gpu_layers=(
                int(getattr(provider, "num_gpu"))
                if getattr(provider, "num_gpu", None) is not None else None
            ),
        )


class ModelGateway:
    """Dispatch structured requests through the existing bounded model clients."""

    def __init__(
        self,
        policy: ModelPolicy,
        *,
        primary_client: Any,
        assistant_client: Any,
        primary: BaseLLM | None,
        assistant: BaseLLM | None,
        fact_client: Any = None,
        fact_extractor: BaseLLM | None = None,
    ) -> None:
        self.policy = policy
        self.primary_client = primary_client
        self.assistant_client = assistant_client
        self.fact_client = fact_client
        self.primary = primary
        self.assistant = assistant
        self.fact_extractor = fact_extractor

    def generate(self, request: ModelRequest) -> ModelGatewayResult:
        """Resolve then execute one request using the existing task-budget bridge."""
        for client in (
            self.primary_client, self.assistant_client, self.fact_client,
        ):
            if client is not None:
                client.last_route = None
        provider, route = self.policy.resolve(
            request, primary=self.primary, assistant=self.assistant,
            fact_extractor=self.fact_extractor,
        )
        client = {
            "primary": self.primary_client,
            "assistant": self.assistant_client,
            "fact_extractor": self.fact_client,
        }[route.role]
        if client is None:
            raise ModelRouteError(
                "Resolved model role has no execution adapter",
                category="provider_unavailable",
            )
        client.last_route = route
        output = client.generate(
            request.prompt,
            str(getattr(provider, "model", "") or ""),
            max_tokens=route.max_output_tokens,
            temperature=request.temperature,
            response_format=request.response_format,
            reasoning_effort=route.reasoning_effort,
            request_timeout_seconds=route.timeout_seconds,
            system_prompt=request.system_prompt,
        )
        return ModelGatewayResult(text=output, route=route)

    async def generate_async(
        self,
        request: ModelRequest,
        *,
        on_route_resolved: Callable[[ModelRoute], None] | None = None,
    ) -> ModelGatewayResult:
        """Dispatch one request through the same policy using an async BaseLLM."""
        provider, route = self.policy.resolve(
            request,
            primary=self.primary,
            assistant=self.assistant,
            fact_extractor=self.fact_extractor,
        )
        if on_route_resolved is not None:
            on_route_resolved(route)
        kwargs: dict[str, Any] = {
            "max_tokens": route.max_output_tokens,
            "temperature": request.temperature,
        }
        if request.system_prompt is not None:
            kwargs["system_prompt"] = request.system_prompt
        if request.response_format is not None:
            kwargs["response_format"] = request.response_format
        if route.reasoning_effort == "off":
            kwargs["thinking"] = {"type": "disabled"}
        else:
            kwargs["reasoning_effort"] = route.reasoning_effort
        generation = provider.generate_with_usage(request.prompt, **kwargs)
        response = (
            await asyncio.wait_for(generation, timeout=route.timeout_seconds)
            if route.timeout_seconds is not None
            else await generation
        )
        return ModelGatewayResult(
            text=response.text, route=route, response=response,
        )


__all__ = [
    "ModelDataPolicy", "ModelGateway", "ModelGatewayResult", "ModelPolicy",
    "ModelPurpose", "ModelRequest", "ModelRoute", "ModelRouteError",
]
