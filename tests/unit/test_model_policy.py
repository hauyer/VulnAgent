from __future__ import annotations

from typing import Any

import pytest

from vulnagent.llm.base import BaseLLM, LLMCapabilities
from vulnagent.llm.policy import (
    ModelDataPolicy,
    ModelGateway,
    ModelPolicy,
    ModelPurpose,
    ModelRequest,
    ModelRouteError,
)
from vulnagent.settings import Settings


class DeclaredModel(BaseLLM):
    def __init__(
        self,
        *,
        provider: str,
        model: str,
        efforts: frozenset[str] | None,
        structured_json: bool | None = True,
        local_only: bool | None = False,
        timeout_seconds: float = 60.0,
    ) -> None:
        self.provider = provider
        self.model = model
        self._capabilities = LLMCapabilities(
            structured_json=structured_json,
            reasoning_efforts=efforts,
            local_only=local_only,
        )
        self.timeout_seconds = timeout_seconds

    @property
    def capabilities(self) -> LLMCapabilities:
        return self._capabilities

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        return prompt


class CapturingClient:
    def __init__(self, response: str) -> None:
        self.response = response
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.last_route = None

    def generate(self, *args: Any, **kwargs: Any) -> str:
        self.calls.append((args, kwargs))
        return self.response


def test_profiles_are_purpose_specific_and_default_caps_are_bounded() -> None:
    policy = ModelPolicy(Settings(_env_file=None))

    assert policy.profile(ModelPurpose.HYPOTHESIS_RANK) == {
        "role": "primary", "effort": "high", "max_output_tokens": 4_096,
        "required": True,
    }
    assert policy.profile(ModelPurpose.COURSE_LOCALIZATION) == {
        "role": "primary", "effort": "high", "max_output_tokens": 8_192,
        "required": True,
    }
    assert policy.profile(ModelPurpose.ACTION_SELECT)["max_output_tokens"] == 2_048
    assert policy.profile(ModelPurpose.ROOT_CAUSE) == {
        "role": "primary", "effort": "off", "max_output_tokens": 512,
        "required": False,
    }
    assert policy.profile(ModelPurpose.CRITIC)["effort"] == "low"
    assert policy.profile(ModelPurpose.FACT_EXTRACT)["effort"] == "off"
    for purpose in (
        ModelPurpose.VARIANT_ANALYSIS,
        ModelPurpose.HARNESS_GENERATION,
        ModelPurpose.SEED_GENERATION,
        ModelPurpose.HARNESS_REPAIR,
        ModelPurpose.HARNESS_IMPROVEMENT,
        ModelPurpose.DIRECTION_SELECTION,
    ):
        assert policy.profile(purpose)["role"] == "primary"
        assert policy.profile(purpose)["effort"] == "off"
        assert policy.profile(purpose)["required"] is False
    assert policy.profile(ModelPurpose.PLANNER_ADVISORY) == {
        "role": "primary", "effort": "low", "max_output_tokens": 256,
        "required": False,
    }
    assert policy.profile(ModelPurpose.CODE_AUDIT_REVIEW) == {
        "role": "primary", "effort": "high", "max_output_tokens": 1_024,
        "required": False,
    }
    assert policy.profile(ModelPurpose.BINARY_SEMANTIC_ANNOTATION) == {
        "role": "primary", "effort": "low", "max_output_tokens": 700,
        "required": False,
    }
    course_policy = ModelPolicy(Settings(
        _env_file=None, vulngym_model_max_output_tokens=6_144,
    ))
    assert course_policy.profile(ModelPurpose.COURSE_LOCALIZATION) == {
        "role": "primary", "effort": "high", "max_output_tokens": 6_144,
        "required": True,
    }


def test_route_clamps_output_and_deadline_to_task_budget() -> None:
    model = DeclaredModel(
        provider="deepseek", model="configured", efforts=frozenset({"off", "high"}),
        timeout_seconds=180.0,
    )
    policy = ModelPolicy(Settings(_env_file=None))
    _, route = policy.resolve(
        ModelRequest(
            purpose=ModelPurpose.ACTION_SELECT,
            prompt="choose one action",
            required_capabilities=("structured_json",),
            evidence_uncertainty="high",
            remaining_budget_seconds=12.5,
            max_output_tokens=1_200,
        ),
        primary=model,
        assistant=None,
    )

    assert route.role == "primary"
    assert route.provider == "deepseek"
    assert route.reasoning_effort == "high"
    assert route.max_output_tokens == 1_200
    assert route.timeout_seconds == 12.5
    assert route.evidence_uncertainty == "high"


def test_course_localization_uses_primary_high_effort_and_configured_cap() -> None:
    model = DeclaredModel(
        provider="deepseek", model="course-main",
        efforts=frozenset({"off", "low", "medium", "high"}),
        timeout_seconds=90.0,
    )
    policy = ModelPolicy(Settings(
        _env_file=None, vulngym_model_max_output_tokens=6_144,
    ))
    _, route = policy.resolve(
        ModelRequest(
            purpose=ModelPurpose.COURSE_LOCALIZATION,
            prompt="localize the public task",
            max_output_tokens=8_192,
            remaining_budget_seconds=20.0,
        ),
        primary=model,
        assistant=None,
    )

    assert route.role == "primary"
    assert route.reasoning_effort == "high"
    assert route.max_output_tokens == 6_144
    assert route.timeout_seconds == 20.0
    assert route.required is True


def test_root_cause_route_honors_local_only_policy_and_uses_bounded_json() -> None:
    model = DeclaredModel(
        provider="deepseek", model="configured", efforts=frozenset({"off"}),
    )
    policy = ModelPolicy(Settings(_env_file=None))
    _, route = policy.resolve(
        ModelRequest(
            purpose=ModelPurpose.ROOT_CAUSE,
            prompt="classify this sanitizer observation",
            required_capabilities=("structured_json",),
            data_policy=ModelDataPolicy.REMOTE_ALLOWED,
            response_format={"type": "json_object"},
            max_output_tokens=1_000,
        ),
        primary=model,
        assistant=None,
    )

    assert route.role == "primary"
    assert route.purpose == "root_cause"
    assert route.max_output_tokens == 512
    assert route.reasoning_effort == "off"
    with pytest.raises(ModelRouteError) as exc_info:
        policy.resolve(
            ModelRequest(
                purpose=ModelPurpose.ROOT_CAUSE,
                prompt="local-only observation",
                required_capabilities=("structured_json",),
                data_policy=ModelDataPolicy.LOCAL_ONLY,
            ),
            primary=model,
            assistant=None,
        )
    assert exc_info.value.category == "data_policy_blocked"


def test_unsupported_effort_degrades_to_nearest_supported_and_records_it() -> None:
    model = DeclaredModel(
        provider="legacy", model="binary-thinking", efforts=frozenset({"off", "low"}),
    )
    policy = ModelPolicy(Settings(_env_file=None))
    _, route = policy.resolve(
        ModelRequest(purpose=ModelPurpose.ACTION_SELECT, prompt="choose"),
        primary=model,
        assistant=None,
    )

    assert route.reasoning_effort == "low"
    assert route.degradation == "reasoning_effort:high->low"


def test_unknown_required_capability_is_rejected_and_unknown_effort_is_off() -> None:
    model = DeclaredModel(
        provider="legacy", model="unknown", efforts=None,
        structured_json=None,
    )
    policy = ModelPolicy(Settings(_env_file=None))
    with pytest.raises(ModelRouteError) as exc_info:
        policy.resolve(
            ModelRequest(
                purpose=ModelPurpose.ACTION_SELECT,
                prompt="structured output required",
                required_capabilities=("structured_json",),
            ),
            primary=model,
            assistant=None,
        )
    assert exc_info.value.category == "unsupported_capability"

    model = DeclaredModel(
        provider="legacy", model="unknown-effort", efforts=None,
    )
    _, route = policy.resolve(
        ModelRequest(purpose=ModelPurpose.ACTION_SELECT, prompt="plain request"),
        primary=model,
        assistant=None,
    )
    assert route.reasoning_effort == "off"
    assert route.degradation == "reasoning_capability_unknown:high->off"


def test_fact_extract_routes_to_dedicated_local_3b_role() -> None:
    cloud = DeclaredModel(
        provider="cloud", model="main", efforts=frozenset({"off", "high"}),
        local_only=False,
    )
    local = DeclaredModel(
        provider="ollama", model="installed-tag", efforts=frozenset({"off"}),
        structured_json=False, local_only=True,
    )
    policy = ModelPolicy(Settings(_env_file=None))
    _, route = policy.resolve(
        ModelRequest(
            purpose=ModelPurpose.FACT_EXTRACT,
            prompt="summarize these local facts",
            data_policy=ModelDataPolicy.LOCAL_ONLY,
        ),
        primary=cloud,
        assistant=None,
        fact_extractor=local,
    )

    assert route.role == "fact_extractor"
    assert route.provider == "ollama"
    assert route.data_policy == "local_only"
    assert route.fallback_status == "none"


def test_gateway_dispatches_purposes_to_the_resolved_existing_clients() -> None:
    primary = DeclaredModel(
        provider="cloud", model="reasoner", efforts=frozenset({"off", "high"}),
    )
    assistant = DeclaredModel(
        provider="ollama", model="local-7b", efforts=frozenset({"off"}),
        structured_json=False, local_only=True,
    )
    primary_client = CapturingClient("selected action")
    assistant_client = CapturingClient("short local summary")
    fact_client = CapturingClient('{"selected":[],"unknown_paths":[]}')
    fact_extractor = DeclaredModel(
        provider="ollama", model="local-3b", efforts=frozenset({"off"}),
        structured_json=False, local_only=True,
    )
    gateway = ModelGateway(
        ModelPolicy(Settings(_env_file=None)),
        primary_client=primary_client,
        assistant_client=assistant_client,
        fact_client=fact_client,
        primary=primary,
        assistant=assistant,
        fact_extractor=fact_extractor,
    )

    fact_result = gateway.generate(ModelRequest(
        purpose=ModelPurpose.FACT_EXTRACT,
        prompt="facts",
        data_policy=ModelDataPolicy.LOCAL_ONLY,
        max_output_tokens=300,
    ))
    action_result = gateway.generate(ModelRequest(
        purpose=ModelPurpose.ACTION_SELECT,
        prompt="decision",
        required_capabilities=("structured_json",),
        response_format={"type": "json_object"},
    ))

    assert fact_result.route.purpose == "fact_extract"
    assert fact_result.route.role == "fact_extractor"
    assert fact_client.calls[0][1]["max_tokens"] == 256
    assert fact_client.calls[0][1]["reasoning_effort"] == "off"
    assert action_result.route.purpose == "action_select"
    assert action_result.route.role == "primary"
    assert primary_client.calls[0][1]["response_format"] == {
        "type": "json_object",
    }
    assert primary_client.calls[0][1]["reasoning_effort"] == "high"

    critic_result = gateway.generate(ModelRequest(
        purpose=ModelPurpose.CRITIC,
        prompt="review this hypothesis",
        data_policy=ModelDataPolicy.LOCAL_ONLY,
    ))
    assert critic_result.route.role == "assistant"
    assert len(assistant_client.calls) == 1


def test_failed_resolution_clears_previous_route_before_recording_failure() -> None:
    cloud = DeclaredModel(
        provider="cloud", model="main", efforts=frozenset({"off", "high"}),
        local_only=False,
    )
    primary_client = CapturingClient("must not run")
    primary_client.last_route = object()
    gateway = ModelGateway(
        ModelPolicy(Settings(_env_file=None)),
        primary_client=primary_client,
        assistant_client=None,
        primary=cloud,
        assistant=None,
    )

    with pytest.raises(ModelRouteError) as exc_info:
        gateway.generate(ModelRequest(
            purpose=ModelPurpose.ACTION_SELECT,
            prompt="must remain local",
            data_policy=ModelDataPolicy.LOCAL_ONLY,
        ))

    assert exc_info.value.category == "data_policy_blocked"
    assert primary_client.last_route is None
    assert primary_client.calls == []


def test_max_effort_profile_requires_paired_evaluation() -> None:
    with pytest.raises(ValueError, match="paired evaluation evidence"):
        ModelPolicy(Settings(research_hypothesis_effort="max"))


@pytest.mark.asyncio
async def test_async_gateway_enforces_the_resolved_task_deadline() -> None:
    import asyncio

    class SlowModel(DeclaredModel):
        def __init__(self) -> None:
            super().__init__(
                provider="deepseek",
                model="slow-test",
                efforts=frozenset({"off", "high"}),
                timeout_seconds=0.01,
            )
            self.cancelled = False

        async def generate(self, prompt: str, **kwargs: Any) -> str:
            try:
                await asyncio.sleep(1)
            except asyncio.CancelledError:
                self.cancelled = True
                raise
            return prompt

    model = SlowModel()
    observed_routes = []
    gateway = ModelGateway(
        ModelPolicy(Settings(_env_file=None)),
        primary_client=None,
        assistant_client=None,
        primary=model,
        assistant=None,
    )

    with pytest.raises(TimeoutError):
        await gateway.generate_async(ModelRequest(
            purpose=ModelPurpose.PLANNER_ADVISORY,
            prompt="bounded request",
        ), on_route_resolved=observed_routes.append)

    assert model.cancelled is True
    assert len(observed_routes) == 1
    assert observed_routes[0].timeout_seconds == 0.01
