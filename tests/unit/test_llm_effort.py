"""P0-1: graded reasoning-effort knob behavior."""

import json

import httpx
import pytest

from vulnagent.llm.base import BaseLLM
from vulnagent.llm.effort import (
    ReasoningEffort,
    default_effort_for_route,
    resolve_effort,
)
from vulnagent.llm.mock import MockLLM
from vulnagent.llm.openai_compatible import (
    DeepSeekAdapter,
    GLMAdapter,
    KimiAdapter,
)


def _capture_adapter(adapter_type, base_url, model):
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["payload"] = json.loads(request.content)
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
    return adapter, captured


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("adapter_type", "base_url", "model"),
    [(GLMAdapter, "https://glm.test/api/paas/v4", "glm-5.2")],
)
async def test_thinking_switch_adapters_map_effort_onto_thinking(
    adapter_type, base_url: str, model: str
) -> None:
    adapter, captured = _capture_adapter(adapter_type, base_url, model)

    await adapter.generate("hello", reasoning_effort="high")
    assert captured["payload"]["thinking"] == {"type": "enabled"}

    await adapter.generate("hello", reasoning_effort="off")
    assert captured["payload"]["thinking"] == {"type": "disabled"}


@pytest.mark.asyncio
async def test_deepseek_maps_effort_to_native_api_control() -> None:
    adapter, captured = _capture_adapter(
        DeepSeekAdapter, "https://api.deepseek.test", "deepseek-flash"
    )

    await adapter.generate("hello", thinking={"type": "disabled"}, reasoning_effort="high")
    assert captured["payload"]["reasoning_effort"] == "high"
    assert "thinking" not in captured["payload"]

    await adapter.generate("hello", reasoning_effort="low")
    assert captured["payload"]["reasoning_effort"] == "low"
    assert "thinking" not in captured["payload"]

    await adapter.generate("hello", reasoning_effort="off")
    assert captured["payload"]["reasoning_effort"] == "none"
    assert "thinking" not in captured["payload"]

    await adapter.generate("hello", reasoning_effort="max")
    assert captured["payload"]["reasoning_effort"] == "max"
    assert "thinking" not in captured["payload"]


@pytest.mark.asyncio
async def test_kimi_maps_effort_onto_native_reasoning_effort_field() -> None:
    adapter, captured = _capture_adapter(
        KimiAdapter, "https://api.moonshot.test/v1", "kimi-k3"
    )

    await adapter.generate("hello", reasoning_effort="medium")

    assert captured["payload"]["reasoning_effort"] == "medium"
    # Kimi K3 must never receive the cross-provider thinking switch.
    assert "thinking" not in captured["payload"]
    assert "temperature" not in captured["payload"]


@pytest.mark.asyncio
async def test_deepseek_effort_wins_over_legacy_thinking_switch() -> None:
    adapter, captured = _capture_adapter(
        DeepSeekAdapter, "https://api.deepseek.test", "deepseek-v4-flash"
    )

    await adapter.generate(
        "hello",
        thinking={"type": "disabled"},
        reasoning_effort="high",
    )

    assert captured["payload"]["reasoning_effort"] == "high"
    assert "thinking" not in captured["payload"]


@pytest.mark.asyncio
async def test_legacy_thinking_without_effort_stays_backward_compatible() -> None:
    adapter, captured = _capture_adapter(
        DeepSeekAdapter, "https://api.deepseek.test", "deepseek-v4-flash"
    )

    await adapter.generate("hello", thinking={"type": "disabled"})

    assert captured["payload"]["thinking"] == {"type": "disabled"}


@pytest.mark.asyncio
async def test_invalid_effort_value_is_rejected() -> None:
    adapter = DeepSeekAdapter(
        api_key="test-secret",
        base_url="https://api.deepseek.test",
        model="deepseek-v4-flash",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200,
                json={"choices": [{"message": {"content": "x"}}]},
            )
        ),
    )

    with pytest.raises(ValueError, match="unsupported reasoning effort"):
        await adapter.generate("hello", reasoning_effort="maximal")


@pytest.mark.asyncio
async def test_mock_llm_accepts_effort_and_records_options() -> None:
    llm = MockLLM()

    text = await llm.generate("hello", reasoning_effort="high")

    assert text
    assert llm.last_options["reasoning_effort"] == "high"


class RecordingLLM(BaseLLM):
    async def generate(self, prompt: str, **kwargs) -> str:
        assert kwargs["reasoning_effort"] == ReasoningEffort.HIGH
        return "ok"


@pytest.mark.asyncio
async def test_route_default_mapping_matches_documented_roles() -> None:
    assert default_effort_for_route("source_analysis") is ReasoningEffort.HIGH
    assert default_effort_for_route("binary_analysis") is ReasoningEffort.HIGH
    assert default_effort_for_route("verification") is ReasoningEffort.HIGH
    assert default_effort_for_route("fuzz") is ReasoningEffort.MEDIUM
    assert default_effort_for_route("report") is ReasoningEffort.LOW
    assert default_effort_for_route("planner") is ReasoningEffort.LOW


def test_resolve_effort_precedence() -> None:
    assert resolve_effort(explicit="off") is ReasoningEffort.OFF
    assert resolve_effort(explicit=None, route="verification") is ReasoningEffort.HIGH
    assert resolve_effort(explicit=None, route=None) is ReasoningEffort.OFF


def test_effort_enum_surface() -> None:
    assert [item.value for item in ReasoningEffort] == [
        "off",
        "low",
        "medium",
        "high",
        "max",
    ]
    assert ReasoningEffort.OFF.as_thinking() == {"type": "disabled"}
    assert ReasoningEffort.HIGH.as_thinking() == {"type": "enabled"}
    assert ReasoningEffort.HIGH.provider_value() == "high"
    assert ReasoningEffort.MAX.as_thinking() == {"type": "enabled"}
    assert ReasoningEffort.MAX.provider_value() == "max"


# ---------------------------------------------------------------------------
# Business wiring: advisory agents consume the graded knob (P0-1 wiring).
# ---------------------------------------------------------------------------


class CapturingAdvisoryLLM(BaseLLM):
    async def generate(self, prompt: str, **kwargs):
        self.seen_kwargs = kwargs
        return '{"rationale_summary": "ok", "risk_focus": []}'


@pytest.mark.asyncio
async def test_planner_forwards_explicit_effort_but_keeps_legacy_default() -> None:
    from vulnagent.agents import PlannerAgent
    from vulnagent.contracts import (
        AnalysisContext,
        Target,
        TargetType,
        Task,
    )

    task = Task(
        task_id="t-effort",
        target=Target(
            target_id="target",
            path="fixture",
            target_type=TargetType.SOURCE,
        ),
    )

    # Legacy default: no effort configured -> thinking disabled.
    legacy_llm = CapturingAdvisoryLLM()
    await PlannerAgent(legacy_llm).run(task, AnalysisContext(task=task))
    assert legacy_llm.seen_kwargs["thinking"] == {"type": "disabled"}
    assert "reasoning_effort" not in legacy_llm.seen_kwargs

    # Explicit effort -> the graded knob reaches the adapter.
    effort_llm = CapturingAdvisoryLLM()
    await PlannerAgent(effort_llm, reasoning_effort="high").run(
        task, AnalysisContext(task=task)
    )
    assert effort_llm.seen_kwargs["reasoning_effort"] is ReasoningEffort.HIGH
    assert "thinking" not in effort_llm.seen_kwargs


@pytest.mark.asyncio
async def test_code_audit_forwards_explicit_effort() -> None:
    from vulnagent.agents import CodeAuditAgent
    from vulnagent.contracts import (
        AnalysisContext,
        Evidence,
        EvidenceType,
        Target,
        TargetType,
        Task,
        VulnerabilityCandidate,
        VulnerabilityLocation,
    )

    finding = VulnerabilityCandidate(
        vulnerability_id="v1",
        task_id="t-audit",
        title="candidate",
        vulnerability_type="buffer_overflow",
        cwe_id="CWE-125",
        description="desc",
        target_id="target",
        location=VulnerabilityLocation(file_path="/srv/main.c", line_start=1),
        source_agent="source_audit",
        confidence=0.6,
        metadata={"audit_domain": "software_code"},
    )
    task = Task(
        task_id="t-audit",
        target=Target(
            target_id="target",
            path="fixture",
            target_type=TargetType.SOURCE,
        ),
    )
    context = AnalysisContext(
        task=task,
        findings=[finding],
        evidence=[
            Evidence(
                evidence_id="ev-1",
                task_id="t-audit",
                evidence_type=EvidenceType.SOURCE_LOCATION,
                source="source_audit",
                description="d",
                data={},
                reliability=0.9,
                created_by="source_audit",
            )
        ],
    )

    llm = CapturingAdvisoryLLM()
    agent = CodeAuditAgent(llm, reasoning_effort="high")
    await agent.run(task, context)

    assert llm.seen_kwargs["reasoning_effort"] is ReasoningEffort.HIGH
    assert "thinking" not in llm.seen_kwargs

    llm2 = CapturingAdvisoryLLM()
    agent2 = CodeAuditAgent(llm2)
    await agent2.run(task, context)
    assert llm2.seen_kwargs["thinking"] == {"type": "disabled"}
