from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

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
from vulnagent.llm.agent_observability import AgentModelCallObserver
from vulnagent.llm.base import BaseLLM, LLMCapabilities
from vulnagent.llm.observability import ModelCallRecorder
from vulnagent.llm.policy import ModelPolicy, ModelPurpose
from vulnagent.settings import Settings
from vulnagent.utils.task_progress import bind_task_progress_recorder


class RecordingLLM(BaseLLM):
    provider = "deepseek"
    model = "synthetic-advisory"

    def __init__(self, response: str, on_generate=None) -> None:
        self.response = response
        self.on_generate = on_generate
        self._capabilities = LLMCapabilities(
            structured_json=True,
            reasoning_efforts=frozenset({"off", "low", "high"}),
            local_only=False,
        )

    @property
    def capabilities(self) -> LLMCapabilities:
        return self._capabilities

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        if self.on_generate is not None:
            self.on_generate()
        return self.response


def _task_context(target_path: str = "authorized-fixture") -> tuple[Task, AnalysisContext]:
    task = Task(
        task_id="task-observer",
        target=Target(
            target_id="target-observer",
            path=target_path,
            target_type=TargetType.SOURCE,
        ),
    )
    context = AnalysisContext(
        task=task,
        metadata={"task_execution": {"run_id": "a" * 20}},
    )
    return task, context


@pytest.mark.asyncio
async def test_observer_persists_redacted_context_before_provider_and_consumption(
    tmp_path: Path,
) -> None:
    task, context = _task_context()
    progress: list[Evidence] = []
    expected_input = "PROMPT_SECRET_SENTINEL"
    expected_output = '{"advice":"OUTPUT_SECRET_SENTINEL"}'

    def assert_started_before_provider() -> None:
        stages = [item.data.get("stage") for item in progress]
        assert stages[:3] == [
            "model_context_sources",
            "model_context_manifest",
            "model_call_started",
        ]

    observer = AgentModelCallObserver(
        policy=ModelPolicy(Settings(_env_file=None)),
        recorder=ModelCallRecorder(),
        artifact_root=tmp_path / "agent-calls",
    )
    llm = RecordingLLM(expected_output, assert_started_before_provider)

    with bind_task_progress_recorder(progress.append):
        outcome = await observer.call_and_consume(
            task=task,
            context=context,
            agent_name="planner",
            llm=llm,
            purpose=ModelPurpose.PLANNER_ADVISORY,
            downstream_consumer="PlannerAgent.plan_message",
            prompt=expected_input,
            system_prompt="bounded test system prompt",
            max_output_tokens=64,
            temperature=0.0,
            response_format={"type": "json_object"},
            reasoning_effort_override=None,
            source_descriptors=({"kind": "test", "line": 7},),
            source_evidence_ids=(),
            parse_output=lambda raw: (json.loads(raw), "accepted", "accepted"),
            deterministic_fallback=lambda reason: {"fallback": reason},
        )

    stages = [item.data.get("stage") for item in progress]
    assert stages[-2:] == ["model_call", "model_call_consumed"]
    assert outcome.status == "accepted"
    assert outcome.value == {"advice": "OUTPUT_SECRET_SENTINEL"}
    assert outcome.call_ref is not None

    for artifact in (tmp_path / "agent-calls").rglob("*"):
        if artifact.is_file():
            content = artifact.read_text(encoding="utf-8")
            assert expected_input not in content
            assert "OUTPUT_SECRET_SENTINEL" not in content


@pytest.mark.asyncio
async def test_observer_records_cancellation_before_propagating_it(
    tmp_path: Path,
) -> None:
    task, context = _task_context()
    progress: list[Evidence] = []
    started = asyncio.Event()

    class WaitingLLM(RecordingLLM):
        async def generate(self, prompt: str, **kwargs: Any) -> str:
            started.set()
            await asyncio.Event().wait()
            return "{}"

    observer = AgentModelCallObserver(
        policy=ModelPolicy(Settings(_env_file=None)),
        recorder=ModelCallRecorder(),
        artifact_root=tmp_path / "cancelled-calls",
    )
    llm = WaitingLLM("{}")

    async def invoke() -> None:
        with bind_task_progress_recorder(progress.append):
            await observer.call_and_consume(
                task=task,
                context=context,
                agent_name="planner",
                llm=llm,
                purpose=ModelPurpose.PLANNER_ADVISORY,
                downstream_consumer="PlannerAgent.plan_message",
                prompt="bounded request",
                system_prompt="bounded system",
                max_output_tokens=64,
                temperature=0.0,
                response_format={"type": "json_object"},
                reasoning_effort_override=None,
                source_descriptors=({"kind": "test"},),
                source_evidence_ids=(),
                parse_output=lambda raw: (json.loads(raw), "accepted", "accepted"),
                deterministic_fallback=lambda reason: {"fallback": reason},
            )

    request = asyncio.create_task(invoke())
    await asyncio.wait_for(started.wait(), timeout=2)
    request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await request

    call = next(item for item in progress if item.data.get("stage") == "model_call")
    consumed = next(
        item for item in progress
        if item.data.get("stage") == "model_call_consumed"
    )
    assert call.data["status"] == "cancelled"
    assert consumed.data["consumer_status"] == "deterministic_fallback"


@pytest.mark.asyncio
async def test_observer_fails_closed_and_records_data_policy_preflight(
    tmp_path: Path,
) -> None:
    task, context = _task_context()
    task.target.metadata["model_data_policy"] = "local_only"
    progress: list[Evidence] = []
    calls: list[bool] = []
    observer = AgentModelCallObserver(
        policy=ModelPolicy(Settings(_env_file=None)),
        recorder=ModelCallRecorder(),
        artifact_root=tmp_path / "blocked-calls",
    )
    llm = RecordingLLM("{}", lambda: calls.append(True))

    with bind_task_progress_recorder(progress.append):
        outcome = await observer.call_and_consume(
            task=task,
            context=context,
            agent_name="planner",
            llm=llm,
            purpose=ModelPurpose.PLANNER_ADVISORY,
            downstream_consumer="PlannerAgent.plan_message",
            prompt="local-only input",
            system_prompt="bounded system",
            max_output_tokens=64,
            temperature=0.0,
            response_format={"type": "json_object"},
            reasoning_effort_override=None,
            source_descriptors=({"kind": "test"},),
            source_evidence_ids=(),
            parse_output=lambda raw: (json.loads(raw), "accepted", "accepted"),
            deterministic_fallback=lambda reason: {"fallback": reason},
        )

    assert calls == []
    assert outcome.status == "preflight_failed"
    preflight = next(
        item for item in progress
        if item.data.get("stage") == "model_call_preflight_failed"
    )
    assert preflight.data["error_category"] == "data_policy_blocked"
    assert preflight.data["provider_request_started"] is False


@pytest.mark.asyncio
async def test_code_audit_persists_slice_evidence_before_model_review(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from vulnagent.agents.code_audit_agent import CodeAuditAgent

    task, context = _task_context(str(tmp_path))
    (tmp_path / "src.c").write_text(
        "int parse(char *p) { return p[2]; }\n", encoding="utf-8",
    )
    finding = VulnerabilityCandidate(
        vulnerability_id="finding-audit",
        task_id=task.task_id,
        target_id=task.target.target_id,
        title="bounded candidate",
        vulnerability_type="out_of_bounds_read",
        cwe_id="CWE-125",
        description="A candidate with a bounded local source slice.",
        location=VulnerabilityLocation(
            file_path="src.c", function_name="parse", line_start=1,
        ),
        source_agent="source_audit",
        confidence=0.6,
        metadata={"audit_domain": "software_code"},
    )
    context.findings.append(finding)
    source_slice = SimpleNamespace(
        file_path=tmp_path / "src.c",
        start_line=1,
        end_line=1,
        source_kind="function",
        matched_symbol="parse",
        text="int parse(char *p) { return p[2]; }",
    )
    progress: list[Evidence] = []

    def assert_slice_was_persisted() -> None:
        assert any(
            item.evidence_type is EvidenceType.CODE_SNIPPET
            for item in progress
        )
        stages = [item.data.get("stage") for item in progress if item.data.get("stage")]
        assert stages[-1] == "model_call_started"

    response = json.dumps({
        "review_result": "uncertain",
        "triggerability": "conditional",
        "recommended_severity": "MEDIUM",
        "confidence": 0.7,
        "summary": "Requires independent verification.",
        "observed_guards": [],
        "supporting_facts": ["Static path exists."],
        "contradicting_facts": [],
        "missing_evidence": ["Controlled replay"],
        "remediation_summary": "Check bounds before access.",
        "remediation_actions": ["Validate the index."],
    })
    observer = AgentModelCallObserver(
        policy=ModelPolicy(Settings(_env_file=None)),
        recorder=ModelCallRecorder(),
        artifact_root=tmp_path / "audit-calls",
    )
    agent = CodeAuditAgent(
        RecordingLLM(response, assert_slice_was_persisted),
        context_slice_provider=SimpleNamespace(
            slice_project=lambda root, symbols: SimpleNamespace(slices=[source_slice]),
        ),
        model_observer=observer,
    )

    with bind_task_progress_recorder(progress.append):
        result = await agent.run(task, context)

    assert any(item.data.get("stage") == "model_call_consumed" for item in progress)
    assert any(item.evidence_type is EvidenceType.CODE_SNIPPET for item in result.evidence)
    assert result.messages[0].payload["assessments"][0]["model_status"] == "accepted"


@pytest.mark.asyncio
async def test_binary_semantic_annotation_consumes_prior_recovery_evidence(
    tmp_path: Path,
) -> None:
    from vulnagent.agents.code_deobfuscation_agent import CodeDeobfuscationAgent
    from vulnagent.analyzers.binary.deobfuscation.semantic import (
        SemanticRecoveryEnhancer,
    )

    task, context = _task_context()
    progress: list[Evidence] = []

    def assert_recovery_precedes_model_call() -> None:
        assert any(
            item.source == "code_deobfuscation"
            and item.evidence_type is EvidenceType.TOOL_RESULT
            for item in progress
        )
        stages = [item.data.get("stage") for item in progress if item.data.get("stage")]
        assert stages[-1] == "model_call_started"

    observer = AgentModelCallObserver(
        policy=ModelPolicy(Settings(_env_file=None)),
        recorder=ModelCallRecorder(),
        artifact_root=tmp_path / "binary-calls",
    )
    enhancer = SemanticRecoveryEnhancer(
        RecordingLLM('{"business_summary":"Static annotations only.","annotations":[],"readability_score":60}',
                     assert_recovery_precedes_model_call),
        model_observer=observer,
    )

    class UnusedDeobfuscator:
        async def restore(self, result: Any) -> dict[str, Any]:
            raise AssertionError("no binary-analysis message was supplied")

    agent = CodeDeobfuscationAgent(
        engine=UnusedDeobfuscator(),
        enhancer=enhancer,
    )

    with bind_task_progress_recorder(progress.append):
        result = await agent.run(task, context)

    source_ids = next(
        item.data["source_evidence_refs"] for item in progress
        if item.data.get("stage") == "model_context_sources"
    )
    deterministic = next(
        item for item in result.evidence
        if item.source == "code_deobfuscation"
    )
    assert deterministic.evidence_id in source_ids
    assert any(item.data.get("stage") == "model_call_consumed" for item in progress)
    assert any(item.source == "semantic_recovery" for item in result.evidence)
