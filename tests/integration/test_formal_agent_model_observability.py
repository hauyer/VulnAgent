from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import vulnagent.bootstrap as bootstrap
from vulnagent.bootstrap import build_application, build_mock_capabilities
from vulnagent.contracts import Evidence, Target, TargetType, TaskStatus
from vulnagent.analyzers.binary.deobfuscation import StaticDeobfuscationEngine
from vulnagent.core.task_manager import InMemoryTaskManager
from vulnagent.evidence.store import InMemoryEvidenceStore
from vulnagent.llm.base import BaseLLM, LLMCapabilities
from vulnagent.settings import Settings


class OrderedEvidenceStore(InMemoryEvidenceStore):
    def __init__(self) -> None:
        super().__init__()
        self.saved: list[Evidence] = []

    def save(self, evidence: Evidence) -> Evidence:
        result = super().save(evidence)
        self.saved.append(result)
        return result


class PlannerJSONLLM(BaseLLM):
    provider = "deepseek"
    model = "synthetic-planner"

    def __init__(self) -> None:
        self.evidence_store: OrderedEvidenceStore | None = None
        self.pre_call_stages: list[str | None] = []
        self._capabilities = LLMCapabilities(
            structured_json=True,
            reasoning_efforts=frozenset({"off", "low", "high"}),
            local_only=False,
        )

    @property
    def capabilities(self) -> LLMCapabilities:
        return self._capabilities

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        assert self.evidence_store is not None
        self.pre_call_stages = [
            item.data.get("stage") for item in self.evidence_store.saved
        ]
        assert {
            "model_context_sources",
            "model_context_manifest",
            "model_call_started",
        } <= set(self.pre_call_stages)
        return '{"rationale_summary":"Bounded plan.","risk_focus":["input"]}'


@pytest.mark.asyncio
async def test_formal_task_wires_planner_model_call_into_shared_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "authorized-source"
    source.mkdir()
    (source / "main.c").write_text(
        "int parse_value(const char *value) { return value != 0; }\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(bootstrap, "REPOSITORY_ROOT", tmp_path)
    evidence_store = OrderedEvidenceStore()
    llm = PlannerJSONLLM()
    capabilities = replace(
        build_mock_capabilities(),
        code_audit_enabled=True,
        code_deobfuscator=StaticDeobfuscationEngine(),
    )
    services = build_application(
        capabilities,
        settings=Settings(
            _env_file=None,
            vulnagent_profile="v03-source",
            llm_provider="mock",
            storage_backend="memory",
        ),
        evidence_store=evidence_store,
        llm=llm,
    )
    llm.evidence_store = evidence_store

    planner = services.agent_registry.get("planner")
    assert planner.model_observer is not None
    shared_observer = planner.model_observer
    assert services.agent_registry.get("code_audit").model_observer is shared_observer
    assert (
        services.agent_registry.get("code_deobfuscation")
        .enhancer.model_observer
        is shared_observer
    )
    assert planner.model_observer.artifact_root == (
        tmp_path / "artifacts" / "agent_model_calls"
    )

    task = services.task_manager.create_task(Target(
        target_id="formal-model-observer-target",
        path=str(source),
        target_type=TargetType.SOURCE,
    ))
    context = await services.orchestrator.run(task.task_id)

    assert context.task.status is TaskStatus.COMPLETED
    assert llm.pre_call_stages.index("model_context_sources") < (
        llm.pre_call_stages.index("model_call_started")
    )
    stages = {
        item.data.get("stage")
        for item in services.evidence_store.list_by_task(task.task_id)
    }
    assert {
        "model_context_sources",
        "model_context_manifest",
        "model_call_started",
        "model_call",
        "model_call_consumed",
    } <= stages
    report = context.reports[-1].content
    assert report["limitations"]["missing_evidence_ids"] == []
    assert any(
        item["data"].get("stage") == "model_call_consumed"
        for item in report["evidence"]
    )
