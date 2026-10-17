"""Replay artifacts survive the agent, report and repository boundaries.

Only the compile/run ports and route selection are fixtures.  No target binary,
container, model or benchmark is executed; replay writes actual temporary logs.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from vulnagent.agent_runtime.router import AgentRoute
from vulnagent.agent_runtime.runtime import RuntimeResult
from vulnagent.agents.report_agent import ReportAgent
from vulnagent.agents.verification_agent import VerificationAgent
from vulnagent.contracts import (
    AnalysisContext, Evidence, EvidenceType, ModuleExecutionError, Target,
    TargetType, TaskStatus, VerificationResult, VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.core.orchestrator import Orchestrator
from vulnagent.core.pipeline import Pipeline
from vulnagent.core.task_manager import InMemoryTaskManager
from vulnagent.evidence.store import InMemoryEvidenceStore
from vulnagent.report.generator import StructuredReportGenerator
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier
from vulnagent.verification.replay_job import sha256_hex_prefix
from vulnagent.verification.replay_job_builder import build_replay_job
from vulnagent.verification.replay_verifier import ReplayVerifier, RunOutcome


FAULT = (
    "ERROR: AddressSanitizer: heap-buffer-overflow\n"
    "WRITE of size 1 at 0x1234 thread T0\n"
    "    #0 0x1 in parse vuln.c:12:5\n"
)


def _evidence(task_id: str, evidence_id: str = "discovery-log") -> Evidence:
    return Evidence(
        evidence_id=evidence_id, task_id=task_id,
        evidence_type=EvidenceType.CRASH_LOG, source="fixture_discovery",
        description="Fixture discovery observation", reliability=0.7,
        created_by="fixture_discovery",
    )


def _candidate(task_id: str) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="candidate-1", task_id=task_id, target_id="target-1",
        title="Fixture overflow hypothesis", vulnerability_type="CWE-122",
        cwe_id="CWE-122", description="Test the integration boundary",
        source_agent="fixture_discovery", confidence=0.5,
        evidence_ids=["discovery-log"],
    )


class RuleApproval:
    """Admit the fixture to the real replay gate without running discovery."""

    async def verify(self, candidate, context):
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id, task_id=context.task_id,
            status=VulnerabilityStatus.CONFIRMED, confidence=0.7,
            rationale="Fixture rule approval; replay decides the final status",
            evidence_ids=list(candidate.evidence_ids),
        )


class InjectedStagesRuntime:
    """Drive real verification/report agents through Orchestrator's ports."""

    def __init__(self, candidate, verifier):
        self.candidate = candidate
        self.agent = VerificationAgent(verifier)

    async def run(self, task, context, on_route):
        on_route(AgentRoute.PLANNER)
        on_route(AgentRoute.SOURCE_ANALYSIS)
        context.findings.append(self.candidate)
        context.evidence.append(_evidence(task.task_id))
        on_route(AgentRoute.VERIFICATION)
        result = await self.agent.run(task, context)
        Pipeline.merge(context, result, replace_findings=True)
        on_route(AgentRoute.REPORT)
        report = await ReportAgent(StructuredReportGenerator()).run(task, context)
        Pipeline.merge(context, report)
        return RuntimeResult(
            state={"runtime_metadata": {}, "step_count": 4}, context=context,
            termination_reason="fixture routes completed",
        )


@pytest.mark.parametrize(
    "scenario,expected,log_count",
    [
        ("fixed_clean", VulnerabilityStatus.CONFIRMED, 2),
        ("fixed_fault", VulnerabilityStatus.UNCERTAIN, 2),
        ("fixed_build_failure", VulnerabilityStatus.UNCERTAIN, 1),
        ("vuln_clean", VulnerabilityStatus.REJECTED, 1),
        ("vuln_timeout", VulnerabilityStatus.UNCERTAIN, 1),
    ],
)
def test_replay_logs_persist_with_resolvable_report_references(
    tmp_path: Path, scenario: str, expected: VulnerabilityStatus, log_count: int,
) -> None:
    manager = InMemoryTaskManager()
    task = manager.create_task(Target(
        target_id="target-1", path=str(tmp_path), target_type=TargetType.SOURCE,
    ))
    candidate = _candidate(task.task_id)
    source, fixed, input_path = (tmp_path / name for name in ("vuln.c", "fixed.c", "input.bin"))
    source.write_text("// vulnerable source fixture", encoding="utf-8")
    fixed.write_text("// fixed source fixture", encoding="utf-8")
    input_path.write_bytes(b"fixture input")
    candidate.metadata["replay_context"] = build_replay_job(
        task_id=task.task_id, target_id="target-1", vulnerability_id="candidate-1",
        discovery_run_id="discovery-1", vuln_sources=[str(source)],
        fixed_sources=[str(fixed)], fixed_commit="fixture-fix",
        input_path=str(input_path), expected_signature="heap-buffer-overflow",
        expected_access="write", expected_location="vuln.c:12",
    ).to_replay_context_dict()
    calls = []

    def compile_fixture(sources, output):
        if scenario == "fixed_build_failure" and output.parent.name == "fixed":
            return CompileResult(compiled=False, reason="fixture build failure")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"not an executable; injected run port only")
        return CompileResult(compiled=True, binary_path=str(output))

    def run_fixture(binary, recorded_input, work_dir):
        calls.append(binary.parent.name)
        assert recorded_input.read_bytes() == b"fixture input"
        if binary.parent.name == "vuln":
            if scenario == "vuln_timeout":
                return RunOutcome(True, True, -1, "fixture timeout")
            if scenario == "vuln_clean":
                return RunOutcome(True, False, 0, "fixture normal exit")
            return RunOutcome(True, False, 1, FAULT)
        return RunOutcome(True, False, 1, FAULT) if scenario == "fixed_fault" else RunOutcome(True, False, 0, "clean")

    replay = ReplayVerifier(
        compile_fn=compile_fixture, run_fn=run_fixture, work_root=tmp_path / "replays",
    )
    verifier = ReplayBackedVerifier(base=RuleApproval(), replay=replay)
    store = InMemoryEvidenceStore()
    orchestrator = Orchestrator(manager, store, InjectedStagesRuntime(candidate, verifier))
    result = asyncio.run(orchestrator.run(task.task_id))

    assert result.task.status is TaskStatus.COMPLETED
    verdict = result.verifications[0]
    assert verdict.status is expected
    logs = [item for item in result.evidence if item.source == "independent_replay"]
    assert len(logs) == log_count
    stored = {item.evidence_id: item for item in store.list_by_task(task.task_id)}
    assert set(verdict.evidence_ids) <= stored.keys()
    for item in logs:
        path = Path(item.artifact_path)
        assert path.is_file()
        assert item.data["artifact_sha256"] == sha256_hex_prefix(path)
        assert item.data["independent_run_id"] != "discovery-1"
        assert item.data["discovery_run_id"] == "discovery-1"
        assert item.data["vulnerability_id"] == candidate.vulnerability_id
        assert stored[item.evidence_id].artifact_path == str(path)
    report = result.reports[-1].content
    assert report["limitations"]["missing_evidence_ids"] == []
    report_ids = {item["evidence_id"] for item in report["findings"][0]["evidence"]}
    assert {item.evidence_id for item in logs} <= report_ids
    assert {item.evidence_id for item in logs} <= set(verdict.evidence_ids)
    assert len(calls) == log_count


@pytest.mark.parametrize("violation", ["wrong_task", "conflicting_id", "unreferenced_id", "wrong_candidate"])
def test_generated_evidence_identity_failure_does_not_mutate_context(violation: str) -> None:
    task = InMemoryTaskManager().create_task(Target(
        target_id="target-1", path="fixture", target_type=TargetType.SOURCE,
    ))
    candidate = _candidate(task.task_id)
    original = _evidence(task.task_id)
    valid = _evidence(task.task_id, "replay-valid")
    invalid = _evidence(task.task_id, "replay-invalid")
    invalid.data["vulnerability_id"] = candidate.vulnerability_id
    if violation == "wrong_task":
        invalid.task_id = "another-task"
    elif violation == "conflicting_id":
        invalid.evidence_id = original.evidence_id
        invalid.description = "overwrite attempt"
    elif violation == "wrong_candidate":
        invalid.data["vulnerability_id"] = "another-candidate"
    referenced = [original.evidence_id, valid.evidence_id]
    if violation != "unreferenced_id":
        referenced.append(invalid.evidence_id)

    class InvalidPayloadVerifier:
        async def verify(self, finding, context):
            return VerificationResult(
                vulnerability_id=finding.vulnerability_id, task_id=task.task_id,
                status=VulnerabilityStatus.UNCERTAIN, confidence=0.5,
                rationale="fixture invalid generated payload", evidence_ids=referenced,
                metadata={"generated_evidence": [
                    item.model_dump(mode="json") for item in (valid, invalid)
                ]},
            )

    context = AnalysisContext(task=task, findings=[candidate], evidence=[original])
    snapshot = context.model_dump(mode="json")
    with pytest.raises(ModuleExecutionError, match="(mismatch|Conflicting)"):
        asyncio.run(VerificationAgent(InvalidPayloadVerifier()).run(task, context))
    assert context.model_dump(mode="json") == snapshot
