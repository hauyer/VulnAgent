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
from vulnagent.verification.behavior_regression import LegalSampleSpec
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier
from vulnagent.verification.replay_job import sha256_hex_prefix
from vulnagent.verification.replay_job_builder import build_replay_job
from vulnagent.verification.replay_verifier import ReplayVerifier, RunOutcome


FAULT = (
    "ERROR: AddressSanitizer: heap-buffer-overflow\n"
    "WRITE of size 1 at 0x1234 thread T0\n"
    "    #0 0x1 in parse vuln.c:12:5\n"
)
#: A benign regression input.  The fixed binary must exit 0 AND emit a
#: non-empty line for the fix to be judged genuine (pseudo_fix.py).
LEGAL_INPUT = b"legal regression input"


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


class RootCauseUnknownVerifier:
    """Preserve an inconclusive root-cause observation through reporting."""

    async def verify(self, candidate, context):
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=context.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.5,
            rationale="fault and fix were observed; root cause remains unknown",
            evidence_ids=list(candidate.evidence_ids),
            metadata={
                "verification_record": {
                    "fault_reproduced": True,
                    "root_cause_supported": None,
                    "fix_validated": True,
                    "course_judge_status": "not_judged",
                    "verdict_label": "reproduced_and_fixed",
                },
            },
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


#: G0 (2026-10-19) contract calibration:
#: * ``fixed_clean`` without a legal oracle reproduces the fault, root cause is
#:   corroborated and the fixed PoV exits cleanly, but fix-preserves-functionality
#:   is UNMEASURED -> fix_validated=None -> verdict stays UNCERTAIN (the kept
#:   counterexample "缺 oracle -> 修复功能 unknown").
#: * ``fixed_clean`` WITH a legal sample + exit-code oracle is the full positive
#:   path: fault reproduced + root cause + genuine fix + legal suite passing ->
#:   CONFIRMED.
@pytest.mark.parametrize(
    "scenario,expected,log_count,with_legal_oracle",
    [
        ("fixed_clean", VulnerabilityStatus.UNCERTAIN, 2, False),
        ("no_fixed_sources", VulnerabilityStatus.UNCERTAIN, 1, False),
        ("fixed_fault", VulnerabilityStatus.UNCERTAIN, 2, False),
        ("fixed_build_failure", VulnerabilityStatus.UNCERTAIN, 1, False),
        ("vuln_build_failure", VulnerabilityStatus.UNCERTAIN, 0, False),
        ("vuln_clean", VulnerabilityStatus.REJECTED, 1, False),
        ("vuln_timeout", VulnerabilityStatus.UNCERTAIN, 1, False),
        ("fixed_clean", VulnerabilityStatus.CONFIRMED, 2, True),
    ],
)
def test_replay_logs_persist_with_resolvable_report_references(
    tmp_path: Path, scenario: str, expected: VulnerabilityStatus, log_count: int,
    with_legal_oracle: bool,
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

    legal_path: Path | None = None
    legal_samples: list[LegalSampleSpec] = []
    behavior_oracles: list[dict] = []
    if with_legal_oracle:
        legal_path = tmp_path / "legal.bin"
        legal_path.write_bytes(LEGAL_INPUT)
        legal_samples = [LegalSampleSpec(
            path=str(legal_path),
            oracle={"oracle_type": "exit_code", "allowed_codes": [0]},
            required=True,
        )]
        behavior_oracles = [{"oracle_type": "exit_code", "allowed_codes": [0]}]

    fixed_sources = [] if scenario == "no_fixed_sources" else [str(fixed)]
    fixed_commit = "" if scenario == "no_fixed_sources" else "fixture-fix"
    rc = build_replay_job(
        task_id=task.task_id, target_id="target-1", vulnerability_id="candidate-1",
        discovery_run_id="discovery-1", vuln_sources=[str(source)],
        fixed_sources=fixed_sources, fixed_commit=fixed_commit,
        input_path=str(input_path), expected_signature="heap-buffer-overflow",
        expected_access="write", expected_location="vuln.c:12",
        legal_samples=legal_samples, behavior_oracles=behavior_oracles,
    ).to_replay_context_dict()
    #: The fixture controls harness validity: a confirmed target fault requires
    #: a VALID harness.  Without this the Stage-D gate correctly short-circuits to
    #: UNCERTAIN BEFORE the fixed comparison, which is exactly the lost log the
    #: old fixture did not expect.
    rc["harness_validity"] = {"validity": "valid", "validity_source": "smoke"}
    candidate.metadata["replay_context"] = rc
    calls = []

    def compile_fixture(sources, output):
        if scenario == "vuln_build_failure" and output.parent.name == "vuln":
            return CompileResult(compiled=False, reason="fixture vulnerable build failure")
        if scenario == "fixed_build_failure" and output.parent.name == "fixed":
            return CompileResult(compiled=False, reason="fixture build failure")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"not an executable; injected run port only")
        return CompileResult(compiled=True, binary_path=str(output))

    def run_fixture(binary, recorded_input, work_dir):
        data = recorded_input.read_bytes()
        calls.append((binary.parent.name, data))
        if binary.parent.name == "vuln":
            assert data == b"fixture input"
            if scenario == "vuln_timeout":
                return RunOutcome(True, True, -1, "fixture timeout")
            if scenario == "vuln_clean":
                return RunOutcome(True, False, 0, "fixture normal exit")
            return RunOutcome(True, False, 1, FAULT)
        # fixed binary
        if data == LEGAL_INPUT:
            # benign regression: exit 0 with a non-empty stdout so the fix is
            # judged genuine (pseudo_fix.py requires output).
            return RunOutcome(True, False, 0, "", stdout="legal sample ok")
        assert data == b"fixture input"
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
    assessment = report["findings"][0]["verification_assessment"]
    if scenario == "vuln_build_failure":
        assert assessment["fault_reproduced"] is None
        assert assessment["verdict_label"] == "verification_unavailable"
        assert assessment["failure_classification"] == "vulnerable_build_failure"
        assert "故障复现：未知" in assessment["summary"]
    elif scenario == "vuln_timeout":
        assert assessment["fault_reproduced"] is None
        assert assessment["verdict_label"] == "verification_unavailable"
        assert assessment["failure_classification"] == "env_or_abnormal"
        assert "故障复现：未知" in assessment["summary"]
    elif scenario == "fixed_clean" and not with_legal_oracle:
        assert assessment["fault_reproduced"] is True
        assert assessment["root_cause_supported"] is True
        assert assessment["fix_validated"] is None
        assert "故障已复现，修复尚未验证" in assessment["summary"]
        assert "新颖性：待查" in assessment["summary"]
    elif scenario == "fixed_clean" and with_legal_oracle:
        assert assessment["fault_reproduced"] is True
        assert assessment["root_cause_supported"] is True
        assert assessment["fix_validated"] is True
        assert assessment["verdict_label"] == "reproduced_and_fixed"
    elif scenario == "no_fixed_sources":
        lifecycle = assessment["crash_lifecycle"]
        handoff = lifecycle["stages"]["handoff"]
        assert result.task.status is TaskStatus.COMPLETED
        assert verdict.status is VulnerabilityStatus.UNCERTAIN
        assert assessment["fault_reproduced"] is True
        assert assessment["root_cause_supported"] is True
        assert assessment["fix_validated"] is None
        assert lifecycle["stages"]["fixed_comparison"]["status"] == "not_provided"
        assert handoff["status"] == "awaiting_fixed_sources"
        assert handoff["candidate_status"] == "fault_reproduced_fix_unvalidated"
        assert handoff["next_action"] == "provide_identity_bound_fixed_sources"
        assert "等待身份绑定的 fixed 源码" in lifecycle["summary"]
        result_evidence = next(
            item for item in result.evidence
            if item.evidence_type is EvidenceType.VERIFICATION_RESULT
        )
        assert result_evidence.data["crash_lifecycle_handoff"] == handoff
    # Independent PoV re-runs (vuln + fixed on the crash input) produce one log
    # each; legal regression runs are separate observations and must not be
    # counted as independent-replay logs.
    pov_runs = [c for c in calls if c[1] == b"fixture input"]
    assert len(pov_runs) == log_count


def test_orchestrator_report_keeps_unknown_root_cause_inconclusive() -> None:
    manager = InMemoryTaskManager()
    task = manager.create_task(Target(
        target_id="target-unknown-root", path="fixture", target_type=TargetType.SOURCE,
    ))
    candidate = _candidate(task.task_id)
    runtime = InjectedStagesRuntime(candidate, RootCauseUnknownVerifier())
    orchestrator = Orchestrator(manager, InMemoryEvidenceStore(), runtime)

    result = asyncio.run(orchestrator.run(task.task_id))

    report = result.reports[-1].content
    assessment = report["findings"][0]["verification_assessment"]
    assert result.verifications[0].status is VulnerabilityStatus.UNCERTAIN
    assert assessment["fault_reproduced"] is True
    assert assessment["root_cause_supported"] is None
    assert assessment["fix_validated"] is True
    assert assessment["verdict_label"] == "root_cause_unavailable"
    assert "候选根因尚无法判定" in assessment["summary"]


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
