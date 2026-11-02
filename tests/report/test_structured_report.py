import pytest

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    ReportRequest,
    Target,
    TargetType,
    Task,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.report.generator import MockReportGenerator


@pytest.mark.asyncio
async def test_report_exposes_evidence_chain_and_explicit_limitations() -> None:
    task = Task(task_id="task-1", target=Target(target_id="target-1", path="fixture.py", target_type=TargetType.SOURCE))
    finding = VulnerabilityCandidate(
        vulnerability_id="finding-1",
        task_id=task.task_id,
        title="Unsafe input",
        vulnerability_type="injection",
        description="Fixture finding",
        target_id="target-1",
        source_agent="audit",
        confidence=0.7,
        evidence_ids=["evidence-1", "missing-evidence"],
    )
    evidence = Evidence(
        evidence_id="evidence-1",
        task_id=task.task_id,
        evidence_type=EvidenceType.SOURCE_LOCATION,
        source="audit",
        description="Located in fixture.py",
        reliability=0.8,
        created_by="audit",
    )
    verification = VerificationResult(
        vulnerability_id="finding-1",
        task_id=task.task_id,
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.9,
        rationale="Reproduced safely",
        evidence_ids=["evidence-1"],
    )

    report = await MockReportGenerator().generate(ReportRequest(
        task=task, findings=[finding], evidence=[evidence], verifications=[verification]
    ))

    assert report.content["summary"]["finding_count"] == 1
    assert report.content["findings"][0]["verification"]["status"] == "confirmed"
    assert report.content["limitations"]["missing_evidence_ids"] == ["missing-evidence"]
    assert report.content["evidence_graph"]["edges"]


@pytest.mark.asyncio
async def test_report_projects_interrupted_research_operations_without_guessing() -> None:
    task = Task(
        task_id="task-activity",
        target=Target(target_id="target-activity", path="fixture.c", target_type=TargetType.SOURCE),
    )

    def event(evidence_id, task_id, stage, operation_id=None, **data):
        payload = {"stage": stage, **data}
        if operation_id is not None:
            payload["operation_id"] = operation_id
        return Evidence(
            evidence_id=evidence_id,
            task_id=task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="research-turn-test",
            description="Synthetic bounded turn event",
            data=payload,
            reliability=1.0,
            created_by="test",
        )

    evidence = [
        event("d1", task.task_id, "research_turn_decision", "op-observed",
              action="fuzz", requested_action="fuzz", round_no=1),
        event("s1", task.task_id, "research_turn_action_started", "op-observed",
              requested_action="fuzz", adapter_action="fuzz",
              decision_evidence_id="d1"),
        event("o1", task.task_id, "research_turn_observation", "op-observed",
              requested_action="fuzz", decision_evidence_id="d1",
              actual_action={
                  "operation_id": "op-observed",
                  "calls": [{
                      "runner": "SubprocessDockerRunner",
                      "image": "research-base:test",
                      "container_name": "vulnagent-episode-test",
                      "timeout_seconds": 7,
                      "inner_command_sha256": "a" * 64,
                      "runner_argv_sha256": "b" * 64,
                  }],
                  "call_count": 1,
                  "truncated": False,
              },
              actual_action_status="runner_invocations_recorded", status="completed"),
        event("d2", task.task_id, "research_turn_decision", "op-failed",
              action="probe_seed", round_no=2),
        event("s2", task.task_id, "research_turn_action_started", "op-failed",
              adapter_action="probe_seed", decision_evidence_id="d2"),
        event("f2", task.task_id, "research_turn_action_failed", "op-failed",
              failure_kind="TimeoutError", decision_evidence_id="d2"),
        event("d3", task.task_id, "research_turn_decision", "op-interrupted",
              action="fuzz", round_no=3),
        event("s3", task.task_id, "research_turn_action_started", "op-interrupted",
              adapter_action="fuzz", decision_evidence_id="d3"),
        event("d4", task.task_id, "research_turn_decision", "op-not-started",
              action="stop_exhausted", round_no=4),
        event("d5", task.task_id, "research_turn_decision", "op-capture-mismatch",
              action="fuzz", round_no=5),
        event("s5", task.task_id, "research_turn_action_started", "op-capture-mismatch",
              adapter_action="fuzz", decision_evidence_id="d5"),
        event("o5", task.task_id, "research_turn_observation", "op-capture-mismatch",
              decision_evidence_id="d5", actual_action={
                  "operation_id": "op-some-other-turn", "calls": [],
                  "call_count": 0, "truncated": False,
              }),
        event("d6", task.task_id, "research_turn_decision", "op-result-mismatch",
              action="initial_episode", requested_action="initial_episode", round_no=6),
        event("s6", task.task_id, "research_turn_action_started", "op-result-mismatch",
              requested_action="initial_episode",
              adapter_action="EpisodeRunner.run_episodes",
              decision_evidence_id="d6"),
        event("result6", task.task_id, "episode_execution_result", "op-result-mismatch",
              run_id="run-six", decision_evidence_id="d-foreign", status="completed"),
        event("o6", task.task_id, "research_turn_observation", "op-result-mismatch",
              run_id="run-six", requested_action="initial_episode",
              decision_evidence_id="d6", result_evidence_id="result6",
              actual_action_status="unknown"),
        event("d7", task.task_id, "research_turn_decision", "op-episode-readback",
              requested_action="episode_artifact_readback", round_no=7),
        event("s7", task.task_id, "research_turn_action_started", "op-episode-readback",
              requested_action="episode_artifact_readback",
              adapter_action="Discovery.export_episode_artifacts",
              decision_evidence_id="d7"),
        event("result7", task.task_id, "episode_artifact_readback_result",
              "op-episode-readback", run_id="run-seven",
              decision_evidence_id="d7", status="ok"),
        event("o7", task.task_id, "research_turn_observation", "op-episode-readback",
              run_id="run-seven", requested_action="episode_artifact_readback",
              decision_evidence_id="d7", result_evidence_id="result7",
              actual_action={
                  "operation_id": "op-episode-readback", "calls": [],
                  "call_count": 0, "truncated": False,
              }, actual_action_status="runner_invocations_recorded"),
        event("d8", task.task_id, "research_turn_decision", "op-longhaul-readback",
              requested_action="longhaul_artifact_readback", round_no=8),
        event("s8", task.task_id, "research_turn_action_started", "op-longhaul-readback",
              requested_action="longhaul_artifact_readback",
              adapter_action="Discovery.export_longhaul_artifacts",
              decision_evidence_id="d8"),
        event("result8", task.task_id, "longhaul_artifact_readback_result",
              "op-longhaul-readback", run_id="run-eight",
              decision_evidence_id="d8", status="ok"),
        event("o8", task.task_id, "research_turn_observation", "op-longhaul-readback",
              run_id="run-eight", requested_action="longhaul_artifact_readback",
              decision_evidence_id="d8", result_evidence_id="result8",
              actual_action={
                  "operation_id": "op-longhaul-readback", "calls": [],
                  "call_count": 0, "truncated": False,
              }, actual_action_status="runner_invocations_recorded"),
        event("legacy", task.task_id, "research_turn_observation",
              requested_action="fuzz", actual_action_status="unknown"),
    ]

    report = await MockReportGenerator().generate(
        ReportRequest(task=task, evidence=evidence),
    )
    activity = report.content["research_activity"]
    by_operation = {item["operation_id"]: item for item in activity["operations"]}

    assert by_operation["op-observed"]["state"] == "observed"
    actual = by_operation["op-observed"]["actual_action"]
    assert actual["operation_id"] == "op-observed"
    assert actual["calls"][0]["inner_command_sha256"] == "a" * 64
    assert by_operation["op-observed"]["actual_action_status"] == "runner_invocations_recorded"
    assert by_operation["op-failed"]["state"] == "failed_unknown"
    assert by_operation["op-failed"]["failure_kind"] == "TimeoutError"
    assert by_operation["op-interrupted"]["state"] == "interrupted_unknown"
    assert by_operation["op-not-started"]["state"] == "decision_only"
    assert by_operation["op-capture-mismatch"]["state"] == "conflict"
    assert by_operation["op-result-mismatch"]["state"] == "conflict"
    assert by_operation["op-result-mismatch"]["result_evidence_status"] == "conflict"
    assert by_operation["op-episode-readback"]["state"] == "observed"
    assert by_operation["op-episode-readback"]["result_evidence_status"] == "verified"
    assert by_operation["op-longhaul-readback"]["state"] == "observed"
    assert by_operation["op-longhaul-readback"]["result_evidence_status"] == "verified"
    assert activity["legacy_event_count_without_operation_id"] == 1
    assert activity["unresolved_operation_count"] == 4


@pytest.mark.asyncio
async def test_report_marks_research_operation_from_another_task_as_conflict() -> None:
    task = Task(
        task_id="task-current",
        target=Target(target_id="target-current", path="fixture.c", target_type=TargetType.SOURCE),
    )
    event = Evidence(
        evidence_id="foreign-event",
        task_id="task-other",
        evidence_type=EvidenceType.TOOL_RESULT,
        source="research-turn-test",
        description="Mismatched task identity",
        data={"stage": "research_turn_decision", "operation_id": "op-foreign",
              "action": "fuzz", "round_no": 1},
        reliability=1.0,
        created_by="test",
    )

    report = await MockReportGenerator().generate(
        ReportRequest(task=task, evidence=[event]),
    )
    activity = report.content["research_activity"]
    assert activity["operations"][0]["state"] == "conflict"
    assert activity["operations"][0]["task_identity_mismatch"] is True
    assert activity["task_identity_mismatch_count"] == 1
