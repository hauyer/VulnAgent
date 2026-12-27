"""AUD-16 T1/T2: deterministic observation ledger.

The ledger is the orchestration layer's only input for "what is still
missing".  These tests lock the contract that makes it replayable:
the same observation set must always produce the same digest and the same
observation ids, regardless of message ordering.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from vulnagent.agent_runtime.observation import (
    SCHEMA,
    Observation,
    ObservationLedger,
    ObservationState,
    canonical_json,
    collect_observations,
    confidence_for,
    make_ledger,
    new_observation,
)
from vulnagent.agent_runtime.state import initial_runtime_state
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AnalysisContext,
    Evidence,
    EvidenceType,
    ReportResult,
    Target,
    TargetType,
    Task,
    VulnerabilityCandidate,
)
from vulnagent.utils.ids import new_evidence_id


def _obs(**overrides):
    kwargs = dict(
        kind="coverage",
        key="coverage.delta",
        value=1.0,
        source_kind="fuzz_result",
        source_ref="message-1",
        field_path="metadata.stages.coverage_layers",
    )
    kwargs.update(overrides)
    return new_observation(**kwargs)


def test_schema_is_versioned():
    assert SCHEMA == "observation-ledger/1"


def test_digest_stable_when_message_order_reversed():
    observations = [
        _obs(source_ref="message-1", key="coverage.delta", value=1.0),
        _obs(source_ref="message-2", key="crash.total", value=0),
        _obs(source_ref="message-3", key="harness.smoke", value="smoke_ok"),
    ]
    forward = make_ledger(
        task_id="task-1",
        run_id="run-1",
        round_index=1,
        observations=observations,
        extraction_errors=("coverage_layers:not_mapping",),
    )
    reversed_input = make_ledger(
        task_id="task-1",
        run_id="run-1",
        round_index=1,
        observations=list(reversed(observations)),
        extraction_errors=("coverage_layers:not_mapping",),
    )
    assert forward.digest == reversed_input.digest
    assert [item.observation_id for item in forward.observations] == [
        item.observation_id for item in reversed_input.observations
    ]
    assert forward.observations[0].source_ref == "message-1"


def test_observation_id_does_not_collide_with_evidence_id():
    observation = _obs()
    evidence_id = new_evidence_id()
    assert observation.observation_id.startswith("obs_")
    assert evidence_id.startswith("evidence-")
    assert observation.observation_id != evidence_id
    assert not observation.observation_id.startswith("evidence")


def test_missing_timestamp_is_not_synthesized():
    observation = new_observation(
        kind="coverage",
        key="coverage.status",
        value="unavailable",
        source_kind="fuzz_result",
        source_ref="message-1",
        field_path="metadata.stages.coverage_layers.status",
    )
    assert observation.observed_at is None
    assert observation.timestamp_source == "unavailable"


def test_timestamp_is_copied_not_invented():
    stamp = "2026-11-04T09:15:00+00:00"
    observation = new_observation(
        kind="crash",
        key="crash.total",
        value=0,
        source_kind="fuzz_result",
        source_ref="message-1",
        field_path="payload.crashes",
        observed_at=stamp,
        timestamp_source="message",
    )
    assert observation.observed_at == stamp
    assert observation.timestamp_source == "message"


def test_state_and_confidence_mapping():
    measured_owned = _obs(evidence_refs=("evidence-1",))
    assert measured_owned.state is ObservationState.MEASURED
    assert measured_owned.confidence == pytest.approx(0.5)

    measured_identity = _obs(
        evidence_refs=("evidence-1",), identity_matched=True,
    )
    assert measured_identity.confidence == pytest.approx(1.0)

    missing = new_observation(
        kind="coverage",
        key="coverage.target_coverage_rate",
        state=ObservationState.MISSING,
        source_kind="fuzz_result",
        source_ref="message-1",
        field_path="metadata.stages.coverage_layers.target_coverage_rate",
        reason="coverage_rate_unavailable",
    )
    assert missing.value is None
    assert missing.confidence == 0.0

    for state in (
        ObservationState.MISSING,
        ObservationState.MALFORMED,
        ObservationState.UNSUPPORTED,
    ):
        assert confidence_for(state) == 0.0


def test_non_measured_observation_requires_reason_and_no_value():
    with pytest.raises(ValueError):
        new_observation(
            kind="coverage",
            key="coverage.status",
            state=ObservationState.MALFORMED,
            value="not-a-dict",
            source_kind="fuzz_result",
            source_ref="message-1",
            field_path="metadata.stages.coverage_layers",
            reason="coverage_layers:not_mapping",
        )
    with pytest.raises(ValueError):
        new_observation(
            kind="coverage",
            key="coverage.status",
            state=ObservationState.MISSING,
            source_kind="fuzz_result",
            source_ref="message-1",
            field_path="metadata.stages.coverage_layers.status",
        )


def test_measured_observation_requires_value():
    with pytest.raises(ValueError):
        new_observation(
            kind="crash",
            key="crash.total",
            state=ObservationState.MEASURED,
            value=None,
            source_kind="fuzz_result",
            source_ref="message-1",
            field_path="payload.crashes",
        )


def test_digest_changes_when_observation_value_changes():
    base = make_ledger(
        task_id="task-1",
        run_id="run-1",
        round_index=1,
        observations=[_obs(value=1.0)],
        extraction_errors=(),
    )
    changed = make_ledger(
        task_id="task-1",
        run_id="run-1",
        round_index=1,
        observations=[_obs(value=2.0)],
        extraction_errors=(),
    )
    assert base.digest != changed.digest


def test_ledger_public_dict_is_json_safe_and_compact():
    ledger = make_ledger(
        task_id="task-1",
        run_id="run-1",
        round_index=1,
        observations=[_obs()],
        extraction_errors=(),
    )
    public = ledger.to_public_dict()
    assert set(public) == {
        "schema", "task_id", "run_id", "round_index",
        "digest", "observation_count", "extraction_errors", "states",
    }
    assert public["schema"] == SCHEMA
    assert "observations" not in public
    assert public["observation_count"] == 1


# ---------------------------------------------------------------------------
# T2: extraction from runtime facts (message payload, context, evidence)
# ---------------------------------------------------------------------------

BASE_TIME = datetime(2026, 11, 4, 9, 0, tzinfo=timezone.utc)


def _task(mode: str = "research") -> Task:
    return Task(
        task_id="task-1",
        target=Target(
            target_id="target-1",
            path="benchmark/01",
            target_type=TargetType.PROJECT,
            metadata={"analysis_mode": mode},
        ),
    )


def _context(
    *,
    findings: list[VulnerabilityCandidate] | None = None,
    evidence: list[Evidence] | None = None,
    reports: list[ReportResult] | None = None,
    metadata: dict[str, object] | None = None,
) -> AnalysisContext:
    return AnalysisContext(
        task=_task(),
        findings=findings or [],
        evidence=evidence or [],
        reports=reports or [],
        metadata=dict(metadata or {}),
    )


def _state(messages: list[AgentMessage]) -> dict[str, object]:
    state = dict(initial_runtime_state("task-1"))
    state["messages"] = messages
    state["current_agent"] = "fuzz"
    state["route_history"] = ["planner", "fuzz"]
    return state


def _message(
    payload: dict[str, object],
    *,
    message_id: str = "message-1",
    created_at: datetime = BASE_TIME,
) -> AgentMessage:
    return AgentMessage(
        message_id=message_id,
        task_id="task-1",
        sender="FuzzAgent",
        message_type=AgentMessageType.FUZZ_RESULT,
        payload=payload,
        created_at=created_at,
    )


def _research_payload(
    *,
    layers: dict[str, object] | None = None,
    initial: dict[str, object] | None = None,
    crash: dict[str, object] | None = None,
    harness: dict[str, object] | None = None,
    crashes: int = 0,
    coverage: float | None = None,
    turn: dict[str, object] | None = None,
    run_id: str = "run-1",
) -> dict[str, object]:
    stages: dict[str, object] = {}
    if layers is not None:
        stages["coverage_layers"] = layers
    if initial is not None:
        stages["coverage_layers_initial"] = initial
    if crash is not None:
        stages["crash_clustering"] = crash
    if harness is not None:
        stages["harness_validity"] = harness
    if turn is not None:
        stages["turn_decision"] = turn
    return {
        "task_id": "task-1",
        "target_id": "target-1",
        "executed": True,
        "crashes": crashes,
        "coverage": coverage,
        "metadata": {"stages": stages, "run_id": run_id},
    }


def _layers(rate: float | None, *, status: str = "ok") -> dict[str, object]:
    return {
        "status": status,
        "target_coverage_rate": rate,
        "reachable_not_observed": ["f1", "f2"],
        "counts": {"dynamic_observed": 3},
    }


def _harness(**overrides) -> dict[str, object]:
    value = {
        "build_valid": True,
        "preconditions_ok": True,
        "input_reach_state": "reached",
        "type_origin": "ok",
        "smoke": "smoke_ok",
    }
    value.update(overrides)
    return value


HEALTHY_LAYERS = _layers(0.5)
HEALTHY_INITIAL = _layers(0.4)
HEALTHY_CRASH = {"total": 0, "clusters": 0}


def _healthy_research(**overrides) -> dict[str, object]:
    kwargs = dict(
        layers=HEALTHY_LAYERS,
        initial=HEALTHY_INITIAL,
        crash=HEALTHY_CRASH,
        harness=_harness(),
    )
    kwargs.update(overrides)
    return _research_payload(**kwargs)


def test_coverage_delta_is_measured_from_initial_snapshot():
    ledger = collect_observations(
        _task(), _context(), _state([_message(_healthy_research())]),
    )
    delta = ledger.get("coverage.delta")
    assert delta is not None
    assert delta.state is ObservationState.MEASURED
    assert delta.value == pytest.approx(0.1)
    reachable = ledger.get("coverage.reachable_not_observed")
    assert reachable is not None
    assert reachable.value == ("f1", "f2")


def test_research_top_level_coverage_none_is_not_zero():
    ledger = collect_observations(
        _task(), _context(), _state([_message(_healthy_research())]),
    )
    rate = ledger.get("coverage.target_coverage_rate")
    assert rate is not None
    assert rate.state is ObservationState.MEASURED
    assert rate.value == pytest.approx(0.5)
    assert all(
        observation.value != 0.0
        for observation in ledger.observations
        if observation.key == "coverage.target_coverage_rate"
    )


def test_native_stats_incomplete_rate_is_missing():
    payload = {
        "task_id": "task-1",
        "target_id": "target-1",
        "executed": True,
        "crashes": 0,
        "coverage": 0.7,
        "metadata": {
            "gate": {"validity": "harness_valid", "build_valid": True,
                     "smoke": "smoke_ok", "input_reach_state": "reached",
                     "type_origin": "ok", "candidates_allowed": True,
                     "verdict": "crash_observed", "attribution": "target_fault"},
            "stats_complete": False,
            "features": 10,
            "initial_features": 10,
            "run_id": "run-1",
        },
    }
    ledger = collect_observations(
        _task("native_fuzz"), _context(), _state([_message(payload)]),
    )
    rate = ledger.get("coverage.target_coverage_rate")
    assert rate is not None
    assert rate.state is ObservationState.MISSING
    assert rate.reason == "coverage_stats_incomplete"
    assert rate.value is None
    status = ledger.get("coverage.status")
    assert status is not None
    assert status.value == "unavailable"


def test_zero_clusters_is_measured_zero_not_missing():
    ledger = collect_observations(
        _task(), _context(), _state([_message(_healthy_research())]),
    )
    total = ledger.get("crash.total")
    clusters = ledger.get("crash.clusters")
    assert total is not None and total.state is ObservationState.MEASURED
    assert clusters is not None and clusters.state is ObservationState.MEASURED
    assert total.value == 0
    assert clusters.value == 0


def test_undetermined_input_reach_is_not_reached():
    payload = _healthy_research(harness=_harness(input_reach_state="undetermined"))
    ledger = collect_observations(
        _task(), _context(), _state([_message(payload)]),
    )
    reach = ledger.get("harness.input_reach")
    assert reach is not None
    assert reach.state is ObservationState.MEASURED
    assert reach.value == "undetermined"
    assert reach.value != "reached"


def test_dangling_evidence_id_is_malformed_not_dropped():
    finding = VulnerabilityCandidate(
        vulnerability_id="vulnerability-1",
        task_id="task-1",
        title="t",
        vulnerability_type="x",
        description="d",
        target_id="target-1",
        source_agent="fuzz",
        confidence=0.5,
        evidence_ids=["evidence-missing"],
    )
    ledger = collect_observations(
        _task(), _context(findings=[finding]), _state([_message(_healthy_research())]),
    )
    dangling = ledger.get("evidence.dangling")
    assert dangling is not None
    assert dangling.state is ObservationState.MALFORMED
    assert dangling.value is None
    assert "evidence-missing" in dangling.reason
    assert "evidence_ids:dangling" in ledger.extraction_errors
    missing = ledger.get("evidence.missing")
    assert missing is not None
    assert missing.state is ObservationState.MEASURED
    assert "evidence-missing" in missing.value


def test_evidence_audit_undetermined_is_not_complete():
    context = _context(
        metadata={
            "evidence_audit": {
                "evidence_grade": "unknown",
                "undetermined": ["source_identity"],
            },
        },
    )
    ledger = collect_observations(
        _task(), context, _state([_message(_healthy_research())]),
    )
    grade = ledger.get("evidence.grade")
    assert grade is not None
    assert grade.state is ObservationState.MEASURED
    assert grade.value == "unknown"
    assert grade.value != "complete"
    undetermined = ledger.get("evidence.undetermined")
    assert undetermined is not None
    assert undetermined.value == ("source_identity",)


def test_report_limitations_missing_ids_are_collected():
    report = ReportResult(
        task_id="task-1",
        content={
            "limitations": {
                "evidence_complete": False,
                "missing_evidence_ids": ["run_identity"],
            },
        },
    )
    ledger = collect_observations(
        _task(),
        _context(reports=[report]),
        _state([_message(_healthy_research())]),
    )
    missing = ledger.get("evidence.missing")
    assert missing is not None
    assert "run_identity" in missing.value
    complete = ledger.get("evidence.complete")
    assert complete is not None
    assert complete.value is False


def test_missing_stages_is_missing_not_satisfied():
    payload = {
        "task_id": "task-1",
        "target_id": "target-1",
        "executed": True,
        "crashes": 0,
        "coverage": None,
        "metadata": {},
    }
    ledger = collect_observations(
        _task(), _context(), _state([_message(payload)]),
    )
    status = ledger.get("coverage.status")
    assert status is not None
    assert status.state is ObservationState.MISSING
    assert "stages:missing" in ledger.extraction_errors
    for key in ("harness.build_valid", "harness.smoke", "harness.input_reach"):
        observation = ledger.get(key)
        assert observation is not None
        assert observation.state is ObservationState.MISSING


def test_stages_not_mapping_is_malformed():
    payload = {
        "task_id": "task-1",
        "target_id": "target-1",
        "executed": True,
        "crashes": 0,
        "metadata": {"stages": ["not", "a", "mapping"]},
    }
    ledger = collect_observations(
        _task(), _context(), _state([_message(payload)]),
    )
    status = ledger.get("coverage.status")
    assert status is not None
    assert status.state is ObservationState.MALFORMED
    assert "stages:not_mapping" in ledger.extraction_errors


def test_malformed_gate_marks_harness_observations():
    payload = {
        "task_id": "task-1",
        "target_id": "target-1",
        "executed": True,
        "crashes": 0,
        "metadata": {"gate": ["not", "a", "mapping"]},
    }
    ledger = collect_observations(
        _task("native_fuzz"), _context(), _state([_message(payload)]),
    )
    build = ledger.get("harness.build_valid")
    assert build is not None
    assert build.state is ObservationState.MALFORMED
    assert "gate:not_mapping" in ledger.extraction_errors


def test_collect_ledger_is_idempotent_and_order_independent():
    first = _message(_healthy_research(run_id="run-1"), message_id="message-1")
    second = _message(
        _healthy_research(run_id="run-2"), message_id="message-2",
        created_at=BASE_TIME + timedelta(minutes=1),
    )
    forward = collect_observations(
        _task(), _context(), _state([first, second]),
    )
    reversed_input = collect_observations(
        _task(), _context(), _state([second, first]),
    )
    repeated = collect_observations(
        _task(), _context(), _state([first, second]),
    )
    assert forward.round_index == 2
    assert forward.digest == repeated.digest
    assert forward.digest == reversed_input.digest


def test_no_fuzz_message_marks_required_observations_missing():
    ledger = collect_observations(_task(), _context(), _state([]))
    assert "fuzz_result:missing" in ledger.extraction_errors
    for key in ("coverage.status", "crash.total", "harness.build_valid"):
        observation = ledger.get(key)
        assert observation is not None
        assert observation.state is ObservationState.MISSING
        assert observation.reason == "no_fuzz_result_message"
    assert ledger.round_index == 0
