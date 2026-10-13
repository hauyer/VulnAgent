"""WP4: evidence gate, patch contrast and decision trace tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.contracts.research import (
    Budget,
    ExperimentKind,
    ExperimentPlan,
    HypothesisRecord,
)
from vulnagent.research.decision_trace import DecisionTrace
from vulnagent.research.evidence_gate import (
    check_hypothesis_evidence,
    gate_blocks_action,
)
from vulnagent.research.patch_contrast import (
    PatchContrastReport,
    build_identity,
    file_sha256,
)


def _hypothesis(**overrides) -> HypothesisRecord:
    data = {
        "hypothesis_id": "h-wp4",
        "task_id": "t-wp4",
        "cwe_id": "CWE-416",
        "title": "uaf in process",
        "attack_surface_ref": "process(raw)",
        "source": "buffer_new",
        "sink": "buffer_read",
        "presumed_path": ["process", "buffer_read"],
        "predicted_fault": "heap-use-after-free",
        "experiment_plan": ExperimentPlan(
            kind=ExperimentKind.replay,
            tools=["harness"],
            input_space="raw bytes",
            success_criteria=["crash in buffer_read"],
            falsification_criteria=["no crash in 3 runs"],
            time_budget_s=60,
        ),
        "budget": Budget(kernel_actions=50),
    }
    data.update(overrides)
    return HypothesisRecord(**data)


def _evidence(eid: str, etype: EvidenceType = EvidenceType.SOURCE_LOCATION) -> Evidence:
    return Evidence(
        evidence_id=eid,
        task_id="t-wp4",
        evidence_type=etype,
        source="parser",
        description="e",
        reliability=0.8,
        created_by="test",
    )


# ---------------------------------------------------------------------------
# evidence gate
# ---------------------------------------------------------------------------


def test_gate_requires_at_least_one_grounding_evidence() -> None:
    h = _hypothesis(evidence_ids=[])
    result = check_hypothesis_evidence(h, [])
    assert not result.ok
    assert "at least one" in result.missing
    assert gate_blocks_action(h, [])


def test_gate_passes_with_source_location_evidence() -> None:
    h = _hypothesis(evidence_ids=["e1"])
    result = check_hypothesis_evidence(h, [_evidence("e1", EvidenceType.SOURCE_LOCATION)])
    assert result.ok
    assert result.cited == ("e1",)
    assert not gate_blocks_action(h, [_evidence("e1", EvidenceType.SOURCE_LOCATION)])


def test_gate_passes_with_observation_evidence() -> None:
    h = _hypothesis(evidence_ids=["e2"])
    result = check_hypothesis_evidence(h, [_evidence("e2", EvidenceType.CRASH_LOG)])
    assert result.ok


def test_gate_rejects_reasoning_only_evidence() -> None:
    """Model reasoning never satisfies the WP4 gate alone."""
    h = _hypothesis(evidence_ids=["e3"], pattern_card_refs=["card-uaf-1"])
    result = check_hypothesis_evidence(
        h, [_evidence("e3", EvidenceType.MODEL_REASONING_SUMMARY)]
    )
    assert not result.ok
    assert "reasoning-only" in result.note


def test_gate_ignores_unattached_evidence() -> None:
    h = _hypothesis(evidence_ids=[])
    result = check_hypothesis_evidence(
        h, [_evidence("other", EvidenceType.CRASH_LOG)]
    )
    assert not result.ok


# ---------------------------------------------------------------------------
# patch contrast (report semantics; compile-and-run exercised by the demo)
# ---------------------------------------------------------------------------


def test_build_identity_deterministic_and_sensitive() -> None:
    src = Path(__file__).resolve().parent / ".." / "fixtures" / "fuzz_target.py"
    if not src.is_file():
        src = Path(__file__).resolve()
    a = build_identity(src, "clang", ["-g", "-fsanitize=address"])
    b = build_identity(src, "clang", ["-g", "-fsanitize=address"])
    c = build_identity(src, "clang", ["-g", "-fsanitize=undefined"])
    assert a == b
    assert a != c
    assert len(a) == 16


def test_file_sha256_stable() -> None:
    path = Path(__file__).resolve()
    assert file_sha256(path) == file_sha256(path)


def test_contrast_report_bounded_verdict_crash_removed() -> None:
    report = PatchContrastReport(
        input_name="in.bin",
        input_sha256="x",
        build_vuln_sha="v",
        build_fixed_sha="f",
        vuln_crash_sig="sig1",
        fixed_crash_sig="",
        observed_difference=["crash removed by the fixed build"],
    )
    verdict = report.bounded_verdict
    assert "crash reproduced" in verdict
    assert "for THIS input and THESE builds only" in verdict


def test_contrast_report_verdict_still_crashes() -> None:
    report = PatchContrastReport(
        input_name="in.bin",
        input_sha256="x",
        build_vuln_sha="v",
        build_fixed_sha="f",
        vuln_crash_sig="sig1",
        fixed_crash_sig="sig2",
        observed_difference=["crash still present on the fixed build"],
    )
    assert "BOTH builds" in report.bounded_verdict


def test_contrast_report_verdict_no_trigger() -> None:
    report = PatchContrastReport(
        input_name="in.bin",
        input_sha256="x",
        build_vuln_sha="v",
        build_fixed_sha="f",
        vuln_crash_sig="",
        fixed_crash_sig="",
    )
    assert "did not trigger" in report.bounded_verdict


# ---------------------------------------------------------------------------
# decision trace
# ---------------------------------------------------------------------------


def test_decision_trace_records_and_orders_steps() -> None:
    trace = DecisionTrace(task_id="t-wp4", run_id="r1")
    trace.record(
        action="harness_selfcheck",
        rationale="no harness entry",
        gap_kind="harness_entry_unknown",
        estimated_prompt_tokens=1200,
        fuzz_seconds=0,
    )
    trace.record(
        action="bounded_fuzz",
        rationale="dynamic allowed",
        gap_kind="missing_runtime",
        fuzz_seconds=300,
    )
    steps = trace.steps()
    assert [s.seq for s in steps] == [1, 2]
    assert steps[0].action == "harness_selfcheck"
    assert steps[1].fuzz_seconds == 300
    records = trace.to_records()
    assert records[0]["estimated_prompt_tokens"] == 1200


def test_decision_trace_stop_if_exhausted() -> None:
    trace = DecisionTrace(task_id="t-wp4", run_id="r1")
    assert not trace.stop_if_exhausted(
        {"kernel_actions": 50}, {"kernel_actions": 49}
    )
    assert trace.stop_if_exhausted(
        {"kernel_actions": 50}, {"kernel_actions": 50}
    )
    assert trace.stop_if_exhausted(
        {"kernel_actions": 50, "wallclock_s": 3600},
        {"kernel_actions": 10, "wallclock_s": 3601},
    )
