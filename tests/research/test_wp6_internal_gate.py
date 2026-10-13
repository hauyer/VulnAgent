"""WP6: internal gate deterministic checks + case report packing tests."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from vulnagent.contracts.research import (
    ExperimentKind,
    ExperimentPlan,
    FaultClass,
    FaultObservation,
    HypothesisRecord,
)
from vulnagent.research.patch_contrast import PatchContrastReport
from vulnagent.research.report_pack import build_case_report
from vulnagent.verification.internal_gate import InternalGate, InternalGateReport


@dataclass(slots=True)
class Bundle:
    """Plain input bundle for the gate (mirrors loop artifacts)."""

    source_refs: list[dict] = field(default_factory=list)
    unanalyzed_scope: dict | None = None
    hypothesis: HypothesisRecord | None = None
    observation: FaultObservation | None = None
    claimed_confirmed: bool = False
    replay_present: bool = False
    source_linked: bool = False
    contrast: PatchContrastReport | None = None
    fallbacks: list[dict] = field(default_factory=list)
    negative_memory: dict | None = None


def _hypothesis(**overrides) -> HypothesisRecord:
    data = {
        "hypothesis_id": "h1",
        "task_id": "t1",
        "cwe_id": "CWE-416",
        "title": "uaf",
        "attack_surface_ref": "process",
        "source": "buffer_new",
        "sink": "buffer_read",
        "predicted_fault": "heap-use-after-free",
        "experiment_plan": ExperimentPlan(
            kind=ExperimentKind.replay,
            tools=["harness"],
            input_space="x",
            falsification_criteria=[
                "no crash on vuln build in replay run",
                "fixed build differs",
            ],
        ),
        "evidence_ids": ["e1"],
    }
    data.update(overrides)
    return HypothesisRecord(**data)


def _observation(kind: FaultClass) -> FaultObservation:
    return FaultObservation(kind=kind, run_id="r1", build_id="b1")


GATE = InternalGate()


def test_rule1_source_refs_valid_and_unanalyzed_visible() -> None:
    bundle = Bundle(
        source_refs=[
            {"file": "t.c", "line": 28, "hash": "abc123", "range_ok": True}
        ],
        unanalyzed_scope={"visible": True, "summary": "3 unresolved symbols"},
    )
    outcome = GATE.run(bundle).outcomes[0]
    assert outcome.ok
    assert "unanalyzed" in outcome.note


def test_rule1_rejects_bad_refs() -> None:
    bundle = Bundle(
        source_refs=[{"file": "t.c", "line": None, "hash": "", "range_ok": True}]
    )
    assert not GATE.run(bundle).outcomes[0].ok


def test_rule2_executable_falsification() -> None:
    bundle = Bundle(hypothesis=_hypothesis())
    outcome = GATE.run(bundle).outcomes[1]
    assert outcome.ok


def test_rule2_rejects_pattern_card_only() -> None:
    hypothesis = _hypothesis(pattern_card_refs=["card-uaf"], evidence_ids=[])
    assert not GATE.run(Bundle(hypothesis=hypothesis)).outcomes[1].ok


def test_rule3_clean_observation_not_refuted() -> None:
    bundle = Bundle(
        hypothesis=_hypothesis(),
        observation=_observation(FaultClass.CLEAN),
    )
    assert GATE.run(bundle).outcomes[2].ok


def test_rule3_rejects_refuted_on_clean() -> None:
    hypothesis = _hypothesis()
    hypothesis.status = "refuted_by_source_evidence"
    bundle = Bundle(hypothesis=hypothesis, observation=_observation(FaultClass.CLEAN))
    assert not GATE.run(bundle).outcomes[2].ok


def test_rule4_target_fault_requires_replay_and_source() -> None:
    bundle = Bundle(
        observation=_observation(FaultClass.TARGET_FAULT),
        replay_present=True,
        source_linked=True,
    )
    assert GATE.run(bundle).outcomes[3].ok
    partial = Bundle(
        observation=_observation(FaultClass.TARGET_FAULT),
        replay_present=True,
        source_linked=False,
    )
    assert not GATE.run(partial).outcomes[3].ok


def test_rule4_non_target_never_confirms() -> None:
    bundle = Bundle(
        observation=_observation(FaultClass.HARNESS_FAULT),
        claimed_confirmed=True,
    )
    assert not GATE.run(bundle).outcomes[3].ok


def test_rule5_contrast_distinct_identity() -> None:
    contrast = PatchContrastReport(
        input_name="in",
        input_sha256="i",
        build_vuln_sha="v1",
        build_fixed_sha="f1",
        observed_difference=["crash removed"],
    )
    assert GATE.run(Bundle(contrast=contrast)).outcomes[4].ok


def test_rule5_equal_identity_not_comparable() -> None:
    contrast = PatchContrastReport(
        input_name="in",
        input_sha256="i",
        build_vuln_sha="same",
        build_fixed_sha="same",
        observed_difference=[],
    )
    outcome = GATE.run(Bundle(contrast=contrast)).outcomes[4]
    assert not outcome.ok
    assert "not comparable" in outcome.note


def test_rule6_fallback_marked() -> None:
    bundle = Bundle(fallbacks=[{"marked": True, "kind": "mock_llm"}])
    assert GATE.run(bundle).outcomes[5].ok
    hidden = Bundle(fallbacks=[{"marked": False, "kind": "mock_llm"}])
    assert not GATE.run(hidden).outcomes[5].ok


def test_rule7_negative_memory_scoped() -> None:
    bundle = Bundle(
        negative_memory={
            "scoped": True,
            "claimed_safety_proof": False,
            "version": "projA@abc",
        }
    )
    assert GATE.run(bundle).outcomes[6].ok
    overreaching = Bundle(
        negative_memory={
            "scoped": False,
            "claimed_safety_proof": True,
            "version": "projA@abc",
        }
    )
    assert not GATE.run(overreaching).outcomes[6].ok


def test_full_gate_passes_on_complete_bundle() -> None:
    bundle = Bundle(
        source_refs=[
            {"file": "t.c", "line": 28, "hash": "abc", "range_ok": True}
        ],
        unanalyzed_scope={"visible": True, "summary": "2 unresolved"},
        hypothesis=_hypothesis(),
        observation=_observation(FaultClass.TARGET_FAULT),
        claimed_confirmed=False,
        replay_present=True,
        source_linked=True,
        contrast=PatchContrastReport(
            input_name="in", input_sha256="i",
            build_vuln_sha="v1", build_fixed_sha="f1",
            observed_difference=["crash removed"],
        ),
        fallbacks=[{"marked": True, "kind": "mock"}],
        negative_memory={"scoped": True, "claimed_safety_proof": False},
    )
    report: InternalGateReport = GATE.run(bundle)
    assert report.passed == 7
    assert report.failed == 0
    assert len(report.as_dict()["rules"]) == 7


# ---------------------------------------------------------------------------
# report pack
# ---------------------------------------------------------------------------


def test_build_case_report_structure() -> None:
    report = build_case_report(
        case_id="uaf-001-1",
        cwe_id="CWE-416",
        title="use-after-free in buffer_read",
        input_sha256="in-1",
        build_vuln_sha="v1",
        build_fixed_sha="f1",
        bounded_verdict="crash reproduced on vuln, absent on fixed (this input)",
        trajectory=["source_evidence", "hypothesis", "experiment",
                    "observation", "root_cause", "patch_contrast"],
        artifacts=["artifacts/wp4/uaf_001_trace.json"],
        logs=["artifacts/wp4/uaf_001_trace.json"],
        honest_notes=["novel not claimed; local course target"],
    )
    assert report["case_id"] == "uaf-001-1"
    assert report["cwe_id"] == "CWE-416"
    assert report["boundary"] == ["novel not claimed; local course target"]
    assert len(report["trajectory"]) == 6
    assert report["artifacts"] == ["artifacts/wp4/uaf_001_trace.json"]
