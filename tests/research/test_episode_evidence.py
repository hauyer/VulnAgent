"""WP4 episode evidence gate tests (round 2).

A crash may become observed_fault only with observation-grade Evidence;
harness self-crashes, timeouts and placeholder-stack "unknown" groups are
not evidence of a target defect.
"""

from __future__ import annotations

from vulnagent.contracts.research import (
    ExperimentKind,
    ExperimentPlan,
    HypothesisRecord,
)
from vulnagent.research.episode_evidence import (
    build_episode_evidence,
    gate_episode,
)


def _hypothesis() -> HypothesisRecord:
    plan = ExperimentPlan(
        kind=ExperimentKind.harness_fuzz,
        input_space="bytes",
        falsification_criteria=["60s run yields 0 crashes"],
    )
    return HypothesisRecord(
        hypothesis_id="h-1", task_id="t", title="x",
        attack_surface_ref="file input", source="p.c:1", sink="p.c:2",
        predicted_fault="crash", experiment_plan=plan,
        falsification_criteria=["60s run yields 0 crashes"],
    )


def _report(groups: list[dict]) -> dict:
    return {"unique_groups": groups, "unique_crashes": len(groups)}


class TestEpisodeEvidence:
    def test_target_asan_fault_passes_gate(self) -> None:
        hyp = _hypothesis()
        report = _report([{
            "stack_hash": "abc", "class": "asan_uaf", "origin": "target",
            "count": 1, "files": ["artifacts-crash-0"],
            "stack_head": ["p.c: free_obj: fault", "#0 0x1 in free"],
        }])
        items, count = build_episode_evidence(
            task_id="t", target_key="tgt", episode=1,
            report=report, hypothesis=hyp,
        )
        assert count == 1
        gate = gate_episode(hyp, items)
        assert gate.ok is True
        assert hyp.evidence_ids

    def test_harness_crash_is_not_evidence(self) -> None:
        hyp = _hypothesis()
        report = _report([{
            "stack_hash": "h", "class": "asan_overflow", "origin": "harness",
            "count": 1, "files": ["artifacts-crash-0"],
            "stack_head": ["fuzz.c: LLVMFuzzerTestOneInput: fault"],
        }])
        items, count = build_episode_evidence(
            task_id="t", target_key="tgt", episode=1,
            report=report, hypothesis=hyp,
        )
        assert count == 0
        assert items == []

    def test_timeout_and_placeholder_stack_not_evidence(self) -> None:
        hyp = _hypothesis()
        report = _report([
            {"stack_hash": "t", "class": "timeout", "origin": "target",
             "count": 1, "files": [], "stack_head": ["<timeout>"]},
            {"stack_hash": "u", "class": "unknown", "origin": "unknown",
             "count": 1, "files": [], "stack_head": ["(no stack captured)"]},
        ])
        items, count = build_episode_evidence(
            task_id="t", target_key="tgt", episode=1,
            report=report, hypothesis=hyp,
        )
        assert count == 0

    def test_leak_is_evidence_but_remains_dos_class(self) -> None:
        hyp = _hypothesis()
        report = _report([{
            "stack_hash": "l", "class": "leak", "origin": "target",
            "count": 1, "files": ["artifacts-crash-0"],
            "stack_head": ["p.c: make_ctx: leak"],
        }])
        items, count = build_episode_evidence(
            task_id="t", target_key="tgt", episode=1,
            report=report, hypothesis=hyp,
        )
        assert count == 1
        assert items[0].data["class"] == "leak"

    def test_no_groups_yields_zero(self) -> None:
        hyp = _hypothesis()
        items, count = build_episode_evidence(
            task_id="t", target_key="tgt", episode=1,
            report={"unique_crashes": 0}, hypothesis=hyp,
        )
        assert count == 0
        assert items == []
