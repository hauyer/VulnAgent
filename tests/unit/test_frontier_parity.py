"""Frontier-parity upgrade tests: crash analysis, attack surface,
multi-target scheduling, and their driver wiring.

All deterministic; no external model.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from vulnagent.contracts.research import Budget
from vulnagent.llm.mock import MockLLM
from vulnagent.research.attack_surface import (
    enumerate_attack_surface,
    infer_syntax,
    structure_aware_mutation,
)
from vulnagent.research.crash_analysis import (
    CrashKind,
    ExploitabilityLevel,
    NeighborObservation,
    assess_exploitability,
    attribute_root_cause,
    classify_crash,
)
from vulnagent.research.driver import ResearchDriver
from vulnagent.research.loop import ResearchLoop
from vulnagent.research.multi_target import (
    PriorityScheduler,
    TargetState,
)


# ---------------------------------------------------------------------------
# crash classification
# ---------------------------------------------------------------------------


class TestCrashClassification:
    def test_target_vuln_when_target_frame(self) -> None:
        c = classify_crash(
            stack_frames=("parse_token", "LLVMFuzzerTestOneInput"),
            target_symbols=("parse_token",),
            fault_signature="heap-buffer-overflow",
        )
        assert c.kind is CrashKind.TARGET_VULN
        assert c.target_frame == "parse_token"

    def test_harness_self_when_only_harness(self) -> None:
        c = classify_crash(
            stack_frames=("LLVMFuzzerTestOneInput",),
            target_symbols=("parse_token",),
            fault_signature="stack-buffer-overflow",
        )
        assert c.kind is CrashKind.HARNESS_SELF

    def test_environment_failure(self) -> None:
        c = classify_crash(
            stack_frames=(), target_symbols=(),
            environment_failure=True, fault_signature="x",
        )
        assert c.kind is CrashKind.ENVIRONMENT

    def test_no_signature_unknown(self) -> None:
        c = classify_crash(
            stack_frames=("parse_token",), target_symbols=("parse_token",),
        )
        assert c.kind is CrashKind.UNKNOWN


# ---------------------------------------------------------------------------
# root-cause attribution
# ---------------------------------------------------------------------------


class TestRootCause:
    def test_mechanism_from_signature_not_name(self) -> None:
        rc = attribute_root_cause(
            crash_signature="heap-buffer-overflow",
            neighbors=(NeighborObservation("m1", True, "heap-buffer-overflow"),),
        )
        assert rc.mechanism == "out_of_bounds_write"
        assert rc.cwe_id == "CWE-787"
        assert rc.stable is True

    def test_uaf_mechanism(self) -> None:
        rc = attribute_root_cause(
            crash_signature="heap-use-after-free", neighbors=()
        )
        assert rc.cwe_id == "CWE-416"
        assert rc.stable is False

    def test_unknown_signature(self) -> None:
        rc = attribute_root_cause(crash_signature="weird", neighbors=())
        assert rc.cwe_id == "CWE-unknown"


# ---------------------------------------------------------------------------
# exploitability
# ---------------------------------------------------------------------------


class TestExploitability:
    def test_assertion_not_exploitable(self) -> None:
        e = assess_exploitability(signature="assertion")
        assert e.level is ExploitabilityLevel.NOT

    def test_stable_write_controllable_exploitable(self) -> None:
        e = assess_exploitability(
            signature="heap-buffer-overflow", access="write",
            target_frame="parse_token", controllable_offset=True,
            stable=True,
        )
        assert e.level is ExploitabilityLevel.EXPLOITABLE

    def test_write_no_offset_probably(self) -> None:
        e = assess_exploitability(
            signature="heap-buffer-overflow", access="write",
            target_frame="parse_token",
        )
        assert e.level is ExploitabilityLevel.PROBABLY


# ---------------------------------------------------------------------------
# attack surface
# ---------------------------------------------------------------------------


class TestAttackSurface:
    def test_unresolved_kept_visible(self) -> None:
        surface = enumerate_attack_surface(
            entries=("a", "b"),
            reach_map={"a": ("free",)},
            reachable_map={"a": True},
        )
        assert "b" in surface.unresolved
        ranked = surface.ranked()
        assert ranked[0].entry == "a"

    def test_priority_by_dangerous(self) -> None:
        surface = enumerate_attack_surface(
            entries=("a", "b"),
            reach_map={"a": ("x", "y"), "b": ("x",)},
            reachable_map={"a": True, "b": True},
        )
        assert surface.ranked()[0].entry == "a"


class TestSyntaxInference:
    def test_infer_nesting_and_delimiters(self) -> None:
        s = infer_syntax(accepted_seeds=("a,b:[1,2]",), tokens=("a",))
        assert "," in s.delimiters and ":" in s.delimiters
        assert "[]" in s.nesting
        assert "a" in s.keywords

    def test_length_prefixed(self) -> None:
        s = infer_syntax(accepted_seeds=("12:abc",))
        assert s.length_prefixed is True

    def test_mutation_preserves_brackets(self) -> None:
        s = infer_syntax(accepted_seeds=("[ab]",))
        out = structure_aware_mutation("[ab]", s, index=0, replacement="X")
        assert out == "[ab]"  # bracket preserved
        out2 = structure_aware_mutation("[ab]", s, index=1, replacement="X")
        assert out2 == "[Xb]"


# ---------------------------------------------------------------------------
# multi-target scheduling
# ---------------------------------------------------------------------------


class TestScheduling:
    def test_exhausted_parked(self) -> None:
        sched = PriorityScheduler((
            TargetState("t1", confirmed=1, coverage_growth=10),
            TargetState("t2", exhausted=True),
        ))
        ranked = sched.ranked()
        assert all(not s.exhausted for s in ranked)
        assert ranked[0].target == "t1"

    def test_budget_allocation(self) -> None:
        scheduler = PriorityScheduler((
            TargetState("t1", confirmed=2),
            TargetState("t2", candidates=1),
        ))
        plan = scheduler.plan(300, min_share_s=30)
        assert plan.allocations["t1"] > plan.allocations["t2"]
        assert sum(plan.allocations.values()) == 300

    def test_avoid_reanalysis(self) -> None:
        s = TargetState("t1", analyzed_functions=("parse",))
        scheduler = PriorityScheduler((s,))
        assert scheduler.avoid_reanalysis(s, "parse") is True
        assert scheduler.avoid_reanalysis(s, "emit") is False


# ---------------------------------------------------------------------------
# driver wiring
# ---------------------------------------------------------------------------


def _driver() -> ResearchDriver:
    from vulnagent.llm.router import LLMRouter

    router = LLMRouter()
    router.configure_tiers(reasoner="mock", default="mock")
    router.register("mock", MockLLM())
    loop = ResearchLoop(
        task_id="fp", budget=Budget(wallclock_s=600, actions=100)
    )
    return ResearchDriver(
        loop, router=router, work_dir=Path("tmp"),
    )


class TestDriverWiring:
    def test_driver_analyze_target_crash(self) -> None:
        driver = _driver()
        classification, root_cause, exploitability = driver.analyze_crash(
            stack_frames=("parse_token",),
            target_symbols=("parse_token",),
            fault_signature="heap-buffer-overflow",
            neighbors=(NeighborObservation("m1", True, "heap-buffer-overflow"),),
            access="write", controllable_offset=True,
        )
        assert classification.kind is CrashKind.TARGET_VULN
        assert root_cause.cwe_id == "CWE-787"
        assert exploitability.level is ExploitabilityLevel.EXPLOITABLE

    def test_driver_harness_crash_no_root_cause(self) -> None:
        driver = _driver()
        classification, root_cause, _ = driver.analyze_crash(
            stack_frames=("LLVMFuzzerTestOneInput",),
            target_symbols=("parse_token",),
            fault_signature="stack-buffer-overflow",
        )
        assert classification.kind is CrashKind.HARNESS_SELF
        assert root_cause is None

    def test_driver_enumerate_surface(self) -> None:
        driver = _driver()
        surface = driver.enumerate_surface(
            entries=("a",), reach_map={"a": ("free",)},
            reachable_map={"a": True},
        )
        assert surface.ranked()[0].entry == "a"
