"""WP2: memory-lifecycle facts + evidence-gap planning loop.

Covers:
* lifecycle fact extraction over the local course-learning targets
  (benchmarks/lifecycle) — UAF chain and length/guard chain must be
  visible in the static map (WP2 completion standard);
* ProgramMap lifecycle integration (lifecycle_for / lifecycle_summary);
* EvidenceGapPlanner new gaps (HARNESS_ENTRY_UNKNOWN / LIFECYCLE_UNRESOLVED
  / GUARD_AMBIGUOUS / REACHABILITY_WEAK) and the
  EvidenceGap -> PlannedAction -> Evidence -> Gap recompute loop.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.agent_runtime.evidence_gap import (
    AnalysisContext,
    EvidenceGapKind,
    EvidenceGapPlanner,
    PlanDecision,
    PlannedAction,
)
from vulnagent.analyzers.source.lifecycle.lifecycle_facts import (
    LifecycleExtractor,
    LifecycleFactKind,
    lifecycle_chains,
)
from vulnagent.analyzers.source.parser.native_parser import NativeSourceParser
from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    Target,
    TargetType,
    Task,
    VulnerabilityCandidate,
    VulnerabilityLocation,
)

_REPO = Path(__file__).resolve().parents[2]
_LIFECYCLE = _REPO / "benchmarks" / "lifecycle"


@pytest.fixture(scope="module")
def parser() -> NativeSourceParser:
    return NativeSourceParser()


def _parse_lifecycle_target(parser: NativeSourceParser, name: str):
    path = _LIFECYCLE / name
    assert path.is_file(), f"missing target {path}"
    return parser.parse_file(path, name, "c")


# ---------------------------------------------------------------------------
# lifecycle fact extraction over local targets
# ---------------------------------------------------------------------------


def test_uaf_target_exposes_create_free_access_chain(parser) -> None:
    res = _parse_lifecycle_target(parser, "uaf_001_vulnerable.c")
    facts = LifecycleExtractor().extract(res, "uaf_001_vulnerable.c")
    kinds = {f.kind for f in facts}
    assert LifecycleFactKind.ALLOC in kinds
    assert LifecycleFactKind.FREE in kinds
    assert LifecycleFactKind.ACCESS in kinds
    # the `b` object has alloc (in buffer_new), free, and access facts
    chains = lifecycle_chains(facts)
    b_chain = chains.get("b", [])
    assert any(f.kind == LifecycleFactKind.FREE for f in b_chain)
    assert any(f.kind == LifecycleFactKind.ACCESS for f in b_chain)
    # every fact binds a file:line
    for fact in facts:
        assert fact.file == "uaf_001_vulnerable.c"
        assert fact.line > 0


def test_uaf_chain_orders_free_before_later_access(parser) -> None:
    res = _parse_lifecycle_target(parser, "uaf_001_vulnerable.c")
    facts = LifecycleExtractor().extract(res, "uaf_001_vulnerable.c")
    chains = lifecycle_chains(facts)
    b_chain = chains.get("b", [])
    free_lines = sorted(f.line for f in b_chain if f.kind == LifecycleFactKind.FREE)
    access_lines = sorted(f.line for f in b_chain if f.kind == LifecycleFactKind.ACCESS)
    assert free_lines, "no free in b chain"
    assert access_lines, "no access in b chain"
    # at least one access comes after a free — the UAF candidate ordering
    assert access_lines[0] > free_lines[0] or max(access_lines) > min(free_lines)


def test_oob_target_exposes_length_guard_and_access_chain(parser) -> None:
    res = _parse_lifecycle_target(parser, "oob_001_vulnerable.c")
    facts = LifecycleExtractor().extract(res, "oob_001_vulnerable.c")
    kinds = {f.kind for f in facts}
    assert LifecycleFactKind.GUARD in kinds
    assert LifecycleFactKind.SIZE_ARITH in kinds
    assert LifecycleFactKind.ALLOC in kinds
    assert LifecycleFactKind.ACCESS in kinds
    chains = lifecycle_chains(facts)
    # payload length arithmetic -> allocation -> access chain
    payload = [f for f in chains.get("payload", [])]
    assert any(f.kind == LifecycleFactKind.ALLOC for f in payload)
    len_chain = [f for f in chains.get("len", [])]
    assert any(f.kind == LifecycleFactKind.GUARD for f in len_chain)


def test_guard_is_syntactic_candidate_not_conclusion(parser) -> None:
    """The oob target only guards the upper bound (len > total); the guard
    fact must exist but nothing may claim dominance over the memcpy sink."""
    res = _parse_lifecycle_target(parser, "oob_001_vulnerable.c")
    facts = LifecycleExtractor().extract(res, "oob_001_vulnerable.c")
    guard_facts = [f for f in facts if f.kind == LifecycleFactKind.GUARD]
    assert guard_facts
    # honest precision boundary: generator names the rule, not a verdict
    for fact in guard_facts:
        assert fact.generator.startswith("rule:")
        assert fact.infer_level in {"derived_by_parser", "observed_in_source"}


# ---------------------------------------------------------------------------
# ProgramMap lifecycle integration
# ---------------------------------------------------------------------------


def test_program_map_lifecycle_integration(parser) -> None:
    """WP2 completion standard: static map shows the chains."""
    from vulnagent.contracts.source import ProjectInput
    from vulnagent.research.program_model import ProgramModelProvider

    class _Parser:
        async def analyze(self, request: ProjectInput):
            # reuse the real parser per file, driven by the map builder
            from vulnagent.analyzers.source.parser.source_project_parser import (
                SourceProjectParser,
            )
            return await SourceProjectParser().analyze(request)

    provider = ProgramModelProvider(parser=_Parser(), token_budget=4000)
    import asyncio

    async def build():
        return await provider.build(
            _LIFECYCLE,
            project_identity="lifecycle-bench",
            commit="local",
            target_id="lifecycle",
        )

    pm = asyncio.run(build())
    assert pm.lifecycle_facts, "no lifecycle facts in map"
    summary = pm.lifecycle_summary()
    assert "resolvable_chains" in summary or "open_tails" in summary
    for fact in pm.lifecycle_facts:
        assert fact.line > 0


# ---------------------------------------------------------------------------
# evidence-gap planning loop (EvidenceGap -> action -> evidence -> recompute)
# ---------------------------------------------------------------------------


def _task(**target_meta) -> Task:
    return Task(
        task_id="t-wp2",
        task_type="research",
        target=Target(
            target_id="lifecycle-bench",
            path="benchmarks/lifecycle",
            target_type=TargetType.SOURCE,
            metadata=target_meta or {"admitted": True},
        ),
    )


def _candidate(**meta) -> VulnerabilityCandidate:
    return VulnerabilityCandidate(
        vulnerability_id="c-wp2-1",
        task_id="t-wp2",
        target_id="t-wp2",
        vulnerability_type="use_after_free",
        cwe_id="CWE-416",
        title="uaf candidate",
        description="access after free (chain ordering)",
        target="lifecycle-bench",
        source_agent="research_driver",
        confidence=0.6,
        location=VulnerabilityLocation(
            file_path=meta.get("location_file"),
            function_name=meta.get("sink"),
            line_start=meta.get("location_line"),
        ),
        metadata=meta,
    )


def _call_path_evidence() -> Evidence:
    return Evidence(
        evidence_id="e-wp2-callpath",
        task_id="t-wp2",
        evidence_type=EvidenceType.CALL_PATH,
        source="parser",
        description="entry -> sink call path",
        reliability=0.8,
        created_by="test",
        data={"path": ["process", "buffer_read"]},
    )


def test_harness_entry_gap_orders_selfcheck_before_fuzz() -> None:
    planner = EvidenceGapPlanner()
    task = _task(dynamic_allowed=True)
    candidate = _candidate(
        location_file="uaf_001_vulnerable.c",
        location_line=28,
        sink="buffer_read",
        entry_point="process",
        lifecycle_chain={"status": "resolved"},
        guard="offset >= b->len",
        guard_reachability="proven",
        harness_entry="needed",
    )
    candidate.evidence_ids = ["e-wp2-callpath"]
    ctx = AnalysisContext(
        task=task,
        findings=[candidate],
        evidence=[_call_path_evidence()],
    )
    decision = planner.plan(task, ctx)
    assert decision.action == PlannedAction.HARNESS_SELFCHECK
    assert decision.gap_kind == EvidenceGapKind.HARNESS_ENTRY_UNKNOWN


def test_lifecycle_unresolved_orders_trace() -> None:
    planner = EvidenceGapPlanner()
    task = _task(dynamic_allowed=False)
    candidate = _candidate(
        location_file="uaf_001_vulnerable.c",
        location_line=28,
        sink="buffer_read",
        entry_point="process",
        lifecycle_chain={"status": "open"},
        guard="offset >= b->len",
        guard_reachability="proven",
        harness_entry="driver_main",
    )
    ctx = AnalysisContext(task=task, findings=[candidate], evidence=[])
    decision = planner.plan(task, ctx)
    assert decision.action == PlannedAction.LIFECYCLE_TRACE
    assert decision.gap_kind == EvidenceGapKind.LIFECYCLE_UNRESOLVED


def test_guard_ambiguous_orders_source_query() -> None:
    planner = EvidenceGapPlanner()
    task = _task(dynamic_allowed=False)
    candidate = _candidate(
        location_file="oob_001_vulnerable.c",
        location_line=18,
        sink="memcpy",
        entry_point="parse_header",
        lifecycle_chain={"status": "resolved"},
        guard="len > total",
        guard_reachability="unknown",
        harness_entry="driver_main",
    )
    candidate.evidence_ids = ["e-wp2-callpath"]
    ctx = AnalysisContext(
        task=task,
        findings=[candidate],
        evidence=[_call_path_evidence()],
    )
    decision = planner.plan(task, ctx)
    assert decision.action == PlannedAction.SOURCE_QUERY
    assert decision.gap_kind == EvidenceGapKind.GUARD_AMBIGUOUS


def test_reachability_weak_orders_source_query() -> None:
    planner = EvidenceGapPlanner()
    task = _task(dynamic_allowed=False)
    candidate = _candidate(
        location_file="oob_001_vulnerable.c",
        location_line=18,
        sink="memcpy",
        entry_point="parse_header",
        lifecycle_chain={"status": "resolved"},
        guard="len > total",
        guard_reachability="proven",
        harness_entry="driver_main",
    )
    ctx = AnalysisContext(task=task, findings=[candidate], evidence=[])
    decision = planner.plan(task, ctx)
    assert decision.action == PlannedAction.SOURCE_QUERY
    assert decision.gap_kind == EvidenceGapKind.REACHABILITY_WEAK


def test_recompute_loop_progresses_to_bounded_fuzz_then_verification() -> None:
    """Full loop: selfcheck -> trace -> fuzz -> verification."""
    planner = EvidenceGapPlanner()
    task = _task(dynamic_allowed=True)

    candidate = _candidate(
        location_file="uaf_001_vulnerable.c",
        location_line=28,
        sink="buffer_read",
        entry_point="process",
        lifecycle_chain={"status": "resolved"},
        guard="offset >= b->len",
        guard_reachability="proven",
        harness_entry="needed",
    )
    candidate.evidence_ids = ["e-wp2-callpath"]
    ctx = AnalysisContext(
        task=task,
        findings=[candidate],
        evidence=[_call_path_evidence()],
    )

    # 1) harness entry still needed -> selfcheck
    d1 = planner.recompute(candidate, ctx)
    assert d1.action == PlannedAction.HARNESS_SELFCHECK
    candidate.metadata["harness_entry"] = "driver_main"

    # 2) lifecycle marked open -> trace
    candidate.metadata["lifecycle_chain"] = {"status": "open"}
    d2 = planner.recompute(candidate, ctx)
    assert d2.action == PlannedAction.LIFECYCLE_TRACE

    # 3) chain resolved again -> dynamic allowed -> bounded fuzz
    candidate.metadata["lifecycle_chain"] = {"status": "resolved"}
    d3 = planner.recompute(candidate, ctx)
    assert d3.action == PlannedAction.BOUNDED_FUZZ
    assert d3.gap_kind == EvidenceGapKind.MISSING_RUNTIME

    # fuzz completes with runtime evidence, then verification is ordered
    crash = Evidence(
        evidence_id="e-wp2-crash",
        task_id="t-wp2",
        evidence_type=EvidenceType.CRASH_LOG,
        source="harness",
        description="controlled crash under driver_main",
        reliability=0.9,
        created_by="harness",
        data={"asan": "heap-use-after-free"},
    )
    ctx.evidence.append(crash)
    candidate.evidence_ids = ["e-wp2-callpath", crash.evidence_id]
    candidate.metadata["fixed_version_compared"] = True
    d4 = planner.recompute(candidate, ctx)
    assert d4.action == PlannedAction.VERIFICATION
    assert d4.gap_kind == EvidenceGapKind.EVIDENCE_SUFFICIENT


def test_recompute_blocked_when_not_admitted() -> None:
    planner = EvidenceGapPlanner()
    task = _task(admitted=False)
    candidate = _candidate()
    ctx = AnalysisContext(task=task, findings=[candidate], evidence=[])
    decision = planner.recompute(candidate, ctx)
    assert decision.action == PlannedAction.STOP_BLOCKED
    assert decision.gap_kind == EvidenceGapKind.TARGET_BLOCKED
