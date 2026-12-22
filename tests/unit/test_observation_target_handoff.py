"""T6: one ObservationPlan target selects an existing Discovery strategy branch.

The observation loop publishes ``next_target`` (an ``ObservationTarget``) as
``observation_target`` on the FUZZ request.  Discovery must use it only to
choose a branch that already exists -- reordering the focused-libarchive
direction probes, which decides the seed corpus mounted for execution -- and
must never let it touch a verdict, a severity or a findings write.

Every case below runs without a fuzzer or a container: the branch selector is
the real ``select_direction`` used by the formal path, fed with the real
probe-observation dataclass.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

from vulnagent.agent_runtime.evidence_gap import EvidenceGapKind, PlannedAction
from vulnagent.agent_runtime.observation_loop import ObservationTarget
from vulnagent.automation.discovery import (
    AUTONOMOUS_DIRECTIONS,
    _observation_target_direction_order,
)
from vulnagent.research.direction_selection import (
    DIRECTIONS,
    DirectionProbeObservation,
    select_direction,
)

DISCOVERY_SOURCE = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "vulnagent"
    / "automation"
    / "discovery.py"
)


def _target(
    action: PlannedAction, parameters: dict[str, object],
) -> dict[str, object]:
    return ObservationTarget(
        target_id="target-coverage-plateau-1",
        priority=6,
        gap_kind=EvidenceGapKind.COVERAGE_PLATEAU,
        action=action,
        rationale="coverage did not increase; change the input strategy",
        parameters=parameters,
        expected={"kind": "number_gt", "key": "coverage.delta", "value": 0},
        source_observation_ids=("obs-coverage-delta", "obs-reachable"),
    ).to_public_dict()


def test_absent_target_adds_no_stage_and_keeps_the_legacy_order() -> None:
    assert _observation_target_direction_order({}) == (None, None)
    assert _observation_target_direction_order(
        {"analysis_mode": "research", "seed_dir": "/workspace/seed_corpus"}
    ) == (None, None)
    # The legacy order is what callers keep when nothing is returned.
    assert AUTONOMOUS_DIRECTIONS == DIRECTIONS


def test_rotate_target_changes_the_selected_direction_branch() -> None:
    target = _target(
        PlannedAction.CHANGE_INPUT_STRATEGY,
        {"strategy_delta": {"mutation_strategy": "rotate"}},
    )
    order, record = _observation_target_direction_order(
        {"observation_target": target}
    )

    assert record is not None and record["applied"] is True
    assert record["reason"] == "mutation_strategy_rotate"
    assert order == DIRECTIONS[1:] + DIRECTIONS[:1]
    assert record["preferred_direction_order"] == list(order)
    assert record["evidence_refs"]["source_observation_ids"] == [
        "obs-coverage-delta", "obs-reachable",
    ]

    # Real branch selector: identical pilots, only the pre-execution order
    # differs, so the mounted seed corpus flips from rar5 to 7z.
    probes = [
        DirectionProbeObservation(
            format=name, seed_count=8, status="completed",
            coverage_features_gain=0, coverage_features_gain_per_second=0.0,
        )
        for name in DIRECTIONS
    ]
    legacy = select_direction(probes)
    switched = select_direction(probes, preferred_order=order)
    assert legacy.selected_format == "rar5"
    assert switched.selected_format == "7z"
    assert switched.source == "deterministic_fallback"


def test_symbol_exclude_without_a_direction_branch_is_recorded_not_defaulted() -> None:
    target = _target(
        PlannedAction.BOUNDED_FUZZ,
        {"strategy_delta": {"preferred_direction_exclude": ["x_parse", "x_open"]}},
    )
    order, record = _observation_target_direction_order({"observation_target": target})

    assert order is None
    assert record is not None
    assert record["applied"] is False
    assert record["reason"] == "preferred_direction_exclude_not_directions"
    assert record["unmapped_exclude"] == ["x_open", "x_parse"]


def test_unsupported_action_is_explicitly_degraded_with_a_reason() -> None:
    target = _target(
        PlannedAction.COLLECT_COVERAGE,
        {"strategy_delta": {"mutation_strategy": "rotate"}},
    )
    order, record = _observation_target_direction_order({"observation_target": target})

    assert order is None
    assert record is not None
    assert record["applied"] is False
    assert record["reason"] == "unsupported_action:collect_coverage"
    assert record["evidence_refs"]["target_id"] == "target-coverage-plateau-1"


def test_malformed_target_is_degraded_not_crashing() -> None:
    order, record = _observation_target_direction_order(
        {"observation_target": "not-a-target"}
    )
    assert order is None
    assert record is not None and record["reason"] == "observation_target_malformed"


def test_applied_target_touches_only_the_strategy_branch() -> None:
    _order, record = _observation_target_direction_order(
        {"observation_target": _target(
            PlannedAction.CHANGE_INPUT_STRATEGY,
            {"strategy_delta": {"mutation_strategy": "rotate"}},
        )}
    )
    assert record is not None
    allowed = {
        "applied", "reason", "base_order", "target_id", "gap_kind", "action",
        "evidence_refs", "preferred_direction_order", "unmapped_exclude",
        "strategy_delta_keys",
    }
    assert set(record) <= allowed
    encoded = json.dumps(record, sort_keys=True)
    for verdict in ("confirmed", "CONFIRMED", "rejected", "REJECTED", "severity"):
        assert verdict not in encoded


def test_translation_function_writes_no_verdict_and_no_findings() -> None:
    sources = [DISCOVERY_SOURCE]
    parts_dir = DISCOVERY_SOURCE.with_name("_discovery_parts")
    sources.extend(sorted(parts_dir.glob("part_*.pyfrag")))
    function = next(
        node
        for source_path in sources
        for node in ast.parse(source_path.read_text(encoding="utf-8")).body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_observation_target_direction_order"
    )
    constructors = {
        node.func.id
        for node in ast.walk(function)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert "CaseEntry" not in constructors
    assert "Findings" not in constructors
    literals = {
        node.value
        for node in ast.walk(function)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    assert {"confirmed", "CONFIRMED", "rejected", "REJECTED"} & literals == set()
