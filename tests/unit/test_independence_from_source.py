"""Independence is derived from the producer, not from its self-declaration.

Regression for the hole where one analyzer could emit three evidence items with
three different ``provenance.independence_group`` strings and be counted as
three independent sources.
"""

from __future__ import annotations

from vulnagent.contracts import Evidence, EvidenceType
from vulnagent.verification.independence import (
    EvidenceIndependenceEvaluator,
    independence_group_of,
)

TASK_ID = "task-ind"


def _ev(eid: str, source: str, etype: EvidenceType, group: str | None) -> Evidence:
    data = {"provenance": {"independence_group": group}} if group else {}
    return Evidence(
        evidence_id=eid,
        task_id=TASK_ID,
        evidence_type=etype,
        source=source,
        description="d",
        reliability=0.7,
        created_by=source,
        data=data,
    )


def test_one_analyzer_cannot_relabel_itself_into_three_sources():
    items = [
        _ev("e1", "native_taint", EvidenceType.SOURCE_LOCATION, "family-a"),
        _ev("e2", "native_taint", EvidenceType.CODE_SNIPPET, "family-b"),
        _ev("e3", "native_taint", EvidenceType.TAINT_PATH, "family-c"),
    ]
    evaluator = EvidenceIndependenceEvaluator()
    assert evaluator.independent_sources(items) == ["static_source"]
    assert evaluator.count(items) == 1


def test_conflicts_are_reported_with_both_names():
    items = [_ev("e1", "native_taint", EvidenceType.CODE_SNIPPET, "native-taint")]
    conflicts = EvidenceIndependenceEvaluator().conflicts(items)
    assert conflicts == [{
        "evidence_id": "e1",
        "source": "native_taint",
        "declared_group": "native-taint",
        "derived_group": "static_source",
    }]


def test_different_families_still_count_as_independent():
    items = [
        _ev("e1", "native_taint", EvidenceType.SOURCE_LOCATION, "src"),
        _ev("e2", "replay_verifier", EvidenceType.CRASH_LOG, "dyn"),
    ]
    assert EvidenceIndependenceEvaluator().count(items) == 2


def test_unknown_producer_keeps_its_declared_label():
    item = _ev("e1", "custom-tool", EvidenceType.SOURCE_LOCATION, "my-group")
    assert independence_group_of(item) == "my-group"


def test_legacy_item_without_group_keeps_type_fallback():
    item = _ev("e1", "native_taint", EvidenceType.SOURCE_LOCATION, None)
    assert independence_group_of(item) == "source_location"