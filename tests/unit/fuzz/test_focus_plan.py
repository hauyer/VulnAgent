"""F02.1: deterministic taint -> focus mapping. Pure functions, no I/O."""

from __future__ import annotations

import dataclasses

import pytest

from vulnagent.fuzz.focus_plan import (
    FOCUS_READY,
    FOCUS_UNAVAILABLE,
    FocusPlan,
    focus_functions_from_taint,
)
from vulnagent.research.taint import SinkRef, TaintPath, TaintSource, TaintSummary


def _source(function: str = "read_input") -> TaintSource:
    return TaintSource(
        kind="file", name="input", function=function, file="a.c", line=10,
        callsite_id="cs-src-1", trust_level="untrusted")


def _path(path_id: str, tier: str, function: str) -> TaintPath:
    sink = SinkRef(
        callsite_id=f"cs-{path_id}", sink_name=f"sink_{tier}", tier=tier,
        subtype="", cwe="", file="a.c", line=20, function=function)
    return TaintPath(
        path_id=path_id, source=_source(), sink=sink, steps=(),
        path_len=1, confidence="low", control_status="unknown")


def _summary(status: str, paths=()) -> TaintSummary:
    return TaintSummary(
        status=status, taint_digest="td-1", index_digest="ix-1",
        paths=tuple(paths))


def test_mapping_is_deterministic():
    paths = [
        _path("p-write", "write", "copy_into"),
        _path("p-exec", "exec", "run_cmd"),
        _path("p-leak", "leak", "log_line"),
    ]
    forward = focus_functions_from_taint(_summary("path_found", paths))
    backward = focus_functions_from_taint(_summary("path_found", reversed(paths)))
    assert forward == backward
    assert forward == focus_functions_from_taint(_summary("path_found", paths))
    assert forward.functions == ("copy_into", "run_cmd", "log_line")
    assert forward.applied == 3
    assert forward.evidence == {"taint_digest": "td-1", "index_digest": "ix-1"}


def test_read_tier_never_focused():
    plan = focus_functions_from_taint(
        _summary("path_found", [_path("p-read", "read", "memcpy_src")]))
    assert plan.functions == ()
    assert plan.applied == 0
    assert plan.status == FOCUS_UNAVAILABLE
    assert plan.reason == "taint_summary:path_found_no_focusable_sink"


def test_identifier_rejection_records_reason():
    plan = focus_functions_from_taint(_summary("path_found", [
        _path("p-bad", "write", "bad-name"),
        _path("p-keyword", "exec", "if"),
        _path("p-good", "write", "safe_copy"),
    ]))
    assert plan.functions == ("safe_copy",)
    assert plan.applied == 1
    assert plan.rejected_function_name == ("bad-name", "if")


def test_no_path_yields_focus_unavailable():
    plan = focus_functions_from_taint(_summary("no_path"))
    assert plan.status == FOCUS_UNAVAILABLE
    assert plan.reason == "taint_summary:no_path"
    assert plan.functions == ()
    assert plan.applied == 0
    # Whole argv fragment, not "contains": no -focus_function at all.
    assert plan.focus_flags() == ()
    assert list(plan.focus_flags()) == []


def test_budget_exhausted_is_not_no_path():
    plan = focus_functions_from_taint(_summary("budget_exhausted"))
    no_path = focus_functions_from_taint(_summary("no_path"))
    assert plan.focus_flags() == no_path.focus_flags() == ()
    assert plan.applied == 0
    assert plan.reason == "taint_summary:budget_exhausted"
    assert plan.reason != no_path.reason


def test_missing_summary_is_unavailable():
    plan = focus_functions_from_taint(None)
    assert plan.status == FOCUS_UNAVAILABLE
    assert plan.reason == "taint_summary:missing"
    assert plan.focus_flags() == ()
    assert plan.evidence == {}


def test_duplicate_function_keeps_first_tier_and_truncates():
    paths = [
        _path("p1", "exec", "sink_fn"),
        _path("p2", "write", "sink_fn"),
        _path("p3", "write", "second_fn"),
        _path("p4", "leak", "third_fn"),
    ]
    plan = focus_functions_from_taint(
        _summary("path_found", paths), max_focus=2)
    # Tier order wins over path order: write ranks before exec, and the
    # duplicate ``sink_fn`` keeps only its highest-tier occurrence.
    assert plan.functions == ("second_fn", "sink_fn")
    assert plan.applied == 2


def test_ready_plan_emits_one_flag_per_function():
    plan = focus_functions_from_taint(
        _summary("path_found", [_path("p1", "write", "copy_into")]))
    assert plan.status == FOCUS_READY
    assert plan.focus_flags() == ("-focus_function=copy_into",)


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "8"])
def test_invalid_max_focus_rejected(bad):
    with pytest.raises(ValueError, match="max_focus"):
        focus_functions_from_taint(_summary("path_found"), max_focus=bad)


def test_plan_carries_no_verdict_or_severity():
    names = {field.name for field in dataclasses.fields(FocusPlan)}
    for forbidden in ("severity", "verdict", "confirmed", "finding", "status_code"):
        assert forbidden not in names
    plan = focus_functions_from_taint(
        _summary("path_found", [_path("p1", "exec", "run_cmd")]))
    assert set(plan.evidence) == {"taint_digest", "index_digest"}
