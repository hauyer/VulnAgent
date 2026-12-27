"""F02.1: deterministic taint -> focus mapping. Pure functions, no I/O."""

from __future__ import annotations

import asyncio
import dataclasses
from types import SimpleNamespace

import pytest

from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.engines.native_campaign import (
    _focus_receipt,
    NativeCampaignEngine,
)
from vulnagent.fuzz.focus_plan import (
    DEGRADED_NATIVE_AST_FACTS,
    DEGRADED_TAINT_BUDGET,
    DEGRADED_TAINT_PARSER,
    FOCUS_READY,
    FOCUS_UNAVAILABLE,
    FocusPlan,
    focus_functions_from_taint,
    focus_plan_from_loader,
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


def test_qualified_name_is_reduced_to_bare_symbol():
    # AUD-18 D3: AUD-15 records the declaration-site name, which is qualified
    # for nested scopes. libFuzzer's -focus_function takes a symbol, so only
    # the final segment may be emitted.
    plan = focus_functions_from_taint(_summary("path_found", [
        _path("p-write", "write",
              "libarchive.archive_string.archive_string_append"),
    ]))
    assert plan.status == FOCUS_READY
    assert plan.functions == ("archive_string_append",)
    assert plan.applied == 1
    assert plan.focus_flags() == ("-focus_function=archive_string_append",)


def test_same_tail_symbol_from_different_qualifiers_deduplicates():
    plan = focus_functions_from_taint(_summary("path_found", [
        _path("p-a", "write", "libarchive.first.append"),
        _path("p-b", "write", "libarchive.second.append"),
    ]))
    assert plan.functions == ("append",)
    assert plan.applied == 1


def test_tail_that_is_not_an_identifier_is_rejected_and_recorded():
    plan = focus_functions_from_taint(_summary("path_found", [
        _path("p-ns", "write", "a.b::g"),
        _path("p-ok", "exec", "run_cmd"),
    ]))
    assert plan.functions == ("run_cmd",)
    assert plan.applied == 1
    assert plan.rejected_function_name == ("b::g",)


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


# ---------------------------------------------------------------------------
# F02.3: focus_unavailable is persisted, never just logged
# ---------------------------------------------------------------------------


def _receipt_request(**metadata) -> SimpleNamespace:
    return SimpleNamespace(metadata=dict(metadata))


def test_focus_unavailable_is_persisted():
    plan = FocusPlan(
        status=FOCUS_UNAVAILABLE,
        reason="taint_summary:no_path",
        functions=(),
        applied=0,
        rejected_function_name=(),
        evidence={"taint_digest": "td-1", "index_digest": "ix-1"},
    )
    engine = NativeCampaignEngine(SimpleNamespace(), focus_plan=plan)
    request = FuzzRequest(
        task_id="task-focus",
        target_id="target-focus",
        target_path="target.bin",
        authorized=True,
        metadata={"focus_enabled": True},
    )

    result = asyncio.run(engine.run(request))

    metadata = result.metadata
    assert metadata["focus"] == metadata["native"]["focus"]
    assert metadata["focus"]["status"] == FOCUS_UNAVAILABLE
    assert metadata["focus"]["reason"] == "taint_summary:no_path"
    assert metadata["focus"]["applied"] == 0
    assert metadata["focus"]["degraded"] is True
    assert metadata["focus"]["degraded_reason"] == ""
    assert metadata["reason_code"] == "native_run_id_missing"


def test_degraded_flag_set_when_focus_unavailable():
    request = _receipt_request(focus_enabled=True)
    no_path = FocusPlan(
        status=FOCUS_UNAVAILABLE, reason="taint_summary:no_path",
        evidence={"taint_digest": "td-1", "index_digest": "ix-1"})
    assert _focus_receipt(request, no_path)["degraded"] is True
    assert _focus_receipt(request, None)["degraded"] is True
    assert _focus_receipt(_receipt_request(), no_path)["degraded"] is False

    ready = FocusPlan(
        status=FOCUS_READY, reason="taint_summary:path_found",
        functions=("copy_into",), applied=1,
        evidence={"taint_digest": "td-1", "index_digest": "ix-1"})
    assert _focus_receipt(request, ready)["degraded"] is False


def test_inconsistent_unavailable_plan_never_reports_applied():
    # Reverse acceptance: an upstream plan claiming applied>0 while unavailable
    # must not leak a non-zero applied count, and no flag is produced.
    plan = FocusPlan(
        status=FOCUS_UNAVAILABLE, reason="taint_summary:no_path",
        functions=("copy_into",), applied=2)
    receipt = _focus_receipt(_receipt_request(focus_enabled=True), plan)
    assert receipt["applied"] == 0
    assert receipt["functions"] == []
    assert plan.focus_flags() == ()
    assert receipt["degraded"] is True


# ---------------------------------------------------------------------------
# F02.4: unavailable taint degrades explicitly; loader errors never escape
# ---------------------------------------------------------------------------


def test_unavailable_taint_marks_degraded():
    # Reverse acceptance: deleting index.taint makes the loader raise. The
    # mapping must degrade to focus_unavailable and never crash the campaign.
    def missing_taint():
        raise AttributeError("index.taint")

    plan = focus_plan_from_loader(missing_taint)

    assert plan.status == FOCUS_UNAVAILABLE
    assert plan.applied == 0
    assert plan.functions == ()
    assert plan.degraded_reason == DEGRADED_NATIVE_AST_FACTS

    receipt = _focus_receipt(_receipt_request(focus_enabled=True), plan)
    assert receipt["degraded"] is True
    assert receipt["degraded_reason"] == DEGRADED_NATIVE_AST_FACTS
    assert receipt["applied"] == 0
    assert receipt["reason"].startswith("taint_summary:loader_failed")


@pytest.mark.parametrize(("status", "degraded_reason"), [
    ("unavailable", DEGRADED_TAINT_PARSER),
    ("parser_unsupported", DEGRADED_TAINT_PARSER),
    ("budget_exhausted", DEGRADED_TAINT_BUDGET),
    ("missing", DEGRADED_NATIVE_AST_FACTS),
    ("loader_failed", DEGRADED_NATIVE_AST_FACTS),
])
def test_degraded_reason_tracks_taint_status(status, degraded_reason):
    plan = focus_functions_from_taint(_summary(status))
    assert plan.degraded_reason == degraded_reason
    receipt = _focus_receipt(_receipt_request(focus_enabled=True), plan)
    assert receipt["degraded"] is True
    assert receipt["degraded_reason"] == degraded_reason


def test_measured_no_path_is_unavailable_without_degraded_reason():
    # ``no_path`` is a measured fact, not an unavailable one: the round is
    # still marked degraded (it never ran as a directed fuzz, F02.3) but none
    # of the three F02.4 degradation causes applies.
    plan = focus_functions_from_taint(_summary("no_path"))
    assert plan.degraded_reason == ""
    receipt = _focus_receipt(_receipt_request(focus_enabled=True), plan)
    assert receipt["degraded"] is True
    assert receipt["degraded_reason"] == ""
    assert receipt["reason"] == "taint_summary:no_path"


def test_loader_none_summary_is_unavailable_not_crash():
    plan = focus_plan_from_loader(lambda: None)
    assert plan.status == FOCUS_UNAVAILABLE
    assert plan.degraded_reason == DEGRADED_NATIVE_AST_FACTS
    assert plan.focus_flags() == ()
