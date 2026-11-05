"""AUD-17 T4: hint 只能改变同 tier 内的顺序，不能改变候选集。"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vulnagent.fuzz.direction_hint import (
    HINT_DEGRADED,
    HINT_LLM_UNAVAILABLE,
    HINT_ORDER_ACCEPTED,
    HINT_READY,
    DirectionHint,
)
from vulnagent.fuzz.focus_plan import (
    FOCUS_READY,
    FocusPlan,
    focus_functions_from_taint,
    focus_plan_from_loader,
)
from vulnagent.research.taint import SinkRef, TaintPath, TaintSource, TaintSummary


def _source() -> TaintSource:
    return TaintSource(
        kind="file", name="input", function="read_input", file="a.c", line=10,
        callsite_id="cs-src-1", trust_level="untrusted")


def _path(path_id: str, tier: str, function: str) -> TaintPath:
    sink = SinkRef(
        callsite_id=f"cs-{path_id}", sink_name=f"sink_{tier}", tier=tier,
        subtype="", cwe="", file="a.c", line=20, function=function)
    return TaintPath(
        path_id=path_id, source=_source(), sink=sink, steps=(),
        path_len=1, confidence="low", control_status="unknown")


def _summary(paths=()) -> TaintSummary:
    return TaintSummary(
        status="path_found", taint_digest="td-1", index_digest="ix-1",
        paths=tuple(paths))


def _ready(functions: tuple[str, ...], input_order: tuple[str, ...]) -> DirectionHint:
    return DirectionHint(
        status=HINT_READY,
        reason=HINT_ORDER_ACCEPTED,
        functions=functions,
        input_order=input_order,
        accepted=functions,
        timeout_ms=3000,
        hint_key="dh_test",
        prompt_digest="pd_test",
        taint_digest="td-1",
        index_digest="ix-1",
        model_identity="fake",
        evidence_refs=("taint:p-ref",),
    )


def _base_summary() -> TaintSummary:
    return _summary([
        _path("p-w", "write", "copy_into"),
        _path("p-e", "exec", "run_cmd"),
        _path("p-l", "leak", "log_line"),
    ])


def test_hint_none_is_byte_identical_to_baseline() -> None:
    baseline = focus_functions_from_taint(_base_summary())
    no_hint = focus_functions_from_taint(_base_summary(), hint=None)
    disabled = focus_functions_from_taint(
        _base_summary(),
        hint=SimpleNamespace(status="hint_disabled", functions=()),
    )
    assert baseline == no_hint
    assert baseline == disabled
    assert baseline.functions == ("copy_into", "run_cmd", "log_line")


def test_ready_hint_reorders_only_within_tier() -> None:
    summary = _summary([
        _path("p-w1", "write", "a_write"),
        _path("p-w2", "write", "b_write"),
    ])
    baseline = focus_functions_from_taint(summary)
    assert baseline.functions == ("a_write", "b_write")

    hint = _ready(("b_write", "a_write"), ("a_write", "b_write"))
    reordered = focus_functions_from_taint(summary, hint=hint)
    assert reordered.functions == ("b_write", "a_write")
    assert reordered.applied == 2

    # 跨 tier 的提示无效：write 永远在 leak 之前。
    cross = _ready(
        ("log_line", "copy_into", "run_cmd"),
        ("copy_into", "run_cmd", "log_line"),
    )
    plan = focus_functions_from_taint(_base_summary(), hint=cross)
    assert plan.functions == ("copy_into", "run_cmd", "log_line")


def test_hint_cannot_add_or_drop_candidate_functions() -> None:
    baseline = focus_functions_from_taint(_base_summary())
    extra = SimpleNamespace(
        status=HINT_READY,
        functions=("copy_into", "run_cmd", "log_line", "new_func"),
    )
    assert focus_functions_from_taint(_base_summary(), hint=extra) == baseline

    missing = SimpleNamespace(status=HINT_READY, functions=("copy_into", "run_cmd"))
    plan = focus_functions_from_taint(_base_summary(), hint=missing)
    assert plan == baseline
    assert "log_line" in plan.functions
    assert "new_func" not in plan.functions


def test_degraded_hint_equals_no_hint_plan() -> None:
    order = ("copy_into", "run_cmd", "log_line")
    degraded = DirectionHint(
        status=HINT_DEGRADED,
        reason=HINT_LLM_UNAVAILABLE,
        functions=order,
        input_order=order,
        degraded=True,
    )
    plan = focus_functions_from_taint(_base_summary(), hint=degraded)
    assert plan == focus_functions_from_taint(_base_summary())


def test_malformed_hint_is_ignored() -> None:
    baseline = focus_functions_from_taint(_base_summary())
    for malformed in (
        SimpleNamespace(status=HINT_READY, functions="not-a-sequence"),
        SimpleNamespace(status=HINT_READY, functions=("copy_into",)),
        {"status": HINT_READY, "functions": ("copy_into", "run_cmd")},
        None,
    ):
        assert focus_functions_from_taint(_base_summary(), hint=malformed) == baseline


def test_hint_provider_failure_ignored() -> None:
    summary = _base_summary()
    baseline = focus_plan_from_loader(lambda: summary)

    def _boom(_summary: object) -> DirectionHint:
        raise RuntimeError("provider down")

    hinted = focus_plan_from_loader(lambda: summary, hint_provider=_boom)
    assert hinted == baseline
    assert hinted.status == FOCUS_READY


def test_top_n_membership_changes_only_by_same_tier_order() -> None:
    paths = [
        _path(f"p-{index}", "write", f"fn_{index:02d}")
        for index in range(10)
    ]
    summary = _summary(paths)
    baseline = focus_functions_from_taint(summary, max_focus=3)
    assert baseline.functions == ("fn_00", "fn_01", "fn_02")

    functions = tuple(reversed(tuple(f"fn_{index:02d}" for index in range(10))))
    hint = _ready(functions, tuple(f"fn_{index:02d}" for index in range(10)))
    plan = focus_functions_from_taint(summary, max_focus=3, hint=hint)

    assert plan.status == FOCUS_READY
    assert plan.applied == 3
    assert set(plan.functions) <= {f"fn_{index:02d}" for index in range(10)}
    assert plan.functions == ("fn_09", "fn_08", "fn_07")
    assert len(plan.functions) == len(set(plan.functions))


def test_identity_hint_matches_baseline() -> None:
    order = ("copy_into", "run_cmd", "log_line")
    plan = focus_functions_from_taint(_base_summary(), hint=_ready(order, order))
    assert plan == focus_functions_from_taint(_base_summary())
