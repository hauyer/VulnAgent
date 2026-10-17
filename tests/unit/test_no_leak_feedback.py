"""Tests for the no-leak feedback loop (P1 step ④, docs 3.2).

The feedback generator must stay label-free: it may only summarize runtime
observations (exit_kind distribution) and must never leak ground truth,
mechanism, CVE or trigger details.
"""

from __future__ import annotations

import json

import pytest

from vulnagent.benchmark.no_leak_feedback import (
    NoLeakFeedback,
    generate_no_leak_feedback,
    select_policy_from_feedback,
)
from vulnagent.benchmark.runner import (
    GenericJavaScriptPolicy,
    GenericWasmPolicy,
)


def _rows(*kinds: str) -> list[dict[str, object]]:
    return [{"idx": i, "exit_kind": kind} for i, kind in enumerate(kinds)]


def test_empty_trace_yields_no_observation_feedback() -> None:
    fb = generate_no_leak_feedback([])
    assert fb.dominant_exit_kind is None
    assert fb.effective_input_ratio == 0.0
    assert fb.input_face_confirmed is False


def test_parser_rejection_dominant_is_not_confirmed() -> None:
    # All inputs rejected by the parser -> input face NOT confirmed.
    fb = generate_no_leak_feedback(_rows(*(["expected_error"] * 120)))
    assert fb.dominant_exit_kind == "expected_error"
    assert fb.effective_input_ratio == 0.0
    assert fb.input_face_confirmed is False


def test_clean_dominant_confirms_input_face() -> None:
    fb = generate_no_leak_feedback(
        _rows(*(["clean"] * 90), *(["expected_error"] * 30))
    )
    assert fb.dominant_exit_kind == "clean"
    assert fb.effective_input_ratio == pytest.approx(0.75)
    assert fb.input_face_confirmed is True


def test_fault_inputs_count_as_effective() -> None:
    fb = generate_no_leak_feedback(
        _rows(*(["clean"] * 90), *(["memory_fault"] * 3), *(["expected_error"] * 27))
    )
    assert fb.dominant_exit_kind == "clean"
    # 93 / 120 inputs reached the target (clean or fault).
    assert fb.effective_input_ratio == pytest.approx(0.775)
    assert fb.input_face_confirmed is True


def test_feedback_is_json_serializable() -> None:
    fb = generate_no_leak_feedback(
        _rows(*(["clean"] * 80), *(["expected_error"] * 20))
    )
    assert json.loads(fb.to_json())["effective_input_ratio"] == 0.8


def test_feedback_text_has_no_gt_or_mechanism_labels() -> None:
    # The note must never leak ground truth / mechanism / CVE vocabulary.
    fb = generate_no_leak_feedback(_rows("expected_error", "expected_error"))
    text = fb.note.lower()
    for banned in (
        "cve",
        "trigger",
        "class_eval_loop",
        "op_const64",
        "build_for_in_iterator",
        "m3_exec",
        "exploit",
        "ground_truth",
        "gt",
    ):
        assert banned not in text, f"feedback leaks label: {banned}"


def test_select_keeps_current_when_confirmed() -> None:
    fb = NoLeakFeedback(
        dominant_exit_kind="clean",
        effective_input_ratio=0.8,
        input_face_confirmed=True,
    )
    js = GenericJavaScriptPolicy()
    assert select_policy_from_feedback(fb, current=js, default=GenericWasmPolicy()) is js


def test_select_falls_back_when_not_confirmed() -> None:
    fb = NoLeakFeedback(
        dominant_exit_kind="expected_error",
        effective_input_ratio=0.0,
        input_face_confirmed=False,
    )
    default = GenericWasmPolicy()
    assert (
        select_policy_from_feedback(
            fb, current=GenericJavaScriptPolicy(), default=default
        )
        is default
    )
