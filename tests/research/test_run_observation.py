"""Batch C (course guide §4.C): post-run hit observation is independent of
spec readiness.

These tests pin the contract of ``vulnagent.research.run_observation``:
entry/callsite reachability is read from real coverage / crash facts, stays
unknown (None) when a signal is missing, and never copies ``spec_ready``.
"""

from __future__ import annotations

from vulnagent.research.run_observation import (
    REASON_CALLSITE_NOT_REACHED,
    REASON_CONDITION_NOT_MET,
    REASON_ENTRY_NOT_REACHED,
    REASON_FORMAT_REJECTED,
    RunTarget,
    classify_run,
)

# A ready spec anchored on the cJSON-like library: the harness entry is
# ``cJSON_Parse`` and the dangerous call lives inside ``parse_string``.
_SPEC = RunTarget(
    entry_names=("cJSON_Parse",),
    callsite_functions=("parse_string",),
    evidence_refs=("cs-abc123",),
)


def _cov(*, covered_names: tuple[str, ...], ft: int = 500):
    """Build a coverage_report with the given covered function names."""
    return {
        "fuzz": {"ft": ft},
        "function_coverage": [
            {"name": n, "covered": True} for n in covered_names
        ],
    }


def test_observation_format_rejected() -> None:
    """ft=0 (parser rejected every input), clean exit -> format_rejected."""
    obs = classify_run(
        exit_code=0,
        sanitizer_report={"unique_groups": [], "unique_crashes": 0},
        coverage_report={"fuzz": {"ft": 0}},
        spec=_SPEC,
    )
    assert obs.entry_rejection_reason == REASON_FORMAT_REJECTED
    assert obs.entry_reached is False
    assert obs.callsite_reached is False


def test_observation_entry_reached_from_coverage() -> None:
    """llvm-cov lists the entry function as covered -> entry_reached=True."""
    obs = classify_run(
        exit_code=0,
        sanitizer_report={"unique_groups": [], "unique_crashes": 0},
        coverage_report=_cov(covered_names=("cJSON_Parse",)),
        spec=_SPEC,
    )
    assert obs.entry_reached is True
    # The dangerous call site's enclosing function was NOT covered.
    assert obs.callsite_reached is False


def test_observation_callsite_not_reached() -> None:
    """Coverage exists but does not cover the callsite function -> False."""
    obs = classify_run(
        exit_code=0,
        sanitizer_report={"unique_groups": [], "unique_crashes": 0},
        coverage_report=_cov(covered_names=("cJSON_Parse",)),
        spec=_SPEC,
    )
    assert obs.callsite_reached is False
    assert obs.callsite_rejection_reason == REASON_CALLSITE_NOT_REACHED


def test_observation_target_fault() -> None:
    """A non-zero exit with an ASan group framed in the target -> target fault."""
    obs = classify_run(
        exit_code=1,
        sanitizer_report={
            "unique_groups": [
                {
                    "origin": "target",
                    "class": "heap-buffer-overflow",
                    "stack_head": [
                        "memcpy /src/cjson.c:42",
                        "parse_string /src/cjson.c:30",
                        "cJSON_Parse /src/cjson.c:10",
                    ],
                }
            ],
            "harness_self_crashes": 0,
            "unique_crashes": 1,
        },
        coverage_report=_cov(covered_names=("cJSON_Parse", "parse_string")),
        spec=_SPEC,
    )
    assert obs.target_fault is True
    assert obs.harness_fault is False
    assert obs.observed_stack == (
        "memcpy /src/cjson.c:42",
        "parse_string /src/cjson.c:30",
        "cJSON_Parse /src/cjson.c:10",
    )


def test_observation_harness_fault() -> None:
    """A crash framed in the harness is a harness fault, NOT a target fault."""
    obs = classify_run(
        exit_code=1,
        sanitizer_report={
            "unique_groups": [
                {
                    "origin": "harness",
                    "class": "global-buffer-overflow",
                    "stack_head": [
                        "LLVMFuzzerTestOneInput /harness.c:50",
                    ],
                }
            ],
            "harness_self_crashes": 1,
            "unique_crashes": 0,
        },
        coverage_report=_cov(covered_names=("cJSON_Parse",)),
        spec=_SPEC,
    )
    assert obs.harness_fault is True
    assert obs.target_fault is False


def test_observation_no_coverage_is_unknown() -> None:
    """No function-level coverage block (and no error) -> reached stays None."""
    obs = classify_run(
        exit_code=0,
        sanitizer_report={"unique_groups": [], "unique_crashes": 0},
        coverage_report={"fuzz": {"runs": 100}},  # aggregate only, no llvm-cov
        spec=_SPEC,
    )
    assert obs.entry_reached is None
    assert obs.callsite_reached is None
    assert obs.entry_rejection_reason is None
    assert obs.callsite_rejection_reason is None


def test_ready_spec_diff_input_diff_observation() -> None:
    """The SAME ready spec with two inputs yields different observations."""
    # Input A: a valid document reaches both the entry and the callsite.
    obs_a = classify_run(
        exit_code=0,
        sanitizer_report={"unique_groups": [], "unique_crashes": 0},
        coverage_report=_cov(covered_names=("cJSON_Parse", "parse_string"), ft=800),
        spec=_SPEC,
    )
    # Input B: garbage the parser rejects (ft=0).
    obs_b = classify_run(
        exit_code=0,
        sanitizer_report={"unique_groups": [], "unique_crashes": 0},
        coverage_report={"fuzz": {"ft": 0}},
        spec=_SPEC,
    )
    assert obs_a.entry_reached is True
    assert obs_a.callsite_reached is True
    assert obs_b.entry_rejection_reason == REASON_FORMAT_REJECTED
    assert obs_b.entry_reached is False
    # The two observations must differ -- the ready spec did not launder
    # both runs as "reached".
    assert obs_a.entry_reached != obs_b.entry_reached
    assert obs_a.callsite_reached != obs_b.callsite_reached


def test_no_crash_not_refutes_hypothesis() -> None:
    """Clean exit but coverage never reached the callsite -> callsite_reached
    is False (a real observation), never laundered to True. No crash only
    means the budget did not observe a fault; it does not prove the callsite
    was hit."""
    obs = classify_run(
        exit_code=0,
        sanitizer_report={"unique_groups": [], "unique_crashes": 0},
        coverage_report=_cov(covered_names=("cJSON_Parse",), ft=300),
        spec=_SPEC,
    )
    assert obs.target_fault is False
    assert obs.entry_reached is True  # entry ran...
    assert obs.callsite_reached is False  # ...but the dangerous site did not.
    assert obs.callsite_rejection_reason == REASON_CALLSITE_NOT_REACHED


def test_callsite_reached_without_fault_is_condition_not_met() -> None:
    """Reaching the callsite but not faulting labels condition_not_met, which
    is an observation -- not a refutation."""
    obs = classify_run(
        exit_code=0,
        sanitizer_report={"unique_groups": [], "unique_crashes": 0},
        coverage_report=_cov(covered_names=("cJSON_Parse", "parse_string"), ft=900),
        spec=_SPEC,
    )
    assert obs.entry_reached is True
    assert obs.callsite_reached is True
    assert obs.target_fault is False
    assert obs.callsite_rejection_reason == REASON_CONDITION_NOT_MET
