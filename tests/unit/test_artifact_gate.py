"""Unit tests for vulnagent.research.artifact_gate (pure decision functions)."""

from __future__ import annotations

import pytest

from vulnagent.research.artifact_gate import (
    ArtifactGateResult,
    gate_combined,
    gate_harness_build,
    gate_seed_value,
)


def test_build_ok_accepted():
    res = gate_harness_build(build_returncode=0, build_log="cc ...\nBUILD_OK\n")
    assert res.accepted is True
    assert res.reason == "build_ok"


def test_build_nonzero_rejected_with_log_tail():
    log = ("compile error\n" * 100) + "fatal: undefined reference"
    res = gate_harness_build(build_returncode=2, build_log=log)
    assert res.accepted is False
    assert res.reason == "build_failed"
    # reason/detail carries the real tail, not a fabricated success
    assert res.detail["build_returncode"] == 2
    assert res.detail["log_tail"].endswith("undefined reference")
    assert len(res.detail["log_tail"]) <= 500


def test_build_zero_exit_without_marker_rejected():
    # exit 0 but no BUILD_OK marker: build was NOT verified -> reject
    res = gate_harness_build(build_returncode=0, build_log="cc done")
    assert res.accepted is False
    assert res.reason == "build_failed"


def test_seed_ft_grew_accepted():
    res = gate_seed_value(baseline_ft=100, probe_ft=137)
    assert res.accepted is True
    assert res.reason == "coverage_grew"
    assert res.detail["delta"] == 37


def test_seed_ft_flat_rejected():
    res = gate_seed_value(baseline_ft=100, probe_ft=100)
    assert res.accepted is False
    assert res.reason == "coverage_flat"


def test_seed_ft_below_min_delta_rejected():
    res = gate_seed_value(baseline_ft=100, probe_ft=101, min_delta=5)
    assert res.accepted is False
    assert res.reason == "coverage_flat"


def test_seed_ft_none_never_treated_as_zero():
    # coverage could not be measured -> coverage_unavailable, NOT accepted as
    # "grew from 0". This is the honesty rule.
    res = gate_seed_value(baseline_ft=None, probe_ft=50)
    assert res.accepted is False
    assert res.reason == "coverage_unavailable"

    res2 = gate_seed_value(baseline_ft=50, probe_ft=None)
    assert res2.accepted is False
    assert res2.reason == "coverage_unavailable"

    res3 = gate_seed_value(baseline_ft=None, probe_ft=None)
    assert res3.accepted is False
    assert res3.reason == "coverage_unavailable"


def test_combined_build_failed_short_circuits():
    bad_build = ArtifactGateResult(False, "build_failed", {})
    good_seed = ArtifactGateResult(True, "coverage_grew", {})
    res = gate_combined(build=bad_build, seed=good_seed)
    assert res.accepted is False
    assert res.reason == "build_failed"


def test_combined_build_ok_seed_none_accepted():
    good_build = gate_harness_build(build_returncode=0, build_log="BUILD_OK")
    res = gate_combined(build=good_build, seed=None)
    assert res.accepted is True
    assert res.reason == "accepted"


def test_combined_build_ok_seed_flat_rejected():
    good_build = gate_harness_build(build_returncode=0, build_log="BUILD_OK")
    flat = gate_seed_value(baseline_ft=10, probe_ft=10)
    res = gate_combined(build=good_build, seed=flat)
    assert res.accepted is False
    assert res.reason == "coverage_flat"
