from __future__ import annotations

from types import SimpleNamespace

from vulnagent.sandbox.coverage_qa import (
    compare_coverage_qa,
    sample_ft_baseline,
)


def _sample(lines=10, sites=3, status="ok"):
    return SimpleNamespace(
        status=status,
        available=status in {"ok", "partial"},
        pure_coverage=True,
        covered_lines=lines,
        branch_records=sites,
        reached_branch_sites=sites,
        error="",
    )


def test_ft_baseline_requires_two_matching_real_runs() -> None:
    calls = {"n": 0}

    def run_once():
        calls["n"] += 1
        return _sample()

    result = sample_ft_baseline(run_once, runs=2)
    assert result.status == "deterministic"
    assert result.covered_lines == 10
    assert calls["n"] == 2


def test_ft_baseline_detects_noise() -> None:
    values = [_sample(lines=10), _sample(lines=8)]

    result = sample_ft_baseline(lambda: values.pop(0), runs=2)
    assert result.status == "noisy"
    assert result.covered_lines is None


def test_ft_baseline_unavailable_never_zero() -> None:
    result = sample_ft_baseline(lambda: _sample(lines=0, status="build_failed"), runs=2)
    assert result.status == "unavailable"
    assert result.covered_lines is None


def test_compare_coverage_detects_collapse() -> None:
    base = sample_ft_baseline(lambda: _sample(lines=20, sites=6), runs=2)
    patched = sample_ft_baseline(lambda: _sample(lines=4, sites=1), runs=2)
    delta = compare_coverage_qa(base, patched)
    assert delta["available"] is True
    assert delta["ft_collapsed"] is True
    assert delta["delta_lines"] == -16
    assert delta["delta_branch_sites"] == -5


def test_compare_unavailable_when_noisy() -> None:
    base = sample_ft_baseline(lambda: _sample(), runs=2)
    noisy_values = [_sample(lines=10), _sample(lines=9)]
    noisy = sample_ft_baseline(lambda: noisy_values.pop(0), runs=2)
    delta = compare_coverage_qa(base, noisy)
    assert delta["available"] is False
    assert delta["ft_collapsed"] is False