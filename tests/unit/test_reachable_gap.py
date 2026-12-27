"""Unit tests for reachable_gap: static-reachable vs observed-coverage diff."""

from vulnagent.research.reachable_gap import analyze_gap, classify_blocker


def test_partial_coverage_sets_and_ratio():
    reachable = {"a", "b", "c", "d"}
    observed = {"a", "c", "x"}
    report = analyze_gap(reachable, observed)
    assert report.covered == {"a", "c"}
    assert report.reachable_not_covered == {"b", "d"}
    assert report.observed_unreachable == {"x"}
    assert report.coverage_ratio == 0.5
    assert 0.0 <= report.coverage_ratio <= 1.0


def test_full_coverage_ratio_is_one():
    reachable = {"a", "b"}
    observed = {"a", "b", "extra"}
    report = analyze_gap(reachable, observed)
    assert report.reachable_not_covered == set()
    assert report.coverage_ratio == 1.0
    assert report.observed_unreachable == {"extra"}


def test_observed_outside_reachable_is_anomaly_signal():
    reachable = {"a", "b"}
    observed = {"ghost", "zombie"}
    report = analyze_gap(reachable, observed)
    assert report.covered == set()
    assert report.reachable_not_covered == {"a", "b"}
    assert report.observed_unreachable == {"ghost", "zombie"}
    assert report.coverage_ratio == 0.0


def test_classify_blocker_entry_unreachable():
    # None of the uncovered sinks is statically reachable from the entry:
    # harness / entry-map problem.
    verdict = classify_blocker({"sink1", "sink2"}, {"entry", "helper"})
    assert verdict == "entry_unreachable"


def test_classify_blocker_reached_not_triggered():
    # Uncovered but within the reach set: input / hypothesis problem.
    verdict = classify_blocker({"sink1"}, {"entry", "sink1"})
    assert verdict == "reached_not_triggered"


def test_classify_blocker_mixed_and_none():
    assert classify_blocker({"entry", "ghost"}, {"entry"}) == "mixed"
    assert classify_blocker(set(), {"entry", "sink1"}) == "none"


def test_empty_inputs_do_not_raise():
    report = analyze_gap(set(), set())
    assert report.covered == set()
    assert report.reachable_not_covered == set()
    assert report.observed_unreachable == set()
    assert report.coverage_ratio == 0.0
    assert classify_blocker(set(), set()) == "none"
