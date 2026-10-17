"""R9.4 acceptance tests: one_sided_p migration semantics.

The legacy dict key ``one_sided_p`` still exists (seed_loop_evolve.py and
archived paired_comparison.json consume it), but its CURRENT value is the
authoritative scipy TWO-SIDED p.  These tests lock that so a future reader
cannot silently reinterpret the field as a fresh one-sided test.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from scipy import stats as sps

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))
sys.path.insert(0, str(REPO_ROOT / "src"))

import fuzz_stats  # noqa: E402


class TestLegacyKeyIsTwoSided:
    def test_one_sided_p_equals_scipy_two_sided_p(self) -> None:
        a = [float(x) for x in range(1, 11)]
        b = [float(x + 50) for x in range(1, 11)]
        rep = fuzz_stats.compare(a, b)
        direct = sps.mannwhitneyu(b, a, alternative="two-sided")
        # compare() emits the key rounded to 6 decimals; compare at that precision.
        assert rep["one_sided_p"] == pytest.approx(
            round(float(direct.pvalue), 6), rel=1e-9, abs=1e-12
        )

    def test_two_sided_p_is_twice_the_greater_tail_no_ties(self) -> None:
        # No ties => exact two-sided p == 2 * upper-tail p.  This pins the
        # numeric meaning of the current field against the one-sided tail.
        a = [float(x) for x in range(1, 11)]
        b = [float(x + 50) for x in range(1, 11)]
        rep = fuzz_stats.compare(a, b)
        upper = sps.mannwhitneyu(b, a, alternative="greater")
        assert rep["one_sided_p"] == pytest.approx(
            round(2.0 * float(upper.pvalue), 6), rel=1e-9
        )

    def test_significant_requires_two_sided_p_and_direction(self) -> None:
        a = [float(x) for x in range(1, 11)]
        b = [float(x + 50) for x in range(1, 11)]
        rep = fuzz_stats.compare(a, b)
        # strong separation: significant in the B>A direction
        assert rep["significant_b_better_at_alpha"] is True
        # reverse arms: p is still significant but A12<0.5 must not flip the claim
        rep_rev = fuzz_stats.compare(b, a)
        assert rep_rev["one_sided_p"] == rep["one_sided_p"]  # two-sided symmetry
        assert rep_rev["significant_b_better_at_alpha"] is False

    def test_legacy_artifact_key_present_and_recorded_as_history(self) -> None:
        art = (
            REPO_ROOT
            / "artifacts"
            / "seedloop_evolve_2026-10-15"
            / "v2_routesAB"
            / "paired_comparison.json"
        )
        if not art.is_file():
            pytest.skip("historical paired_comparison artifact not present")
        data = json.loads(art.read_text(encoding="utf-8"))
        # The 0.989433 value was written by the OLD one-sided formula (nested
        # under paired_stats); it is history, not a fresh measurement.
        # Locking the value so the migration note in fuzz_stats.py stays
        # connected to real archived evidence.
        stats = data["paired_stats"]
        assert stats["one_sided_p"] == 0.989433
        assert stats["a12_b_gt_a"] == 0.2  # treatment was worse, not spun into a win
