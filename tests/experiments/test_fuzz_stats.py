"""FuzzBench-style effectiveness statistics tests (Vargha-Delaney A12 / MWU)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))

import fuzz_stats  # noqa: E402


def test_a12_strict_domination_and_tie():
    a = [1, 2, 3]
    b = [4, 5, 6]
    assert fuzz_stats.vargha_delaney_a12(a, b) == 1.0
    assert fuzz_stats.vargha_delaney_a12(b, a) == 0.0
    # Identical samples: every pair is equal -> 0.5.
    assert fuzz_stats.vargha_delaney_a12([1, 2, 3], [1, 2, 3]) == 0.5


def test_a12_known_example():
    # A = [1,2], B = [2,3]: pairs (1,2)=eq-vs? enumerate:
    #   a=1: b=2 greater, b=3 greater -> 2 greater
    #   a=2: b=2 equal, b=3 greater -> 1 greater, 1 equal
    # greater=3, equal=1 -> (3 + 0.5)/4 = 0.875
    assert fuzz_stats.vargha_delaney_a12([1, 2], [2, 3]) == 0.875


def test_mwu_separated_groups_small_p():
    a = list(range(1, 11))
    b = list(range(11, 21))
    _, _, p = fuzz_stats.mann_whitney_u(a, b)
    assert p < 0.01


def test_mwu_identical_groups_not_significant():
    a = [1, 2, 3, 4, 5]
    b = [1, 2, 3, 4, 5]
    _, _, p = fuzz_stats.mann_whitney_u(a, b)
    assert p > 0.4


def test_median_even_and_odd():
    # Even-length: mean of the two middle values (not the upper middle value).
    assert fuzz_stats.median([6559, 6621, 6622, 6660, 6742, 6796, 6869, 6894, 7016, 7222]) == 6769.0
    assert fuzz_stats.median([6402, 6488, 6552, 6578, 6580, 6603, 6624, 6664, 6748, 6771]) == 6591.5
    # Odd-length: the middle value.
    assert fuzz_stats.median([1, 2, 3]) == 2.0
    assert fuzz_stats.median([5]) == 5.0


def test_cjson_v2_recomputed_medians():
    # cjson-1.7.18 v2 paired run (artifacts/seedloop_evolve_2026-10-15/v2_routesAB).
    baseline = [6894, 7222, 7016, 6869, 6660, 6622, 6742, 6621, 6559, 6796]
    evolved = [6578, 6624, 6580, 6771, 6748, 6603, 6488, 6402, 6552, 6664]
    report = fuzz_stats.compare(baseline, evolved)
    assert report["median_a"] == 6769.0
    assert report["median_b"] == 6591.5
    # A12(B>A)=0.20 means the evolved arm is WORSE; pre-registered B>A test
    # must NOT be flipped to claim significance in the observed direction.
    assert report["a12_b_gt_a"] == 0.2
    assert report["significant_b_better_at_alpha"] is False


def test_compare_verdict_and_power_warning():
    report = fuzz_stats.compare(list(range(1, 11)), list(range(11, 21)))
    assert report["a12_b_gt_a"] == 1.0
    assert report["significant_b_better_at_alpha"] is True
    assert report["verdict"] == "B significantly better"
    assert report["low_power_warning"] is False

    small = fuzz_stats.compare([1, 2], [3, 4])
    assert small["low_power_warning"] is True


def test_load_longhaul_and_track_manifests(tmp_path: Path):
    longhaul = {
        "target": "x",
        "coverage_ft_series": [100, 120, 140],
        "episodes": [
            {"episode": 1, "fuzz_ft": 100},
            {"episode": 2, "fuzz_ft": 120},
            {"episode": 3, "fuzz_ft": 140},
        ],
    }
    (tmp_path / "lh.json").write_text(
        json.dumps(longhaul), encoding="utf-8"
    )
    assert fuzz_stats.load_samples(tmp_path / "lh.json") == [100.0, 120.0, 140.0]

    track = {"fuzz": {"ft": 555, "runs": 1000}}
    (tmp_path / "trk.json").write_text(json.dumps(track), encoding="utf-8")
    assert fuzz_stats.load_samples(tmp_path / "trk.json") == [555.0]

    # Directory of repeated campaign manifests.
    d = tmp_path / "run1"
    d.mkdir()
    (d / "manifest.json").write_text(json.dumps(track), encoding="utf-8")
    assert fuzz_stats.load_samples(d) == [555.0]


def test_empty_groups_reject():
    import pytest

    for fn in (fuzz_stats.vargha_delaney_a12, fuzz_stats.mann_whitney_u):
        with pytest.raises(ValueError):
            fn([], [1.0])
