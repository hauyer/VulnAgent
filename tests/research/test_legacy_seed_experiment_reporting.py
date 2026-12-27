"""Statistics and disclosure guards for the legacy seed experiment runner."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))
sys.path.insert(0, str(REPO_ROOT / "src"))

import run_paired_seed_experiment as legacy  # noqa: E402
from run_paired_seed_experiment import summarize_legacy_arms  # noqa: E402


def _runs(values: list[int | None], *, failed_at: set[int] | None = None) -> list[dict]:
    failed_at = failed_at or set()
    return [
        {"status": "failed" if index in failed_at else "completed",
         "final_ft": value, "ft_series": [value] if value is not None else []}
        for index, value in enumerate(values)
    ]


def test_default_small_sample_is_descriptive_only() -> None:
    report = summarize_legacy_arms(_runs([10, 12, 14]), _runs([20, 22, 24]))

    assert report["design"] == "independent"
    assert report["inferential_test_computable"] is False
    assert report["p_value_two_sided"] is None
    assert report["significant_at_0.05"] is False
    assert report["causal_comparison_eligible"] is False
    assert report["equal_total_arm_budget_established"] is False


def test_missing_or_failed_campaign_stays_in_failure_rate() -> None:
    baseline = _runs([10, None, 12], failed_at={1})
    treatment = _runs([11, 13, 15])

    report = summarize_legacy_arms(baseline, treatment)

    assert report["baseline_ft"] == [10, None, 12]
    assert report["baseline_failure_or_missing_metric_rate"] == 1 / 3
    assert report["llm_failure_or_missing_metric_rate"] == 0


def test_large_test_result_still_cannot_claim_gain_without_identity_protocol() -> None:
    report = summarize_legacy_arms(
        _runs(list(range(1, 11))), _runs(list(range(101, 111)))
    )

    assert report["inferential_test_computable"] is True
    assert report["p_value_two_sided"] is not None
    assert report["unadjusted_test_would_be_significant_at_0.05"] is True
    assert report["significant_at_0.05"] is False
    assert report["significance_claim_allowed"] is False


def test_arm_failure_preserves_completed_episode_measurement(monkeypatch) -> None:
    calls = 0

    def fake_container_run(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {"fuzz": {"ft": 101}}
        raise RuntimeError("synthetic runner failure")

    monkeypatch.setattr(legacy.full, "_run_container_fuzz", fake_container_run)
    result = asyncio.run(legacy._run_arm_safely(
        "synthetic", episodes=3, seconds=1, use_llm=False, gen=None
    ))

    assert result["status"] == "failed"
    assert result["failure_class"] == "RuntimeError"
    assert result["failed_episode"] == 1
    assert result["ft_series"] == [101]
    assert result["final_ft"] == 101

