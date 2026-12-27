"""WP6 composition tests: one run = one corpus identity, one budget, one stats.

Pinned acceptance properties (architecture_repair_plan_2026-10-16, WP6):

  1. the same run can RECOMPUTE input count / coverage / failures / cost from
     the store and ledger — nothing is cached;
  2. changing the export format (dict vs JSON) does not change the conclusion;
  3. multiple episodes share one accumulating corpus and are NOT treated as
     independent trials;
  4. model calls and extra probes are booked into the same budget as probes;
  5. a backfilled summary is flagged, and the synthetic long-haul report is
     flagged backfilled instead of looking like a measured experiment.

All probes are injected fakes — no libFuzzer, no Docker, no real target.
"""

from __future__ import annotations

import json

import pytest

from vulnagent.fuzz.stats_report import compare_arms
from vulnagent.research.mutator_corpus import (
    MutatorTraceWriter,
    ProbeCost,
    ProbeObservation,
)
from vulnagent.research.run_campaign import CampaignSession, RunBudget
from vulnagent.runtime.longhaul_runner import LonghaulRunner, RunResult


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


def _obs(
    *,
    accepted: bool = True,
    features: frozenset[str] = frozenset(),
    crashed: bool = False,
    probes: int = 1,
    wall: float = 0.01,
) -> ProbeObservation:
    return ProbeObservation(
        accepted=accepted,
        format_rejected=not accepted,
        coverage_after=frozenset(features),
        path_hits=("entry",) if accepted else (),
        crashed=crashed,
        crash_signature="sig" if crashed else None,
        cost=ProbeCost(probes, wall, ft=len(features)),
    )


class RoutingProbe:
    """Route specific candidate bytes to observations; record baselines."""

    def __init__(self, routes: dict[bytes, ProbeObservation] | None = None):
        self.routes = routes or {}
        self.baselines: list[frozenset[str]] = []
        self.calls: list[bytes] = []

    def __call__(self, data: bytes, baseline: frozenset[str]) -> ProbeObservation:
        self.calls.append(data)
        self.baselines.append(baseline)
        return self.routes.get(data, _obs())


def _increment_mutate(parent: bytes) -> bytes:
    """Deterministic offline mutate(bytes): +1 on the first byte.

    Never returns the parent byte-for-byte, so repeated generations walk a
    short byte chain instead of toggling back and forth.
    """
    if not parent:
        return b"\x01"
    out = bytearray(parent)
    out[0] = (out[0] + 1) % 256
    return bytes(out)


# ---------------------------------------------------------------------------
# 1. Same run recomputes inputs / coverage / failures / cost
# ---------------------------------------------------------------------------


class TestRecomputableSummary:
    def test_summary_recomputes_from_store_and_ledger(self, tmp_path) -> None:
        session = CampaignSession("run-a")
        session.load_initial([b"\x00\x01", b"\x00\x02"])
        probe = RoutingProbe(
            {
                b"\x01\x01": _obs(features={"f1"}, wall=0.05),
            }
        )
        writer = MutatorTraceWriter(tmp_path / "t.jsonl", run_id="run-a")
        report = session.episode(
            mutate=_increment_mutate,
            probe=probe,
            parents=[b"\x00\x01"],
            round_no=1,
            observation_prompt="probe",
            trace_writer=writer,
        )
        writer.close()

        s1 = session.summary()
        # Numbers derive from the store + ledger: 2 initial seeds + 1 kept.
        assert s1.input_count == 3
        assert s1.coverage_features == 1  # {"f1"}
        # Both pre-loaded baseline seeds are kept survivors, plus the new one.
        assert s1.productive_seeds == 3
        assert s1.probes == report.candidates_probed
        assert s1.wall_seconds == pytest.approx(session.budget.wall_seconds)
        assert s1.episode_count == 1
        assert s1.backfilled is False

        # Nothing cached: booking more cost moves the summary on the next call.
        session.observe_llm_call(wall_seconds=0.2)
        s2 = session.summary()
        assert s2.llm_calls == 1
        assert s2.wall_seconds > s1.wall_seconds
        # Corpus facts are stable; only the booked cost moved.
        assert s2.input_count == s1.input_count
        assert s2.coverage_features == s1.coverage_features

    def test_crashes_booked_from_probe(self, tmp_path) -> None:
        session = CampaignSession("run-crash")
        session.load_initial([b"\x00\x00"])
        probe = RoutingProbe({b"\x01\x00": _obs(crashed=True, features={"c"})})
        writer = MutatorTraceWriter(tmp_path / "t.jsonl", run_id="run-crash")
        session.episode(
            mutate=_increment_mutate, probe=probe, parents=[b"\x00\x00"],
            round_no=1, observation_prompt="p", trace_writer=writer,
        )
        writer.close()
        s = session.summary()
        assert s.crashes == 1


# ---------------------------------------------------------------------------
# 2. Export format does not change the conclusion
# ---------------------------------------------------------------------------


class TestExportProjection:
    def test_dict_and_json_preserve_core_numbers(self, tmp_path) -> None:
        session = CampaignSession("run-export")
        session.load_initial([b"\x00\x01"])
        probe = RoutingProbe({b"\x01\x01": _obs(features={"f1"})})
        writer = MutatorTraceWriter(tmp_path / "t.jsonl", run_id="run-export")
        session.episode(
            mutate=_increment_mutate, probe=probe, parents=[b"\x00\x01"],
            round_no=1, observation_prompt="p", trace_writer=writer,
        )
        writer.close()

        summary = session.summary(backfilled=True)
        as_dict = summary.to_dict()
        as_json = json.loads(summary.to_json())

        for key in (
            "run_id", "input_count", "coverage_features", "productive_seeds",
            "crashes", "probes", "llm_calls", "rejected_inputs",
            "duplicates_rejected", "backfilled",
        ):
            assert as_dict[key] == as_json[key], key
        assert as_dict["backfilled"] is True
        # JSON round-trip did not invent or drop a conclusion field.
        assert set(as_dict) == set(as_json)


# ---------------------------------------------------------------------------
# 3. Multiple episodes share one corpus, not independent trials
# ---------------------------------------------------------------------------


class TestEpisodesShareCorpus:
    def test_second_episode_mutates_from_first_survivors(self, tmp_path) -> None:
        session = CampaignSession("run-two-episodes")
        session.load_initial([b"\x00\x01"])

        # Episode 1: b"\x00\x01" -> b"\x01\x01" reaches feature f1 (kept).
        # Episode 2: default parents = productive ancestor b"\x01\x01" ->
        #            b"\x02\x01", reaches f2 on top of the inherited f1.
        probe = RoutingProbe(
            {
                b"\x01\x01": _obs(features={"f1"}),
                b"\x02\x01": _obs(features={"f1", "f2"}),
            }
        )
        writer = MutatorTraceWriter(tmp_path / "t.jsonl", run_id="run-two-episodes")
        session.episode(
            mutate=_increment_mutate, probe=probe, parents=[b"\x00\x01"],
            round_no=1, observation_prompt="p1", trace_writer=writer,
        )
        r2 = session.episode(
            mutate=_increment_mutate, probe=probe,  # parents default -> ancestors
            round_no=2, observation_prompt="p2", trace_writer=writer,
        )
        writer.close()

        # Episode 2's baseline already carries f1 from episode 1 — the two
        # episodes share one accumulating corpus, they are not fresh trials.
        e2_calls = [c for c in probe.calls if c == b"\x02\x01"]
        assert e2_calls, "episode 2 must probe the child of episode 1's survivor"
        e2_baselines = [bl for bl, c in zip(probe.baselines, probe.calls) if c == b"\x02\x01"]
        assert any("f1" in bl for bl in e2_baselines)
        # Parents = initial productive seed + episode-1's productive survivor.
        assert r2.parents == 2

        # Both episodes live in ONE corpus identity.
        summary = session.summary()
        assert summary.episode_count == 2
        assert summary.coverage_features == 2  # f1 and f2
        assert summary.input_count == 3


# ---------------------------------------------------------------------------
# 4. Model calls and extra probes book into the same budget
# ---------------------------------------------------------------------------


class TestUnifiedBudget:
    def test_llm_calls_and_extra_probes_are_line_items(self) -> None:
        budget = RunBudget(wall_cap=1.0)
        session = CampaignSession("run-budget", budget=budget)
        session.observe_llm_call(wall_seconds=0.3)
        session.budget.book_probe(probes=5, wall_seconds=0.1)
        snapshot = budget.snapshot()
        assert snapshot["llm_calls"] == 1
        assert snapshot["probes"] == 5
        assert snapshot["wall_seconds"] == pytest.approx(0.4)
        assert budget.exhausted is False

    def test_exhausted_budget_stops_episode_spending(self, tmp_path) -> None:
        budget = RunBudget(wall_cap=0.001)
        session = CampaignSession("run-exhausted", budget=budget)
        session.load_initial([b"\x00\x01"])
        session.budget.wall_seconds = 99.0  # already over cap
        probe = RoutingProbe()
        report = session.episode(
            mutate=_increment_mutate, probe=probe, parents=[b"\x00\x01"],
            round_no=1, observation_prompt="p",
        )
        assert report.parents == 0
        assert probe.calls == []  # no probe spent after exhaustion

    def test_negative_memory_skip_is_booked(self) -> None:
        session = CampaignSession("run-negmem")
        session.remember_failure("heap-buffer-overflow", "CWE-122", "no crash", target="t1")
        assert session.should_skip_episode("heap-buffer-overflow", "CWE-122", target="t1") is True
        # Different target identity is a new experiment, not a repeat.
        assert session.should_skip_episode("heap-buffer-overflow", "CWE-122", target="t2") is False
        s = session.summary()
        assert s.skipped_by_negative_memory == 1


# ---------------------------------------------------------------------------
# 5. Backfilled summaries and synthetic long-haul reports are flagged
# ---------------------------------------------------------------------------


class TestBackfillFlagging:
    def test_backfilled_summary_is_marked(self, tmp_path) -> None:
        session = CampaignSession("run-backfill")
        session.load_initial([b"\x00\x00"])
        writer = MutatorTraceWriter(tmp_path / "t.jsonl", run_id="run-backfill")
        session.episode(
            mutate=_increment_mutate,
            probe=RoutingProbe({b"\x01\x00": _obs(features={"f"})}),
            parents=[b"\x00\x00"], round_no=1, observation_prompt="p",
            trace_writer=writer,
        )
        writer.close()
        live = session.summary()
        rebuilt = session.summary(backfilled=True)
        assert live.backfilled is False
        assert rebuilt.backfilled is True
        # Backfilling changes only the flag, never the facts.
        assert live.to_dict() == {**rebuilt.to_dict(), "backfilled": False}

    def test_synthetic_longhaul_report_is_backfilled(self) -> None:
        report = LonghaulRunner(n_runs=10).run()
        assert report.backfilled is True
        assert all(r.synthetic for r in report.control_runs)
        assert all(r.synthetic for r in report.treatment_runs)
        assert report.stats.backfilled is True

    def test_real_callback_longhaul_is_not_backfilled(self) -> None:
        def control(_i: int):
            return RunResult(run_id=0, arm="control", crashes_found=0, coverage_pct=40.0, duration_sec=10)

        def treatment(_i: int):
            return RunResult(run_id=0, arm="treatment", crashes_found=0, coverage_pct=60.0, duration_sec=10)

        report = LonghaulRunner(n_runs=10).run(control, treatment)
        assert report.backfilled is False
        assert report.stats.backfilled is False
        assert report.stats.median_treatment == 60.0
        assert report.stats.direction == "treatment_higher"
        assert report.stats.failure_rate_control == 1.0  # zero crashes = failed run


class TestSingleStatsImplementation:
    def test_medians_direction_and_failure_rate(self) -> None:
        r = compare_arms(
            [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0],
            [11.0, 12.0, 13.0, 14.0, 15.0, 16.0, 17.0, 18.0, 19.0, 20.0],
            control_failed=[True, True, True, True, True, True, True, True, True, False],
            treatment_failed=[True] + [False] * 9,
            backfilled=False,
        )
        assert r.median_control == 5.5
        assert r.median_treatment == 15.5
        assert r.direction == "treatment_higher"
        assert r.failure_rate_control == pytest.approx(0.9)
        assert r.failure_rate_treatment == pytest.approx(0.1)
        assert r.backfilled is False

    def test_small_n_reports_medians_without_significance(self) -> None:
        r = compare_arms([1, 2, 3], [4, 5, 6])
        assert r.significant is False
        assert r.median_control == 2
        assert r.median_treatment == 5
        assert r.direction == "treatment_higher"
