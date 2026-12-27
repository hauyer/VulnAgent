"""research/seed_scheduler.py tests -- deterministic policy, no fuzz loop.

Pins:
  1. seeds with big coverage delta are promoted;
  2. crash-bearing seeds are always promoted and never retired;
  3. old, never-productive seeds are retired (with a productive alternative);
  4. small-delta old seeds while a better seed exists are minimized, not retired;
  5. provenance fields (input_hash/parent_hash/round_added/mutation_method) are
     carried through, aligned with mutator_corpus.CorpusEntry.
"""

from __future__ import annotations

from vulnagent.research.seed_scheduler import SeedRecord, SeedScheduler


def rec(
    h: str,
    *,
    delta: int = 0,
    exec_us: int = 100,
    age: int = 0,
    crash: bool = False,
    parent: str | None = None,
    method: str = "blind",
) -> SeedRecord:
    return SeedRecord(
        input_hash=h,
        coverage_delta=delta,
        exec_us=exec_us,
        age_rounds=age,
        parent_hash=parent,
        round_added=0,
        has_crash=crash,
        mutation_method=method,
    )


def test_high_coverage_delta_is_promoted() -> None:
    sched = SeedScheduler(min_promote_delta=5)
    decisions = sched.schedule([rec("good", delta=40, exec_us=200)])
    assert decisions[0].action == "promote"
    assert decisions[0].score > 0


def test_crash_seed_always_promoted_never_retired() -> None:
    sched = SeedScheduler(retire_after_rounds=3)
    decisions = sched.schedule([
        rec("stale", delta=0, age=9),               # would retire
        rec("crashy", delta=0, age=9, crash=True),  # same age, but crashes
    ])
    by_hash = {d.input_hash: d for d in decisions}
    assert by_hash["crashy"].action == "promote"
    assert by_hash["stale"].action == "retire"


def test_stale_unproductive_seed_retires_when_alternative_exists() -> None:
    sched = SeedScheduler(min_promote_delta=5, retire_after_rounds=5)
    decisions = sched.schedule([
        rec("old_dead", delta=0, age=10),
        rec("fresh_winner", delta=30, age=0),
    ])
    by_hash = {d.input_hash: d for d in decisions}
    assert by_hash["old_dead"].action == "retire"
    assert by_hash["fresh_winner"].action == "promote"
    assert any("superseded" in r for r in by_hash["old_dead"].reasons)


def test_small_delta_old_seed_minimized_not_retired() -> None:
    sched = SeedScheduler(min_promote_delta=5, retire_after_rounds=5)
    decisions = sched.schedule([
        rec("tiny", delta=2, age=8),
        rec("winner", delta=30, age=1),
    ])
    by_hash = {d.input_hash: d for d in decisions}
    assert by_hash["tiny"].action == "minimize"
    assert by_hash["winner"].action == "promote"


def test_young_seed_is_kept_even_with_zero_delta() -> None:
    sched = SeedScheduler(retire_after_rounds=5)
    decisions = sched.schedule([rec("newborn", delta=0, age=1)])
    assert decisions[0].action == "keep"


def test_provenance_fields_preserved() -> None:
    r = SeedRecord(
        input_hash="h1",
        coverage_delta=10,
        exec_us=100,
        age_rounds=2,
        parent_hash="parent-h",
        round_added=3,
        mutation_method="dict_insert",
    )
    d = SeedScheduler().schedule([r])[0]
    assert d.input_hash == "h1"
    # The record itself keeps parent/method provenance untouched.
    assert r.parent_hash == "parent-h"
    assert r.mutation_method == "dict_insert"
    assert d.action == "promote"


def test_empty_schedule_is_empty() -> None:
    assert SeedScheduler().schedule([]) == []
