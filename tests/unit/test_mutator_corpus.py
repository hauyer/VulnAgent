"""Section 4.E offline mutator-corpus tests.

All probes and coverage measurements are injected fakes — no libFuzzer, no
Docker, no real target process. The tests pin the five acceptance properties:

  1. same-SHA-256 input is deduped, never kept twice;
  2. surviving inputs MERGE into the old corpus instead of replacing it
     (old extra_seeds stay, and remain the probe baseline);
  3. generation failures are classified into the four required kinds;
  4. the replay trace carries parent_input_hash / acceptance / coverage_delta /
     cost on every decision event;
  5. a no-change mutation is never booked as a gain.
"""

from __future__ import annotations

import json

import pytest

from vulnagent.research.mutator_corpus import (
    CorpusStore,
    FailureKind,
    MutatorTraceWriter,
    ProbeCost,
    ProbeObservation,
    attempt_mutation,
    classify_mutation_output,
    input_sha256,
    run_offline_mutator_pass,
)


def make_obs(
    data: bytes,
    *,
    accepted: bool = True,
    features: frozenset[str] | set[str] = frozenset(),
    crashed: bool = False,
) -> ProbeObservation:
    return ProbeObservation(
        accepted=accepted,
        format_rejected=not accepted,
        coverage_after=frozenset(features),
        path_hits=("json.entry",) if accepted else (),
        crashed=crashed,
        crash_signature="sig-x" if crashed else None,
        cost=ProbeCost(1, 0.001, ft=len(features)),
    )


class FakeProbe:
    """Scripted probe adapter: route specific candidate bytes to observations,
    and record every baseline it was handed (to prove the old corpus is the
    baseline, not a fresh empty one)."""

    def __init__(self, routes: dict[bytes, ProbeObservation] | None = None):
        self.routes: dict[bytes, ProbeObservation] = routes or {}
        self.calls: list[bytes] = []
        self.baselines: list[frozenset[str]] = []

    def __call__(self, data: bytes, baseline: frozenset[str]) -> ProbeObservation:
        self.calls.append(data)
        self.baselines.append(baseline)
        return self.routes.get(data, make_obs(data))


def run_pass(
    tmp_path,
    *,
    store: CorpusStore,
    parents: list[bytes],
    mutate,
    probe: FakeProbe,
    round_no: int = 1,
):
    trace_path = tmp_path / "trace.jsonl"
    writer = MutatorTraceWriter(
        trace_path, run_id="test-run", meta={"unit": True}
    )
    try:
        report = run_offline_mutator_pass(
            store=store,
            parents=parents,
            mutate=mutate,
            probe=probe,
            writer=writer,
            observation_prompt="prev round: coverage stalled, uncovered={'json.entry.deep'}",
            round_no=round_no,
            run_id="test-run",
        )
    finally:
        writer.close()
    events = [
        json.loads(line)
        for line in trace_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return report, events


class TestDedup:
    def test_same_hash_input_not_kept_twice(self, tmp_path) -> None:
        """Two different parents mutate to byte-identical output: the second is
        a SHA-256 duplicate and must NOT be kept again."""
        store = CorpusStore()
        store.load_existing([b'{"a":1}', b'{"b":2}'])
        same_output = b'{"x":1}'
        routes = {same_output: make_obs(same_output, features={"f-new"})}
        probe = FakeProbe(routes)

        report, _events = run_pass(
            tmp_path,
            store=store,
            parents=[b'{"a":1}', b'{"b":2}'],
            mutate=lambda parent: same_output,  # deterministic, same bytes
            probe=probe,
        )

        assert report.kept == 1
        assert report.duplicates_rejected == 1
        assert len(store) == 3  # 2 baseline + 1 merged
        assert store.has(input_sha256(same_output))

    def test_revisit_existing_seed_not_rekept(self, tmp_path) -> None:
        """A candidate byte-identical to an already-loaded baseline seed is a
        SHA-256 duplicate: it is probed and rejected as a duplicate, never
        merged twice."""
        store = CorpusStore()
        store.load_existing([b'{"a":1}'])
        probe = FakeProbe(
            {b'{"a":1}': make_obs(b'{"a":1}', features={"f-new"})}
        )
        report, events = run_pass(
            tmp_path,
            store=store,
            parents=[b'{"other":9}'],
            mutate=lambda parent: b'{"a":1}',
            probe=probe,
        )
        assert report.kept == 0
        assert report.duplicates_rejected == 1
        assert len(store) == 1  # baseline only, no double-keep
        assert any(
            e["event"] == "duplicate_rejected"
            and e["reason"] == "sha256_already_in_corpus"
            for e in events
        )


class TestAccumulation:
    def test_surviving_input_merges_not_replaces(self, tmp_path) -> None:
        """After a probe-surviving round the old baseline seeds are still in the
        corpus AND the new seeds are merged in — no replacement."""
        store = CorpusStore()
        old1, old2 = b'{"a":1}', b'{"b":2}'
        store.load_existing([old1, old2])
        old_digest_before = store.digest()
        old_hashes_before = set(store.hashes())

        new1, new2 = b'{"c":3}', b'{"d":4}'
        routes = {
            new1: make_obs(new1, features={"f-new1"}),
            new2: make_obs(new2, features={"f-new2"}),
        }
        probe = FakeProbe(routes)

        report, _ = run_pass(
            tmp_path,
            store=store,
            parents=[old1, old2],
            mutate=lambda parent: new1 if parent == old1 else new2,
            probe=probe,
        )

        assert report.kept == 2
        assert len(store) == 4
        # Old corpus survived intact:
        assert set(store.hashes()) >= old_hashes_before
        assert store.get(input_sha256(old1)) is not None
        assert store.get(input_sha256(old2)) is not None
        assert old_digest_before != store.digest()  # accumulation moved digest

    def test_probe_baseline_is_old_corpus_not_empty(self, tmp_path) -> None:
        """The probe is handed the accumulated corpus coverage as baseline, so
        'coverage delta' is measured against the old extra_seeds — not against
        nothing (which would make every first observation look like a gain)."""
        store = CorpusStore()
        # Baseline seed already contributed feature "f-base" historically.
        baseline_seed = b'{"a":1}'
        store.load_existing([baseline_seed])
        store.note_coverage(
            input_sha256(baseline_seed), frozenset({"f-base"}), productive=True
        )
        candidate = b'{"z":9}'
        probe = FakeProbe(
            {candidate: make_obs(candidate, features={"f-base", "f-new"})}
        )

        report, _ = run_pass(
            tmp_path,
            store=store,
            parents=[baseline_seed],
            mutate=lambda parent: candidate,
            probe=probe,
        )

        assert probe.baselines == [frozenset({"f-base"})]
        # delta is after - baseline = only f-new, NOT re-counting f-base:
        assert report.kept == 1

    def test_effective_ancestors_retained(self, tmp_path) -> None:
        """Seeds that once contributed new coverage are retained as effective
        ancestors for the next round."""
        store = CorpusStore()
        store.load_existing([b'{"a":1}'])
        good = b'{"g":1}'
        probe = FakeProbe({good: make_obs(good, features={"f1"})})
        run_pass(
            tmp_path,
            store=store,
            parents=[b'{"a":1}'],
            mutate=lambda parent: good,
            probe=probe,
        )
        ancestors = store.effective_ancestors()
        ancestor_hashes = {input_sha256(e.data) for e in ancestors}
        assert input_sha256(good) in ancestor_hashes
        assert input_sha256(b'{"a":1}') in ancestor_hashes  # baseline kept as effective


class TestFailureClassification:
    def test_four_kinds_classified(self) -> None:
        max_bytes = 64
        # syntax error: mutator raises a grammar error
        assert (
            classify_mutation_output(
                parent=b"{}", out=None, exc=SyntaxError("bad json"),
                max_seed_bytes=max_bytes,
            )
            is FailureKind.SYNTAX_ERROR
        )
        # length truncation: output over the cap
        assert (
            classify_mutation_output(
                parent=b"{}", out=b"x" * (max_bytes + 10), exc=None,
                max_seed_bytes=max_bytes,
            )
            is FailureKind.LENGTH_TRUNCATED
        )
        # runtime exception: unexpected raise
        assert (
            classify_mutation_output(
                parent=b"{}", out=None, exc=RuntimeError("boom"),
                max_seed_bytes=max_bytes,
            )
            is FailureKind.RUNTIME_EXCEPTION
        )
        # no change: output equals parent
        assert (
            classify_mutation_output(
                parent=b"{}", out=b"{}", exc=None, max_seed_bytes=max_bytes,
            )
            is FailureKind.NO_CHANGE
        )
        # normal candidate: None
        assert (
            classify_mutation_output(
                parent=b"{}", out=b'{"a":1}', exc=None, max_seed_bytes=max_bytes,
            )
            is None
        )

    def test_failures_recorded_in_pass_trace(self, tmp_path) -> None:
        store = CorpusStore()
        store.load_existing([b"{}"])

        def broken_mutate(parent: bytes) -> bytes:
            raise SyntaxError("unterminated string")

        report, events = run_pass(
            tmp_path,
            store=store,
            parents=[b"{}", b'{"a":1}'],
            mutate=broken_mutate,
            probe=FakeProbe(),
        )
        # 2 parents x (1 initial + 2 bounded retries) = 6 classified failures.
        assert report.failures["syntax_error"] == 6
        assert report.candidates_probed == 0
        assert report.kept == 0
        assert any(e["event"] == "mutation_failed" for e in events)

    def test_bounded_retry_does_not_loop_forever(self) -> None:
        """Always-failing mutator stops after 1 + max_retries calls."""
        calls = {"n": 0}

        def always_broken(parent: bytes) -> bytes:
            calls["n"] += 1
            raise RuntimeError("boom")

        out, failures, attempts = attempt_mutation(
            mutate=always_broken,
            parent=b"{}",
            parent_hash="x",
            max_retries=2,
            max_seed_bytes=64,
        )
        assert out is None
        assert attempts == 3  # 1 initial + 2 retries
        assert calls["n"] == 3

    def test_bounded_retry_recovers(self) -> None:
        calls = {"n": 0}

        def flaky(parent: bytes) -> bytes:
            calls["n"] += 1
            if calls["n"] == 1:
                raise SyntaxError("first attempt broken")
            return b'{"fixed":1}'

        out, failures, attempts = attempt_mutation(
            mutate=flaky, parent=b"{}", parent_hash="p",
            max_retries=2, max_seed_bytes=64,
        )
        assert out == b'{"fixed":1}'
        assert [f.kind for f in failures] == [FailureKind.SYNTAX_ERROR]
        assert attempts == 2


class TestTraceFields:
    def test_trace_fields_full(self, tmp_path) -> None:
        store = CorpusStore()
        store.load_existing([b'{"a":1}'])
        parent = b'{"a":1}'
        good = b'{"keep":1}'
        # mutate alternates: first call -> good, second call -> near-dup reject
        seq = iter([good, parent])

        def mut(p: bytes) -> bytes:
            return next(seq)

        probe = FakeProbe({good: make_obs(good, features={"f-new"})})
        report, events = run_pass(
            tmp_path,
            store=store,
            parents=[parent, parent],
            mutate=mut,
            probe=probe,
        )

        probed = [e for e in events if e["event"] == "probed"]
        assert probed, "expected a probed event"
        ev = probed[0]
        # Required acceptance 4: parent_input / accepted / coverage_delta / cost
        for key in (
            "parent_input_hash",
            "input_hash",
            "accepted",
            "coverage_delta",
            "cost",
            "observation_prompt",
        ):
            assert key in ev, f"probed event missing {key}"
        for key in ("probes", "wall_seconds", "ft"):
            assert key in ev["cost"], f"cost missing {key}"
        assert ev["parent_input_hash"] == input_sha256(parent)
        assert ev["input_hash"] == input_sha256(good)
        assert ev["accepted"] is True
        assert ev["coverage_delta"] == ["f-new"]

        kept = [e for e in events if e["event"] == "seed_kept"]
        assert kept, "expected a seed_kept event"
        assert kept[0]["parent_input_hash"] == input_sha256(parent)
        assert kept[0]["coverage_delta"] == ["f-new"]

        aborted = [e for e in events if e["event"] == "mutation_aborted"]
        assert aborted, "no-change second mutation must be aborted, not probed"
        # no-change must NOT generate a probe:
        assert len(probed) == 1

    def test_crash_booked_in_run(self, tmp_path) -> None:
        store = CorpusStore()
        store.load_existing([b'{"a":1}'])
        crash = b'{"evil":1}'
        obs = make_obs(crash, features={"f-new"})
        obs = ProbeObservation(
            accepted=True,
            format_rejected=False,
            coverage_after=frozenset({"f-new"}),
            path_hits=("json.entry",),
            crashed=True,
            crash_signature="segv@memcpy",
            cost=ProbeCost(1, 0.25, ft=1),
        )
        probe = FakeProbe({crash: obs})
        report, events = run_pass(
            tmp_path,
            store=store,
            parents=[b'{"a":1}'],
            mutate=lambda p: crash,
            probe=probe,
        )
        assert report.crashes == 1
        probed = [e for e in events if e["event"] == "probed"][0]
        assert probed["crashed"] is True
        assert probed["crash_signature"] == "segv@memcpy"
        assert report.total_probes >= 1


class TestNoChangeNotGain:
    def test_no_change_mutation_not_counted_as_gain(self, tmp_path) -> None:
        store = CorpusStore()
        parent = b'{"a":1}'
        store.load_existing([parent])
        probe = FakeProbe()

        report, events = run_pass(
            tmp_path,
            store=store,
            parents=[parent],
            mutate=lambda p: p,  # output == parent
            probe=probe,
        )

        assert report.kept == 0
        assert report.candidates_probed == 0
        assert report.failures.get("no_change") == 1
        # A no-change mutation must never touch the probe:
        assert probe.calls == []
        assert any(e["event"] == "mutation_failed" and e["failure_kind"] == "no_change"
                   for e in events)
