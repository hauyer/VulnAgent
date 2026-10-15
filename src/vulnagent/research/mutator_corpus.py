"""Offline structural-mutation corpus: deduplicated accumulation, multi-criterion
seed keep, classified bounded repair, and a replayable per-mutation trace.

SCOPE / HONESTY BOUNDARY (high-score guide section 4.E):

This module implements an OFFLINE corpus transform: it reads an existing seed
corpus, applies a caller-provided ``mutate(data: bytes) -> bytes`` function to
each parent seed, probes every candidate input against an *injected* probe /
coverage adapter, and decides keep-or-drop against the accumulating corpus.

It is NOT the libFuzzer ``LLVMFuzzerCustomMutator`` online callback. No
in-process fuzzer loop invokes this per iteration; the online custom-mutator
callback remains a separate, not-yet-implemented step. Anything built on this
module must be described as "offline structural corpus transform", never as an
online in-process mutator.

Design decisions that fix the gaps called out in section 4.E:

  * Survival is never decided by a single probe's ``ft`` size. Keep requires
    (a) target acceptability (input ran, was not format-rejected) AND one of
    (b) measurable coverage delta against the accumulated corpus baseline, or
    (c) structural distance from the existing corpus plus a real target path
    hit. A no-change mutation is never counted as a gain.
  * Candidates accumulate by SHA-256 of the input bytes. Surviving new inputs
    are *merged into* the corpus; existing seeds (including "effective
    ancestors" — seeds that once contributed new coverage) are never replaced
    by a probe result. The probe always carries the old corpus as the baseline.
  * Generation failures are classified (syntax error / length truncation /
    runtime exception / no change) and repaired inside a bounded retry budget;
    retries never loop forever.
  * Every mutation writes a structured, append-only JSONL trace event AT THE
    DECISION BOUNDARY — what was generated (new input hash), which parent it
    mutated (parent_input hash), what observation prompted the change, whether
    the target accepted it, what coverage it contributed, and whether it
    reproduced a crash, plus probe cost (probes, wall time, ft). This is a
    real-time decision trace, NOT a backfill of finished results.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

__all__ = [
    "CorpusEntry",
    "CorpusStore",
    "FailureKind",
    "FailureRecord",
    "KeepDecision",
    "MutatorTraceWriter",
    "OfflinePassReport",
    "ProbeCost",
    "ProbeObservation",
    "classify_mutation_output",
    "decide_keep",
    "input_sha256",
    "min_structural_distance",
    "run_offline_mutator_pass",
    "structural_distance",
]


def input_sha256(data: bytes) -> str:
    """SHA-256 of raw input bytes — the identity of a fuzz input.

    Corpus dedup is byte-exact: two inputs are the same seed iff their raw
    bytes hash equal. No filename, length or ft proxy is used for identity.
    """
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Failure classification
# ---------------------------------------------------------------------------


class FailureKind(str, Enum):
    """Generation failure categories called out in section 4.E.

    Mutator output that does not raise and does not match any category is a
    normal candidate (returns ``None`` from the classifier).
    """

    SYNTAX_ERROR = "syntax_error"      # mutator output failed the target grammar
    LENGTH_TRUNCATED = "length_truncated"  # mutator output exceeded the size cap
    RUNTIME_EXCEPTION = "runtime_exception"  # mutate() raised unexpectedly
    NO_CHANGE = "no_change"             # output == parent (zero structural change)


# Grammar-level errors a mutator script commonly raises when its re-serialization
# is broken. Imported lazily-tolerant: anything matching here is a SYNTAX_ERROR;
# every other exception is a RUNTIME_EXCEPTION.
_SYNTAX_ERROR_TYPES: tuple[type[Exception], ...] = (
    SyntaxError,
    json.JSONDecodeError,
    ValueError,
)


@dataclass(frozen=True, slots=True)
class FailureRecord:
    """One classified generation failure during the bounded repair budget."""

    parent_hash: str
    attempt: int
    kind: FailureKind
    detail: str


def classify_mutation_output(
    *,
    parent: bytes,
    out: bytes | None,
    exc: Exception | None,
    max_seed_bytes: int,
) -> FailureKind | None:
    """Classify one mutation attempt; ``None`` means "normal candidate".

    Order matters: an exception wins over the bytes; ``out == parent`` is a
    no-change even if the parent itself is over the size cap; an over-cap
    output is LENGTH_TRUNCATED (the caller truncates it, it is still probed —
    truncation is a soft failure, not a rejection).
    """
    if exc is not None:
        if isinstance(exc, _SYNTAX_ERROR_TYPES):
            return FailureKind.SYNTAX_ERROR
        return FailureKind.RUNTIME_EXCEPTION
    if out is None:
        return FailureKind.RUNTIME_EXCEPTION
    if out == parent:
        return FailureKind.NO_CHANGE
    if len(out) > max_seed_bytes:
        return FailureKind.LENGTH_TRUNCATED
    return None


def attempt_mutation(
    *,
    mutate: Callable[[bytes], bytes],
    parent: bytes,
    parent_hash: str,
    max_retries: int,
    max_seed_bytes: int,
) -> tuple[bytes | None, list[FailureRecord], int]:
    """Run ``mutate(parent)`` inside a bounded repair budget.

    Returns ``(out, failures, attempts)``. On total failure ``out`` is
    ``None``. The loop is bounded: at most ``1 + max_retries`` calls, and a
    NO_CHANGE short-circuits further retries (a deterministic mutator cannot
    repair it by repeating). This deliberately does NOT loop forever.
    """
    failures: list[FailureRecord] = []
    attempts = 0
    out: bytes | None = None
    for attempt in range(1, max_retries + 2):
        attempts = attempt
        exc: Exception | None = None
        candidate: bytes | None = None
        try:
            candidate = mutate(parent)
        except Exception as raised:  # noqa: BLE001 - classification below
            exc = raised
        if exc is None and candidate is not None and not isinstance(candidate, (bytes, bytearray)):
            exc = TypeError(f"mutate() returned {type(candidate).__name__}, expected bytes")
            candidate = None
        kind = classify_mutation_output(
            parent=parent,
            out=None if exc is not None else bytes(candidate or b""),
            exc=exc,
            max_seed_bytes=max_seed_bytes,
        )
        if kind is None:
            out = bytes(candidate or b"")[:max_seed_bytes]
            break
        failures.append(
            FailureRecord(
                parent_hash=parent_hash,
                attempt=attempt,
                kind=kind,
                detail=(f"{type(exc).__name__}: {exc}" if exc else kind.value),
            )
        )
        if kind is FailureKind.NO_CHANGE:
            break
    return out, failures, attempts


# ---------------------------------------------------------------------------
# Structural diversity (target-free byte n-gram distance)
# ---------------------------------------------------------------------------


def byte_ngrams(data: bytes, n: int = 2) -> frozenset[bytes]:
    """Byte n-gram set used for structural distance.

    Deliberately target-agnostic: it only measures whether the candidate's
    byte structure overlaps the existing corpus, which is what "structurally
    diverse" means at the offline layer. It is NOT a claim of precise
    reachability; a name/heuristic filter can never be one.
    """
    if len(data) < n:
        return frozenset([data]) if data else frozenset()
    return frozenset(data[i : i + n] for i in range(len(data) - n + 1))


def structural_distance(a: bytes, b: bytes) -> float:
    """1 - Jaccard(byte bigrams) in [0, 1]; 0 = identical structure, 1 = disjoint."""
    ga, gb = byte_ngrams(a), byte_ngrams(b)
    if not ga and not gb:
        return 0.0
    union = len(ga | gb)
    if union == 0:
        return 0.0
    return 1.0 - (len(ga & gb) / union)


# ---------------------------------------------------------------------------
# Probe observation (injected adapter)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ProbeCost:
    """Everything a probe cost, booked on the same run as the crash."""

    probes: int
    wall_seconds: float
    ft: int | None  # libFuzzer feature count, when the adapter provides it


@dataclass(frozen=True, slots=True)
class ProbeObservation:
    """What one probe of one candidate input observed.

    ``coverage_after`` is the full feature set the input exercised; the delta
    against the accumulated-corpus baseline is computed as a set difference,
    so the keep decision is never fooled by ft wiggle.
    """

    accepted: bool            # target ran normally; input was NOT format-rejected
    format_rejected: bool
    coverage_after: frozenset[str]
    coverage_before: frozenset[str] = frozenset()
    path_hits: tuple[str, ...] = ()  # target entry/symbols this input actually reached
    crashed: bool = False
    crash_signature: str | None = None
    cost: ProbeCost = ProbeCost(0, 0.0, None)

    @property
    def coverage_delta(self) -> frozenset[str]:
        """New features this input contributes beyond the corpus baseline."""
        return self.coverage_after - self.coverage_before


# ---------------------------------------------------------------------------
# Multi-criterion keep decision
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class KeepDecision:
    keep: bool
    reasons: tuple[str, ...]


def min_structural_distance(data: bytes, entries: Iterable[bytes]) -> float:
    """Closest structural neighbor in the existing corpus (1.0 if corpus empty)."""
    distances = [structural_distance(data, e) for e in entries]
    if not distances:
        return 1.0
    return min(distances)


def decide_keep(
    obs: ProbeObservation,
    *,
    candidate: bytes,
    corpus_seeds: Iterable[bytes],
    diversity_threshold: float,
) -> KeepDecision:
    """Multi-criterion survival (section 4.E replaces single-ft survival).

    Criteria, in order:
      1. Acceptability gate: format-rejected / not accepted -> reject outright.
      2. Measurable coverage delta -> KEEP (real new coverage, the strongest
         evidence; ft itself is never compared across runs).
      3. Else: structurally distant from the whole corpus AND reached a real
         target path -> KEEP as exploration.
      4. Otherwise reject: no coverage gain, no path hit, or near-duplicate
         structure. A no-change mutation has empty delta, empty/low diversity
         and is rejected here.
    """
    if obs.format_rejected or not obs.accepted:
        return KeepDecision(False, ("format_rejected",))
    delta = obs.coverage_delta
    if delta:
        return KeepDecision(
            True, ("coverage_delta", f"coverage_delta={len(delta)}")
        )
    dist = min_structural_distance(candidate, corpus_seeds)
    if dist >= diversity_threshold and obs.path_hits:
        return KeepDecision(
            True,
            (
                "structural_diversity",
                f"distance={dist:.3f}",
                f"path_hits={len(obs.path_hits)}",
            ),
        )
    reasons: list[str] = ["no_coverage_gain"]
    if not obs.path_hits:
        reasons.append("no_path_hit")
    else:
        reasons.append("low_diversity")
    reasons.append(f"distance={dist:.3f}")
    return KeepDecision(False, tuple(reasons))


# ---------------------------------------------------------------------------
# Accumulating corpus store
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class CorpusEntry:
    data: bytes
    parent_hash: str | None
    round_added: int
    productive: bool  # ever contributed new coverage (an "effective ancestor")
    coverage_after: frozenset[str] = frozenset()


class CorpusStore:
    """SHA-256-deduplicated, ACCUMULATING corpus.

    Old seeds are never removed or replaced by a probe result. New candidates
    are merged in only after dedup. ``effective_ancestors`` are the seeds that
    have actually contributed new coverage at least once; the next round's
    probe baseline is the union of their coverage (plus everything else kept).
    """

    def __init__(self, *, diversity_threshold: float = 0.15, max_seed_bytes: int = 65536):
        self.diversity_threshold = diversity_threshold
        self.max_seed_bytes = max_seed_bytes
        self._entries: dict[str, CorpusEntry] = {}

    def __len__(self) -> int:
        return len(self._entries)

    def has(self, input_hash: str) -> bool:
        return input_hash in self._entries

    def get(self, input_hash: str) -> CorpusEntry | None:
        return self._entries.get(input_hash)

    def hashes(self) -> tuple[str, ...]:
        return tuple(self._entries)

    def entries(self) -> tuple[CorpusEntry, ...]:
        return tuple(self._entries.values())

    def seed_bytes(self) -> tuple[bytes, ...]:
        return tuple(e.data for e in self._entries.values())

    def load_existing(self, seeds: Iterable[bytes], *, productive: bool = True) -> int:
        """Pre-load the old corpus (previous survivors / extra_seeds) as the
        accumulation baseline. Existing seeds are kept, not replaced.

        Returns how many bytes blobs were actually added (already-present
        hashes are skipped).
        """
        added = 0
        for data in seeds:
            if not isinstance(data, (bytes, bytearray)) or not data:
                continue
            blob = bytes(data)[: self.max_seed_bytes]
            h = input_sha256(blob)
            if h not in self._entries:
                self._entries[h] = CorpusEntry(
                    data=blob, parent_hash=None, round_added=0, productive=productive
                )
                added += 1
        return added

    def add_candidate(
        self,
        data: bytes,
        *,
        parent_hash: str | None,
        round_no: int,
        productive: bool,
        coverage_after: frozenset[str],
    ) -> bool:
        """Merge a surviving candidate. Returns False when its hash is already
        in the corpus (dedup hit — do NOT double-keep)."""
        h = input_sha256(data)
        if h in self._entries:
            return False
        self._entries[h] = CorpusEntry(
            data=data,
            parent_hash=parent_hash,
            round_added=round_no,
            productive=productive,
            coverage_after=coverage_after,
        )
        return True

    def note_coverage(
        self, input_hash: str, coverage: frozenset[str], *, productive: bool = True
    ) -> None:
        """Record observed coverage for an already-stored seed (e.g. a probe
        run over a pre-loaded baseline). No-op when the hash is unknown."""
        entry = self._entries.get(input_hash)
        if entry is None:
            return
        self._entries[input_hash] = replace(
            entry,
            coverage_after=frozenset(entry.coverage_after) | coverage,
            productive=entry.productive or productive,
        )

    def effective_ancestors(self) -> tuple[CorpusEntry, ...]:
        """Seeds that once contributed new coverage — the "effective parents"
        the next round mutates from and probes against."""
        return tuple(e for e in self._entries.values() if e.productive)

    def coverage_union(self) -> frozenset[str]:
        """Baseline coverage = union of every kept seed's observed features."""
        out: set[str] = set()
        for e in self._entries.values():
            out |= set(e.coverage_after)
        return frozenset(out)

    def digest(self) -> str:
        """Order-independent fingerprint of the whole accumulating corpus."""
        h = hashlib.sha256()
        for hh in sorted(self._entries):
            h.update(hh.encode("ascii"))
            h.update(b"\0")
        return h.hexdigest()[:16]


# ---------------------------------------------------------------------------
# Replayable trace (appended at the decision boundary, never backfilled)
# ---------------------------------------------------------------------------


class MutatorTraceWriter:
    """Append-only JSONL trace of the offline mutator pass.

    One JSON object per line, flushed immediately. Events are written WHEN
    THE DECISION IS MADE (generation, probe, keep/reject), so the trace is a
    real decision log — contrast with ``seed_loop_evolve.py``'s
    ``decision_trace.json``, which is built afterwards from finished results
    (its run_id carries ``backfill``).
    """

    def __init__(self, path: str | Path, *, run_id: str, meta: dict | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("w", encoding="utf-8", newline="\n")
        self._closed = False
        self.event("run_start", run_id=run_id, meta=dict(meta or {}))

    def event(self, event: str, **fields: object) -> None:
        if self._closed:
            raise RuntimeError("trace writer already closed")
        rec: dict[str, object] = {
            "event": event,
            "run_id": fields.pop("run_id", None),
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        }
        rec.update(fields)
        self._fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True, default=str))
        self._fh.write("\n")
        self._fh.flush()

    def close(self, **summary: object) -> None:
        self.event("run_end", **summary)
        self._fh.close()
        self._closed = True

    def __enter__(self) -> "MutatorTraceWriter":
        return self

    def __exit__(self, *exc: object) -> None:
        if not self._closed:
            self.close(note="closed by context manager")


# ---------------------------------------------------------------------------
# Offline pass orchestration
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OfflinePassReport:
    round_no: int
    parents: int
    candidates_probed: int
    duplicates_rejected: int
    kept: int
    rejected: int
    failures: dict[str, int] = field(default_factory=dict)
    crashes: int = 0
    total_probes: int = 0
    total_wall_seconds: float = 0.0
    corpus_digest_after: str = ""


# A probe adapter: (candidate bytes, baseline coverage set) -> observation.
# Implemented by the caller (libFuzzer runner in real life, a fake in tests).
ProbeFn = Callable[[bytes, frozenset[str]], ProbeObservation]


def run_offline_mutator_pass(
    *,
    store: CorpusStore,
    parents: Iterable[bytes],
    mutate: Callable[[bytes], bytes],
    probe: ProbeFn,
    writer: MutatorTraceWriter,
    observation_prompt: str,
    round_no: int = 1,
    max_retries: int = 2,
    run_id: str = "offline-mutator",
) -> OfflinePassReport:
    """One offline structural-mutation round against an ACCUMULATING corpus.

    For each parent seed: bounded-repair mutate -> SHA-256 dedup -> probe
    against the corpus baseline -> multi-criterion keep -> append trace event.
    Old corpus seeds stay; surviving candidates are merged in.
    """
    failure_counts: dict[str, int] = {}
    n_parents = 0
    n_probed = 0
    n_dup = 0
    n_kept = 0
    n_rejected = 0
    n_crashes = 0
    total_probes = 0
    total_wall = 0.0

    for parent in parents:
        n_parents += 1
        parent_hash = input_sha256(parent)

        # 1. Bounded-repair generation.
        out, failures, attempts = attempt_mutation(
            mutate=mutate,
            parent=parent,
            parent_hash=parent_hash,
            max_retries=max_retries,
            max_seed_bytes=store.max_seed_bytes,
        )
        for fr in failures:
            failure_counts[fr.kind.value] = failure_counts.get(fr.kind.value, 0) + 1
            writer.event(
                "mutation_failed",
                run_id=run_id,
                round_no=round_no,
                parent_input_hash=parent_hash,
                failure_kind=fr.kind.value,
                attempt=fr.attempt,
                detail=fr.detail,
                observation_prompt=observation_prompt,
            )
        if out is None:
            writer.event(
                "mutation_aborted",
                run_id=run_id,
                round_no=round_no,
                parent_input_hash=parent_hash,
                attempts=attempts,
                observation_prompt=observation_prompt,
            )
            continue

        candidate_hash = input_sha256(out)

        # 2. Dedup: same-byte input is never kept twice.
        if store.has(candidate_hash):
            n_dup += 1
            writer.event(
                "duplicate_rejected",
                run_id=run_id,
                round_no=round_no,
                parent_input_hash=parent_hash,
                input_hash=candidate_hash,
                observation_prompt=observation_prompt,
                reason="sha256_already_in_corpus",
            )
            continue

        # 3. Probe against the accumulated baseline (old extra_seeds included).
        baseline = store.coverage_union()
        t0 = time.perf_counter()
        obs = probe(out, baseline)
        wall = time.perf_counter() - t0
        total_probes += obs.cost.probes or 1
        total_wall += max(wall, obs.cost.wall_seconds)
        n_probed += 1
        if obs.crashed:
            n_crashes += 1
        delta = sorted(obs.coverage_delta)
        writer.event(
            "probed",
            run_id=run_id,
            round_no=round_no,
            parent_input_hash=parent_hash,
            input_hash=candidate_hash,
            accepted=obs.accepted,
            format_rejected=obs.format_rejected,
            coverage_before=sorted(baseline),
            coverage_after=sorted(obs.coverage_after),
            coverage_delta=delta,
            path_hits=list(obs.path_hits),
            crashed=obs.crashed,
            crash_signature=obs.crash_signature,
            cost={
                "probes": obs.cost.probes or 1,
                "wall_seconds": round(max(wall, obs.cost.wall_seconds), 6),
                "ft": obs.cost.ft,
            },
            observation_prompt=observation_prompt,
        )

        # 4. Multi-criterion keep.
        decision = decide_keep(
            obs,
            candidate=out,
            corpus_seeds=store.seed_bytes(),
            diversity_threshold=store.diversity_threshold,
        )
        if decision.keep:
            merged = store.add_candidate(
                out,
                parent_hash=parent_hash,
                round_no=round_no,
                productive=bool(obs.coverage_delta),
                coverage_after=obs.coverage_after,
            )
            if merged:
                n_kept += 1
                writer.event(
                    "seed_kept",
                    run_id=run_id,
                    round_no=round_no,
                    parent_input_hash=parent_hash,
                    input_hash=candidate_hash,
                    reasons=list(decision.reasons),
                    coverage_delta=delta,
                    crashed=obs.crashed,
                    observation_prompt=observation_prompt,
                )
            else:
                # Race-free dedup double-check (should already be filtered at
                # step 2, but add_candidate is the source of truth).
                n_dup += 1
        else:
            n_rejected += 1
            writer.event(
                "seed_rejected",
                run_id=run_id,
                round_no=round_no,
                parent_input_hash=parent_hash,
                input_hash=candidate_hash,
                reasons=list(decision.reasons),
                coverage_delta=delta,
                observation_prompt=observation_prompt,
            )

    return OfflinePassReport(
        round_no=round_no,
        parents=n_parents,
        candidates_probed=n_probed,
        duplicates_rejected=n_dup,
        kept=n_kept,
        rejected=n_rejected,
        failures=dict(failure_counts),
        crashes=n_crashes,
        total_probes=total_probes,
        total_wall_seconds=round(total_wall, 6),
        corpus_digest_after=store.digest(),
    )
