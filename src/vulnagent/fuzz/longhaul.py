"""Long-haul (hours-to-days) fuzz campaign planner and command builder.

This module is the PLANNER half of long-running fuzzing. It constructs the
libFuzzer command lines, splits a multi-hour budget into resumable chunks,
drives checkpoint/resume over :class:`~vulnagent.fuzz.longhaul_checkpoint.LonghaulCheckpoint`,
and decides, after each chunk, whether to continue, merge the corpus, checkpoint
or stop.

HONEST SCOPE BOUNDARY (do not overclaim):

* This module NEVER runs docker, never invokes the fuzzer, never contacts the
  network. It returns command strings and pure decisions. The integration layer
  (``automation/episode_runner.py`` / campaign loop) is what actually executes
  them. This keeps every rule here deterministically unit-testable.
* It REUSES :class:`LonghaulCheckpoint` / :class:`RuntimeState` for atomic,
  identity-verified persistence; it does not fork a second checkpoint format.
* clang-18-specific flags (``-entropic``) are OPT-IN through
  :attr:`LonghaulPlan.entropic` and default OFF so an older libFuzzer that does
  not recognise them cannot fail the whole run. The integration layer probes
  the target's libFuzzer once and disables the flag if it rejects it.

libFuzzer corpus-dir contract used here (critical, easy to get backwards):

    ``binary <WRITABLE-corpus-dir> <read-only-seed-dir> ...``

The FIRST positional corpus directory is the one libFuzzer writes new units
back into. Every later directory is a read-only seed corpus. So the writable
working corpus MUST come first; the on-disk seed set is passed second and is
never mutated.
"""

from __future__ import annotations

import math
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from vulnagent.fuzz.longhaul_checkpoint import LonghaulCheckpoint, RuntimeState

__all__ = [
    "LonghaulPlan",
    "Chunk",
    "ChunkDecision",
    "ChunkOutcome",
    "FinalStats",
    "ResumeResult",
    "plan_chunks",
    "build_libfuzzer_cmd",
    "build_merge_cmd",
    "build_minimize_crash_cmd",
    "parse_final_stats",
    "list_crash_files",
    "checkpoint_state",
    "resume_plan",
    "plan_after_chunk",
]


# ---------------------------------------------------------------------------
# Plan / chunk / decision types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LonghaulPlan:
    """A declarative, self-consistent description of one long fuzz campaign.

    ``total_seconds`` may be arbitrarily large (hours/days; nothing here caps it
    at the old 3600s smoke limit). ``chunk_seconds`` is the per-block duration
    that can be interrupted and resumed. Paths are container (POSIX) paths.
    """

    total_seconds: int
    chunk_seconds: int = 1200
    #: checkpoint after this many chunks (1 = after every chunk).
    checkpoint_every_chunks: int = 1
    #: run a corpus merge/dedup after this many chunks (and always after the last).
    merge_every_chunks: int = 3
    working_corpus_dir: str = "/workspace/corpus"
    seed_corpus_dir: str = "/workspace/seeds"
    crash_dir: str = "/workspace/crashes"
    #: number of ``-fork`` children for continued crash discovery. Small on
    #: resource-limited hosts (ASan parallel workers are memory-heavy).
    jobs: int = 2
    #: default ON: value-profile features make the coverage signal finer.
    use_value_profile: bool = True
    #: OPT-IN, default OFF. clang-18 libFuzzer supports entropic scheduling;
    #: older builds reject the flag, so the caller probes and disables on reject.
    entropic: bool = False
    max_len: int | None = None
    dict_path: str | None = None
    #: add ``-detect_leaks=0`` so a leak report does not abort a long campaign.
    detect_leaks_off: bool = True
    #: consecutive flat chunks (no coverage delta, no new units, no crash)
    #: before the planner declares stop-no-progress.
    stall_chunks: int = 3

    def __post_init__(self) -> None:
        if isinstance(self.total_seconds, bool) or not isinstance(self.total_seconds, int):
            raise ValueError("total_seconds must be an integer number of seconds")
        if self.total_seconds <= 0:
            raise ValueError("total_seconds must be positive")
        if isinstance(self.chunk_seconds, bool) or not isinstance(self.chunk_seconds, int):
            raise ValueError("chunk_seconds must be an integer number of seconds")
        if self.chunk_seconds <= 0:
            raise ValueError("chunk_seconds must be positive")
        if self.chunk_seconds > self.total_seconds:
            raise ValueError("chunk_seconds must not exceed total_seconds")
        if self.merge_every_chunks <= 0:
            raise ValueError("merge_every_chunks must be positive")
        if self.stall_chunks <= 0:
            raise ValueError("stall_chunks must be positive")
        if self.jobs <= 0:
            raise ValueError("jobs must be positive")


@dataclass(frozen=True, slots=True)
class Chunk:
    """One resumable block of the campaign clock."""

    index: int
    start_seconds: int
    end_seconds: int
    duration_seconds: int
    do_checkpoint: bool = True
    do_merge: bool = False


#: ChunkDecision.kind values.
DECISION_CONTINUE = "continue"
DECISION_MERGE = "merge"
DECISION_CHECKPOINT = "checkpoint"
DECISION_STOP_BUDGET = "stop_budget_exhausted"
DECISION_STOP_NO_PROGRESS = "stop_no_progress"


@dataclass(frozen=True, slots=True)
class ChunkDecision:
    """What the campaign should do after finishing one chunk."""

    kind: str
    reason: str
    remaining_seconds: int
    #: flat chunks observed so far (carried forward by the caller).
    consecutive_flat: int = 0


@dataclass(frozen=True, slots=True)
class ChunkOutcome:
    """Measured result of one executed chunk, fed back to the planner."""

    index: int
    spent_seconds: int
    coverage_before: int | None
    coverage_after: int | None
    new_crashes: int = 0
    new_corpus_units: int = 0
    execs_per_sec: int | None = None


@dataclass(frozen=True, slots=True)
class FinalStats:
    """The handful of libFuzzer final numbers we reason about."""

    executed_units: int | None
    execs_per_sec: int | None
    corpus_entries: int | None
    corpus_bytes: int | None
    edges: int | None
    features: int | None


@dataclass(frozen=True, slots=True)
class ResumeResult:
    """What was recovered from a checkpoint, plus the remaining-work plan."""

    run_id: str
    chunk_index: int
    spent_seconds: int
    remaining_seconds: int
    coverage_count: int
    corpus_files: tuple[str, ...]
    crash_files: tuple[str, ...]
    needs_merge: bool
    remaining_chunks: tuple[Chunk, ...]


# ---------------------------------------------------------------------------
# Chunk splitting
# ---------------------------------------------------------------------------


def plan_chunks(
    total_seconds: int,
    chunk_seconds: int,
    *,
    merge_every: int = 3,
) -> list[Chunk]:
    """Split an arbitrary-size budget into resumable chunks.

    Validates illegal budgets (0, negative, chunk > total). Every chunk
    checkpoints; a merge is scheduled every ``merge_every`` chunks and always
    after the final chunk.
    """
    if isinstance(total_seconds, bool) or not isinstance(total_seconds, int):
        raise ValueError("total_seconds must be an integer number of seconds")
    if total_seconds <= 0:
        raise ValueError("total_seconds must be positive")
    if isinstance(chunk_seconds, bool) or not isinstance(chunk_seconds, int):
        raise ValueError("chunk_seconds must be an integer number of seconds")
    if chunk_seconds <= 0:
        raise ValueError("chunk_seconds must be positive")
    if chunk_seconds > total_seconds:
        raise ValueError("chunk_seconds must not exceed total_seconds")
    if merge_every <= 0:
        raise ValueError("merge_every must be positive")

    n = math.ceil(total_seconds / chunk_seconds)
    chunks: list[Chunk] = []
    for i in range(n):
        start = i * chunk_seconds
        end = min((i + 1) * chunk_seconds, total_seconds)
        do_merge = ((i + 1) % merge_every == 0) or (i == n - 1)
        chunks.append(
            Chunk(
                index=i,
                start_seconds=start,
                end_seconds=end,
                duration_seconds=end - start,
                do_checkpoint=True,
                do_merge=do_merge,
            )
        )
    return chunks


# ---------------------------------------------------------------------------
# Command construction
# ---------------------------------------------------------------------------


def _quote(path: str) -> str:
    return shlex.quote(path)


def _with_trailing_sep(path: str) -> str:
    return path if path.endswith("/") else path + "/"


def build_libfuzzer_cmd(
    plan: LonghaulPlan,
    *,
    binary: str,
    seed_corpus_dir: str,
    working_corpus_dir: str,
    crash_dir: str,
    chunk_seconds: int | None = None,
    resume: bool = False,
) -> str:
    """Build one sh-executable libFuzzer invocation for a single chunk.

    Corpus order: the WRITABLE working corpus is positional #1; the read-only
    seed corpus is positional #2 on a fresh start. On ``resume`` the working
    corpus already holds the persisted/merged seeds, so only the working
    directory is passed (it is writable and first either way).
    """
    secs = chunk_seconds if chunk_seconds is not None else plan.chunk_seconds
    if secs <= 0:
        raise ValueError("chunk_seconds must be positive")

    parts: list[str] = [_quote(binary)]
    # Working corpus FIRST (writable). Seed corpus second (read-only) only on a
    # fresh bootstrap; a resumed run continues from the persisted working dir.
    parts.append(_quote(_with_trailing_sep(working_corpus_dir)))
    if not resume:
        parts.append(_quote(_with_trailing_sep(seed_corpus_dir)))

    parts.append(f"-max_total_time={int(secs)}")
    parts.append("-print_final_stats=1")

    if plan.use_value_profile:
        parts.append("-use_value_profile=1")

    # Opt-in entropic scheduling. Default OFF: if the target's libFuzzer does
    # not recognise these flags the whole run dies, so the integration layer
    # probes once and sets plan.entropic=False on rejection (the "degraded"
    # command is simply this builder with entropic=False).
    if plan.entropic:
        parts.append("-entropic=1")
        parts.append("-entropic_power_schedule=1")

    # Continued crash discovery: fork N children; when one crashes the others
    # keep going and libFuzzer does not stop at the first finding. N is small
    # because ASan workers hold a lot of RSS.
    parts.append(f"-fork={int(plan.jobs)}")

    if plan.dict_path:
        parts.append(f"-dict={_quote(plan.dict_path)}")
    if plan.max_len:
        parts.append(f"-max_len={int(plan.max_len)}")

    parts.append("-handle_segv=1")
    parts.append("-handle_abort=1")
    parts.append("-handle_bus=1")
    if plan.detect_leaks_off:
        parts.append("-detect_leaks=0")

    # artifact_prefix MUST end in a path separator or libFuzzer concatenates the
    # crash name onto the dir name.
    parts.append(f"-artifact_prefix={_quote(_with_trailing_sep(crash_dir))}")

    return " ".join(parts)


def build_merge_cmd(
    binary: str,
    working_corpus: str,
    seed_corpus: str,
) -> str:
    """Build ``binary -merge=1 <working> <seed>`` to dedupe/minimise the corpus.

    libFuzzer's merge mode writes coverage-increasing units into the FIRST
    directory and reads the rest as read-only inputs. Passing the writable
    working corpus first keeps the minimised result there while the read-only
    seed corpus supplies candidates. This must NOT be pointed at a single
    corpus directory.
    """
    return " ".join(
        [
            _quote(binary),
            "-merge=1",
            _quote(_with_trailing_sep(working_corpus)),
            _quote(_with_trailing_sep(seed_corpus)),
        ]
    )


def build_minimize_crash_cmd(
    binary: str,
    crashfile: str,
    *,
    crash_out_dir: str,
    max_total_time: int = 600,
) -> str:
    """Build ``binary -minimize_crash=1 <crashfile>``.

    DIFFERENT directory contract from merge: ``-minimize_crash`` takes the single
    crash input as a positional file, NOT corpus directories. The reduced input
    is written under ``crash_out_dir`` via ``-artifact_prefix``.
    """
    if max_total_time <= 0:
        raise ValueError("max_total_time must be positive")
    return " ".join(
        [
            _quote(binary),
            "-minimize_crash=1",
            f"-max_total_time={int(max_total_time)}",
            f"-artifact_prefix={_quote(_with_trailing_sep(crash_out_dir))}",
            _quote(crashfile),
        ]
    )


# ---------------------------------------------------------------------------
# Stat / crash parsing (pure; coverage "new edges" come from the caller)
# ---------------------------------------------------------------------------


def parse_final_stats(text: str) -> FinalStats:
    """Parse a libFuzzer final-stats / pulse block into honest numbers.

    Missing measurements degrade to ``None`` (never to 0). New-edge counting is
    the integration layer's job (it re-runs the corpus against the coverage
    binary); this parser only extracts the exec/corpus/edges figures libFuzzer
    actually printed.
    """
    text = text or ""

    def _first(pattern: str) -> int | None:
        m = re.search(pattern, text)
        return int(m.group(1)) if m else None

    executed = _first(r"stat::number_of_executed_units:\s*(\d+)")
    if executed is None:
        # pulse form: "#12345 pulse: ... exec/s: 890"
        m = re.search(r"#(\d+)\s+(?:INITED|DONE|pulse)", text)
        executed = int(m.group(1)) if m else None

    execs_per_sec = _first(r"stat::executed_per_sec:\s*(\d+)")
    if execs_per_sec is None:
        m = re.search(r"exec/s:\s*(\d+)", text)
        execs_per_sec = int(m.group(1)) if m else None

    corpus_entries = _first(r"stat::corpus_size:\s*(\d+)")
    if corpus_entries is None:
        m = re.search(r"corp:\s*(\d+)", text)
        corpus_entries = int(m.group(1)) if m else None

    corpus_bytes = None
    m = re.search(r"corp:\s*\d+/(\d+)b", text)
    if m:
        corpus_bytes = int(m.group(1))

    edges = None
    features = None
    m = re.search(r"cov:\s*(\d+)\s+ft:\s*(\d+)", text)
    if m:
        edges = int(m.group(1))
        features = int(m.group(2))

    return FinalStats(
        executed_units=executed,
        execs_per_sec=execs_per_sec,
        corpus_entries=corpus_entries,
        corpus_bytes=corpus_bytes,
        edges=edges,
        features=features,
    )


def list_crash_files(crash_dir: str | Path) -> list[str]:
    """Enumerate ``crash-*`` artifact names in a directory. Empty if absent."""
    d = Path(crash_dir)
    if not d.is_dir():
        return []
    return sorted(p.name for p in d.iterdir() if p.is_file() and p.name.startswith("crash-"))


# ---------------------------------------------------------------------------
# Checkpoint / resume (reuses LonghaulCheckpoint; never forks a new format)
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def checkpoint_state(
    checkpoint: LonghaulCheckpoint,
    *,
    run_id: str,
    checkpoint_path: str,
    working_corpus_dir: str | Path,
    crash_dir: str | Path,
    spent_seconds: int,
    coverage_count: int,
    chunk_index: int,
    new_crashes: list[str] | None = None,
) -> RuntimeState:
    """Snapshot corpus (file + sha), crash list, budget and coverage to disk.

    The persisted working corpus and crash dir live on the mounted workspace,
    so they survive container restarts; the checkpoint binds them to ``run_id``.
    """
    corpus_entries: list[str] = []
    wd = Path(working_corpus_dir)
    if wd.is_dir():
        for p in sorted(wd.iterdir()):
            if p.is_file():
                corpus_entries.append(f"{_sha256_file(p)}:{p.name}")

    crash_files = list_crash_files(crash_dir)

    state = RuntimeState(
        run_id=run_id,
        corpus=corpus_entries,
        coverage={str(coverage_count)},
        candidates=[{"crashes": crash_files, "new_crashes": list(new_crashes or [])}],
        budget_used={
            "seconds": int(spent_seconds),
            "coverage_count": int(coverage_count),
            "crash_count": len(crash_files),
        },
        round_id=int(chunk_index),
    )
    checkpoint.save(state, checkpoint_path)
    return state


def resume_plan(
    checkpoint: LonghaulCheckpoint,
    *,
    run_id: str,
    checkpoint_path: str,
    total_seconds: int,
    chunk_seconds: int,
    merge_every_chunks: int = 3,
) -> ResumeResult | None:
    """Load a checkpoint and compute remaining work.

    Returns ``None`` when the checkpoint is missing OR when its ``run_id`` does
    not match (source/harness/build changed — refuse to resume a different run).
    """
    if total_seconds <= 0 or chunk_seconds <= 0:
        raise ValueError("total_seconds and chunk_seconds must be positive")
    loaded = checkpoint.load(checkpoint_path, expected_run_id=run_id)
    if loaded is None:
        return None

    spent = int(loaded.budget_used.get("seconds", 0))
    coverage_count = int(loaded.budget_used.get("coverage_count", 0))
    remaining = max(0, total_seconds - spent)
    remaining_chunks: tuple[Chunk, ...] = ()
    needs_merge = False
    if remaining > 0:
        remaining_chunks = tuple(
            plan_chunks(remaining, chunk_seconds, merge_every=merge_every_chunks)
        )
        # After a resume we always want one merge to fold the persisted working
        # corpus against the seed baseline before continuing to mutate.
        needs_merge = True

    crash_files: list[str] = []
    if loaded.candidates:
        crash_files = list(loaded.candidates[0].get("crashes", []))

    return ResumeResult(
        run_id=loaded.run_id,
        chunk_index=int(loaded.round_id),
        spent_seconds=spent,
        remaining_seconds=remaining,
        coverage_count=coverage_count,
        corpus_files=tuple(loaded.corpus),
        crash_files=tuple(crash_files),
        needs_merge=needs_merge,
        remaining_chunks=remaining_chunks,
    )


# ---------------------------------------------------------------------------
# Post-chunk decision
# ---------------------------------------------------------------------------


def plan_after_chunk(
    outcome: ChunkOutcome,
    plan: LonghaulPlan,
    *,
    total_seconds: int | None = None,
    consecutive_flat: int = 0,
) -> ChunkDecision:
    """Decide next action after one chunk finishes.

    Order: budget-exhausted -> no-progress stall -> scheduled merge -> continue.
    """
    total = total_seconds if total_seconds is not None else plan.total_seconds
    remaining = max(0, total - outcome.spent_seconds)

    if remaining <= 0:
        return ChunkDecision(
            kind=DECISION_STOP_BUDGET,
            reason="campaign budget exhausted",
            remaining_seconds=0,
            consecutive_flat=consecutive_flat,
        )

    # Progress? Coverage moved, new corpus units added, or a crash found.
    coverage_moved = (
        outcome.coverage_before is not None
        and outcome.coverage_after is not None
        and outcome.coverage_after > outcome.coverage_before
    )
    progressed = bool(coverage_moved or outcome.new_crashes > 0 or outcome.new_corpus_units > 0)

    if progressed:
        flat = 0
    else:
        flat = consecutive_flat + 1

    if flat >= plan.stall_chunks:
        return ChunkDecision(
            kind=DECISION_STOP_NO_PROGRESS,
            reason=f"no coverage/corpus/crash gain for {flat} consecutive chunks",
            remaining_seconds=remaining,
            consecutive_flat=flat,
        )

    # Scheduled merge boundary? (chunk index starts at 0; the (index+1)-th block)
    if (outcome.index + 1) % plan.merge_every_chunks == 0:
        return ChunkDecision(
            kind=DECISION_MERGE,
            reason=f"scheduled corpus merge after chunk {outcome.index}",
            remaining_seconds=remaining,
            consecutive_flat=flat,
        )

    return ChunkDecision(
        kind=DECISION_CONTINUE,
        reason="continuing",
        remaining_seconds=remaining,
        consecutive_flat=flat,
    )
