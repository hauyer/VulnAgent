"""On-disk, SHA-256-deduplicated ACCUMULATING extra-seed corpus for the LLM
seed loop (high-score guide section 4.E, "structural mutator offline gain").

HONEST SCOPE BOUNDARY (do not overclaim):

This is an OFFLINE structural-corpus accumulator. The host loop materializes a
mutator's transformed bytes into a work dir, runs this accumulator over them,
and then feeds the persistent ``snapshot_dir`` to libFuzzer episodes. It is
NOT the libFuzzer ``LLVMFuzzerCustomMutator`` online in-process callback; no
fuzzer loop invokes this per iteration. Anything built on it must be described
as "offline structural corpus transform", never as an online custom mutator.

The gaps section 4.E called out, and what this fixes:

  * The old ``run_llm_seed_loop.py`` decided survival from ONE independent
    probe's ``ft`` size and then REPLACED the old extra_seeds with the freshly
    mutated dir. ``ft`` wobbles run to run, so that neither attributes the
    new coverage to the mutation nor keeps the previously effective seeds.
  * This accumulator instead MERGES byte-deduped mutated outputs into a
    persistent, append-only ``snapshot_dir``. Old seeds are never deleted or
    replaced: every episode feeds default-seeds + this snapshot dir, so the
    probe baseline always carries the whole accumulated corpus. A surviving
    generation ADDS to the corpus; it does not swap it out.

Identity is byte-exact: two inputs are the same seed iff their raw bytes SHA-256
equal. No filename, length or ``ft`` proxy is used for identity.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from vulnagent.research.mutator_corpus import FailureKind, input_sha256

__all__ = [
    "AccumulationReport",
    "CorpusAccumulator",
    "classify_mutator_script_failure",
    "detect_no_change",
]


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AccumulationReport:
    """What one ``add_batch`` did to the on-disk accumulated corpus.

    ``accepted_hashes`` are brand-new input hashes written to disk this batch;
    ``duplicate_hashes`` are byte-identical to something already accumulated and
    were NOT written again; ``rejected`` pairs a hash with the reason it was
    dropped (empty / non-bytes).
    """

    accepted_hashes: tuple[str, ...]
    duplicate_hashes: tuple[str, ...]
    rejected: tuple[tuple[str, str], ...]
    total_bytes_in: int
    new_bytes_written: int
    cumulative_seeds: int

    @property
    def n_accepted(self) -> int:
        return len(self.accepted_hashes)

    @property
    def n_duplicates(self) -> int:
        return len(self.duplicate_hashes)

    @property
    def n_rejected(self) -> int:
        return len(self.rejected)


# ---------------------------------------------------------------------------
# On-disk accumulating corpus
# ---------------------------------------------------------------------------


class CorpusAccumulator:
    """A persistent, SHA-256-deduplicated, append-only extra-seed directory.

    The corpus lives on disk at ``snapshot_dir``. On construction the directory
    is scanned, so any seeds written by a previous round of the SAME run (or a
    resumed run) are already known and are never rewritten or deleted. Calling
    :meth:`add` / :meth:`add_batch` only ever APPENDS new files.

    This is deliberately the merge-not-replace half of section 4.E: the loop
    points ``extra_seeds`` at ``snapshot_dir`` after every mutation, so old
    generations stay the fuzzer's input baseline and survive.
    """

    def __init__(
        self,
        snapshot_dir: str | Path,
        *,
        max_seed_bytes: int = 65536,
        filename_prefix: str = "extra",
    ) -> None:
        self.snapshot_dir = Path(snapshot_dir)
        self.snapshot_dir.mkdir(parents=True, exist_ok=True)
        self.max_seed_bytes = max_seed_bytes
        self.filename_prefix = filename_prefix
        self._hashes: set[str] = set()
        # Rebuild the dedup set from whatever is already on disk. We never
        # delete these files, so "append-only" holds across runs.
        for f in sorted(self.snapshot_dir.iterdir()):
            if f.is_file():
                self._hashes.add(input_sha256(f.read_bytes()))

    def __len__(self) -> int:
        return len(self._hashes)

    def __contains__(self, input_hash: str) -> bool:
        return input_hash in self._hashes

    def has(self, input_hash: str) -> bool:
        """True when a byte blob with this SHA-256 is already accumulated."""
        return input_hash in self._hashes

    def hashes(self) -> tuple[str, ...]:
        return tuple(self._hashes)

    def _path_for(self, input_hash: str) -> Path:
        # Content-addressed name: a duplicate hash maps to the same path, which
        # makes the whole accumulator idempotent on re-run.
        return self.snapshot_dir / f"{self.filename_prefix}-{input_hash[:16]}.bin"

    def add(self, data: bytes, *, parent_hash: str | None = None) -> tuple[bool, str]:
        """Add one input blob. Returns ``(accepted, reason)``.

        * ``(True, "accepted_new")`` -- new SHA-256, written to disk.
        * ``(False, "duplicate_sha256")`` -- already accumulated, left in place.
        * ``(False, "empty_input")`` / ``(False, "non_bytes")`` -- dropped.

        ``parent_hash`` is accepted for trace provenance but does not change the
        content-addressed identity; the file name is derived from the blob's own
        hash, so two parents mutating to the same bytes collapse to one file.
        """
        del parent_hash  # provenance is tracked by the caller's trace, not the file name
        if not isinstance(data, (bytes, bytearray)):
            return False, "non_bytes"
        blob = bytes(data)[: self.max_seed_bytes]
        if not blob:
            return False, "empty_input"
        input_hash = input_sha256(blob)
        if input_hash in self._hashes:
            return False, "duplicate_sha256"
        self._path_for(input_hash).write_bytes(blob)
        self._hashes.add(input_hash)
        return True, "accepted_new"

    def add_batch(
        self,
        items: Iterable[bytes],
        *,
        parent_hashes: Sequence[str | None] | None = None,
    ) -> AccumulationReport:
        """Dedup-merge a batch of mutated outputs. Never deletes old seeds."""
        accepted: list[str] = []
        duplicates: list[str] = []
        rejected: list[tuple[str, str]] = []
        total_in = 0
        new_bytes = 0
        items = list(items)
        parents: Sequence[str | None] = (
            parent_hashes if parent_hashes is not None else [None] * len(items)
        )
        if len(parents) != len(items):
            raise ValueError(
                f"parent_hashes length {len(parents)} != items length {len(items)}"
            )

        for blob, ph in zip(items, parents):
            if not isinstance(blob, (bytes, bytearray)):
                rejected.append(("", "non_bytes"))
                continue
            clipped = bytes(blob)[: self.max_seed_bytes]
            total_in += len(clipped)
            ok, reason = self.add(clipped, parent_hash=ph)
            digest = input_sha256(clipped)
            if ok:
                accepted.append(digest)
                new_bytes += len(clipped)
            elif reason == "duplicate_sha256":
                duplicates.append(digest)
            else:
                rejected.append((digest, reason))

        return AccumulationReport(
            accepted_hashes=tuple(accepted),
            duplicate_hashes=tuple(duplicates),
            rejected=tuple(rejected),
            total_bytes_in=total_in,
            new_bytes_written=new_bytes,
            cumulative_seeds=len(self),
        )


# ---------------------------------------------------------------------------
# Failure classification (section 4.E, "generate failures classified first")
# ---------------------------------------------------------------------------


#: SyntaxError messages that mean the LLM reply was CUT OFF mid-expression by
#: max_tokens (an unclosed bracket/paren or unterminated string), rather than a
#: genuine grammar mistake. Python 3.13 wording, probed at implementation time.
_TRUNCATION_MARKERS: tuple[str, ...] = (
    "never closed",
    "unterminated",
    "unclosed",
    "eof while parsing",
    "eol while scanning",
)


def detect_no_change(parent: bytes, out: bytes) -> bool:
    """True when the mutator returned its parent byte-for-byte (zero change).

    A no-change mutation contributes no new structure and must never be booked
    as a coverage gain. Because the parent is already in the accumulated corpus,
    such an output is also a SHA-256 duplicate; this helper labels it more
    precisely.
    """
    return bytes(parent) == bytes(out)


def classify_mutator_script_failure(code: str, host_reason: str = "") -> str:
    """Classify a host-rejected LLM ``mutate`` script into one of the four
    section 4.E failure kinds.

    Returns the string value of a :class:`~vulnagent.research.mutator_corpus.FailureKind`:
      * ``length_truncated`` -- the script was cut off mid-expression by
        max_tokens (unclosed bracket/paren or unterminated string);
      * ``syntax_error`` -- a genuine grammar mistake that is NOT a truncation;
      * ``runtime_exception`` -- parsed OK but rejected on policy grounds
        (disallowed import/call, wrong ``mutate`` signature, no ``mutate``),
        which would fail at exec time.

    ``no_change`` is NOT produced here: it is observed at execution time when
    ``mutate(parent) == parent``, and detected by :func:`detect_no_change`.
    """
    try:
        ast.parse(code)
    except SyntaxError as exc:
        msg = (exc.msg or "").lower()
        if any(marker in msg for marker in _TRUNCATION_MARKERS):
            return FailureKind.LENGTH_TRUNCATED.value
        return FailureKind.SYNTAX_ERROR.value
    except Exception:  # pragma: no cover - ast.parse rarely raises non-SyntaxError
        return FailureKind.RUNTIME_EXCEPTION.value
    # It parses cleanly, yet the host AST gate rejected it (disallowed import /
    # call / signature / missing function): that is a would-be exec failure.
    return FailureKind.RUNTIME_EXCEPTION.value
