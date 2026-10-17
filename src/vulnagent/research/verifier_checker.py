"""Stage P0-7: independent verifier fail-closed checks (roadmap 2026-10-14 P0-7).

The internal gate used to check whether a field *existed*. This verifier
actually re-checks the evidence against the on-disk snapshot: file exists,
sha256 matches, line number in range. If anything is missing/wrong, it fails
closed — it never lets a candidate through on a model boolean alone.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

__all__ = ["EvidenceRef", "VerifierCheckResult", "verify_evidence_refs"]


def _sha256_16(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    file: str
    line: int | None
    source_hash: str


@dataclass(frozen=True, slots=True)
class VerifierCheckResult:
    ok: bool
    failures: tuple[str, ...] = ()


def verify_evidence_refs(refs: list[EvidenceRef], root: str | Path) -> VerifierCheckResult:
    """Re-check each evidence ref against the snapshot under ``root``.

    Fails closed:
      * Empty refs list is rejected (no evidence = no confirmation).
      * Missing source_hash is rejected (cannot verify integrity).
      * Missing line is rejected (cannot locate the exact evidence).
      * Missing file, hash mismatch, or out-of-range line all fail.
    """
    root = Path(root)
    failures: list[str] = []

    if not refs:
        failures.append("no evidence refs provided; cannot confirm without evidence")

    for ref in refs:
        # Required fields must be present.
        if not ref.source_hash:
            failures.append(f"empty source_hash for {ref.file}")
        if ref.line is None:
            failures.append(f"missing line number for {ref.file}")
        if not ref.file:
            failures.append("empty file path in evidence ref")
            continue

        p = root / ref.file
        if not p.is_file():
            failures.append(f"file missing: {ref.file}")
            continue
        actual = _sha256_16(p)
        if ref.source_hash and actual[:16] != ref.source_hash[:16]:
            failures.append(f"hash mismatch: {ref.file} expected={ref.source_hash[:16]} actual={actual[:16]}")
        if ref.line is not None:
            try:
                n_lines = sum(1 for _ in p.open("r", encoding="utf-8", errors="replace"))
            except OSError as exc:
                failures.append(f"unreadable {ref.file}: {exc}")
                continue
            if ref.line < 1 or ref.line > n_lines:
                failures.append(f"line out of range: {ref.file}:{ref.line} (file has {n_lines})")
    return VerifierCheckResult(ok=not failures, failures=tuple(failures))
