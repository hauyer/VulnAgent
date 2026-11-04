"""V0.8 Dynamic Confirmation: seed and corpus management.

``SeedGenerator`` derives initial inputs from a candidate's sink/source
shape; ``CorpusManager`` deduplicates and persists fuzz inputs by content
hash.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping

from vulnagent.contracts import VulnerabilityCandidate
from vulnagent.research.content_manifest import sha256_file

#: Schema of the F04.1 corpus manifest this loader accepts.
CORPUS_MANIFEST_SCHEMA = "vulnagent.native_corpus.manifest"
CORPUS_MANIFEST_VERSION = "1.0"

#: ``existing`` keeps today's behaviour (declared seed files, else a 1-byte
#: bootstrap placeholder).  ``real_primary`` refuses a pool without real
#: samples and more than :data:`SYNTHETIC_RATIO_LIMIT` synthetic ones;
#: ``synthetic_only`` is accepted but always marked ``degraded``.
CORPUS_MODES: tuple[str, ...] = ("existing", "real_primary", "synthetic_only")

#: ``real_primary`` allows at most 20% synthetic units (F04.3).  The ratio is
#: ``synthetic_units / kept_units``; equality is allowed.
SYNTHETIC_RATIO_LIMIT: float = 0.20


def _format_pct(ratio: float) -> str:
    """``0.201 -> "20.1"``; one decimal, trailing ``.0`` dropped."""
    text = f"{ratio * 100:.1f}"
    return text[:-2] if text.endswith(".0") else text


_SEED_TEMPLATES: dict[str, list[str]] = {
    "div": ["0", "1", "-1", "999999", "0000", " ", "0\n", "1\n"],
    "subscript": ["0", "1", "-1", "2", "99", "999999999", "1\n", "-1\n"],
    "subscript-": ["0", "1", "-1", "2", "99", "999999999", "1\n", "-1\n"],
}


class SeedGenerator:
    """Generate an initial corpus from a candidate's sink type."""

    def generate(self, candidate: VulnerabilityCandidate) -> list[bytes]:
        sink = str(candidate.metadata.get("sink", ""))
        templates = _SEED_TEMPLATES.get(sink, ["0", "1", "-1", "999999", "abc"])
        seeds: list[bytes] = []
        for template in templates:
            value = template.encode()
            if value not in seeds:
                seeds.append(value)
        return seeds


class CorpusManager:
    """Deduplicated, persistent input corpus.

    WP6 CONVERGENCE NOTE: trivial in-memory seed store for the controlled
    backend. It tracks only hash -> bytes: no parent input, no coverage delta,
    no acceptability/cost record. Feedback rounds that evolve the corpus over
    episodes use :class:`vulnagent.research.mutator_corpus.CorpusStore`, owned
    per run by :class:`vulnagent.research.run_campaign.CampaignSession`.
    """

    def __init__(self, root: Path | None = None) -> None:
        self.root = root
        self._inputs: dict[str, bytes] = {}

    def add(self, input_bytes: bytes) -> bool:
        digest = sha256(input_bytes).hexdigest()
        if digest in self._inputs:
            return False
        self._inputs[digest] = input_bytes
        return True

    def add_many(self, inputs: list[bytes]) -> int:
        added = 0
        for input_bytes in inputs:
            if self.add(input_bytes):
                added += 1
        return added

    @property
    def inputs(self) -> list[bytes]:
        return list(self._inputs.values())

    @property
    def size(self) -> int:
        return len(self._inputs)

    def save(self, directory: Path) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        for digest, payload in self._inputs.items():
            (directory / f"seed-{digest[:16]}").write_bytes(payload)
        return directory

    def load(self, directory: Path) -> int:
        if not directory.is_dir():
            return 0
        count = 0
        for path in sorted(directory.iterdir()):
            if path.is_file():
                self.add(path.read_bytes())
                count += 1
        return count


# ---------------------------------------------------------------------------
# F04.2: real corpus manifest -> runtime corpus directory
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CorpusLimits:
    """Runtime caps (2026-11-04 decision): 200/format, 32 MiB/file, 512 MiB total."""

    max_units_per_format: int = 200
    max_file_bytes: int = 32 * 1024 * 1024
    max_total_bytes: int = 512 * 1024 * 1024


class CorpusSelectionError(Exception):
    """Fail-closed refusal while selecting a corpus from a manifest."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True, slots=True)
class CorpusUnit:
    unit_path: Path
    sha256: str
    size_bytes: int
    format: str
    real: bool


@dataclass(frozen=True, slots=True)
class CorpusSelection:
    """Deterministic, limit-enforced view of one manifest."""

    corpus_mode: str
    manifest_path: Path
    units: tuple[CorpusUnit, ...]
    totals: Mapping[str, int]
    truncated: Mapping[str, Mapping[str, int]]
    skipped: Mapping[str, int]
    limits: CorpusLimits
    degraded: bool = False
    degradation_reason: str = ""

    @property
    def kept_units(self) -> int:
        """Units actually selected (the denominator for every ratio)."""
        return len(self.units)

    @property
    def synthetic_ratio(self) -> float:
        return (
            self.totals["synthetic_units"] / self.kept_units if self.kept_units else 0.0
        )

    def record(self) -> dict[str, Any]:
        """JSON-serializable record for ``FuzzResult.metadata["corpus"]``.

        ``degraded`` / ``degradation_reason`` mirror the existing metadata
        degradation convention (``HarnessArtifact`` and discovery stage dicts),
        so upstream consumers read one shape, not a corpus-specific one.
        """

        return {
            "source": "manifest",
            "manifest_path": str(self.manifest_path),
            "corpus_mode": self.corpus_mode,
            "units_total": self.totals["units_total"],
            "kept_units": self.kept_units,
            "unique_units": self.totals["unique_units"],
            "real_units": self.totals["real_units"],
            "synthetic_units": self.totals["synthetic_units"],
            "synthetic_ratio": round(self.synthetic_ratio, 6),
            "degraded": self.degraded,
            "degradation_reason": self.degradation_reason,
            "bytes_total": self.totals["bytes_total"],
            "truncated": {fmt: dict(counts) for fmt, counts in self.truncated.items()},
            "skipped": dict(self.skipped),
            "limits": {
                "max_units_per_format": self.limits.max_units_per_format,
                "max_file_bytes": self.limits.max_file_bytes,
                "max_total_bytes": self.limits.max_total_bytes,
            },
        }


def load_manifest_corpus(
    manifest_path: str | Path,
    *,
    limits: CorpusLimits = CorpusLimits(),
    corpus_mode: str = "existing",
) -> CorpusSelection:
    """Select units from an F04.1 manifest under the runtime caps.

    Ordering is ``(format, size_bytes, sha256)``; the caps are applied in that
    order, so repeated runs over the same manifest keep the same units.  Over
    a cap the unit is *skipped and counted* (``truncated`` / ``skipped``); the
    run is not aborted.  Integrity problems (missing unit, size or digest
    drift) are refused instead of being papered over.

    Content digests are re-computed with
    :func:`vulnagent.research.content_manifest.sha256_file`; the manifest
    digest is never trusted on its own.
    """

    if corpus_mode not in CORPUS_MODES:
        raise CorpusSelectionError(
            "unsupported_corpus_mode",
            f"corpus_mode={corpus_mode!r} must be one of {CORPUS_MODES}",
        )
    path = Path(manifest_path)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CorpusSelectionError(
            "corpus_manifest_unreadable", f"{path}: {exc}"
        ) from exc
    if not isinstance(document, Mapping):
        raise CorpusSelectionError(
            "corpus_manifest_schema_mismatch", f"{path} is not a JSON object"
        )
    if (
        document.get("schema") != CORPUS_MANIFEST_SCHEMA
        or str(document.get("version")) != CORPUS_MANIFEST_VERSION
    ):
        raise CorpusSelectionError(
            "corpus_manifest_schema_mismatch",
            f"expected {CORPUS_MANIFEST_SCHEMA} v{CORPUS_MANIFEST_VERSION}, "
            f"got {document.get('schema')!r} v{document.get('version')!r}",
        )
    raw_entries = document.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise CorpusSelectionError(
            "corpus_manifest_empty", f"{path} declares no entries"
        )

    base = path.parent
    unique: dict[str, CorpusUnit] = {}
    duplicates = 0
    for position, raw in enumerate(raw_entries):
        if not isinstance(raw, Mapping):
            raise CorpusSelectionError(
                "corpus_manifest_invalid_entry", f"entry #{position} is not an object"
            )
        digest = raw.get("sha256")
        size = raw.get("size_bytes")
        unit_rel = raw.get("unit_path")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
            or not isinstance(unit_rel, str)
            or not unit_rel
        ):
            raise CorpusSelectionError(
                "corpus_manifest_invalid_entry",
                f"entry #{position} needs sha256/size_bytes/unit_path",
            )
        unit_path = base / unit_rel
        if not unit_path.is_file():
            raise CorpusSelectionError(
                "corpus_manifest_unit_missing", f"{unit_path} is missing"
            )
        if unit_path.stat().st_size != size:
            raise CorpusSelectionError(
                "corpus_manifest_size_mismatch",
                f"{unit_path}: manifest={size} actual={unit_path.stat().st_size}",
            )
        actual = sha256_file(unit_path)
        if actual != digest:
            raise CorpusSelectionError(
                "corpus_manifest_hash_mismatch",
                f"{unit_path}: manifest={digest} actual={actual}",
            )
        if digest in unique:
            duplicates += 1
            continue
        unique[digest] = CorpusUnit(
            unit_path=unit_path,
            sha256=digest,
            size_bytes=size,
            format=str(raw.get("format") or "unknown"),
            real=bool(raw.get("real")),
        )

    ordered = sorted(
        unique.values(), key=lambda unit: (unit.format, unit.size_bytes, unit.sha256)
    )
    input_per_format: dict[str, int] = {}
    kept_per_format: dict[str, int] = {}
    kept: list[CorpusUnit] = []
    total_bytes = 0
    skipped = {"oversize": 0, "total_bytes": 0, "duplicate": duplicates}
    for unit in ordered:
        input_per_format[unit.format] = input_per_format.get(unit.format, 0) + 1
        if unit.size_bytes > limits.max_file_bytes:
            skipped["oversize"] += 1
            continue
        if kept_per_format.get(unit.format, 0) >= limits.max_units_per_format:
            continue
        if total_bytes + unit.size_bytes > limits.max_total_bytes:
            skipped["total_bytes"] += 1
            continue
        kept.append(unit)
        kept_per_format[unit.format] = kept_per_format.get(unit.format, 0) + 1
        total_bytes += unit.size_bytes

    real_units = sum(1 for unit in kept if unit.real)
    synthetic_units = len(kept) - real_units
    if corpus_mode == "real_primary" and real_units == 0:
        raise CorpusSelectionError(
            "real_primary_requires_real_samples",
            f"{path}: kept {len(kept)} units but real_units=0 "
            f"(synthetic_units={synthetic_units})",
        )
    if not kept:
        raise CorpusSelectionError(
            "corpus_manifest_empty",
            f"{path}: every one of {len(ordered)} unique units exceeded a limit",
        )
    # Denominator is the number of units actually selected (dedup + caps),
    # never the raw manifest entry count (F04.3).
    kept_units = len(kept)
    synthetic_ratio = synthetic_units / kept_units
    if corpus_mode == "real_primary" and synthetic_ratio > SYNTHETIC_RATIO_LIMIT:
        raise CorpusSelectionError(
            f"real_primary_synthetic_ratio_exceeded:{_format_pct(synthetic_ratio)}",
            f"{path}: synthetic_units={synthetic_units}/{kept_units} "
            f"= {_format_pct(synthetic_ratio)}% > "
            f"{_format_pct(SYNTHETIC_RATIO_LIMIT)}% allowed for real_primary",
        )
    degraded = corpus_mode == "synthetic_only"

    truncated = {
        fmt: {"input": count, "kept": kept_per_format.get(fmt, 0)}
        for fmt, count in sorted(input_per_format.items())
        if kept_per_format.get(fmt, 0) < count
    }
    totals = {
        "units_total": len(raw_entries),
        "unique_units": len(unique),
        "real_units": real_units,
        "synthetic_units": synthetic_units,
        "bytes_total": total_bytes,
    }
    return CorpusSelection(
        corpus_mode=corpus_mode,
        manifest_path=path.resolve(),
        units=tuple(kept),
        totals=totals,
        truncated=truncated,
        skipped=skipped,
        limits=limits,
        degraded=degraded,
        degradation_reason="synthetic_only_corpus" if degraded else "",
    )


def materialize_corpus(selection: CorpusSelection, directory: str | Path) -> list[Path]:
    """Copy the selected units into ``directory`` with deterministic names."""

    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for index, unit in enumerate(selection.units):
        destination = target / f"seed_{index:03d}_{unit.sha256[:16]}.bin"
        shutil.copy2(unit.unit_path, destination)
        written.append(destination)
    return written
