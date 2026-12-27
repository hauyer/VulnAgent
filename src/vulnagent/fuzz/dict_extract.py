"""F03.1: build a libFuzzer dictionary from real corpus samples only.

There is no hand-written suspicious-string table here. Every token is taken
from bytes that actually exist in a sample listed by the F04 corpus manifest:
printable ASCII runs of length >= 4, plus magic prefixes taken from the first
bytes of a sample (e.g. the 7z signature). Tokens that fail provenance
validation are dropped with a counted reason code — never filtered silently.

Provenance contract (spec F03.1): each accepted token carries
``source_files[]``, ``offsets[]`` and ``sample_sha256[]`` plus the extraction
``methods``. An injected token without provenance is dropped and counted.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

__all__ = [
    "CorpusSample",
    "DictExtraction",
    "DictExtractionError",
    "DictToken",
    "MAX_DICT_TOKENS",
    "MAGIC_PREFIX_BYTES",
    "PRINTABLE_MIN_RUN",
    "extract_dictionary",
    "load_manifest_samples",
    "write_dictionary",
]

#: Minimum length of a printable ASCII run kept as a token.
PRINTABLE_MIN_RUN = 4
#: Head bytes considered for a magic token (7z signature is 6 bytes).
MAGIC_PREFIX_BYTES = 6
#: Upper bound on accepted tokens; overflow is counted, never silent.
MAX_DICT_TOKENS = 512

DICT_PROVENANCE_SCHEMA = "vulnagent.fuzz.dict_provenance"
DICT_PROVENANCE_VERSION = "1.0"

DROP_UNPROVENANCED = "dropped_unprovenanced"
DROP_OFFSET_OUT_OF_RANGE = "dropped_offset_out_of_range"
DROP_TOKEN_LIMIT = "dropped_token_limit"

METHOD_ASCII_RUN = "printable_ascii_run"
METHOD_MAGIC_PREFIX = "magic_prefix"


class DictExtractionError(Exception):
    """Stable refusal while loading real samples or writing the dictionary."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True, slots=True)
class CorpusSample:
    """One real decoded sample: the only allowed token source."""

    path: str
    sha256: str
    data: bytes


@dataclass(frozen=True, slots=True)
class DictToken:
    """One accepted token with full provenance."""

    raw: bytes
    line: str
    source_files: tuple[str, ...]
    offsets: tuple[int, ...]
    sample_sha256: tuple[str, ...]
    methods: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DictExtraction:
    """Result of one extraction, including the dropped-token accounting."""

    tokens: tuple[DictToken, ...]
    total_tokens: int
    accepted: int
    dropped: int
    drop_reasons: Mapping[str, int]


@dataclass
class _Candidate:
    raw: bytes
    methods: set[str] = field(default_factory=set)
    occurrences: set[tuple[str, str, int]] = field(default_factory=set)
    #: Extra tokens may supply these directly; extraction-built ones do not.
    source_files: set[str] = field(default_factory=set)
    offsets: set[int] = field(default_factory=set)
    sample_sha256: set[str] = field(default_factory=set)


def _iter_printable_runs(data: bytes) -> Iterable[tuple[int, bytes]]:
    start: int | None = None
    for index, byte in enumerate(data):
        printable = 0x20 <= byte <= 0x7E
        if printable and start is None:
            start = index
        elif not printable and start is not None:
            if index - start >= PRINTABLE_MIN_RUN:
                yield start, data[start:index]
            start = None
    if start is not None and len(data) - start >= PRINTABLE_MIN_RUN:
        yield start, data[start:]


def _escape(raw: bytes) -> str:
    printable = all(0x20 <= byte <= 0x7E for byte in raw)
    if printable:
        return raw.decode("ascii").replace("\\", "\\\\").replace('"', '\\"')
    return "".join(f"\\x{byte:02x}" for byte in raw)


def _token_line(raw: bytes) -> str:
    return f'"{_escape(raw)}"'


def _collect_candidates(
    samples: Iterable[CorpusSample], extra_tokens: Iterable[Mapping[str, object]]
) -> dict[bytes, _Candidate]:
    candidates: dict[bytes, _Candidate] = {}

    for sample in samples:
        for offset, run in _iter_printable_runs(sample.data):
            candidate = candidates.setdefault(run, _Candidate(raw=run))
            candidate.methods.add(METHOD_ASCII_RUN)
            candidate.occurrences.add((sample.path, sample.sha256, offset))

        head = sample.data[:MAGIC_PREFIX_BYTES]
        if len(head) >= 2 and any(not 0x20 <= byte <= 0x7E for byte in head):
            candidate = candidates.setdefault(head, _Candidate(raw=head))
            candidate.methods.add(METHOD_MAGIC_PREFIX)
            candidate.occurrences.add((sample.path, sample.sha256, 0))

    for extra in extra_tokens:
        value = extra.get("token")
        if isinstance(value, str):
            raw = value.encode("utf-8")
        elif isinstance(value, (bytes, bytearray)):
            raw = bytes(value)
        else:
            raise DictExtractionError(
                "dict_token_invalid", "extra token must be a string or bytes"
            )
        candidate = candidates.setdefault(raw, _Candidate(raw=raw))
        method = extra.get("method")
        if isinstance(method, str) and method:
            candidate.methods.add(method)
        source_files = extra.get("source_files")
        if isinstance(source_files, (list, tuple)):
            candidate.source_files.update(
                str(item) for item in source_files if item
            )
        offsets = extra.get("offsets")
        if isinstance(offsets, (list, tuple)):
            candidate.offsets.update(
                int(item) for item in offsets if isinstance(item, int)
            )
        shas = extra.get("sample_sha256")
        if isinstance(shas, (list, tuple)):
            candidate.sample_sha256.update(str(item) for item in shas if item)

    return candidates


def _drop_reason(
    candidate: _Candidate,
    samples_by_sha: Mapping[str, CorpusSample],
    paths_by_sha: Mapping[str, set[str]],
) -> str | None:
    occurrences = candidate.occurrences
    files = {path for path, _, _ in occurrences} | candidate.source_files
    hashes = {sha for _, sha, _ in occurrences} | candidate.sample_sha256
    offsets = {offset for _, _, offset in occurrences} | candidate.offsets
    if not files or not hashes or not offsets:
        return DROP_UNPROVENANCED
    for sha in hashes:
        if sha not in samples_by_sha:
            return DROP_UNPROVENANCED
    for path, sha, offset in occurrences:
        if path not in paths_by_sha.get(sha, set()):
            return DROP_UNPROVENANCED
        sample = samples_by_sha[sha]
        if offset < 0 or offset + len(candidate.raw) > len(sample.data):
            return DROP_OFFSET_OUT_OF_RANGE
    for offset in candidate.offsets:
        longest = max(len(samples_by_sha[sha].data) for sha in hashes)
        if offset < 0 or offset + len(candidate.raw) > longest:
            return DROP_OFFSET_OUT_OF_RANGE
    return None


def extract_dictionary(
    samples: Iterable[CorpusSample],
    *,
    extra_tokens: Iterable[Mapping[str, object]] = (),
    max_tokens: int = MAX_DICT_TOKENS,
) -> DictExtraction:
    """Extract tokens from real samples and drop anything unprovenanced."""

    materialized = tuple(samples)
    samples_by_sha = {sample.sha256: sample for sample in materialized}
    paths_by_sha: dict[str, set[str]] = {}
    for sample in materialized:
        paths_by_sha.setdefault(sample.sha256, set()).add(sample.path)
    candidates = _collect_candidates(materialized, extra_tokens)

    accepted: list[_Candidate] = []
    drop_reasons: dict[str, int] = {}
    for candidate in candidates.values():
        reason = _drop_reason(candidate, samples_by_sha, paths_by_sha)
        if reason is not None:
            drop_reasons[reason] = drop_reasons.get(reason, 0) + 1
            continue
        accepted.append(candidate)

    def _rank(item: _Candidate) -> tuple[int, bytes]:
        files = {path for path, _, _ in item.occurrences} | item.source_files
        return (-len(files), item.raw)

    accepted.sort(key=_rank)
    if len(accepted) > max_tokens:
        overflow = len(accepted) - max_tokens
        drop_reasons[DROP_TOKEN_LIMIT] = drop_reasons.get(DROP_TOKEN_LIMIT, 0) + overflow
        accepted = accepted[:max_tokens]

    tokens = tuple(
        DictToken(
            raw=candidate.raw,
            line=_token_line(candidate.raw),
            source_files=tuple(
                sorted({path for path, _, _ in candidate.occurrences} | candidate.source_files)
            ),
            offsets=tuple(
                sorted({offset for _, _, offset in candidate.occurrences} | candidate.offsets)
            ),
            sample_sha256=tuple(
                sorted({sha for _, sha, _ in candidate.occurrences} | candidate.sample_sha256)
            ),
            methods=tuple(sorted(candidate.methods or {METHOD_ASCII_RUN})),
        )
        for candidate in accepted
    )
    total = len(candidates)
    return DictExtraction(
        tokens=tokens,
        total_tokens=total,
        accepted=len(tokens),
        dropped=total - len(tokens),
        drop_reasons=dict(sorted(drop_reasons.items())),
    )


def load_manifest_samples(manifest_path: Path) -> tuple[CorpusSample, ...]:
    """Read the F04 manifest and its unit files, verifying every sha256."""

    path = Path(manifest_path)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DictExtractionError("dict_manifest_unreadable", str(exc)) from exc
    entries = document.get("entries") if isinstance(document, Mapping) else None
    if not isinstance(entries, list) or not entries:
        raise DictExtractionError(
            "dict_manifest_invalid", "corpus manifest has no entries"
        )

    samples: list[CorpusSample] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise DictExtractionError("dict_manifest_invalid", "entry must be an object")
        unit = path.parent / str(entry.get("unit_path") or "")
        expected = str(entry.get("sha256") or "")
        if not unit.is_file():
            raise DictExtractionError("dict_manifest_unit_missing", str(unit))
        data = unit.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise DictExtractionError("dict_manifest_sha_mismatch", str(unit))
        samples.append(
            CorpusSample(
                path=unit.relative_to(path.parent).as_posix(),
                sha256=expected,
                data=data,
            )
        )
    return tuple(samples)


def write_dictionary(
    extraction: DictExtraction, output_dir: Path
) -> tuple[Path, Path]:
    """Write ``dict.txt`` (libFuzzer format) and ``dict_provenance.json``."""

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    dict_path = out / "dict.txt"
    provenance_path = out / "dict_provenance.json"

    header = [
        "# F03.1 dictionary: tokens extracted from real corpus samples only",
        f"# total={extraction.total_tokens} accepted={extraction.accepted} "
        f"dropped={extraction.dropped} reasons={json.dumps(extraction.drop_reasons, sort_keys=True)}",
    ]
    lines = header + [token.line for token in extraction.tokens]
    dict_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    document = {
        "schema": DICT_PROVENANCE_SCHEMA,
        "version": DICT_PROVENANCE_VERSION,
        "total_tokens": extraction.total_tokens,
        "accepted": extraction.accepted,
        "dropped": extraction.dropped,
        "drop_reasons": dict(extraction.drop_reasons),
        "entries": [
            {
                "token": token.line,
                "source_files": list(token.source_files),
                "offsets": list(token.offsets),
                "sample_sha256": list(token.sample_sha256),
                "methods": list(token.methods),
            }
            for token in extraction.tokens
        ],
    }
    provenance_path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return dict_path, provenance_path
