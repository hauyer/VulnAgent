"""Repository scanner that applies the four recognisers and deduplicates hits."""

from __future__ import annotations

import time
from pathlib import Path

from .detectors import DETECTORS
from .models import AuditCandidate, RepoScanResult
from .source import iter_source_paths, read_source_file

# Recognisers may produce the same line twice through different sub-rules;
# keep one candidate per (pattern, subtype, path, line).
_DEDUP_KEYS = ("pattern", "subtype", "path", "line")


def scan_repository(root: str | Path) -> RepoScanResult:
    """Scan a local repository and return static candidate points.

    The scan is read-only.  It never executes target code and never follows
    symlinks outside ``root`` (``Path.rglob`` does not resolve them for the
    file check used here).
    """

    started = time.perf_counter()
    root_path = Path(root).resolve()
    result = RepoScanResult(root=str(root_path))
    if not root_path.is_dir():
        result.errors.append(f"repository root is not a directory: {root_path}")
        result.duration_s = round(time.perf_counter() - started, 3)
        return result

    paths, walk_errors = iter_source_paths(root_path)
    result.errors.extend(walk_errors)
    seen: set[tuple[str, str, str, int]] = set()

    for path in paths:
        source = read_source_file(root_path, path)
        if source is None:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        result.bytes_scanned += sum(len(line) + 1 for line in source.lines)
        for detector in DETECTORS:
            try:
                found = detector(source)
            except Exception as exc:  # noqa: BLE001 - one bad file must not kill the scan
                result.errors.append(f"{source.rel}: {detector.__name__}: {exc}")
                continue
            for candidate in found:
                key = tuple(getattr(candidate, field) for field in _DEDUP_KEYS)
                typed_key = (key[0], key[1], key[2], int(key[3]))
                if typed_key in seen:
                    continue
                seen.add(typed_key)
                result.candidates.append(candidate)

    result.candidates.sort(key=lambda item: (item.pattern, item.path, item.line))
    result.duration_s = round(time.perf_counter() - started, 3)
    return result


def candidates_as_dicts(candidates: list[AuditCandidate]) -> list[dict[str, object]]:
    return [candidate.to_dict() for candidate in candidates]
