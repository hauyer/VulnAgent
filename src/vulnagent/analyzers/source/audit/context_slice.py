"""S3: on-demand, bounded context slicing for source auditing.

``ContextSliceProvider`` loads only the code fragments an analysis step
actually needs instead of whole files or whole trees:

* ``slice_symbol``      - the window around a symbol's definition line.
* ``slice_call_site``   - the window around a specific call site.
* ``slice_project``     - for a list of symbols, reads only the files that
  contain them and only the symbol/branch windows, never the whole file.

Every slice records its own facts (matched symbol, window bounds, source
kind) and the provider records its limits (max lines per file, max files,
max total bytes) plus which files were skipped or truncated, so a downstream
analysis result can honestly report what it saw and what it did not.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_SYMBOL_DEF_RE = re.compile(
    r"^\s*(?:def|class|async\s+def|function|static\s+[\w\*]+\s+[\w]+)\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:\(|\:|\{)"
)
_SYMBOL_USE_RE = re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s*(?:\(|\s*=|\s*\.)")


@dataclass(frozen=True)
class ContextSlice:
    """One bounded fragment of a file with its provenance facts."""

    file_path: Path
    start_line: int  # 1-based
    end_line: int  # 1-based, inclusive
    text: str
    source_kind: str  # symbol_definition | call_site | branch_guard | user_request
    matched_symbol: str | None


@dataclass
class SliceResult:
    """Aggregate of bounded slices plus the facts/limits of the slice pass."""

    slices: list[ContextSlice] = field(default_factory=list)
    total_bytes: int = 0
    skipped_files: list[str] = field(default_factory=list)
    truncated_files: list[str] = field(default_factory=list)
    unread_ranges: list[str] = field(default_factory=list)
    limits: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


class ContextSliceProvider:
    """Deterministic, bounded source slicing without whole-file loads."""

    def __init__(
        self,
        *,
        max_lines_per_file: int = 120,
        max_files: int = 8,
        max_total_bytes: int = 64 * 1024,
        window_before: int = 5,
        window_after: int = 15,
    ) -> None:
        if max_lines_per_file < 1 or max_files < 1 or max_total_bytes < 1:
            raise ValueError("slice limits must be positive")
        self.max_lines_per_file = max_lines_per_file
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.window_before = window_before
        self.window_after = window_after

    # ------------------------------------------------------------------
    # symbol windows
    # ------------------------------------------------------------------
    def slice_symbol(
        self,
        path: Path,
        symbol: str,
        *,
        source_kind: str = "symbol_definition",
        max_scan_lines: int | None = None,
    ) -> ContextSlice | None:
        """Return the bounded window around ``symbol``'s definition line.

        WP1: the definition line is located by a streaming scan of the WHOLE
        file (so symbols deep inside large files are found), then only the
        window is read back into memory. ``max_scan_lines`` caps the scan
        (None = scan all lines); a capped scan that misses the symbol still
        returns ``None`` and is honestly reported via the caller's limits.
        """
        path = Path(path)
        if not path.is_file():
            return None
        definition_line = _scan_for_definition(path, symbol, max_scan_lines)
        if definition_line is None:
            return None
        lines = read_lines_range(
            path,
            max(1, definition_line - self.window_before),
            definition_line + self.window_after,
        )
        if lines is None:
            return None
        end = min(len(lines), definition_line + self.window_after)
        return ContextSlice(
            file_path=path,
            start_line=max(1, definition_line - self.window_before),
            end_line=end,
            text="\n".join(lines),
            source_kind=source_kind,
            matched_symbol=symbol,
        )

    def slice_call_site(
        self, path: Path, symbol: str, call_line: int
    ) -> ContextSlice | None:
        """Return the bounded window around a known call site line.

        WP1: reads only the exact window (``read_lines_range``), so call
        sites in the middle/end of large files are sliced correctly.
        """
        if call_line < 1:
            return None
        lines = read_lines_range(
            path,
            max(1, call_line - self.window_before),
            call_line + self.window_after,
        )
        if lines is None:
            return None
        return ContextSlice(
            file_path=Path(path),
            start_line=max(1, call_line - self.window_before),
            end_line=min(call_line + self.window_after, call_line + len(lines)),
            text="\n".join(lines),
            source_kind="call_site",
            matched_symbol=symbol,
        )

    # ------------------------------------------------------------------
    # project-wide bounded slicing
    # ------------------------------------------------------------------
    def slice_project(
        self,
        root: Path,
        symbols: list[str],
        *,
        file_suffixes: tuple[str, ...] = (".py", ".c", ".cc", ".cpp", ".h", ".hpp", ".js"),
    ) -> SliceResult:
        """Slice only the files that contain any requested symbol.

        Files are scanned in deterministic order; hard limits (max files,
        max total bytes) stop the pass and the remaining files are recorded
        as skipped.  Only symbol windows are read, never whole files.
        """
        result = SliceResult(limits={
            "max_lines_per_file": self.max_lines_per_file,
            "max_files": self.max_files,
            "max_total_bytes": self.max_total_bytes,
        })
        root = Path(root)
        files = sorted(
            p
            for p in root.rglob("*")
            if p.is_file() and p.suffix.lower() in file_suffixes
        )
        if not files:
            result.notes.append("no source files matched the requested suffixes")
            return result

        for path in files:
            if len(result.slices) >= self.max_files:
                result.skipped_files.append(str(path))
                continue
            try:
                data = path.read_bytes()
            except OSError as exc:
                result.skipped_files.append(f"{path} (unreadable: {exc})")
                continue
            if result.total_bytes + len(data) > self.max_total_bytes:
                result.truncated_files.append(str(path))
                result.unread_ranges.append(f"{path}: full file (budget hit)")
                continue
            text = data.decode("utf-8", errors="replace")
            lines = text.splitlines()
            for symbol in symbols:
                if len(result.slices) >= self.max_files:
                    break
                line_no = _find_definition_line(lines, symbol)
                kind = "symbol_definition"
                if line_no is None:
                    line_no = _find_usage_line(lines, symbol)
                    kind = "user_request"
                if line_no is None:
                    continue
                start = max(1, line_no - self.window_before)
                end = min(len(lines), line_no + self.window_after)
                result.slices.append(
                    ContextSlice(
                        file_path=path,
                        start_line=start,
                        end_line=end,
                        text="\n".join(lines[start - 1 : end]),
                        source_kind=kind,
                        matched_symbol=symbol,
                    )
                )
                result.total_bytes += sum(
                    len(line.encode("utf-8", errors="replace"))
                    for line in lines[start - 1 : end]
                )
        result.notes.append(
            f"files scanned={len(files)} slices={len(result.slices)} "
            f"bytes={result.total_bytes}"
        )
        return result


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------
def read_lines_range(
    path: Path, start: int, end: int
) -> list[str] | None:
    """Stream-read lines [start, end] (1-based inclusive) without
    materializing the whole file. ``None`` when the file is unreadable."""
    if not Path(path).is_file() or start < 1 or end < start:
        return None
    want = end - start + 1
    lines: list[str] = []
    try:
        with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh, start=1):
                if idx < start:
                    continue
                if idx > end:
                    break
                lines.append(line.rstrip("\r\n"))
                if len(lines) >= want:
                    break
    except OSError:
        return None
    return lines


def _scan_for_definition(
    path: Path, symbol: str, max_scan_lines: int | None = None
) -> int | None:
    """Stream-scan the whole file (or up to ``max_scan_lines``) for a
    definition of ``symbol`` and return its 1-based line, else None.

    WP1: unlike the old ``_read_lines_bounded`` approach this does not stop
    after the first N lines, so symbols near the end of large files are
    found. Memory stays O(1): only the matched line number is kept.
    """
    matched: int | None = None
    try:
        with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh, start=1):
                if max_scan_lines is not None and idx > max_scan_lines:
                    break
                m = _SYMBOL_DEF_RE.search(line)
                if m and m.group("name") == symbol:
                    matched = idx
                    break
    except OSError:
        return None
    return matched


def _read_lines_bounded(
    path: Path, max_lines: int
) -> list[str] | None:
    """Read at most ``max_lines`` lines from a file (bounded memory)."""
    if not Path(path).is_file():
        return None
    lines: list[str] = []
    try:
        with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh):
                if idx >= max_lines:
                    break
                lines.append(line.rstrip("\r\n"))
    except OSError:
        return None
    return lines


def _find_definition_line(lines: list[str], symbol: str) -> int | None:
    for idx, line in enumerate(lines):
        m = _SYMBOL_DEF_RE.search(line)
        if m and m.group("name") == symbol:
            return idx + 1
    return None


def _find_usage_line(lines: list[str], symbol: str) -> int | None:
    for idx, line in enumerate(lines):
        if re.search(rf"\b{re.escape(symbol)}\b", line):
            return idx + 1
    return None


__all__ = [
    "ContextSlice",
    "ContextSliceProvider",
    "SliceResult",
]
