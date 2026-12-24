"""Read-only allocation/deallocation ownership map for LSan leak feedback.

When a rebuilt binary clears the crash but LeakSanitizer still reports a direct
leak, the next patch round needs to know *where the leaked object was allocated*
and *which existing cleanup/synchronisation sites already mention it* -- not a
generic reminder to "free memory".  This module derives that map from the real
leak log and a read-only code search; it never edits source and never executes
anything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

__all__ = ["LeakAllocation", "LeakOwnershipContextBuilder"]

_DIRECT_LEAK_RE = re.compile(r"Direct leak of\s+(\d+)\s+byte", re.IGNORECASE)
_FRAME_RE = re.compile(
    r"^\s*#(?P<index>\d+)\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>.+?)\s+"
    r"(?P<file>[^:\s]+):(?P<line>\d+)"
)
_ASSIGN_RE = re.compile(
    r"(?P<lhs>[A-Za-z_][A-Za-z0-9_\.\->\[\]]*)\s*=\s*[^;]*(?:"
    r"alloc|malloc|calloc|realloc|strdup|new\b|create|open|init|dup|memcpy|memmove)",
    re.IGNORECASE,
)
_FIELD_RE = re.compile(r"(?:->|\.)([A-Za-z_][A-Za-z0-9_]*)")
_CLEANUP_VERBS = ("free", "destroy", "pthread_join", "wait", "unref", "release", "close")
_CLEANUP_RE = re.compile(r"\b(" + "|".join(_CLEANUP_VERBS) + r")\b")


@dataclass(frozen=True, slots=True)
class LeakAllocation:
    bytes: int
    function: str
    file: str
    line: int


class LeakOwnershipContextBuilder:
    """Build a bounded ``[ALLOCATION-DEALLOCATION OWNERSHIP MAP]`` text block."""

    def __init__(self, source_root: str | Path | None = None, *, max_chars: int = 2500) -> None:
        self.source_root = Path(source_root).resolve() if source_root else None
        self.max_chars = max(500, int(max_chars))

    def largest_direct_leak(self, leak_log: str) -> LeakAllocation | None:
        """Return the largest ``Direct leak`` block's first project frame."""
        text = str(leak_log or "")
        matches = list(_DIRECT_LEAK_RE.finditer(text))
        if not matches:
            return None
        best: LeakAllocation | None = None
        for index, match in enumerate(matches):
            end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
            block = text[match.start():end]
            size = int(match.group(1))
            frame_match = None
            for line in block.splitlines():
                frame = _FRAME_RE.match(line)
                if frame:
                    frame_match = frame
                    break
            if frame_match is None:
                continue
            alloc = LeakAllocation(
                bytes=size,
                function=frame_match.group("func").strip(),
                file=frame_match.group("file"),
                line=int(frame_match.group("line")),
            )
            if best is None or alloc.bytes > best.bytes:
                best = alloc
        return best

    def _source_lines(self, alloc: LeakAllocation, context: int = 15) -> list[str]:
        if self.source_root is None:
            return []
        rel = alloc.file.replace("\\", "/")
        candidates = [self.source_root / rel, self.source_root / Path(rel).name]
        text = ""
        for candidate in candidates:
            try:
                if candidate.is_file():
                    text = candidate.read_text(encoding="utf-8", errors="replace")
                    break
            except OSError:
                continue
        if not text:
            return []
        lines = text.splitlines()
        anchor = min(max(alloc.line - 1, 0), max(len(lines) - 1, 0))
        start = max(0, anchor - context)
        end = min(len(lines), anchor + context + 1)
        return lines[start:end]

    def allocation_symbols(self, alloc: LeakAllocation, *, max_symbols: int = 3) -> list[str]:
        """Pointer / struct-field symbols assigned around the allocation line."""
        ordered: list[str] = []
        for line in self._source_lines(alloc):
            match = _ASSIGN_RE.search(line)
            if not match:
                continue
            lhs = match.group("lhs")
            fields = _FIELD_RE.findall(lhs)
            candidates = list(reversed(fields)) + [lhs.split("->")[0].split(".")[0]]
            for item in candidates:
                token = re.sub(r"[^A-Za-z0-9_]", "", item)
                if len(token) >= 2 and token not in ordered:
                    ordered.append(token)
        return ordered[:max_symbols]

    @staticmethod
    def _format_hit(hit: Any) -> str:
        if isinstance(hit, str):
            return hit.strip()
        if not isinstance(hit, dict):
            return ""
        file_part = str(
            hit.get("path") or hit.get("file") or hit.get("rel_path")
            or hit.get("relative_path") or "")
        line_part = hit.get("line") or hit.get("lineno") or hit.get("line_no") or ""
        text_part = str(
            hit.get("text") or hit.get("snippet") or hit.get("preview")
            or hit.get("line_text") or hit.get("matched_text") or "").strip()
        return f"{file_part}:{line_part}: {text_part}".strip(": ")

    def search_cleanup_sites(
        self, symbols: list[str], search: Callable[[str], Any], *, per_symbol: int = 8,
    ) -> list[str]:
        """Read-only search for free/destroy/join/wait sites mentioning a symbol."""
        sites: list[str] = []
        seen: set[str] = set()
        for symbol in symbols:
            try:
                raw = search(symbol)
            except Exception:  # noqa: BLE001 - search is best effort read-only
                continue
            hits = raw.get("hits") if isinstance(raw, dict) else raw
            if not isinstance(hits, (list, tuple)):
                continue
            count = 0
            for hit in hits:
                formatted = self._format_hit(hit)
                if not formatted or symbol not in formatted:
                    continue
                if not _CLEANUP_RE.search(formatted):
                    continue
                if formatted in seen:
                    continue
                seen.add(formatted)
                sites.append(formatted)
                count += 1
                if count >= per_symbol:
                    break
        return sites

    def build(self, leak_log: str, search: Callable[[str], Any]) -> str:
        """Assemble the bounded ownership-map feedback block ("" when no leak)."""
        alloc = self.largest_direct_leak(leak_log)
        if alloc is None:
            return ""
        symbols = self.allocation_symbols(alloc)
        sites = self.search_cleanup_sites(symbols, search) if symbols else []
        lines = [
            "[ALLOCATION-DEALLOCATION OWNERSHIP MAP]",
            f"largest Direct leak: {alloc.bytes} bytes allocated at "
            f"{alloc.file}:{alloc.line} in {alloc.function}",
            f"assigned symbol(s): {', '.join(symbols) if symbols else 'unidentified'}",
        ]
        if sites:
            lines.append("existing cleanup/synchronisation sites mentioning these symbols:")
            lines.extend(f"- {item}" for item in sites)
        else:
            lines.append(
                "no existing free/destroy/join/wait site mentions these symbols; "
                "add ownership cleanup on every path without deleting existing free() calls")
        return "\n".join(lines)[: self.max_chars]