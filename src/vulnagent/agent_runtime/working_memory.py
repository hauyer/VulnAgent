"""Deterministic working-memory primitives for bounded interactive agent loops.

Prevents redundant file re-reads ("goldfish memory") inside multi-turn tool
sessions without storing private reasoning or mutating repository state:

- :class:`ReadCoverageMemory` maintains merged per-file line intervals across
  ``code.read_lines`` and ``code.read_symbol`` calls, tracks exact delivered
  lines (never marking truncated-away lines as read), detects overlapping
  re-read attempts, and renders a compact ledger for the turn prompt.
- :func:`format_prioritized_observations` keeps recent high-information tool
  outputs (code slices, symbol outlines, caller graphs) within a hard
  character budget while collapsing low-information or duplicate turns into
  one-line stubs.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

_NUMBERED_LINE_RE = re.compile(r"^\s*(\d+):", re.MULTILINE)
_HIGH_VALUE_TOOLS = frozenset({
    "code.read_lines",
    "code.read_symbol",
    "code.get_outline",
    "code.find_callers",
    "code.diff_sibling_routes",
})


def normalize_file_key(raw_path: str) -> str:
    """Normalize a repo-relative path while preserving dot-directories."""
    cleaned = str(raw_path or "").strip().replace("\\", "/")
    cleaned = re.sub(r"^(?:\./)+", "", cleaned).lstrip("/")
    return cleaned


def extract_delivered_read_range(
    payload: Mapping[str, Any],
) -> tuple[str, int, int, int] | None:
    """Extract ``(file, start_line, actual_end_line, total_lines)`` from a read result.

    When a tool output was truncated to fit ``max_tool_output_chars``, this
    inspects the delivered numbered ``content`` so lines dropped by truncation
    are never falsely marked as read.
    """
    if payload.get("error"):
        return None
    tool = str(payload.get("tool") or "")
    if tool not in {"code.read_lines", "code.read_symbol"}:
        return None
    file_key = normalize_file_key(str(payload.get("file") or ""))
    if not file_key:
        return None
    try:
        start = int(payload.get("start_line") or 0)
        end = int(payload.get("end_line") or 0)
        total = int(payload.get("total_lines") or 0)
    except (TypeError, ValueError):
        return None
    if start < 1 or end < start:
        return None

    content = payload.get("content")
    if isinstance(content, str) and content:
        if payload.get("truncated"):
            seen_lines = [int(m.group(1)) for m in _NUMBERED_LINE_RE.finditer(content)]
            if seen_lines:
                actual_end = max(seen_lines)
                if start <= actual_end < end:
                    end = actual_end
    elif not payload.get("eof"):
        # Empty content without EOF means nothing was delivered.
        return None

    return file_key, start, end, max(0, total)


@dataclass(slots=True)
class ReadCoverageMemory:
    """Per-session merged line-interval ledger for read code files."""

    _intervals: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    _total_lines: dict[str, int] = field(default_factory=dict)

    def record_read(
        self,
        file_path: str,
        start_line: int,
        end_line: int,
        total_lines: int = 0,
    ) -> None:
        """Record an inclusive 1-based line interval and merge adjacent ranges."""
        key = normalize_file_key(file_path)
        if not key:
            return
        start = max(1, int(start_line))
        end = max(start, int(end_line))
        if total_lines > 0:
            self._total_lines[key] = max(int(total_lines), self._total_lines.get(key, 0))
            end = min(end, self._total_lines[key])
            if end < start:
                return
        existing = self._intervals.get(key, [])
        existing.append((start, end))
        existing.sort()
        merged: list[tuple[int, int]] = []
        for s, e in existing:
            if merged and s <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        self._intervals[key] = merged

    def intervals_for(self, file_path: str) -> list[tuple[int, int]]:
        key = normalize_file_key(file_path)
        return list(self._intervals.get(key, []))

    def total_lines_for(self, file_path: str) -> int:
        return self._total_lines.get(normalize_file_key(file_path), 0)

    def overlap_ratio(
        self,
        file_path: str,
        start_line: int,
        end_line: int,
    ) -> float:
        """Fraction of ``[start_line, end_line]`` already covered by prior reads."""
        key = normalize_file_key(file_path)
        ranges = self._intervals.get(key)
        if not ranges:
            return 0.0
        start = max(1, int(start_line))
        end = max(start, int(end_line))
        total = self._total_lines.get(key, 0)
        if total > 0:
            if start > total:
                return 1.0 if ranges[-1][1] >= total else 0.0
            end = min(end, total)
        req_len = end - start + 1
        if req_len <= 0:
            return 0.0
        covered = 0
        for s, e in ranges:
            if e < start:
                continue
            if s > end:
                break
            lo = max(start, s)
            hi = min(end, e)
            if hi >= lo:
                covered += hi - lo + 1
        return covered / req_len

    def is_line_covered(
        self,
        file_path: str,
        lineno: int,
        *,
        margin: int = 0,
    ) -> bool:
        """Return True if ``lineno`` falls within ``margin`` lines of a read range."""
        key = normalize_file_key(file_path)
        ranges = self._intervals.get(key)
        if not ranges or lineno < 1:
            return False
        pad = max(0, int(margin))
        for s, e in ranges:
            if s - pad <= lineno <= e + pad:
                return True
        return False

    def unread_hint(self, file_path: str) -> str:
        """Return a concise pointer to remaining unread gaps or EOF status."""
        key = normalize_file_key(file_path)
        ranges = self._intervals.get(key, [])
        total = self._total_lines.get(key, 0)
        if not ranges:
            return "File has not been read yet."
        if total > 0 and len(ranges) == 1 and ranges[0][0] == 1 and ranges[0][1] >= total:
            return (
                f"Entire file ({total} lines) already read; inspect callers via "
                "code.find_callers or move to another file."
            )
        gaps: list[str] = []
        if ranges[0][0] > 1:
            gaps.append(f"1-{ranges[0][0] - 1}")
        for idx in range(len(ranges) - 1):
            gap_s = ranges[idx][1] + 1
            gap_e = ranges[idx + 1][0] - 1
            if gap_e >= gap_s:
                gaps.append(f"{gap_s}-{gap_e}")
        if total > 0 and ranges[-1][1] < total:
            gaps.append(f"{ranges[-1][1] + 1}-{total}")
        elif total == 0:
            gaps.append(f"{ranges[-1][1] + 1}+")
        if not gaps:
            return "All known lines already read; inspect callers or another file."
        return f"Unread line gaps in {key}: {', '.join(gaps[:4])}."

    def unique_files_read(self) -> int:
        return len(self._intervals)

    def unique_lines_read(self) -> int:
        total = 0
        for ranges in self._intervals.values():
            for s, e in ranges:
                total += e - s + 1
        return total

    def render_ledger(self, *, max_chars: int = 800) -> str:
        """Render compact per-file read coverage suitable for prompt injection."""
        if not self._intervals:
            return ""
        parts: list[str] = []
        for key, ranges in self._intervals.items():
            spans = ",".join(f"{s}-{e}" for s, e in ranges)
            total = self._total_lines.get(key, 0)
            if total > 0:
                eof_tag = " EOF" if len(ranges) == 1 and ranges[0][0] == 1 and ranges[0][1] >= total else ""
                parts.append(f"{key}: {spans}/{total}{eof_tag}")
            else:
                parts.append(f"{key}: {spans}")
        text = "; ".join(parts)
        if len(text) > max_chars:
            text = "... " + text[-(max_chars - 4) :]
        return text

    def to_dict(self) -> dict[str, Any]:
        return {
            "unique_files_read": self.unique_files_read(),
            "unique_lines_read": self.unique_lines_read(),
            "files": {
                key: {
                    "ranges": [[s, e] for s, e in ranges],
                    "total_lines": self._total_lines.get(key, 0),
                }
                for key, ranges in sorted(self._intervals.items())
            },
        }


def _is_low_value_observation(obs: Mapping[str, Any]) -> bool:
    status = str(obs.get("status") or "")
    if status in {"duplicate_skipped", "overlap_skipped", "error", "denied"}:
        return True
    tool = str(obs.get("tool") or "")
    if tool == "code.list_files":
        return True
    if tool == "code.search_text":
        output = str(obs.get("output") or "")
        if '"hits": []' in output or '"hits":[]' in output:
            return True
    if tool in _HIGH_VALUE_TOOLS:
        return False
    return False


def format_prioritized_observations(
    observations: Sequence[Mapping[str, Any]],
    *,
    max_items: int = 8,
    max_chars: int = 12_000,
) -> str:
    """Format observations within ``max_chars``, favoring recent code/graph reads.

    - The newest observation always gets full payload priority (trimmed only if
      it alone exceeds the entire budget).
    - High-value code/caller/outline observations keep their payloads ahead of
      older ``list_files``, empty searches, or skipped duplicates, which decay
      into compact one-line stubs.
    """
    if not observations:
        return ""
    window = list(observations[-max(max_items * 2, max_items) :])
    budget = max(512, int(max_chars))
    newest_idx = len(window) - 1

    # Choose up to ``max_items`` indices eligible for full payload rendering.
    full_indices: set[int] = {newest_idx}
    for idx in range(newest_idx - 1, -1, -1):
        if len(full_indices) >= max_items:
            break
        if not _is_low_value_observation(window[idx]):
            full_indices.add(idx)

    rendered_by_idx: dict[int, str] = {}
    used = 0

    def _compact_stub(obs: Mapping[str, Any]) -> str:
        stub: dict[str, Any] = {
            "tool": obs.get("tool", ""),
            "args": obs.get("args", {}),
            "status": obs.get("status", ""),
        }
        if obs.get("note"):
            stub["note"] = str(obs["note"])[:160]
        else:
            stub["note"] = "(compact stub; see FactGraph / READ CODE COVERAGE)"
        return json.dumps(stub, ensure_ascii=False, default=str)

    # First pass: newest-first allocation for selected full-payload items.
    for idx in sorted(full_indices, reverse=True):
        obs = window[idx]
        serialized = json.dumps(obs, ensure_ascii=False, default=str)
        remaining = budget - used
        if remaining <= 0:
            break
        if len(serialized) > remaining:
            if idx == newest_idx:
                compact = {k: v for k, v in obs.items() if k != "output"}
                output = obs.get("output")
                if isinstance(output, str):
                    overhead = len(json.dumps(compact, ensure_ascii=False, default=str)) + 48
                    keep = max(200, remaining - overhead)
                    compact["output"] = output[:keep] + "\n... [output trimmed to budget]"
                serialized = json.dumps(compact, ensure_ascii=False, default=str)
            else:
                serialized = _compact_stub(obs)
        if len(serialized) <= remaining:
            rendered_by_idx[idx] = serialized
            used += len(serialized) + 1

    # Second pass: include recent compact stubs (e.g., overlap_skipped reminders)
    # if budget permits so the model sees why a recent call was skipped.
    for idx in range(newest_idx, -1, -1):
        if idx in rendered_by_idx:
            continue
        remaining = budget - used
        if remaining <= 80:
            break
        stub = _compact_stub(window[idx])
        if len(stub) <= remaining:
            rendered_by_idx[idx] = stub
            used += len(stub) + 1

    return "\n".join(rendered_by_idx[idx] for idx in sorted(rendered_by_idx))


__all__ = [
    "ReadCoverageMemory",
    "extract_delivered_read_range",
    "format_prioritized_observations",
    "normalize_file_key",
]
