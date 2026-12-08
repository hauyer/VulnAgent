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
    "code.list_entrypoints",
    "code.resolve_callee",
    "code.inspect_function_ops",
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

    def merge_from(self, other: "ReadCoverageMemory") -> None:
        """Merge all intervals and known file lengths from another ledger."""
        for key, ranges in other._intervals.items():
            total = other._total_lines.get(key, 0)
            for start, end in ranges:
                self.record_read(key, start, end, total_lines=total)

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


@dataclass(slots=True)
class DeadEndLedger:
    """Session-scoped negative memory tracking zero-hit queries and guarded branches.

    Distinct from cross-run fuzz-harness ``NegativeMemory``: this ledger only
    lives inside an interactive code-investigation session, reminding the agent
    (in Zone 3 tail) not to repeat zero-hit searches or re-submit paths already
    refuted by verified upstream guards. Never stores private reasoning.
    """

    zero_hit_queries: list[tuple[str, str]] = field(default_factory=list)
    guarded_locations: list[dict[str, Any]] = field(default_factory=list)
    _seen_zero: set[tuple[str, str]] = field(default_factory=set)
    _seen_guarded: set[str] = field(default_factory=set)

    def record_zero_hit(self, tool: str, query_label: str) -> bool:
        t = str(tool or "").strip()
        q = " ".join(str(query_label or "").split())[:80]
        if not t or not q:
            return False
        key = (t, q.lower())
        if key in self._seen_zero or len(self.zero_hit_queries) >= 24:
            return False
        self._seen_zero.add(key)
        self.zero_hit_queries.append((t, q))
        return True

    def record_guarded(self, location: str, reason: str, *, turn: int = 0) -> bool:
        loc = " ".join(str(location or "").split())[:100]
        rsn = " ".join(str(reason or "").split())[:160]
        if not loc or not rsn:
            return False
        sig = f"{loc.lower()}::{rsn[:60].lower()}"
        if sig in self._seen_guarded or len(self.guarded_locations) >= 16:
            return False
        self._seen_guarded.add(sig)
        self.guarded_locations.append({
            "location": loc,
            "reason": rsn,
            "turn": int(turn),
        })
        return True

    def merge_from(self, other: "DeadEndLedger") -> None:
        for t, q in other.zero_hit_queries:
            self.record_zero_hit(t, q)
        for item in other.guarded_locations:
            self.record_guarded(
                str(item.get("location") or ""),
                str(item.get("reason") or ""),
                turn=int(item.get("turn") or 0),
            )

    @property
    def is_empty(self) -> bool:
        return not self.zero_hit_queries and not self.guarded_locations

    def render_ledger(self, *, max_chars: int = 500) -> str:
        if self.is_empty:
            return ""
        lines: list[str] = []
        if self.zero_hit_queries:
            items = [f"{t.rsplit('.', 1)[-1]}({q})" for t, q in self.zero_hit_queries[-10:]]
            lines.append("Zero-hit queries: " + "; ".join(items))
        if self.guarded_locations:
            g_items = [
                f"{g['location']} [{g['reason'][:80]}]"
                for g in self.guarded_locations[-6:]
            ]
            lines.append("Guarded/refuted paths: " + "; ".join(g_items))
        text = "\n".join(lines)
        return text[:max_chars]

    def to_dict(self) -> dict[str, Any]:
        return {
            "zero_hit_count": len(self.zero_hit_queries),
            "guarded_count": len(self.guarded_locations),
            "zero_hit_queries": [
                {"tool": t, "query": q} for t, q in self.zero_hit_queries
            ],
            "guarded_locations": list(self.guarded_locations),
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


def canonicalize_tool_args(
    tool_name: str,
    args: Mapping[str, Any],
) -> dict[str, Any]:
    """Normalize common LLM argument aliases and strip defaults for dedup.

    Prevents trivial alias swaps (``file`` vs ``relpath``, extra ``max_lines=160``)
    from bypassing duplicate detection on ``read_symbol`` or ``search_text``.
    """
    if tool_name == "code.read_lines":
        rel = normalize_file_key(
            str(args.get("relpath") or args.get("file") or args.get("path") or "")
        )
        try:
            start = int(args.get("start_line") or args.get("start") or args.get("from_line") or 1)
            end = int(args.get("end_line") or args.get("end") or args.get("to_line") or (start + 79))
        except (TypeError, ValueError):
            start, end = 1, 80
        return {"relpath": rel, "start_line": start, "end_line": end}

    if tool_name == "code.read_symbol":
        rel = normalize_file_key(
            str(args.get("relpath") or args.get("file") or args.get("path") or "")
        )
        sym = str(args.get("symbol") or args.get("name") or "").strip()
        try:
            occ = int(args.get("occurrence") or 1)
        except (TypeError, ValueError):
            occ = 1
        return {"relpath": rel, "symbol": sym, "occurrence": occ}

    if tool_name == "code.get_outline":
        rel = normalize_file_key(
            str(args.get("relpath") or args.get("file") or args.get("path") or "")
        )
        kind = str(args.get("kind_filter") or args.get("kind") or "").strip().lower()
        nf = str(args.get("name_filter") or args.get("filter") or "").strip().lower()
        try:
            sl = int(args.get("start_line") or args.get("from_line") or 1)
        except (TypeError, ValueError):
            sl = 1
        return {"relpath": rel, "kind_filter": kind, "name_filter": nf, "start_line": sl}

    if tool_name == "code.search_text":
        query = str(
            args.get("query") or args.get("pattern") or args.get("text") or args.get("term") or ""
        )
        glob_pat = str(
            args.get("glob_pattern")
            or args.get("glob")
            or args.get("file_glob")
            or args.get("directory")
            or args.get("dir")
            or args.get("path")
            or ""
        ).strip()
        regex = bool(args.get("regex", False))
        if "case_sensitive" in args:
            cs = bool(args["case_sensitive"])
        elif "ignore_case" in args:
            cs = not bool(args["ignore_case"])
        elif "case_insensitive" in args:
            cs = not bool(args["case_insensitive"])
        else:
            cs = False
        return {
            "query": query,
            "glob_pattern": glob_pat,
            "regex": regex,
            "case_sensitive": cs,
            "include_tests": bool(args.get("include_tests", False)),
        }

    if tool_name == "code.find_callers":
        sym = str(args.get("symbol") or args.get("name") or args.get("query") or "").strip()
        pdir = normalize_file_key(
            str(args.get("prefer_dir") or args.get("directory") or args.get("dir") or "")
        )
        dfile = normalize_file_key(
            str(args.get("def_file") or args.get("file") or args.get("relpath") or "")
        )
        return {"symbol": sym, "prefer_dir": pdir, "def_file": dfile}

    if tool_name == "code.list_files":
        glob_pat = str(
            args.get("glob_pattern") or args.get("glob") or args.get("pattern") or "*"
        ).strip()
        directory = normalize_file_key(
            str(args.get("directory") or args.get("dir") or args.get("path") or "")
        )
        return {"glob_pattern": glob_pat, "directory": directory}

    if tool_name == "code.list_entrypoints":
        directory = normalize_file_key(
            str(args.get("directory") or args.get("dir") or args.get("path") or "")
        )
        kind = str(args.get("kind") or "all").strip().lower()
        query = str(args.get("query") or args.get("filter") or "").strip().lower()
        return {"directory": directory, "kind": kind, "query": query}

    if tool_name == "code.resolve_callee":
        rel = normalize_file_key(
            str(args.get("relpath") or args.get("file") or args.get("path") or args.get("caller_file") or "")
        )
        sym = str(args.get("symbol") or args.get("callee") or args.get("name") or "").strip()
        return {"relpath": rel, "symbol": sym}

    if tool_name == "code.inspect_function_ops":
        rel = normalize_file_key(
            str(args.get("relpath") or args.get("file") or args.get("path") or "")
        )
        sym = str(args.get("symbol") or args.get("name") or "").strip()
        try:
            occ = int(args.get("occurrence") or 1)
        except (TypeError, ValueError):
            occ = 1
        return {"relpath": rel, "symbol": sym, "occurrence": occ}

    return dict(args)


def format_prioritized_observations_with_visible(
    observations: Sequence[Mapping[str, Any]],
    *,
    max_items: int = 24,
    max_chars: int = 24_000,
    prefix_stable: bool = False,
) -> tuple[str, ReadCoverageMemory, set[str]]:
    """Render observations within ``max_chars`` and report what remains visible.

    When ``prefix_stable=True`` and all observations fit within ``max_items``
    and ``max_chars``, every observation is rendered verbatim in chronological
    append-only order without retroactively collapsing earlier entries,
    preserving byte-for-byte KV-cache prefix hits across consecutive turns.

    Returns ``(rendered_text, visible_read_memory, visible_read_tool_keys)`` so
    the caller only blocks overlapping/duplicate reads whose code payload is
    **currently visible** in this turn's prompt (eliminating deadlocks on
    evicted history).
    """
    visible_mem = ReadCoverageMemory()
    visible_symbol_keys: set[str] = set()
    if not observations:
        return "", visible_mem, visible_symbol_keys
    budget = max(512, int(max_chars))

    # Fast append-only path for KV-cache prefix stability: as long as all
    # observations fit within the item/char budget, emit them verbatim in
    # chronological order so Turn T's observation block is a strict byte
    # extension of Turn T-1's observation block.
    if prefix_stable and len(observations) <= max_items:
        serialized_all = [
            json.dumps(obs, ensure_ascii=False, default=str)
            for obs in observations
        ]
        total_len = sum(len(s) for s in serialized_all) + max(0, len(serialized_all) - 1)
        if total_len <= budget:
            for obs in observations:
                if str(obs.get("status") or "") != "ok":
                    continue
                tool = str(obs.get("tool") or "")
                if tool not in {"code.read_lines", "code.read_symbol"}:
                    continue
                output = obs.get("output")
                if not isinstance(output, str):
                    continue
                try:
                    parsed = json.loads(output)
                except (TypeError, ValueError):
                    parsed = None
                if isinstance(parsed, Mapping):
                    delivered = extract_delivered_read_range(parsed)
                    if delivered is not None:
                        visible_mem.record_read(*delivered)
                    if tool == "code.read_symbol" and not parsed.get("error"):
                        cargs = canonicalize_tool_args(tool, obs.get("args") or {})
                        visible_symbol_keys.add(
                            f"{cargs['relpath']}::{cargs['symbol']}::{cargs['occurrence']}"
                        )
            return "\n".join(serialized_all), visible_mem, visible_symbol_keys

    window = list(observations[-max(max_items * 2, max_items) :])
    newest_idx = len(window) - 1

    full_indices: set[int] = {newest_idx}
    for idx in range(newest_idx - 1, -1, -1):
        if len(full_indices) >= max_items:
            break
        if not _is_low_value_observation(window[idx]):
            full_indices.add(idx)

    rendered_by_idx: dict[int, str] = {}
    full_rendered_indices: set[int] = set()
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

    for idx in sorted(full_indices, reverse=True):
        obs = window[idx]
        serialized = json.dumps(obs, ensure_ascii=False, default=str)
        remaining = budget - used
        if remaining <= 0:
            break
        is_full_payload = True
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
                is_full_payload = False
        if len(serialized) <= remaining:
            rendered_by_idx[idx] = serialized
            used += len(serialized) + 1
            if is_full_payload:
                full_rendered_indices.add(idx)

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

    # Record ONLY observations whose full read payload is genuinely visible now.
    for idx in full_rendered_indices:
        obs = window[idx]
        if str(obs.get("status") or "") != "ok":
            continue
        tool = str(obs.get("tool") or "")
        if tool not in {"code.read_lines", "code.read_symbol"}:
            continue
        output = obs.get("output")
        if not isinstance(output, str):
            continue
        try:
            parsed = json.loads(output)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, Mapping):
            delivered = extract_delivered_read_range(parsed)
            if delivered is not None:
                visible_mem.record_read(*delivered)
            if tool == "code.read_symbol" and not parsed.get("error"):
                cargs = canonicalize_tool_args(tool, obs.get("args") or {})
                visible_symbol_keys.add(
                    f"{cargs['relpath']}::{cargs['symbol']}::{cargs['occurrence']}"
                )

    text = "\n".join(rendered_by_idx[idx] for idx in sorted(rendered_by_idx))
    return text, visible_mem, visible_symbol_keys


def format_prioritized_observations(
    observations: Sequence[Mapping[str, Any]],
    *,
    max_items: int = 24,
    max_chars: int = 24_000,
) -> str:
    """Backward-compatible wrapper returning only the formatted observations text."""
    text, _, _ = format_prioritized_observations_with_visible(
        observations, max_items=max_items, max_chars=max_chars,
    )
    return text


__all__ = [
    "DeadEndLedger",
    "ReadCoverageMemory",
    "canonicalize_tool_args",
    "extract_delivered_read_range",
    "format_prioritized_observations",
    "format_prioritized_observations_with_visible",
    "normalize_file_key",
]
