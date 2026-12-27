"""Model-facing compression for repeated or long code-browser observations.

This module only changes the *view* handed back to the model.  ``raw_out``,
``Evidence.data`` and any persisted report text remain untouched: the compactor
never mutates the tool result object, it only builds a shorter JSON/text payload
for the next prompt.  Every retained hit keeps its exact ``file``/``line`` and
the original code line; context lines are read from disk and line-numbered so a
later quote can still be checked against the real file.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

__all__ = ["CompactedObservation", "ObservationCompactor"]


@dataclass(frozen=True, slots=True)
class CompactedObservation:
    text: str
    applied: str
    original_chars: int
    compacted_chars: int
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def removed_chars(self) -> int:
        return max(0, self.original_chars - self.compacted_chars)


class ObservationCompactor:
    """Per-session read pointer plus a bounded structured compressor."""

    def __init__(
        self,
        source_root: str | Path | None = None,
        *,
        max_chars: int = 3_200,
        max_hits: int = 8,
        context_radius: int = 3,
        context_hits: int = 3,
    ) -> None:
        self.source_root = Path(source_root).resolve() if source_root else None
        self.max_chars = max(512, int(max_chars))
        self.max_hits = max(1, int(max_hits))
        self.context_radius = max(0, int(context_radius))
        self.context_hits = max(0, min(int(context_hits), self.max_hits))
        self._exact_reads: dict[tuple[str, int, int], int] = {}
        self._stats: dict[str, int] = {
            "compacted": 0,
            "passthrough": 0,
            "removed_chars": 0,
            "read_pointers": 0,
        }

    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    def note_result(self, result: "CompactedObservation") -> None:
        """Account for one already-built observation (called by the loop)."""

        if result.applied == "structured":
            self._stats["compacted"] += 1
            self._stats["removed_chars"] += result.removed_chars
        else:
            self._stats["passthrough"] += 1

    # --------------------------------------------------------- read pointers
    def record_read(
        self,
        turn: int,
        file_path: str,
        start_line: int,
        end_line: int,
        total_lines: int = 0,
    ) -> None:
        key = self._read_key(file_path, start_line, end_line)
        if key is not None:
            self._exact_reads.setdefault(key, int(turn))

    def duplicate_read_pointer(
        self, turn: int, file_path: str, start_line: int, end_line: int,
    ) -> dict[str, Any] | None:
        """Return a short pointer when the exact same slice was delivered."""

        key = self._read_key(file_path, start_line, end_line)
        if key is None or key not in self._exact_reads:
            return None
        self._stats["read_pointers"] += 1
        first_turn = self._exact_reads[key]
        return {
            "tool": "code.read_lines",
            "status": "already_read_pointer",
            "file": key[0],
            "lines": [key[1], key[2]],
            "first_read_turn": first_turn,
            "note": (
                f"Same slice was already read at Turn {first_turn}; "
                "reuse that observation and cite file:line directly."
            ),
        }

    @staticmethod
    def _read_key(
        file_path: str, start_line: int, end_line: int,
    ) -> tuple[str, int, int] | None:
        file_name = str(file_path or "").replace("\\", "/").strip().lstrip("./")
        if not file_name:
            return None
        start = max(1, int(start_line))
        end = max(start, int(end_line))
        return file_name, start, end

    # ------------------------------------------------------------- compression
    def compact(
        self,
        tool_name: str,
        text: str,
        parsed: Mapping[str, Any] | None = None,
    ) -> CompactedObservation:
        """Compress one tool observation for the model.

        Unknown tools and malformed payloads pass through byte-for-byte; a
        compressor bug must never make the model lose a tool result.
        """

        original = str(text or "")
        payload = dict(parsed) if isinstance(parsed, Mapping) else _load_json(original)
        if payload is None:
            return CompactedObservation(original, "passthrough", len(original), len(original))

        if tool_name == "code.search_text" and isinstance(payload.get("hits"), list):
            compacted, meta = self._compact_search(payload)
        elif tool_name == "code.find_callers" and (
            isinstance(payload.get("definitions"), list)
            or isinstance(payload.get("callers"), list)
        ):
            compacted, meta = self._compact_callers(payload)
        elif tool_name == "code.trace_calls" and isinstance(payload.get("paths"), list):
            compacted, meta = self._compact_trace(payload)
        else:
            return CompactedObservation(original, "passthrough", len(original), len(original))

        rendered = json.dumps(compacted, ensure_ascii=False, separators=(",", ":"))
        applied = "structured"
        if len(rendered) >= len(original):
            # Never hand the model a larger "compressed" payload.
            return CompactedObservation(original, "passthrough_larger", len(original), len(original))
        return CompactedObservation(
            rendered,
            applied,
            len(original),
            len(rendered),
            {"tool": tool_name, **meta},
        )

    def _compact_search(self, payload: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        hits = [h for h in payload.get("hits") or [] if isinstance(h, Mapping)]
        kept: list[dict[str, Any]] = []
        omitted = max(0, len(hits) - self.max_hits)
        for index, hit in enumerate(hits[: self.max_hits]):
            item = _hit_identity(hit)
            if not item:
                omitted += 1
                continue
            text = str(hit.get("text") or "").rstrip()
            if text:
                item["text"] = text[:240]
            if index < self.context_hits and self.context_radius > 0:
                context = self._context(item["file"], item["line"])
                if context:
                    item["context"] = context
            kept.append(item)
        result = {
            "tool": "code.search_text",
            "query": str(payload.get("query") or "")[:300],
            "files_matched": payload.get("files_matched"),
            "truncated": payload.get("truncated"),
            "hits": kept,
            "omitted_hits": omitted,
            "compaction": {
                "context_radius": self.context_radius,
                "context_hits": min(self.context_hits, len(kept)),
                "raw_chars": len(json.dumps(dict(payload), ensure_ascii=False)),
            },
        }
        result = _fit_budget(result, self.max_chars)
        return result, {
            "kept_hits": len(result.get("hits") or []),
            "omitted_hits": int(result.get("omitted_hits") or 0),
        }

    def _compact_callers(self, payload: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        definitions = [
            item for item in payload.get("definitions") or [] if isinstance(item, Mapping)
        ][:12]
        callers = [
            item for item in payload.get("callers") or [] if isinstance(item, Mapping)
        ]
        kept: list[dict[str, Any]] = []
        for index, item in enumerate(callers[: self.max_hits]):
            row = _hit_identity(item)
            if not row:
                continue
            text = str(item.get("text") or "").rstrip()
            if text:
                row["text"] = text[:240]
            if index < self.context_hits and self.context_radius > 0:
                context = self._context(row["file"], row["line"])
                if context:
                    row["context"] = context
            kept.append(row)
        result = {
            "tool": "code.find_callers",
            "symbol": str(payload.get("symbol") or "")[:120],
            "definitions": [_compact_identity(item) for item in definitions],
            "callers": kept,
            "omitted_callers": max(0, len(callers) - len(kept)),
            "compaction": {
                "context_radius": self.context_radius,
                "context_hits": min(self.context_hits, len(kept)),
                "raw_chars": len(json.dumps(dict(payload), ensure_ascii=False)),
            },
        }
        result = _fit_budget(result, self.max_chars)
        return result, {
            "kept_callers": len(result.get("callers") or []),
            "omitted_callers": int(result.get("omitted_callers") or 0),
        }

    def _compact_trace(self, payload: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        paths = [p for p in payload.get("paths") or [] if isinstance(p, Mapping)]
        kept: list[dict[str, Any]] = []
        for path in paths[: self.max_hits]:
            files = [f for f in path.get("files") or [] if isinstance(f, Mapping)]
            kept.append({
                "direction": str(path.get("direction") or ""),
                "hops": path.get("hops"),
                "symbols": [str(s) for s in (path.get("symbols") or [])][:8],
                "files": [
                    {
                        "file": str(item.get("file") or "")[:240],
                        "line": item.get("line"),
                        "kind": str(item.get("kind") or "")[:40],
                    }
                    for item in files[:8]
                ],
            })
        result = {
            "tool": "code.trace_calls",
            "status": str(payload.get("status") or "")[:40],
            "symbol": str(payload.get("symbol") or "")[:120],
            "direction": str(payload.get("direction") or "")[:16],
            "edge_count": payload.get("edge_count"),
            "paths": kept,
            "omitted_paths": max(0, len(paths) - len(kept)),
            "compaction": {"raw_chars": len(json.dumps(dict(payload), ensure_ascii=False))},
        }
        result = _fit_budget(result, self.max_chars)
        return result, {
            "kept_paths": len(result.get("paths") or []),
            "omitted_paths": int(result.get("omitted_paths") or 0),
        }

    # ------------------------------------------------------------------ context
    def _context(self, relpath: str, line: int) -> list[str]:
        if self.source_root is None or int(line or 0) <= 0:
            return []
        rel = str(relpath or "").replace("\\", "/").lstrip("./")
        path = (self.source_root / rel).resolve()
        if not path.is_relative_to(self.source_root) or not path.is_file():
            return []
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        center = int(line) - 1
        start = max(0, center - self.context_radius)
        end = min(len(lines), center + self.context_radius + 1)
        rendered: list[str] = []
        for index in range(start, end):
            raw = lines[index].rstrip()
            if index != center and _is_noise(raw):
                continue
            # Keep code indentation and characters intact; only the prefix is
            # added. This is still a view; the raw file remains the evidence.
            rendered.append(f"{index + 1}: {raw[:240]}")
        return rendered


def _load_json(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _hit_identity(item: Mapping[str, Any]) -> dict[str, Any] | None:
    file_name = str(item.get("file") or "").replace("\\", "/").lstrip("./")
    try:
        line = int(item.get("line") or 0)
    except (TypeError, ValueError):
        return None
    if not file_name or line <= 0:
        return None
    return {"file": file_name[:300], "line": line}


def _compact_identity(item: Mapping[str, Any]) -> dict[str, Any]:
    row = _hit_identity(item)
    if row is None:
        return {}
    text = str(item.get("text") or "").rstrip()
    if text:
        row["text"] = text[:240]
    return row


def _is_noise(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if stripped.startswith(("//", "#", "/*", "*/", "*")):
        return True
    if stripped.startswith(("import ", "from ", "require(", "using ", "#include")):
        return True
    return False


def _fit_budget(payload: dict[str, Any], max_chars: int) -> dict[str, Any]:
    """Drop low-value detail until the rendered payload fits the budget."""

    if len(json.dumps(payload, ensure_ascii=False, separators=(",", ":"))) <= max_chars:
        return payload
    for key in ("hits", "callers", "paths"):
        values = payload.get(key)
        if not isinstance(values, list):
            continue
        # First shed context, then the tail of the list. The exact file:line
        # prefix survives for every retained item.
        for item in values:
            if isinstance(item, dict):
                item.pop("context", None)
        while len(values) > 1 and len(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        ) > max_chars:
            values.pop()
            omitted_key = {
                "hits": "omitted_hits",
                "callers": "omitted_callers",
                "paths": "omitted_paths",
            }[key]
            payload[omitted_key] = int(payload.get(omitted_key) or 0) + 1
    return payload
