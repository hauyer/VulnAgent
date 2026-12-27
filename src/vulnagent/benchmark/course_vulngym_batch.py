"""Batch autonomous VulnGym static-localization runner.

This is the course batch localizer: it localizes real advisories from the
official VulnGym dataset, then scores predictions with the official
``examples/evaluate.py``. Public-only deterministic sampling is the default;
answer-assisted subset selection is available only as an explicitly named
diagnostic mode and is recorded as non-blind.

Red-line (academic integrity)
-----------------------------
``vendor/VulnGym/data/entries.jsonl`` is read at startup to build a **redacted**
public spec per entry. In the default ``blind_public`` mode, selection uses
only public fields and a stable seeded hash sample; reference labels are not
consulted until the evaluator scores saved predictions. The explicitly named
``reference_assisted`` mode uses ``verify`` and ``critical_operation.file``
and can never claim a strict blind evaluation. All endpoint/trace labels are
stripped before model input, and a hard assertion re-checks every spec.

Pipeline per advisory
---------------------
1. Resolve the source snapshot at the exact vulnerable commit:
   ``https://github.com/<owner>/<repo>/archive/<commit>.tar.gz`` (no .git
   needed; valid for any commit), with a shallow ``git fetch`` fallback.
   Tarball sha256 and (repo, commit) are recorded; snapshots are cached.
2. Deterministic sink/source scan of the snapshot (reuses the task-01
   localization engine, no per-advisory answers).
3. The injected BaseLLM provider (DeepSeek by default) pinpoints the entry
   point and critical operation on a tight, file-bounded prompt.
4. ``synthesize_findings`` emits candidate (entry, critical-op) pairs from
   model picks + deterministic function clusters + bounded cross-file pairs.
5. All findings are aggregated into one VulnGym-schema ``findings.jsonl``;
   the official evaluator is then invoked and its JSON report parsed.

Usage::

    python -m vulnagent.benchmark.course_vulngym_batch \
        --out artifacts/course_exam/vulngym_batch \
        --vendor D:/.../vendor/VulnGym \
        --provider deepseek --reasoning-effort high \
        --max-output-tokens 16384 --max-entries 14
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import json
import logging
import math
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from collections import Counter, OrderedDict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from vulnagent.benchmark.course_vulngym import (
    has_snapshot_wrapper_prefix,
    normalize_course_path,
    normalize_commit,
    snapshot_project_root,
    strip_snapshot_wrapper,
    strip_wrapper_prefix,
)
from vulnagent.benchmark.course_vulngym_localize import (
    FileHit,
    build_localization_prompt_with_manifest,
    build_span_fetch_prompt_with_manifest,
    build_structural_candidates,
    build_candidate_selection_prompt,
    build_symbol_outline_with_manifest,
    expand_typescript_route_controller_findings,
    expand_category_hint_findings,
    fetch_outline_spans,
    force_hint_file_findings,
    expand_title_token_findings,
    find_source_root,
    interactive_localize_with_code_browser,
    model_location_range_diagnostics,
    parse_candidate_selection,
    parse_span_plan_with_status,
    parse_span_requests_with_status,
    parse_model_locations_with_status,
    scan_hints_for_public,
    scan_tree,
    select_category_knowledge,
    structural_span_findings,
    synthesize_findings,
    validate_localization_manifest_sources,
)
from vulnagent.benchmark.endpoint_relations import (
    link_findings_to_route_callgraph,
)
from vulnagent.benchmark.leak_guard import AnswersDenylist, WorkspaceLeakError
from vulnagent.llm.base import BaseLLM, LLMUsage
from vulnagent.llm.openai_compatible import LLMProviderError
from vulnagent.llm.observability import (
    ModelCallRecorder,
    new_model_call_id,
    sha256_text,
    utc_now_iso,
)
from vulnagent.research.program_model import ProgramMap, ProgramModelProvider

_WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def pair_fetch_lifecycle(
    pairs: list[dict[str, Any]], fetch_manifest: dict[str, Any],
) -> list[dict[str, Any]]:
    """Classify each Stage-A pair as proposed-only or fetched (both ends).

    Truth-blind: it only compares the pair's own requested ranges with the
    fetched ranges recorded by the fetch manifest.
    """

    ranges: dict[str, list[tuple[int, int]]] = {}
    for span in fetch_manifest.get("spans_fulfilled") or []:
        ranges.setdefault(str(span.get("file")), []).append(
            (int(span.get("start_line", 1)), int(span.get("end_line", 1))))
    unfulfilled = fetch_manifest.get("spans_unfulfilled") or []

    def fetched(span: dict[str, Any]) -> bool:
        line = int(span.get("start_line", 1))
        return any(start <= line <= end
                   for start, end in ranges.get(str(span.get("file")), []))

    details: list[dict[str, Any]] = []
    for pair in pairs:
        entry = pair["entry"]
        sink = pair["sink"]
        entry_ok = fetched(entry)
        sink_ok = fetched(sink)
        reason = ""
        if not (entry_ok and sink_ok):
            wanted = {str(entry.get("file")), str(sink.get("file"))}
            for item in unfulfilled:
                if str(item.get("file")) in wanted:
                    reason = str(item.get("reason") or "")
                    break
        details.append({
            "entry": entry,
            "sink": sink,
            "entry_span": pair.get("entry_span"),
            "sink_span": pair.get("sink_span"),
            "entry_fetched": entry_ok,
            "sink_fetched": sink_ok,
            "fetched": entry_ok and sink_ok,
            "reason": reason,
            "status": ("pending" if entry_ok and sink_ok
                       else "proposed_not_fetched"),
        })
    return details


def model_pair_findings(
    pair_details: list[dict[str, Any]],
    entry_id: str,
    public: dict[str, Any],
    *, max_pairs: int = 8,
) -> list[dict[str, Any]]:
    """Adopt a Stage-A pair whose both spans were fetched.

    The span boundaries are the model's structural claim about where the two
    halves live; emitting both boundaries keeps the request actionable
    without reading any truth label.
    """

    findings: list[dict[str, Any]] = []
    for detail in pair_details:
        if not detail.get("fetched"):
            continue
        entry = detail["entry"]
        sink = detail["sink"]
        entry_lines = {int(entry["start_line"]), int(entry["end_line"])}
        sink_lines = {int(sink["start_line"]), int(sink["end_line"])}
        for entry_line in sorted(entry_lines):
            for sink_line in sorted(sink_lines):
                if entry_line == sink_line and entry["file"] == sink["file"]:
                    continue
                findings.append({
                    "repo_url": public["repo_url"],
                    "commit": public["commit"],
                    "entry_point": {"file": entry["file"],
                                    "line": entry_line},
                    "critical_operation": {"file": sink["file"],
                                           "line": sink_line},
                    "finding_id": f"{entry_id}-mp-{len(findings)}",
                    "origin": "model_span_pair",
                    "note": str(detail.get("entry", {}).get("reason", ""))[:100]
                    or "stage-a pair adopted",
                })
                if len(findings) >= max_pairs:
                    return findings
    return findings


def pair_adoption(
    details: list[dict[str, Any]], findings: list[dict[str, Any]],
) -> dict[str, int]:
    """Count proposed / fetched / adopted pairs after findings synthesis."""

    adopted = 0
    half_selected = 0
    not_selected = 0
    for item in details:
        if not item["fetched"]:
            continue
        entry = item["entry"]
        sink = item["sink"]

        def inside(span: dict[str, Any], point: dict[str, Any]) -> bool:
            return (point.get("file") == span.get("file")
                    and int(span.get("start_line", 1))
                    <= int(point.get("line", 0))
                    <= int(span.get("end_line", 1)))

        matched = any(
            inside(entry, finding.get("entry_point") or {})
            and inside(sink, finding.get("critical_operation") or {})
            or inside(entry, finding.get("critical_operation") or {})
            and inside(sink, finding.get("entry_point") or {})
            for finding in findings
        )
        if matched:
            item["status"] = "adopted"
            adopted += 1
            continue
        one_side = any(
            inside(entry, finding.get("entry_point") or {})
            or inside(entry, finding.get("critical_operation") or {})
            or inside(sink, finding.get("entry_point") or {})
            or inside(sink, finding.get("critical_operation") or {})
            for finding in findings
        )
        item["status"] = ("fetched_half_selected" if one_side
                          else "fetched_not_selected")
        if one_side:
            half_selected += 1
        else:
            not_selected += 1
    return {
        "pairs_proposed": len(details),
        "pairs_fetched": sum(1 for item in details if item["fetched"]),
        "pairs_adopted": adopted,
        "pairs_proposed_not_fetched": sum(
            1 for item in details if not item["fetched"]),
        "pairs_fetched_not_adopted": half_selected + not_selected,
        "pairs_fetched_half_selected": half_selected,
        "pairs_fetched_not_selected": not_selected,
    }


def pairs_not_proposed(
    structural_findings: list[dict[str, Any]],
    details: list[dict[str, Any]],
) -> tuple[int, int]:
    """Structural pairs that Stage A never proposed (either orientation)."""

    def covered(point_a: dict[str, Any], point_b: dict[str, Any]) -> bool:
        for item in details:
            spans = [(item["entry"], item["sink"]),
                     (item["sink"], item["entry"])]
            for first, second in spans:
                if (first.get("file") == point_a.get("file")
                        and int(first["start_line"]) <= int(point_a.get("line", 0))
                        <= int(first["end_line"])
                        and second.get("file") == point_b.get("file")
                        and int(second["start_line"])
                        <= int(point_b.get("line", 0))
                        <= int(second["end_line"])):
                    return True
        return False

    total = 0
    missing = 0
    for finding in structural_findings:
        entry = finding.get("entry_point") or {}
        sink = finding.get("critical_operation") or {}
        if not entry or not sink:
            continue
        total += 1
        if not covered(entry, sink):
            missing += 1
    return total, missing


def _safe_tar_member_name(name: str) -> str:
    """Make a tar member name writable on Windows.

    GitHub tarballs occasionally contain control characters in file names
    (for example a trailing newline on ``AGENTS.md``).  Windows rejects those
    paths with WinError 123; strip control/invalid characters per component
    while retaining the POSIX separator expected by ``tarfile``.
    """

    parts: list[str] = []
    for part in name.replace("\\", "/").split("/"):
        cleaned = "".join(
            ch for ch in part
            if ord(ch) >= 32 and ch not in '<>:"|?*'
        ).rstrip(" .")
        if not cleaned or cleaned in {".", ".."}:
            continue
        if cleaned.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
            cleaned = f"_{cleaned}"
        parts.append(cleaned)
    return "/".join(parts)


LOGGER = logging.getLogger(__name__)

# Fresh-case checks scan public run ledgers, never dataset contents. Bound the
# walk and bytes read so a malformed workspace cannot make selection hang or
# consume unbounded memory. Exceeding a bound fails closed.
MAX_CASE_HISTORY_DIRECTORIES = 20_000
MAX_CASE_HISTORY_RECORDS = 10_000
MAX_CASE_HISTORY_RECORD_BYTES = 8 * 1024 * 1024
MAX_CASE_HISTORY_TOTAL_BYTES = 128 * 1024 * 1024
MAX_CASE_HISTORY_DATABASE_ROWS = 250_000

# ---------------------------------------------------------------------------
# Redaction: the ONLY fields that may reach the model / scanner.
# ---------------------------------------------------------------------------

PUBLIC_KEYS: frozenset[str] = frozenset({
    "entry_id", "report_id", "source_link", "vuln_ids", "origin",
    "project", "repo_url", "commit", "vuln_title",
    "vuln_category_l1", "vuln_category_l2",
})

# Top-level label channels that must never appear in a redacted spec.
TOP_LABEL_KEYS: frozenset[str] = frozenset({
    "entry_point", "critical_operation", "trace", "verify",
})

# Nested label keys inside any endpoint/trace object.
NESTED_LABEL_KEYS: frozenset[str] = frozenset({"code", "desc"})


@dataclass(frozen=True, slots=True)
class ConsumedCaseHistory:
    """Public case IDs already selected by prior VulnGym runs."""

    report_ids: frozenset[str]
    entry_ids: frozenset[str]
    manifest_count: int
    sha256: str


@contextmanager
def _case_history_reservation(history_root: Path) -> Iterator[sqlite3.Connection]:
    """Serialize case selection and reserve IDs in a small local SQLite file."""
    root_path = Path(history_root).expanduser()
    if root_path.is_symlink():
        raise ValueError("case history root must not be a symlink")
    root = root_path.resolve()
    root.mkdir(parents=True, exist_ok=True)
    database_path = root / ".vulngym-case-history.sqlite3"
    if database_path.is_symlink():
        raise ValueError("VulnGym case history database must not be a symlink")
    connection = sqlite3.connect(database_path, timeout=30.0)
    try:
        connection.execute("PRAGMA busy_timeout = 30000")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS consumed_reports ("
            "report_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, "
            "selected_at TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS consumed_entries ("
            "entry_id TEXT PRIMARY KEY, report_id TEXT NOT NULL, "
            "run_id TEXT NOT NULL, selected_at TEXT NOT NULL)"
        )
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
    finally:
        connection.close()


def load_consumed_case_history(
    history_root: Path,
    *,
    connection: sqlite3.Connection | None = None,
) -> ConsumedCaseHistory:
    """Read prior run manifests without opening dataset reference answers.

    Only public case identifiers are extracted. ``source_cache`` trees and
    paths containing an ``answers`` component are excluded before any file is
    opened. Incomplete selection records count as consumed so an interrupted
    model or source run cannot silently select the same case again. A corrupt
    selection ledger fails closed because its IDs cannot be trusted.
    """
    root = Path(history_root).expanduser().resolve()
    root_parts = {part.casefold() for part in root.parts}
    if "answers" in root_parts or "source_cache" in root_parts:
        raise ValueError(
            "case history root must not be inside answers or source_cache")
    if not root.exists():
        return ConsumedCaseHistory(frozenset(), frozenset(), 0,
                                   hashlib.sha256(b"").hexdigest())
    if not root.is_dir():
        raise ValueError("case history root must be a directory")

    report_ids: set[str] = set()
    entry_ids: set[str] = set()
    history_records: list[tuple[str, str]] = []
    candidates: set[Path] = set()
    # Prune excluded trees during traversal, rather than finding every file
    # first and filtering afterward. Course source caches can be large, and
    # answer directories should not even be enumerated as history sources.
    def fail_on_unreadable_history(error: OSError) -> None:
        raise error

    visited_directories = 0
    for directory, directory_names, file_names in os.walk(
        root, followlinks=False, onerror=fail_on_unreadable_history,
    ):
        visited_directories += 1
        if visited_directories > MAX_CASE_HISTORY_DIRECTORIES:
            raise ValueError("VulnGym case history exceeds directory scan limit")
        current = Path(directory)
        directory_names[:] = sorted(
            name for name in directory_names
            if name.casefold() not in {"answers", "source_cache"}
            and not (current / name).is_symlink()
        )
        candidates.update(
            current / name for name in file_names
            if name in {"manifest.json", "case_selection.json"}
        )
        if len(candidates) > MAX_CASE_HISTORY_RECORDS:
            raise ValueError("VulnGym case history exceeds record scan limit")
    total_record_bytes = 0
    for path in sorted(set(candidates)):
        try:
            relative = path.relative_to(root)
        except ValueError:
            continue
        parts = {part.casefold() for part in relative.parts}
        if "answers" in parts or "source_cache" in parts:
            continue
        if path.is_symlink():
            if path.name == "case_selection.json":
                raise ValueError(
                    f"symlinked VulnGym case selection record: {relative.as_posix()}"
                )
            continue
        if not path.is_file():
            continue
        try:
            path.resolve(strict=True).relative_to(root)
            size = path.stat(follow_symlinks=False).st_size
            if size > MAX_CASE_HISTORY_RECORD_BYTES:
                raise ValueError("history record exceeds size limit")
            total_record_bytes += size
            if total_record_bytes > MAX_CASE_HISTORY_TOTAL_BYTES:
                raise ValueError("history records exceed total size limit")
            raw = path.read_bytes()
        except (OSError, RuntimeError, ValueError) as error:
            if isinstance(error, ValueError) and "size limit" in str(error):
                raise ValueError(
                    f"VulnGym case history exceeds byte limit: {path.name}"
                ) from None
            if path.name == "case_selection.json":
                raise ValueError(
                    f"unreadable VulnGym case selection record: {relative.as_posix()}"
                ) from None
            continue
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            if path.name == "case_selection.json":
                raise ValueError(
                    f"corrupt VulnGym case selection record: {relative.as_posix()}"
                ) from None
            # Older non-benchmark experiment folders also use manifest.json.
            # They carry no parseable selection record and cannot contribute
            # IDs; current VGM runs additionally write case_selection.json
            # before invoking a model or source adapter.
            continue
        if not isinstance(data, dict):
            if path.name == "case_selection.json":
                raise ValueError(
                    f"invalid VulnGym case selection record: {relative.as_posix()}"
                )
            continue

        is_case_selection = path.name == "case_selection.json"
        if is_case_selection:
            schema = data.get("schema")
            if not isinstance(schema, str) or not schema.startswith(
                "vulngym-case-selection/"
            ):
                raise ValueError(
                    f"unknown VulnGym case selection schema: {relative.as_posix()}"
                )

        found_selection_record = False

        def add_strings(
            target: set[str], value: object, *, uppercase: bool,
            strict: bool = False,
        ) -> None:
            nonlocal found_selection_record
            if value is None and not strict:
                return
            if not isinstance(value, list):
                if strict:
                    raise ValueError(
                        f"invalid VulnGym case selection field: {relative.as_posix()}"
                    )
                return
            values: list[str] = []
            for item in value:
                if not isinstance(item, str) or not item.strip() or len(item) > 512:
                    if strict:
                        raise ValueError(
                            f"invalid VulnGym case selection ID: {relative.as_posix()}"
                        )
                    continue
                values.append(item.strip())
            if values:
                found_selection_record = True
                if uppercase:
                    target.update(item.upper() for item in values)
                else:
                    target.update(values)

        add_strings(
            report_ids, data.get("manual_report_filter"), uppercase=True,
            strict=is_case_selection and "manual_report_filter" in data,
        )
        add_strings(
            report_ids, data.get("covered_report_ids"), uppercase=True,
            strict=is_case_selection and "covered_report_ids" in data,
        )
        add_strings(
            report_ids, data.get("selected_report_ids"), uppercase=True,
            strict=is_case_selection and "selected_report_ids" in data,
        )
        add_strings(
            report_ids, data.get("prior_used_report_ids"), uppercase=True,
            strict=is_case_selection and "prior_used_report_ids" in data,
        )
        add_strings(
            report_ids, data.get("excluded_repeated_report_ids"), uppercase=True,
            strict=is_case_selection and "excluded_repeated_report_ids" in data,
        )
        add_strings(
            entry_ids, data.get("selected_entry_ids"), uppercase=False,
            strict=is_case_selection and "selected_entry_ids" in data,
        )
        add_strings(
            entry_ids, data.get("prior_used_entry_ids"), uppercase=False,
            strict=is_case_selection and "prior_used_entry_ids" in data,
        )
        add_strings(
            entry_ids, data.get("excluded_repeated_entry_ids"), uppercase=False,
            strict=is_case_selection and "excluded_repeated_entry_ids" in data,
        )

        per_report = data.get("per_report")
        if is_case_selection and "per_report" in data and not isinstance(
            per_report, dict,
        ):
            raise ValueError(
                f"invalid VulnGym per_report record: {relative.as_posix()}"
            )
        if isinstance(per_report, dict):
            found_selection_record = found_selection_record or bool(per_report)
            for key in per_report:
                if not isinstance(key, str) or not key.strip() or len(key) > 512:
                    if is_case_selection:
                        raise ValueError(
                            f"invalid VulnGym per_report ID: {relative.as_posix()}"
                        )
                    continue
                report_ids.add(key.strip().upper())
            for item in per_report.values():
                if not isinstance(item, dict):
                    if is_case_selection:
                        raise ValueError(
                            f"invalid VulnGym per_report record: {relative.as_posix()}"
                        )
                    continue
                add_strings(
                    entry_ids, item.get("entry_ids"), uppercase=False,
                    strict=is_case_selection and "entry_ids" in item,
                )
                entry_id = item.get("entry_id")
                if entry_id is not None:
                    if (not isinstance(entry_id, str) or not entry_id.strip()
                            or len(entry_id) > 512):
                        if is_case_selection:
                            raise ValueError(
                                f"invalid VulnGym per_report entry ID: {relative.as_posix()}"
                            )
                    else:
                        entry_ids.add(entry_id.strip())
                        found_selection_record = True

        if found_selection_record:
            history_records.append((
                relative.as_posix(), hashlib.sha256(raw).hexdigest(),
            ))

    reservation_digest: str | None = None
    database_path = root / ".vulngym-case-history.sqlite3"
    if database_path.is_symlink():
        raise ValueError("VulnGym case history database must not be a symlink")
    owned_connection = None
    try:
        if connection is None and database_path.is_file():
            owned_connection = sqlite3.connect(
                database_path, timeout=30.0,
            )
            connection = owned_connection
        if connection is not None:
            report_cursor = connection.execute(
                "SELECT report_id, run_id, selected_at FROM consumed_reports "
                "ORDER BY report_id LIMIT ?", (MAX_CASE_HISTORY_DATABASE_ROWS + 1,)
            )
            entry_cursor = connection.execute(
                "SELECT entry_id, report_id, run_id, selected_at "
                "FROM consumed_entries ORDER BY entry_id LIMIT ?",
                (MAX_CASE_HISTORY_DATABASE_ROWS + 1,),
            )
            report_rows = report_cursor.fetchall()
            entry_rows = entry_cursor.fetchall()
            if (len(report_rows) > MAX_CASE_HISTORY_DATABASE_ROWS
                    or len(entry_rows) > MAX_CASE_HISTORY_DATABASE_ROWS):
                raise ValueError("VulnGym case reservation database exceeds row limit")
            report_ids.update(str(row[0]).upper() for row in report_rows)
            entry_ids.update(str(row[0]) for row in entry_rows)
            if report_rows or entry_rows:
                reservation_digest = hashlib.sha256(json.dumps(
                    {"reports": report_rows, "entries": entry_rows},
                    separators=(",", ":"), ensure_ascii=True,
                ).encode("ascii")).hexdigest()
    except sqlite3.Error:
        raise ValueError(
            "VulnGym case reservation database is unreadable"
        ) from None
    finally:
        if owned_connection is not None:
            owned_connection.close()

    manifest_count = len(history_records)
    if reservation_digest is not None:
        history_records.append((".vulngym-case-history.sqlite3",
                                reservation_digest))
    canonical = json.dumps(history_records, separators=(",", ":"),
                           ensure_ascii=True).encode("ascii")
    return ConsumedCaseHistory(
        report_ids=frozenset(report_ids),
        entry_ids=frozenset(entry_ids),
        manifest_count=manifest_count,
        sha256=hashlib.sha256(canonical).hexdigest(),
    )


class RedactionLeakError(RuntimeError):
    """Raised when a label channel is about to reach the model prompt."""


def redact_entry(raw: dict[str, Any]) -> dict[str, Any]:
    """Project a raw VulnGym entry onto the public metadata contract.

    Raises :class:`RedactionLeakError` when the projected dict still carries
    any label key (defensive; the projection itself only keeps PUBLIC_KEYS).
    """
    public = {k: raw[k] for k in sorted(PUBLIC_KEYS) if k in raw}
    assert_public_clean(public, where="redact_entry")
    return public


def assert_public_clean(public: dict[str, Any], where: str = "") -> None:
    """Hard-fail if any label channel leaked into the public spec."""
    for key in TOP_LABEL_KEYS:
        if key in public:
            raise RedactionLeakError(
                f"[{where}] label key {key!r} leaked into the model-visible "
                f"public spec; redaction is broken")
    # Nested dicts (if ever someone forwards entry_point objects) must not
    # carry code/desc either.
    for value in public.values():
        if isinstance(value, dict):
            for nk in NESTED_LABEL_KEYS:
                if nk in value:
                    raise RedactionLeakError(
                        f"[{where}] nested label key {nk!r} leaked into a "
                        f"public spec object")


_ENTRY_SURFACE_RE = __import__("re").compile(
    r"BaseHTTPRequestHandler|HTTPServer|serve_forever|"
    r"@app\.(route|get|post|put|delete)|@router\.(get|post|put|delete)|"
    r"FastAPI\(|Flask\(|add_api_route|\.add_url_rule|APIRouter\("
)


def _prioritize_entry_surface(root: Path,
                              ranked: list[FileHit]) -> list[FileHit]:
    """Move files that expose a network entry surface ahead in the ranking.

    For remotely-triggered defects the vulnerable sink lives in (or is
    reachable from) an HTTP handler / route file; a library file that merely
    matches generic sink regexes is a poorer locus. We add a score bonus so
    these files are shown to the model and dense-scanned first.
    """
    boosted: list[FileHit] = []
    for h in ranked:
        try:
            text = (root / h.relpath).read_text(
                encoding="utf-8", errors="replace")
        except OSError:
            boosted.append(h)
            continue
        if _ENTRY_SURFACE_RE.search(text):
            h.score = h.score + 80
        boosted.append(h)
    boosted.sort(key=lambda h: h.score, reverse=True)
    return boosted


# ---------------------------------------------------------------------------
# Data loading (entries.jsonl read ONCE; labels never leave this function)
# ---------------------------------------------------------------------------

def load_redacted_candidates(
    entries_path: Path,
    *,
    selection_mode: str = "blind_public",
    selection_seed: str = "vulnagent-public-v1",
    report_ids: set[str] | None = None,
    exclude_report_ids: set[str] | None = None,
    exclude_entry_ids: set[str] | None = None,
    max_entries: int | None = None,
    balance_projects: bool = False,
    one_entry_per_report: bool = False,
) -> list[dict[str, Any]]:
    """Read entries.jsonl and return public specs for selected candidates.

    ``blind_public`` selects from redacted public metadata only. If capped, it
    uses a stable SHA-256 ordering so selection is reproducible and independent
    of file order or reference labels. ``reference_assisted`` preserves the
    earlier human-verified Python subset, but callers must record that the run
    is not blind.
    """
    if selection_mode not in {"blind_public", "reference_assisted"}:
        raise ValueError(f"unsupported selection_mode: {selection_mode}")
    if max_entries is not None and max_entries < 1:
        raise ValueError("max_entries must be positive when provided")
    normalized_report_ids = (
        {str(report_id).upper() for report_id in report_ids}
        if report_ids is not None else None
    )
    normalized_excluded_reports = {
        str(report_id).strip().upper() for report_id in (exclude_report_ids or set())
        if str(report_id).strip()
    }
    normalized_excluded_entries = {
        str(entry_id).strip() for entry_id in (exclude_entry_ids or set())
        if str(entry_id).strip()
    }

    selected: list[dict[str, Any]] = []
    with entries_path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            raw = json.loads(line)
            public = redact_entry(raw)
            if str(public.get("report_id", "")).strip().upper() in normalized_excluded_reports:
                continue
            if str(public.get("entry_id", "")).strip() in normalized_excluded_entries:
                continue
            if (normalized_report_ids is not None and str(
                    public.get("report_id", "")).upper()
                    not in normalized_report_ids):
                continue
            if selection_mode == "reference_assisted":
                if raw.get("verify") != 1:
                    continue
                co_file = str(raw.get("critical_operation", {}).get("file", ""))
                if not co_file.endswith(".py"):
                    continue
                selected.append(public)
                if max_entries is not None and len(selected) >= max_entries:
                    break
            else:
                selected.append(public)

    if selection_mode == "blind_public":
        selected.sort(key=lambda item: (
            hashlib.sha256(
                f"{selection_seed}:{item.get('entry_id', '')}".encode("utf-8")
            ).hexdigest(),
            str(item.get("entry_id", "")),
        ))
        if one_entry_per_report:
            seen_reports: set[str] = set()
            deduped: list[dict[str, Any]] = []
            for item in selected:
                report_key = str(item.get("report_id", "")).strip().upper()
                if report_key in seen_reports:
                    continue
                seen_reports.add(report_key)
                deduped.append(item)
            selected = deduped
        if balance_projects and len(selected) > 1:
            # Public-only round-robin across normalized repositories so a
            # single repository cannot monopolize a capped batch. Bucket by
            # repo_url (owner/repo) first; project labels split one repo into
            # many aliases (e.g. openclaw vs openclaw/openclaw).
            buckets: dict[str, list[dict[str, Any]]] = {}
            for item in selected:
                repo_key = re.sub(
                    r"^https?://(?:www\.)?github\.com/",
                    "",
                    str(item.get("repo_url") or "").strip().lower(),
                )
                repo_key = re.sub(r"\.git$", "", repo_key).strip("/")
                if not repo_key:
                    repo_key = (
                        re.sub(
                            r"[^a-z0-9]+", "",
                            str(item.get("project") or "unknown").lower(),
                        ) or "unknown"
                    )
                buckets.setdefault(repo_key, []).append(item)
            ordered_keys = sorted(
                buckets,
                key=lambda key: hashlib.sha256(
                    f"{selection_seed}:proj:{key}".encode("utf-8")
                ).hexdigest(),
            )
            interleaved: list[dict[str, Any]] = []
            while ordered_keys:
                next_keys: list[str] = []
                for key in ordered_keys:
                    interleaved.append(buckets[key].pop(0))
                    if buckets[key]:
                        next_keys.append(key)
                ordered_keys = next_keys
            selected = interleaved
        if max_entries is not None:
            selected = selected[:max_entries]
    return selected


# ---------------------------------------------------------------------------
# Source snapshot cache
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class SnapshotRecord:
    repo_url: str
    commit: str
    cache_dir: Path
    source_root: Path
    tarball_sha256: str
    fetch_method: str
    bytes_downloaded: int


class SourceCache:
    """Read cached GitHub snapshots; network fetching must be explicitly enabled."""

    def __init__(self, root: Path, *, timeout: float = 120.0,
                 allow_download: bool = False,
                 extra_roots: Iterable[Path] = ()) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.allow_download = allow_download
        self.extra_roots = [Path(item) for item in extra_roots]
        self._manifest_path = self.root / "source_manifest.jsonl"

    @staticmethod
    def _split_repo(repo_url: str) -> tuple[str, str]:
        if not isinstance(repo_url, str):
            raise ValueError("repo_url must be a GitHub HTTPS URL")
        parsed = urlparse(repo_url.strip())
        if (parsed.scheme.lower() != "https"
                or parsed.netloc.lower() not in {"github.com", "www.github.com"}
                or parsed.query or parsed.fragment):
            raise ValueError("repo_url must be a plain GitHub HTTPS repository URL")
        path = unquote(parsed.path).strip("/")
        parts = path.split("/")
        if len(parts) != 2:
            raise ValueError("repo_url must identify exactly one owner/repository")
        owner, repo = parts
        if repo.lower().endswith(".git"):
            repo = repo[:-4]
        safe_component = re.compile(r"[A-Za-z0-9._-]{1,100}\Z")
        if (not safe_component.fullmatch(owner)
                or not safe_component.fullmatch(repo)
                or owner in {".", ".."} or repo in {".", ".."}):
            raise ValueError("repo_url contains an unsafe owner or repository name")
        return owner, repo

    def _cache_dir(self, owner: str, repo: str, commit: str) -> Path:
        safe_component = re.compile(r"[A-Za-z0-9._-]{1,100}\Z")
        if (not safe_component.fullmatch(owner)
                or not safe_component.fullmatch(repo)
                or owner in {".", ".."} or repo in {".", ".."}
                or not re.fullmatch(r"[a-fA-F0-9]{7,64}", commit)):
            raise ValueError("unsafe repository or commit cache identity")
        name = f"{owner}__{repo}__{commit[:12]}"
        return self.root / name

    def has_cached_snapshot(self, repo_url: str, commit: str) -> bool:
        """Return True if a usable local snapshot already exists in any cache root.

        This performs no network I/O and never mutates the cache; callers use it
        to drop offline candidates that would otherwise become cache misses.
        """
        try:
            owner, repo = self._split_repo(repo_url)
        except ValueError:
            return False
        short = normalize_commit(commit)[:12]
        if not short:
            return False
        dir_name = f"{owner}__{repo}__{short}"
        for base in (self.root, *self.extra_roots):
            target = base / dir_name
            try:
                if (target / ".extracted.json").is_file():
                    return True
            except OSError:
                continue
        return False

    async def get(self, repo_url: str, commit: str) -> SnapshotRecord:
        owner, repo = self._split_repo(repo_url)
        if not isinstance(commit, str) or not re.fullmatch(
                r"[a-fA-F0-9]{7,64}", commit.strip()):
            raise ValueError("commit must be a 7-64 character hexadecimal ID")
        commit = commit.strip().lower()
        cdir = self._cache_dir(owner, repo, commit)
        cache_root = self.root
        # Extra cache roots let one run reuse snapshots spread across several
        # previous ``artifacts/course_exam/*/source_cache`` directories.
        for candidate_root in self.extra_roots:
            candidate = candidate_root / cdir.name
            if (candidate / ".extracted.json").exists():
                cache_root = candidate_root
                cdir = candidate
                break
        marker = cdir / ".extracted.json"
        try:
            resolved_root = cache_root.resolve(strict=True)
            resolved_cache = cdir.resolve(strict=False)
            resolved_cache.relative_to(resolved_root)
        except (OSError, RuntimeError, ValueError) as exc:
            raise ValueError(
                "source cache entry resolves outside the cache root") from exc
        if cdir.is_symlink():
            raise ValueError("source cache entry directory must not be a symlink")
        if marker.exists():
            if marker.is_symlink():
                raise ValueError("source cache marker must not be a symlink")
            meta = json.loads(marker.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                raise ValueError(f"invalid source cache marker: {marker}")
            source_root_value = meta.get("source_root")
            if not isinstance(source_root_value, str) or not source_root_value:
                raise FileNotFoundError(
                    f"offline source cache entry is incomplete: {cdir}")
            cached_root = Path(source_root_value)
            if not (cached_root.is_dir() and any(cached_root.iterdir())):
                tarball = cdir / "snapshot.tar.gz"
                if tarball.is_file() and tarball.stat().st_size > 100:
                    extracted_root = self._extract_cached_tarball(
                        tarball, cdir / "extracted")
                    if extracted_root is not None:
                        cached_root = extracted_root
                        meta["source_root"] = str(extracted_root)
                        marker.write_text(json.dumps(meta), encoding="utf-8")
            if cached_root.is_dir() and any(cached_root.iterdir()):
                # Cache entries built by older runs may point at the archive
                # staging directory that still contains the ``<repo>-<sha>``
                # wrapper. Strip it here so a cache's provenance cannot decide
                # whether repo-relative paths carry a wrapper prefix; the
                # marker is rewritten so the next run sees the same root.
                unwrapped = snapshot_project_root(cached_root)
                if unwrapped != cached_root:
                    LOGGER.info(
                        "stripped snapshot wrapper %s -> %s",
                        cached_root.name, unwrapped.name)
                    cached_root = unwrapped
                    meta["source_root"] = str(cached_root)
                    marker.write_text(json.dumps(meta), encoding="utf-8")
                try:
                    resolved_cache = cdir.resolve(strict=True)
                    resolved_source = cached_root.resolve(strict=True)
                    resolved_source.relative_to(resolved_cache)
                except (OSError, RuntimeError, ValueError) as exc:
                    raise ValueError(
                        "source cache marker points outside its cache directory"
                    ) from exc
                try:
                    cached_owner, cached_repo = self._split_repo(
                        str(meta.get("repo_url", "")))
                except ValueError as exc:
                    raise ValueError(
                        "source cache marker identity does not match the request"
                    ) from exc
                if ((cached_owner.lower(), cached_repo.lower())
                        != (owner.lower(), repo.lower())
                        or normalize_commit(str(meta.get("commit", "")))
                        != commit):
                    raise ValueError(
                        "source cache marker identity does not match the request")
                return SnapshotRecord(
                    repo_url=repo_url, commit=commit, cache_dir=cdir,
                    source_root=cached_root,
                    tarball_sha256=meta["tarball_sha256"],
                    fetch_method=meta["fetch_method"],
                    bytes_downloaded=meta.get("bytes_downloaded", 0),
                )
            if not self.allow_download:
                raise FileNotFoundError(
                    f"offline source cache entry is incomplete: {cdir}")
            # stale marker (e.g. interrupted run) -> re-fetch
            shutil.rmtree(cdir, ignore_errors=True)

        if not self.allow_download:
            raise FileNotFoundError(
                f"offline source cache miss for {owner}/{repo}@{commit}")

        cdir.mkdir(parents=True, exist_ok=True)
        # codeload.github.com serves the tarball directly (the github.com
        # /archive URL 302-redirects there); hitting it directly is more
        # robust on flaky networks.
        archive_url = (f"https://codeload.github.com/{owner}/{repo}/tar.gz/"
                       f"{commit}")
        extract_dir = cdir / "extracted"
        if extract_dir.exists():
            shutil.rmtree(extract_dir, ignore_errors=True)
        extract_dir.mkdir(parents=True, exist_ok=True)

        tarball = cdir / "snapshot.tar.gz"
        try:
            sha, nbytes = await self._download(archive_url, tarball)
            method = "codeload_tarball"
        except Exception as exc:  # tarball failed -> shallow git fallback
            LOGGER.warning("tarball fetch failed for %s@%s: %s; trying git",
                           repo_url, commit[:10], exc)
            sha, nbytes = await self._git_shallow(owner, repo, commit,
                                                  extract_dir)
            method = "shallow_git"

        if method in ("archive_tarball", "codeload_tarball"):
            with tarfile.open(tarball, "r:gz") as tf:
                members = []
                for member in tf.getmembers():
                    if member.issym() or member.islnk():
                        continue
                    safe_name = _safe_tar_member_name(member.name)
                    if not safe_name:
                        continue
                    member.name = safe_name
                    if member.linkname:
                        member.linkname = _safe_tar_member_name(member.linkname)
                    # PAX headers can override TarInfo.name during extraction.
                    if "path" in member.pax_headers:
                        member.pax_headers["path"] = safe_name
                    if "linkpath" in member.pax_headers:
                        member.pax_headers["linkpath"] = _safe_tar_member_name(
                            member.pax_headers["linkpath"])
                    members.append(member)
                tf.extractall(extract_dir, members=members, filter="data")
            src = find_source_root(extract_dir)
            src = snapshot_project_root(src)
        else:
            src = extract_dir / "git_clone"
        if not src.is_dir():
            raise FileNotFoundError(f"snapshot root missing: {src}")

        record = SnapshotRecord(
            repo_url=repo_url, commit=commit, cache_dir=cdir,
            source_root=src, tarball_sha256=sha,
            fetch_method=method, bytes_downloaded=nbytes,
        )
        marker.write_text(json.dumps({
            "repo_url": repo_url, "commit": commit,
            "source_root": str(src), "tarball_sha256": sha,
            "fetch_method": method, "bytes_downloaded": nbytes,
        }), encoding="utf-8")
        with self._manifest_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "repo_url": repo_url, "commit": commit,
                "sha256": sha, "method": method, "bytes": nbytes,
            }, ensure_ascii=False) + "\n")
        return record

    @staticmethod
    def _extract_cached_tarball(tarball: Path, extract_dir: Path) -> Path | None:
        """Unpack a local cached snapshot tarball with the same path guards."""
        try:
            resolved_dir = extract_dir.resolve(strict=False)
            if extract_dir.exists():
                shutil.rmtree(extract_dir, ignore_errors=True)
            extract_dir.mkdir(parents=True, exist_ok=True)
            with tarfile.open(tarball, "r:*") as tf:
                members = []
                for member in tf.getmembers():
                    if member.issym() or member.islnk():
                        continue
                    safe_name = _safe_tar_member_name(member.name)
                    if not safe_name:
                        continue
                    member.name = safe_name
                    if member.linkname:
                        member.linkname = _safe_tar_member_name(member.linkname)
                    if "path" in member.pax_headers:
                        member.pax_headers["path"] = safe_name
                    if "linkpath" in member.pax_headers:
                        member.pax_headers["linkpath"] = _safe_tar_member_name(
                            member.pax_headers["linkpath"])
                    members.append(member)
                tf.extractall(resolved_dir, members=members, filter="data")
        except (OSError, tarfile.TarError, RecursionError):
            return None
        src = find_source_root(resolved_dir)
        src = snapshot_project_root(src) if src.is_dir() else src
        return src if src.is_dir() else None

    async def _download(self, url: str, dest: Path) -> tuple[str, int]:
        import httpx
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._download_sync, url, dest)

    def _download_sync(self, url: str, dest: Path) -> tuple[str, int]:
        import httpx
        last_exc: Exception | None = None
        # 5 attempts with exponential backoff (2s, 4s, 8s, 16s, 32s).
        for attempt in range(5):
            try:
                with httpx.Client(
                    timeout=httpx.Timeout(self.timeout, connect=30.0),
                    follow_redirects=True,
                    headers={"User-Agent": "vulnagent-course/1.0",
                             "Accept": "application/x-gzip"},
                ) as client:
                    resp = client.get(url)
                    resp.raise_for_status()
                    data = resp.content
                dest.write_bytes(data)
                return hashlib.sha256(data).hexdigest(), len(data)
            except Exception as exc:  # network flakiness -> retry
                last_exc = exc
                wait = 2 ** (attempt + 1)
                LOGGER.warning("download attempt %d/5 failed for %s: %s; "
                               "retry in %ds", attempt + 1, url, exc, wait)
                time.sleep(wait)
        raise RuntimeError(f"download failed after 5 attempts: {last_exc}")

    async def _git_shallow(self, owner: str, repo: str, commit: str,
                           extract_dir: Path) -> tuple[str, int]:
        dest = extract_dir / "git_clone"
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        repo_url = f"https://github.com/{owner}/{repo}.git"
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        cmds = [
            ["git", "init", str(dest)],
            ["git", "-C", str(dest), "remote", "add", "origin", repo_url],
            ["git", "-C", str(dest), "fetch", "--depth", "1", "origin", commit],
            ["git", "-C", str(dest), "checkout", "FETCH_HEAD", "--"],
        ]
        for cmd in cmds:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  env=env, timeout=600)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"git shallow fetch failed: {' '.join(cmd)} :: "
                    f"{proc.stderr[:300]}")
        # fingerprint the working tree
        h = hashlib.sha256()
        nbytes = 0
        for p in sorted(dest.rglob("*")):
            if p.is_file() and ".git" not in p.parts:
                rel = p.relative_to(dest).as_posix().encode()
                try:
                    b = p.read_bytes()
                except OSError:
                    continue
                h.update(rel)
                h.update(b)
                nbytes += len(b)
        return h.hexdigest(), nbytes


# ---------------------------------------------------------------------------
# Per-advisory localization
# ---------------------------------------------------------------------------

def _semantic_prefilter_query(public: Mapping[str, Any]) -> str:
    """One bounded lexical query for the chunk-level BM25 prefilter.

    It deliberately uses only public advisory facts and the same token scan as
    the prompt builder. No repository text is uploaded here; the query is sent
    to the local BM25 scorer, while the remaining selected chunks still pass
    through the existing remote-upload policy.
    """

    title = str(public.get("vuln_title") or "").strip()
    category = " ".join(
        str(public.get(key) or "").strip()
        for key in ("vuln_category_l1", "vuln_category_l2")
    ).strip()
    hints = " ".join(scan_hints_for_public(public)[:12])
    query = " ".join(part for part in (title, category, hints) if part)
    return query[:1200]


@dataclass(slots=True)
class EntryResult:
    entry_id: str
    report_id: str
    project: str
    repo_url: str
    commit: str
    findings: list[dict[str, Any]]
    n_ranked: int
    top_files: list[dict[str, Any]]
    model_raw: str
    model_error: str | None
    model_picks: dict[str, list[dict[str, Any]]]
    decision_trace: list[dict[str, Any]]
    snapshot: SnapshotRecord | None
    error: str | None = None
    endpoint_exploration: list[dict[str, Any]] = field(default_factory=list)
    pre_relation_findings: list[dict[str, Any]] = field(default_factory=list)
    pre_adjudicator_findings: list[dict[str, Any]] | None = None


def _atomic_write_text(path: Path, text: str) -> None:
    """Replace a small run artifact only after its complete contents are saved."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_write_lines(path: Path, lines: Iterable[str]) -> None:
    """Stream lines to a sibling temp file and atomically publish on success."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as fh:
            for line in lines:
                fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _aggregate_finding_generation(results: list[EntryResult]) -> dict[str, Any]:
    """Summarize candidate pressure without conflating generation and output caps."""
    steps = [
        step["synthesize"]
        for result in results
        for step in result.decision_trace
        if isinstance(step.get("synthesize"), dict)
    ]
    origin_totals: dict[str, int] = {}
    final_origin_totals: dict[str, int] = {}
    for step in steps:
        counts = step.get("origin_counts_after_cap", {})
        if not isinstance(counts, dict):
            continue
        for origin, count in counts.items():
            if (isinstance(count, int) and not isinstance(count, bool)
                    and count >= 0):
                key = str(origin)
                origin_totals[key] = origin_totals.get(key, 0) + count
    # The final mix is computed from the actual emitted findings rather than a
    # generation trace projection, so a trace omission cannot skew the manifest.
    for result in results:
        for finding in result.findings:
            origin = str(finding.get("origin", "unknown"))
            final_origin_totals[origin] = final_origin_totals.get(origin, 0) + 1

    def _sum_int(field: str) -> int:
        total = 0
        for step in steps:
            value = step.get(field, 0)
            if (isinstance(value, int) and not isinstance(value, bool)
                    and value >= 0):
                total += value
        return total

    return {
        "entries_with_synthesis": len(steps),
        "synthesis_candidates_before_cap": _sum_int(
            "unique_candidates_before_cap"),
        "synthesis_candidates_truncated_by_cap": _sum_int(
            "candidates_truncated_by_cap"),
        "synthesis_cap_saturated_entries": sum(
            bool(step.get("cap_saturated")) for step in steps),
        "static_augmentation_candidates": _sum_int(
            "n_added_by_static_augmentation"),
        "static_augmentation_limit_reached_entries": sum(
            bool(step.get("static_augmentation_limit_reached"))
            for step in steps),
        "final_output_cap_saturated_entries": sum(
            bool(step.get("final_output_cap_saturated")) for step in steps),
        "final_output_candidates_truncated": _sum_int(
            "final_output_candidates_truncated"),
        "synthesis_selected_by_origin": dict(sorted(origin_totals.items())),
        "final_output_by_origin": dict(sorted(final_origin_totals.items())),
    }


def merge_interactive_and_tail(
    interactive_findings: list[dict[str, Any]],
    tail_findings: list[dict[str, Any]],
    *,
    tail_cap: int,
    max_findings: int,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Order one entry's findings: interactive candidates, then the tail.

    The evaluator ranks findings by their position inside the entry, so this
    order is the ranking contract. Interactive candidates were verified against
    files and lines on disk; heuristic tail rows were not, so they may only
    fill what the interaction left empty. ``tail_cap`` of ``-1`` keeps the tail
    uncapped (historical behaviour) and any non-negative value caps it.
    """
    def _key(item: dict[str, Any]) -> tuple[str, int, str, int]:
        entry = item.get("entry_point") or {}
        crit = item.get("critical_operation") or {}
        return (
            str(entry.get("file") or ""), int(entry.get("line") or 0),
            str(crit.get("file") or ""), int(crit.get("line") or 0),
        )

    interactive_keys = {_key(item) for item in interactive_findings}
    tail = [item for item in tail_findings if _key(item) not in interactive_keys]
    if tail_cap >= 0:
        tail = tail[:tail_cap]
    merged = [*interactive_findings, *tail][:max_findings]
    kept_interactive = sum(
        1 for item in merged if _key(item) in interactive_keys)
    return merged, {
        "n_interactive_kept": kept_interactive,
        "n_tail_kept": len(merged) - kept_interactive,
    }


def effective_tail_cap_for(
    *, configured: int, localization_mode: str, interactive_candidates: int,
) -> int:
    """Per-entry budget for non-interactive tail rows (``-1`` = unlimited).

    ``tail_fallback_cap=-1`` keeps its historical "unlimited" meaning wherever
    there is nothing better to offer. In ``interactive_code_browser`` mode a
    verified interactive candidate is strictly better evidence than a heuristic
    pair, so the tail is reduced to :data:`INTERACTIVE_TAIL_RESERVE` rows: the
    interaction already produced the answer, and a handful of rows still
    satisfies the tail's original job of guaranteeing a non-empty per-entry
    response. An explicit non-negative cap always wins, and an entry with no
    interactive candidate keeps the unlimited tail so a browser failure cannot
    silently produce an empty submission.
    """
    if configured >= 0:
        return configured
    if localization_mode == "interactive_code_browser" and interactive_candidates > 0:
        return INTERACTIVE_TAIL_RESERVE
    return -1


_INTERACTIVE_ORIGIN_PREFIX = "interactive_code_browser"
_RANKING_KS: tuple[int | str, ...] = (5, 10, 20, 48, "all")

#: Non-interactive tail entries kept per entry when the interactive browser
#: produced candidates and the caller left ``tail_fallback_cap`` at ``-1``.
#: The tail exists to guarantee a non-empty per-entry answer, not to compete
#: with verified interactive candidates; 3,495 of 3,809 rows in the
#: 2026-12-09 uncovered20 run were tail rows that could never be ranked.
INTERACTIVE_TAIL_RESERVE = 12


def repo_name_from_url(repo_url: str) -> str:
    """Return the repository name of a GitHub URL (``owner/repo`` -> ``repo``)."""
    cleaned = str(repo_url or "").strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    return cleaned.rsplit("/", 1)[-1] if "/" in cleaned else cleaned


def normalize_finding_wrapper_paths(
    finding: dict[str, Any], repo_name: str,
) -> int:
    """Strip a ``<repo>-<sha>/`` wrapper from every path inside a finding.

    Mutates ``finding`` in place and returns the number of paths rewritten.
    Applies to ``entry_point``, ``critical_operation`` and every ``trace`` step,
    because the evaluator indexes all three. The repository name is tried
    first; a generic ``<name>-<sha>/`` strip then catches archives whose wrapper
    uses the project label instead of the repository name.
    """
    rewritten = 0

    def _fix(container: Any) -> None:
        nonlocal rewritten
        if not isinstance(container, dict):
            return
        file_value = container.get("file")
        if not isinstance(file_value, str) or not file_value:
            return
        stripped, changed = strip_wrapper_prefix(file_value, repo_name)
        if not changed:
            stripped, changed = strip_snapshot_wrapper(stripped)
        if changed:
            container["file"] = stripped
            rewritten += 1

    _fix(finding.get("entry_point"))
    _fix(finding.get("critical_operation"))
    trace = finding.get("trace")
    if isinstance(trace, list):
        for step in trace:
            _fix(step)
    return rewritten


def assert_no_wrapper_prefix(findings: list[dict[str, Any]]) -> int:
    """Fail-closed guard: no exported finding may keep a wrapper prefix.

    Returns the number of findings checked so callers can record the coverage
    of the guard. Raises ``RuntimeError`` when a wrapper path survived
    normalisation, because such a path can never match a reference location and
    silently scores zero. The check is intentionally generic
    (``<any-name>-<7..40 hex>/``) rather than repository-name based: an archive
    wrapper uses the project label, which may differ from the repository name.
    """
    offending: list[str] = []
    for finding in findings:
        for role in ("entry_point", "critical_operation"):
            block = finding.get(role)
            file_value = block.get("file") if isinstance(block, dict) else None
            if isinstance(file_value, str) and has_snapshot_wrapper_prefix(file_value):
                offending.append(f"{role}:{file_value}")
        trace = finding.get("trace")
        if isinstance(trace, list):
            for step in trace:
                file_value = step.get("file") if isinstance(step, dict) else None
                if isinstance(file_value, str) and has_snapshot_wrapper_prefix(file_value):
                    offending.append(f"trace:{file_value}")
    if offending:
        raise RuntimeError(
            "wrapper-prefixed paths survived normalisation: "
            + ", ".join(sorted(set(offending))[:5]))
    return len(findings)


def _compute_ranking_metrics(
    all_findings: list[dict[str, Any]],
    eval_summary: dict[str, Any],
    total_advisories: int,
) -> dict[str, Any]:
    """Derive top-k precision / recall from the official evaluator detail.

    ``evaluate.py`` returns one row per submitted finding with ``index`` and
    ``matched_report_ids``. We recover each row's position inside its
    ``(repo_url, commit)`` entry group, then report advisory recall and finding
    precision at fixed cut-offs plus an interactive-only slice that proves hits
    came from the multi-turn code-browser rather than tail heuristics.
    """
    findings_detail = eval_summary.get("findings") if isinstance(eval_summary, dict) else None
    if not isinstance(findings_detail, list):
        return {"available": False, "reason": "evaluation_unavailable"}
    group_rank: dict[tuple[str, str], int] = {}
    ranked: list[dict[str, Any]] = []
    for row in findings_detail:
        if not isinstance(row, dict):
            continue
        key = (str(row.get("repo_url") or ""), str(row.get("commit") or ""))
        rank = group_rank.get(key, 0)
        group_rank[key] = rank + 1
        index = row.get("index")
        origin = ""
        if isinstance(index, int) and 0 <= index < len(all_findings):
            origin = str(all_findings[index].get("origin") or "")
        matched = [
            str(report_id) for report_id in (row.get("matched_report_ids") or ())
            if isinstance(report_id, str) and report_id
        ]
        ranked.append({
            "rank_in_entry": rank,
            "origin": origin,
            "matched_report_ids": matched,
        })

    def _block(rows: list[dict[str, Any]], k: int | str) -> dict[str, Any]:
        sliced = rows if k == "all" else [
            row for row in rows if row["rank_in_entry"] < k
        ]
        hits: set[str] = set()
        true_positives = 0
        for row in sliced:
            if row["matched_report_ids"]:
                true_positives += 1
                hits.update(row["matched_report_ids"])
        submitted = len(sliced)
        return {
            "k": k,
            "advisories_hit": len(hits),
            "advisory_recall": (
                round(len(hits) / total_advisories, 6) if total_advisories else 0.0
            ),
            "findings_submitted": submitted,
            "finding_precision": (
                round(true_positives / submitted, 6) if submitted else 0.0
            ),
        }

    interactive_rows = [
        row for row in ranked
        if row["origin"].startswith(_INTERACTIVE_ORIGIN_PREFIX)
    ]
    interactive_hits: set[str] = set()
    interactive_true_positives = 0
    for row in interactive_rows:
        if row["matched_report_ids"]:
            interactive_true_positives += 1
            interactive_hits.update(row["matched_report_ids"])
    interactive_submitted = len(interactive_rows)
    return {
        "available": True,
        "total_advisories": total_advisories,
        "at_k": {str(k): _block(ranked, k) for k in _RANKING_KS},
        "interactive_only": {
            "findings_submitted": interactive_submitted,
            "advisories_hit": len(interactive_hits),
            "advisory_recall": (
                round(len(interactive_hits) / total_advisories, 6)
                if total_advisories else 0.0
            ),
            "finding_precision": (
                round(interactive_true_positives / interactive_submitted, 6)
                if interactive_submitted else 0.0
            ),
        },
    }


def _evaluate_counterfactual_variants(
    *,
    evaluate_py: Path,
    entries_path: Path,
    eval_dir: Path,
    out_dir: Path,
    run_id: str,
    variants: Sequence[tuple[str, Path, list[dict[str, Any]]]],
) -> dict[str, Any]:
    """Score frozen same-run variants with the unmodified official evaluator."""
    payload: dict[str, Any] = {
        "schema": "vulngym-precision-counterfactual/1",
        "run_id": run_id,
        "evaluator": str(evaluate_py),
        "entries": str(entries_path),
        "variants": {},
    }
    for label, findings_path, rows in variants:
        report_path = eval_dir / f"eval_report.{run_id}.{label}.json"
        stdout_path = eval_dir / f"eval_stdout.{run_id}.{label}.txt"
        result: dict[str, Any] = {
            "findings_path": findings_path.relative_to(out_dir).as_posix(),
            "findings_count": len(rows),
            "findings_sha256": hashlib.sha256(findings_path.read_bytes()).hexdigest(),
            "eval_report_path": report_path.relative_to(out_dir).as_posix(),
            "status": "not_run",
        }
        if not rows:
            result.update({"status": "not_run_no_findings", "ranking_metrics": {"available": False}})
            payload["variants"][label] = result
            continue
        try:
            proc = subprocess.run(
                [sys.executable, str(evaluate_py), str(findings_path),
                 "--entries", str(entries_path), "--json-out", str(report_path),
                 "--verbose"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=300,
            )
            _atomic_write_text(
                stdout_path, proc.stdout + "\n--- stderr ---\n" + proc.stderr,
            )
            result["exit_code"] = proc.returncode
            if proc.returncode != 0 or not report_path.is_file():
                result["status"] = "failed_exit" if proc.returncode else "missing_output"
            else:
                parsed = json.loads(report_path.read_text(encoding="utf-8"))
                schema_error = _evaluation_summary_error(parsed)
                if schema_error:
                    result.update({"status": "invalid_output", "error": schema_error})
                else:
                    advisory = parsed.get("recall", {}).get("advisory_level") or {}
                    denominator = int(advisory.get("denominator") or 0)
                    result.update({
                        "status": "succeeded",
                        "advisory_recall": advisory,
                        "ranking_metrics": _compute_ranking_metrics(
                            rows, parsed, denominator,
                        ),
                        "eval_report_sha256": hashlib.sha256(
                            report_path.read_bytes()).hexdigest(),
                    })
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            result.update({"status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]})
        payload["variants"][label] = result
    metrics_path = eval_dir / f"counterfactual_metrics.{run_id}.json"
    _atomic_write_text(metrics_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    payload["artifact_path"] = metrics_path.relative_to(out_dir).as_posix()
    return payload


def _aggregate_per_report(
    results: list[EntryResult],
) -> OrderedDict[str, dict[str, Any]]:
    """Aggregate every entry under its advisory without last-entry overwrite."""
    per_report: OrderedDict[str, dict[str, Any]] = OrderedDict()
    for result in results:
        item = per_report.setdefault(result.report_id, {
            "report_id": result.report_id,
            # Backward-compatible convenience field; entry_ids is authoritative.
            "entry_id": result.entry_id,
            "entry_ids": [],
            "project": result.project,
            "n_entries": 0,
            "n_findings": 0,
            "errors": [],
            "error": None,
        })
        item["entry_ids"].append(result.entry_id)
        item["n_entries"] += 1
        item["n_findings"] += len(result.findings)
        if result.error:
            item["errors"].append({
                "entry_id": result.entry_id,
                "error": result.error,
            })
            if item["error"] is None:
                item["error"] = result.error
    return per_report


def _evaluation_summary_error(summary: Any) -> str | None:
    """Validate the evaluator JSON schema and its internally consistent counts."""
    if not isinstance(summary, dict):
        return "evaluation JSON root must be an object"
    totals = summary.get("totals")
    recall = summary.get("recall")
    advisories = summary.get("advisories")
    findings = summary.get("findings")
    if not isinstance(totals, dict) or not isinstance(recall, dict):
        return "evaluation JSON requires object fields 'totals' and 'recall'"
    if not isinstance(advisories, list) or not isinstance(findings, list):
        return "evaluation JSON requires list fields 'advisories' and 'findings'"

    def _integer(container: dict[str, Any], key: str) -> int | None:
        value = container.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        return value

    usable_entries = _integer(totals, "usable_entries")
    usable_advisories = _integer(totals, "usable_advisories")
    total_findings = _integer(totals, "findings")
    if None in (usable_entries, usable_advisories, total_findings):
        return "evaluation totals contain missing or invalid counts"
    if len(advisories) != usable_advisories or len(findings) != total_findings:
        return "evaluation detail lengths do not match the totals"
    if not all(isinstance(item, dict) for item in [*advisories, *findings]):
        return "evaluation detail arrays must contain objects"

    level_specs = (
        ("advisory_level", usable_advisories),
        ("entry_level", usable_entries),
    )
    for level, denominator in level_specs:
        block = recall.get(level)
        if not isinstance(block, dict):
            return f"evaluation recall is missing object '{level}'"
        numerator = _integer(block, "numerator")
        reported_denominator = _integer(block, "denominator")
        value = block.get("value")
        if (numerator is None or reported_denominator != denominator
                or isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(float(value)) or not 0.0 <= value <= 1.0):
            return f"evaluation recall '{level}' has invalid counts or value"
        if numerator > denominator:
            return f"evaluation recall '{level}' numerator exceeds denominator"
        expected = numerator / denominator if denominator else 0.0
        if not math.isclose(float(value), expected, rel_tol=1e-12, abs_tol=1e-12):
            return f"evaluation recall '{level}' value disagrees with its counts"

    if not all(
        isinstance(item.get("report_id"), str)
        and bool(item.get("report_id"))
        and isinstance(item.get("covered"), bool)
        and isinstance(item.get("matched_entries"), list)
        and isinstance(item.get("all_usable_entries"), list)
        for item in advisories
    ):
        return "evaluation advisory details have invalid fields"
    report_ids = [item["report_id"] for item in advisories]
    if len(set(report_ids)) != len(report_ids):
        return "evaluation advisory details contain duplicate report IDs"
    for item in advisories:
        matched = item["matched_entries"]
        usable = item["all_usable_entries"]
        if (not all(isinstance(entry, str) and entry for entry in matched)
                or not all(isinstance(entry, str) and entry for entry in usable)):
            return "evaluation advisory entry IDs must be non-empty strings"
        if len(set(matched)) != len(matched) or len(set(usable)) != len(usable):
            return "evaluation advisory details contain duplicate entry IDs"
        if not set(matched).issubset(usable):
            return "matched entries are not a subset of usable entries"
        if item["covered"] != bool(matched):
            return "advisory covered flag disagrees with matched entries"
    if sum(bool(item["covered"]) for item in advisories) != recall[
        "advisory_level"]["numerator"]:
        return "advisory recall numerator disagrees with advisory details"
    if sum(len(item["matched_entries"]) for item in advisories) != recall[
        "entry_level"]["numerator"]:
        return "entry recall numerator disagrees with advisory details"
    if sum(len(item["all_usable_entries"]) for item in advisories) != usable_entries:
        return "usable entry count disagrees with advisory details"
    return None


class CourseVulnGymBatchRunner:
    """Drive a static-localization pass over a recorded VulnGym selection."""

    def __init__(
        self,
        vendor_dir: str | Path,
        out_dir: str | Path,
        *,
        model: str = "deepseek-flash",
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: float = 300.0,
        max_findings_per_entry: int = 50,
        tail_fallback_cap: int = -1,
        max_entries: int | None = None,
        reasoning_effort: str = "low",
        max_output_tokens: int = 16_384,
        use_model: bool = True,
        localization_mode: str = "window",
        interactive_max_turns: int = 4,
        localization_strategy: str = "single",
        dual_max_turns: int = 7,
        ensemble_passes: int = 1,
        enable_selective_second_wave: bool = False,
        selective_second_wave_max_turns: int = 6,
        reranker: Any | None = None,
        enable_skeptic: bool = False,
        skeptic_top_k: int = 5,
        enable_listwise_adjudicator: bool = True,
        enable_precision_pruning: bool = False,
        enable_slice_first: bool = True,
        enable_repo_atlas: bool = True,
        enable_subsystem_router: bool = False,
        enable_trace_calls_tool: bool = True,
        enable_micro_poc_tool: bool = True,
        enable_generic_micro_probe: bool = False,
        enable_target_micro_exec: bool = False,
        enable_tiered_escalation: bool = True,
        escalation_llm: BaseLLM | None = None,
        secondary_model: str | None = None,
        secondary_base_url: str | None = None,
        llm_secondary: BaseLLM | None = None,
        enable_symbol_tools: bool = True,
        enable_read_memory: bool = True,
        enable_title_prebrief: bool = True,
        semantic_search: bool = False,
        neural_rerank: bool = False,
        retrieval_client: Any | None = None,
        enable_verifier: bool = True,
        verifier_max_turns: int = 3,
        enable_observation_compaction: bool = True,
        early_stop_zero_growth_turns: int = 0,
        answers_dir: Path | None = None,
        cache_dir: str | Path | list[str | Path] | None = None,
        allow_downloads: bool = False,
        case_history_root: str | Path | None = None,
        llm: BaseLLM | None = None,
        provider_name: str = "deepseek",
        selection_mode: str = "blind_public",
        selection_seed: str = "vulnagent-public-v1",
        strict_blind: bool | None = None,
        selection_report_ids: set[str] | None = None,
        model_call_recorder: ModelCallRecorder | None = None,
        settings: Any | None = None,
    ) -> None:
        if (isinstance(max_findings_per_entry, bool)
                or not isinstance(max_findings_per_entry, int)
                or max_findings_per_entry <= 0):
            raise ValueError(
                "max_findings_per_entry must be a positive integer")
        if reasoning_effort not in {"off", "low", "high", "max"}:
            raise ValueError(
                "reasoning_effort must be one of: off, low, high, max")
        if (isinstance(tail_fallback_cap, bool)
                or not isinstance(tail_fallback_cap, int)
                or tail_fallback_cap < -1):
            raise ValueError("tail_fallback_cap must be an integer >= -1")
        if (isinstance(max_output_tokens, bool)
                or not isinstance(max_output_tokens, int)
                or max_output_tokens <= 0):
            raise ValueError("max_output_tokens must be a positive integer")
        if (max_entries is not None
                and (isinstance(max_entries, bool)
                     or not isinstance(max_entries, int)
                     or max_entries <= 0)):
            raise ValueError("max_entries must be a positive integer")
        if selection_mode not in {"blind_public", "reference_assisted"}:
            raise ValueError(f"unsupported selection_mode: {selection_mode}")
        if provider_name not in {"deepseek", "ollama"}:
            raise ValueError(f"unsupported model provider: {provider_name}")
        if localization_mode not in {"window", "two_stage",
                                     "two_stage_select",
                                     "interactive_code_browser"}:
            raise ValueError(
                f"unsupported localization_mode: {localization_mode}")
        if localization_strategy not in {
            "dual_parallel",
            "single",
            "single_explorer",
            "single_with_verifier",
        }:
            raise ValueError(
                f"unsupported localization_strategy: {localization_strategy}"
            )
        if strict_blind is True and selection_mode != "blind_public":
            raise ValueError(
                "reference-assisted selection cannot be marked strict blind")
        normalized_report_ids = sorted(
            {str(report_id).upper() for report_id in (selection_report_ids or set())}
        )
        if strict_blind is True and normalized_report_ids:
            raise ValueError(
                "manual report filtering cannot be marked strict blind")
        self.vendor_dir = Path(vendor_dir).resolve()
        self.out_dir = Path(out_dir).resolve()
        self.case_history_root = Path(
            case_history_root if case_history_root is not None
            else self.out_dir.parent
        ).expanduser().resolve()
        self.case_history = load_consumed_case_history(self.case_history_root)
        self.model = model
        self.base_url = base_url
        self.timeout_seconds = timeout_seconds
        self.max_findings_per_entry = max_findings_per_entry
        self.tail_fallback_cap = tail_fallback_cap
        self.max_entries = max_entries
        self.reasoning_effort = reasoning_effort
        self.max_output_tokens = max_output_tokens
        self.use_model = use_model
        self.localization_mode = localization_mode
        self.interactive_max_turns = interactive_max_turns
        self.localization_strategy = localization_strategy
        self.dual_max_turns = max(2, min(int(dual_max_turns), 12))
        if (isinstance(ensemble_passes, bool)
                or not isinstance(ensemble_passes, int)
                or ensemble_passes < 1 or ensemble_passes > 2):
            raise ValueError("ensemble_passes must be 1 or 2")
        self.ensemble_passes = ensemble_passes
        self.enable_selective_second_wave = bool(enable_selective_second_wave)
        self.selective_second_wave_max_turns = max(
            2, min(int(selective_second_wave_max_turns), 10))
        self.reranker = reranker
        self.enable_skeptic = bool(enable_skeptic)
        self.skeptic_top_k = max(1, int(skeptic_top_k))
        self.enable_listwise_adjudicator = bool(enable_listwise_adjudicator)
        self.enable_precision_pruning = bool(enable_precision_pruning)
        self.enable_slice_first = bool(enable_slice_first)
        self._audit_bundle_cache: dict[str, dict[str, Any] | None] = {}
        self.enable_repo_atlas = bool(enable_repo_atlas)
        self.enable_subsystem_router = bool(enable_subsystem_router)
        self.enable_trace_calls_tool = bool(enable_trace_calls_tool)
        self.enable_micro_poc_tool = bool(enable_micro_poc_tool)
        # Generic MicroSandboxRuntime probe is opt-in (--enable-generic-micro-probe):
        # off by default because it slowed 8 repos 2.3x for zero target-level gain.
        self.enable_generic_micro_probe = bool(enable_generic_micro_probe)
        # Real target-code micro-execution is opt-in (--enable-target-micro-exec):
        # heavy repos almost always returned runtime_unavailable and burned
        # wall-clock without confirming/refuting candidates.
        self.enable_target_micro_exec = bool(enable_target_micro_exec)
        self.enable_tiered_escalation = bool(enable_tiered_escalation)
        self.escalation_llm = escalation_llm
        # Neural retrieval is strictly opt-in: without the flag no client is
        # built, no gateway call is made, and the historical path is untouched.
        self.semantic_search = bool(semantic_search)
        self.neural_rerank = bool(neural_rerank)
        # One effective configuration snapshot for this run. Retrieval, cache
        # paths and budgets all read it, so a CLI override cannot leave the
        # index pointing at a different endpoint than the client (COST-16).
        if settings is None:
            from vulnagent.settings import get_settings

            settings = get_settings()
        self._settings = settings
        self._retrieval_client = retrieval_client
        self._retrieval_client_error = ""
        # Per-entry retrieval clients: the task-scope quota must bound one
        # benchmark entry, not the whole batch. Keyed by task scope so two
        # entries never share a single "task" budget.
        self._retrieval_by_task: dict[str, Any] = {}
        # One index per source root: a 20-entry sweep over one repo must embed
        # the repository once, not once per advisory.
        self._semantic_indexes: dict[str, Any] = {}
        # Blocking gateway I/O must not run on the event loop (COST-15); the
        # lock keeps one shared cache directory from being built twice.
        self._semantic_index_lock: asyncio.Lock | None = None
        self._semantic_summary: dict[str, Any] = {
            "enabled": bool(semantic_search or neural_rerank),
            "semantic_search": bool(semantic_search),
            "neural_rerank": bool(neural_rerank),
            "status": "not_configured",
            "index_builds": 0,
            "cache_hits": 0,
            "chunks": 0,
            "chunks_before_bm25": 0,
            "chunks_after_bm25": 0,
            "bm25_prefilter": None,
            "block_cache_hits": 0,
            "block_cache_misses": 0,
            "block_embed_texts": 0,
            "prebrief_calls": 0,
            "tool_calls": 0,
            "rerank_calls": 0,
            "score_min": None,
            "score_max": None,
            "errors": [],
        }
        self.secondary_model = (str(secondary_model).strip() or None
                                if secondary_model else None)
        self.secondary_base_url = (str(secondary_base_url).strip() or None
                                   if secondary_base_url else None)
        self.llm_secondary = llm_secondary
        self.enable_symbol_tools = bool(enable_symbol_tools)
        self.enable_read_memory = bool(enable_read_memory)
        self.enable_title_prebrief = bool(enable_title_prebrief)
        self.enable_verifier = bool(enable_verifier)
        self.verifier_max_turns = max(1, min(int(verifier_max_turns), 4))
        self.enable_observation_compaction = bool(enable_observation_compaction)
        self.early_stop_zero_growth_turns = max(
            0, int(early_stop_zero_growth_turns))
        self.provider_name = provider_name
        self.llm = llm
        self.model_call_recorder = model_call_recorder or ModelCallRecorder()
        self.selection_mode = selection_mode
        self.selection_seed = selection_seed
        self.selection_report_ids = normalized_report_ids
        self.strict_blind = (
            selection_mode == "blind_public" and not normalized_report_ids
            if strict_blind is None else strict_blind
        )
        self._usage_totals: dict[str, Any] = {
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "cached_prompt_tokens": 0,
            "cost": 0.0,
            "currency": None,
            "priced_calls": 0,
            "usage_calls": 0,
            # HTTP attempts are counted where the provider adapter exposes them;
            # ``attempt_counted_calls`` says how many logical calls that covers.
            "http_attempts": 0,
            "http_successes": 0,
            "http_failures": 0,
            "retry_attempts": 0,
            "timeout_attempts": 0,
            "unknown_outcomes": 0,
            "outcome_counted_attempts": 0,
            "attempt_counted_calls": 0,
        }
        self.run_id = time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.started_at = time.strftime("%Y-%m-%dT%H:%M:%S")
        self._run_started = False
        self._program_map_cache: OrderedDict[str, ProgramMap] = OrderedDict()
        self._secondary_llm_cache: BaseLLM | None = None

        self.entries_path = self.vendor_dir / "data" / "entries.jsonl"
        self.evaluate_py = self.vendor_dir / "examples" / "evaluate.py"
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.decision_dir = self.out_dir / "decision_traces"
        self.decision_dir.mkdir(exist_ok=True)
        self.eval_dir = self.out_dir / "evaluate"
        self.eval_dir.mkdir(exist_ok=True)
        if cache_dir is None:
            cache_roots = [self.out_dir / "source_cache"]
        elif isinstance(cache_dir, (list, tuple)):
            cache_roots = [Path(item) for item in cache_dir]
        else:
            cache_roots = [Path(cache_dir)]
        self.cache = SourceCache(
            cache_roots[0], extra_roots=cache_roots[1:],
            allow_download=allow_downloads,
        )
        self.allow_downloads = allow_downloads

        # Hard denylist: the course answers tree must never be opened.
        blocked: list[Path] = []
        if answers_dir is not None:
            blocked.append(Path(answers_dir))
        else:
            # vendor/VulnGym/../../benchmark/answers
            benchmark = self.vendor_dir.parent.parent
            cand = benchmark / "answers"
            if cand.exists():
                blocked.append(cand)
        self.denylist = AnswersDenylist(blocked)

    # ------------------------------------------------------------------
    async def _program_map_for(
        self, public: dict[str, Any], snapshot: SnapshotRecord,
    ) -> ProgramMap:
        """Build/reuse the bounded source map for one immutable snapshot."""
        identity = "\0".join((
            str(public.get("repo_url", "")),
            str(public.get("commit", "")),
            snapshot.tarball_sha256,
        ))
        cache_key = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        cached = self._program_map_cache.get(cache_key)
        if cached is not None:
            self._program_map_cache.move_to_end(cache_key)
            return cached
        program_map = await ProgramModelProvider().build(
            snapshot.source_root,
            project_identity=str(public.get("repo_url", "")),
            commit=str(public.get("commit", "")),
            task_id=f"vulngym:{self.run_id}",
            target_id=str(public.get("entry_id", "target")),
            source_snapshot_id=snapshot.tarball_sha256,
        )
        self._program_map_cache[cache_key] = program_map
        while len(self._program_map_cache) > 4:
            self._program_map_cache.popitem(last=False)
        return program_map

    # ------------------------------------------------------------------
    async def _generate_with_downgrade(self, llm: Any, prompt: str,
                                       **kwargs: Any) -> Any:
        """Retry once with ``reasoning_effort=low`` on an empty final answer.

        High reasoning burned the entire output budget on reasoning content
        for 4/10 entries, yielding no final JSON. The retry is a provider
        output-stability fix, not a localization change.
        """
        try:
            return await llm.generate_with_usage(prompt, **kwargs)
        except LLMProviderError as exc:
            effort = str(kwargs.get("reasoning_effort", "")).lower()
            if (getattr(exc, "category", None) == "empty_final_content"
                    and effort in {"high", "max"}):
                LOGGER.warning(
                    "empty_final_content with reasoning_effort=%s; retrying "
                    "once with reasoning_effort=low", effort,
                )
                retry_kwargs = dict(kwargs)
                retry_kwargs["reasoning_effort"] = "low"
                return await llm.generate_with_usage(prompt, **retry_kwargs)
            raise

    # ------------------------------------------------------------------
    async def _two_stage_prompt(
        self, public: dict[str, Any], ranked: list[FileHit], src_root: Path,
        snap: Any, entry_id: str,
    ) -> tuple[str, str, dict[str, Any], dict[str, Any]]:
        """Stage A outline request, stage B verbatim span fetch.

        Both stages are bounded: the outline by character budget, the fetch
        by span/line/character budgets. A stage-A failure degrades to the
        advisory-anchor fallback (no model request), never to an unbounded
        prompt.
        """
        identity = {
            "run_id": self.run_id,
            "entry_id": entry_id,
            "report_id": public["report_id"],
            "repo_url": public["repo_url"],
            "commit": public["commit"],
            "snapshot_sha256": snap.tarball_sha256,
            "snapshot_method": snap.fetch_method,
        }
        outline_system, outline_user, outline_manifest = (
            build_symbol_outline_with_manifest(
                public, ranked, src_root, context_identity=identity,
                # Offline 53-entry measurement (docs 10.16): registry alone
                # +1 L1, public filename hint +4 L1, together +5 L1 with L2
                # unchanged; hint false-positive rate 2.75%. The symbol call
                # graph contributed 0 and stays opt-in.
                include_registry_closure=True,
                include_hint_closure=True,
            )
        )
        outline_ref = self.model_call_recorder.write_context_manifest(
            self.decision_dir / self.run_id, outline_manifest,
        )
        llm = self.llm
        if llm is None:
            from vulnagent.llm.ollama_local import OllamaLocalLLM
            llm = OllamaLocalLLM(
                model=self.model, base_url=self.base_url,
                timeout_seconds=self.timeout_seconds, response_limit=4000,
            )
        stage_a_started = time.perf_counter()
        selection_stats: dict[str, Any] = {}
        if self.localization_mode == "two_stage_select":
            candidates, candidate_stats = build_structural_candidates(
                public, src_root, outline_manifest,
                knowledge=select_category_knowledge(public),
            )
            system_a, user_a = build_candidate_selection_prompt(
                public, outline_manifest.get("outline_text", ""), candidates)
            response = await llm.generate_with_usage(
                user_a, system_prompt=system_a,
                max_tokens=1024, temperature=0.0,
            )
            stage_a_ms = int(
                (time.perf_counter() - stage_a_started) * 1000)
            self._record_usage(response.usage)
            raw_a = response.text or ""
            by_id = {
                item["candidate_id"]: item for item in candidates}
            selected_ids, span_status, span_issues = (
                parse_candidate_selection(raw_a, set(by_id)))
            selected = [by_id[item] for item in selected_ids]
            pairs = [{
                "entry": {
                    "file": item["entry"]["file"],
                    "start_line": item["entry"]["line"],
                    "end_line": item["entry"]["line"],
                },
                "sink": {
                    "file": item["sink"]["file"],
                    "start_line": item["sink"]["line"],
                    "end_line": item["sink"]["line"],
                },
                "entry_span": dict(item["entry_span"]),
                "sink_span": dict(item["sink_span"]),
                "reason": " | ".join(item["signals"]),
            } for item in selected]
            requests: list[dict[str, Any]] = []
            seen: set[tuple[str, int, int]] = set()
            for item in selected:
                for span in (item["entry_span"], item["sink_span"]):
                    key = (span["file"], span["start_line"],
                           span["end_line"])
                    if key in seen:
                        continue
                    seen.add(key)
                    requests.append(dict(span))
            selection_stats = {
                "offered": len(candidates),
                "selected": len(selected_ids),
                "selected_ids": selected_ids,
                "offered_pairs": [{
                    "id": item["candidate_id"],
                    "entry": item["entry"], "sink": item["sink"],
                    "entry_span": item["entry_span"],
                    "sink_span": item["sink_span"],
                    "signals": item["signals"],
                    "score": item["score"],
                } for item in candidates],
                "status": span_status,
                "issues": span_issues,
                "stage_a_prompt_characters": len(user_a),
                "candidate_stats": candidate_stats,
            }
        else:
            response = await llm.generate_with_usage(
                outline_user, system_prompt=outline_system,
                max_tokens=1024, temperature=0.0,
            )
            stage_a_ms = int(
                (time.perf_counter() - stage_a_started) * 1000)
            self._record_usage(response.usage)
            raw_a = response.text or ""
            spans, pairs, span_status, span_issues = (
                parse_span_plan_with_status(raw_a))
            requests = list(spans)
            seen = {
                (span["file"], span["start_line"], span["end_line"])
                for span in requests
            }
            for pair in pairs:
                for endpoint in (pair["entry"], pair["sink"]):
                    key = (endpoint["file"], endpoint["start_line"],
                           endpoint["end_line"])
                    if key in seen:
                        continue
                    seen.add(key)
                    requests.append(dict(endpoint))
        # Fallback spans only cover a model that requested nothing: run_f
        # showed 28 fallback spans (12,222 chars) recover 0 truth points.
        excerpt, fetch_manifest = fetch_outline_spans(
            src_root, outline_manifest, requests,
            include_fallback=not requests,
            # run_g: 25,020 completion chars recovered 0 truth points and
            # no attributable pair (00178 still pairs when disabled).
            include_completion=False,
        )
        pair_details = pair_fetch_lifecycle(pairs, fetch_manifest)
        system_b, user_b, manifest_b = build_span_fetch_prompt_with_manifest(
            public, outline_manifest, excerpt, fetch_manifest,
            output_token_budget=self.max_output_tokens,
            context_identity=identity,
        )
        trace = {
            "mode": ("two_stage_select"
                     if self.localization_mode == "two_stage_select"
                     else "two_stage"),
            "selection": selection_stats,
            "stage_a_prompt_characters":
                selection_stats.get("stage_a_prompt_characters")
                or len(outline_user),
            "outline_context_manifest": outline_ref,
            "outline_characters": outline_manifest["outline_characters"],
            "outline_prompt_characters":
                outline_manifest["user_prompt_characters"],
            "outline_files_selected": len(
                outline_manifest["files_selected"]),
            "outline_thin_modules_selected":
                outline_manifest["thin_modules_selected"],
            "stage_a_duration_ms": stage_a_ms,
            "stage_a_raw_sha256": sha256_text(raw_a),
            "span_request_status": span_status,
            "span_request_issues": span_issues,
            "fetch_strategy": fetch_manifest["strategy"],
            "fetch_spans_requested": len(fetch_manifest["spans_requested"]),
            "fetch_spans_fulfilled": len(fetch_manifest["spans_fulfilled"]),
            "fetch_spans_unfulfilled": fetch_manifest["spans_unfulfilled"],
            "fetch_excerpt_characters":
                fetch_manifest["excerpt_characters"],
            "fetch_shown_line_count": fetch_manifest["shown_line_count"],
            "fetch_budget_used_characters":
                fetch_manifest.get("budget", {}).get("used_characters"),
            "fetch_budget_remaining_characters":
                fetch_manifest.get("budget", {}).get("remaining_characters"),
            "fallback_characters":
                fetch_manifest.get("fallback", {}).get("characters", 0),
            "fallback_spans":
                fetch_manifest.get("fallback", {}).get("spans", 0),
            "completion_characters":
                fetch_manifest.get("completion", {}).get("characters", 0),
            "completion_spans":
                fetch_manifest.get("completion", {}).get("spans", 0),
            "completion_files":
                fetch_manifest.get("completion", {}).get("files", []),
            "pairs_proposed": len(pair_details),
            "pairs_fetched": sum(
                1 for item in pair_details if item["fetched"]),
            "pair_details": pair_details,
            "fulfilled_by_counts":
                fetch_manifest.get("fulfilled_by_counts", {}),
            "stage_b_prompt_characters": len(user_b),
        }
        return system_b, user_b, manifest_b, trace

    # ------------------------------------------------------------------
    async def _localize_one_scoped(self, public: dict[str, Any]) -> EntryResult:
        """Bind one entry's chat calls to its own task spend scope.

        Phase 0 isolates embedding/rerank usage under ``task:<id>:embed``.
        Chat calls from the interactive loop and Skeptic must likewise carry
        ``task:<run>:<entry>`` so usage attribution is exact and the scoped
        unresolved-usage guard cannot be poisoned by another entry's
        unmetered retrieval response.
        """
        from vulnagent.llm.call_context import (
            agent_scope,
            run_scope,
            task_spend_scopes,
        )

        entry_task_scope = f"{self.run_id}:{public['entry_id']}"
        ledger = getattr(self.llm, "spend_ledger", None)
        if ledger is not None and hasattr(ledger, "ensure_task_scope"):
            ledger.ensure_task_scope(entry_task_scope)
        if ledger is not None and hasattr(ledger, "ensure_explore_task_scope"):
            ledger.ensure_explore_task_scope(entry_task_scope)
        if ledger is not None and hasattr(ledger, "ensure_skeptic_task_scope"):
            ledger.ensure_skeptic_task_scope(entry_task_scope)
        with (
            run_scope(self.run_id),
            task_spend_scopes((f"task:{entry_task_scope}:explore",)),
            agent_scope("vulngym_localizer"),
        ):
            return await self._localize_one(public)

    async def _localize_one(self, public: dict[str, Any]) -> EntryResult:
        entry_id = public["entry_id"]
        trace: list[dict[str, Any]] = []
        # Redaction hard-check #1 (structural).
        assert_public_clean(public, where=f"{entry_id}:load")
        self.denylist.assert_allowed(Path(public["repo_url"]))  # no-op sanity

        step = {
            "run_id": self.run_id,
            "entry_id": entry_id,
            "report_id": public["report_id"],
            "project": public["project"],
            "vuln_title": public.get("vuln_title", "")[:160],
            "category": f"{public.get('vuln_category_l1','')}/"
                        f"{public.get('vuln_category_l2','')}",
        }
        try:
            snap = await self.cache.get(public["repo_url"], public["commit"])
        except Exception as exc:
            LOGGER.error("snapshot fetch failed %s: %s", entry_id, exc)
            step["snapshot_error"] = f"{type(exc).__name__}: {exc}"
            return EntryResult(
                entry_id=entry_id, report_id=public["report_id"],
                project=public["project"], repo_url=public["repo_url"],
                commit=public["commit"], findings=[], n_ranked=0,
                top_files=[], model_raw="", model_error=None,
                model_picks={}, decision_trace=[step], snapshot=None,
                error=f"snapshot: {type(exc).__name__}: {exc}",
            )
        step["snapshot"] = {
            "method": snap.fetch_method, "sha256": snap.tarball_sha256,
            "bytes": snap.bytes_downloaded,
        }

        src_root = snap.source_root
        # The 2026 advisories carry a generic "业务逻辑/BL-*" l1/l2 that
        # describes the weakness CLASS while the public title names the
        # actual defect mechanism. Shared with the offline harness so both
        # scan with identical category/hint selection.
        knowledge = select_category_knowledge(public)
        hints = scan_hints_for_public(public)
        ranked = scan_tree(src_root, knowledge, hints, keep_thin=True)
        # Re-rank: for remotely-triggered defects, a file that actually
        # exposes a network entry surface (BaseHTTPRequestHandler / HTTPServer
        # / Flask / FastAPI routes) is the right locus even when a library
        # file scores higher on generic sink density. Program understanding,
        # not a per-advisory answer.
        ranked = _prioritize_entry_surface(src_root, ranked)
        step["static_scan"] = {
            "n_files": len(ranked),
            "top": [{"file": h.relpath, "score": h.score,
                     "n_sink": len(h.sink_lines),
                     "hint_tier": h.hint_tier} for h in ranked[:8]],
        }

        model_picks: dict[str, list[dict[str, Any]]] = {
            "entry_point": [], "critical_operation": []}
        raw = ""
        model_error: str | None = None
        parse_status = "not_requested"
        parse_issues: list[str] = []
        model_call_refs: list[dict[str, Any]] = []
        context_manifest_ref: dict[str, str] | None = None
        context_manifest: dict[str, Any] | None = None
        context_manifest_error: str | None = None
        model_call_persistence_error: str | None = None
        call_id: str | None = None
        call_status = "not_requested"
        call_started_at: str | None = None
        call_ended_at: str | None = None
        call_duration_ms: int | None = None
        input_sha256: str | None = None
        input_chars: int | None = None
        response_sha256: str | None = None
        response_chars: int | None = 0
        usage_record: dict[str, Any] | None = None
        provider_attempt_records: list[dict[str, Any]] = []
        request_id: str | None = None
        model_request_attempted = False
        provider_response_received = False
        provider_final_content_received: bool | None = None
        location_range_diagnostics: dict[str, Any] = {
            "status": "not_requested",
            "range_values_seen": 0,
            "range_values_scorable": 0,
        }
        two_stage_trace: dict[str, Any] | None = None
        interactive_findings: list[dict[str, Any]] = []
        pre_adjudicator_interactive: list[dict[str, Any]] | None = None
        if (self.localization_mode == "interactive_code_browser"
                and self.use_model and self.llm is not None):
            try:
                effective_verifier = (
                    self.enable_verifier
                    if self.localization_strategy == "single_with_verifier"
                    else False
                )
                advisory_query = _semantic_prefilter_query(public)
                semantic_index = await self._semantic_index_for_async(
                    src_root,
                    task_scope=f"{self.run_id}:{entry_id}",
                    prefilter_query=advisory_query,
                )
                neural_reranker = self._neural_reranker_for(
                    src_root, task_scope=f"{self.run_id}:{entry_id}")
                audit_bundle = self._audit_bundle_for_root(
                    src_root, query_text=advisory_query)
                audit_scan_seconds = None
                if isinstance(audit_bundle, dict):
                    audit_scan_seconds = float(
                        (audit_bundle.get("summary") or {}).get("scan_seconds") or 0.0)
                def _is_total_transient_outage(trace_obj: Any) -> bool:
                    if not isinstance(trace_obj, dict):
                        return False
                    mp = trace_obj.get("multi_perspective")
                    if not isinstance(mp, dict):
                        return False
                    branches = mp.get("branches") or []
                    if not branches:
                        return False
                    transient_markers = (
                        "ConnectError",
                        "circuit is open",
                        "health probe failed",
                        "circuit probe is in progress",
                    )
                    for br in branches:
                        if not isinstance(br, dict):
                            return False
                        fa = (br.get("final_answer") or {}).get("findings") or []
                        if fa:
                            return False
                        b_trace = br.get("trace") or []
                        errs = [str(t.get("error") or "") for t in b_trace if isinstance(t, dict) and t.get("error")]
                        if not errs or not all(
                            any(m in e_txt for m in transient_markers)
                            for e_txt in errs
                        ):
                            return False
                    return True

                for _transient_attempt in range(2):
                    interactive_findings, interactive_trace = (
                        await interactive_localize_with_code_browser(
                            public,
                            src_root,
                            self.llm,
                            audit_bundle=audit_bundle,
                            audit_bundle_scan_seconds=audit_scan_seconds,
                            task_scope_prefix=f"{self.run_id}:{entry_id}",
                            max_turns=self.interactive_max_turns,
                            max_findings=min(48, self.max_findings_per_entry),
                            seed_hits=ranked,
                            fuse_deterministic=False,
                            enable_symbol_tools=self.enable_symbol_tools,
                            enable_read_memory=self.enable_read_memory,
                            enable_title_prebrief=self.enable_title_prebrief,
                            enable_verifier=effective_verifier,
                            verifier_max_turns=self.verifier_max_turns,
                            enable_observation_compaction=self.enable_observation_compaction,
                            early_stop_zero_growth_turns=self.early_stop_zero_growth_turns,
                            localization_strategy=self.localization_strategy,
                            dual_max_turns=self.dual_max_turns,
                            ensemble_passes=self.ensemble_passes,
                            enable_selective_second_wave=self.enable_selective_second_wave,
                            selective_second_wave_max_turns=self.selective_second_wave_max_turns,
                            llm_secondary=self._resolve_secondary_llm(),
                            reranker=self.reranker,
                            enable_skeptic=self.enable_skeptic,
                            skeptic_top_k=self.skeptic_top_k,
                            enable_listwise_adjudicator=self.enable_listwise_adjudicator,
                            semantic_index=semantic_index,
                            neural_reranker=neural_reranker,
                            enable_repo_atlas=self.enable_repo_atlas,
                            enable_subsystem_router=self.enable_subsystem_router,
                            enable_trace_calls_tool=self.enable_trace_calls_tool,
                            enable_micro_poc_tool=self.enable_micro_poc_tool,
                            enable_generic_micro_probe=self.enable_generic_micro_probe,
                            enable_target_micro_exec=self.enable_target_micro_exec,
                            escalation_llm=self.escalation_llm,
                            enable_tiered_escalation=(
                                self.enable_tiered_escalation
                                and self.escalation_llm is not None),
                            max_output_tokens=self.max_output_tokens,
                        )
                    )
                    if _transient_attempt == 0 and _is_total_transient_outage(interactive_trace):
                        LOGGER.warning(
                            "transient gateway ConnectError/circuit-open wiped all branches for %s; "
                            "waiting 45s before bounded single retry",
                            entry_id,
                        )
                        await asyncio.sleep(45.0)
                        continue
                    break
            except Exception as exc:
                from vulnagent.llm.refusals import classify_refusal
                if classify_refusal(exc) is not None:
                    raise
                LOGGER.warning(
                    "interactive code browser failed for %s: %s",
                    entry_id, exc, exc_info=True)
                interactive_trace = {
                    "schema": "interactive-agent-loop/1",
                    "status": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            if isinstance(interactive_trace, dict):
                raw_pre_adjudicator = interactive_trace.get("pre_adjudicator_findings")
                if isinstance(raw_pre_adjudicator, list):
                    pre_adjudicator_interactive = [
                        dict(item) for item in raw_pre_adjudicator
                        if isinstance(item, dict)
                    ]
                self._merge_semantic_trace(interactive_trace, src_root)
        else:
            interactive_trace = None
        if interactive_trace is not None:
            step["interactive_code_browser"] = interactive_trace
            if isinstance(interactive_trace, dict):
                step["subsystem_router"] = dict(
                    interactive_trace.get("subsystem_router") or {}
                )
                raw_usages = interactive_trace.get("llm_usage_records") or []
                if raw_usages:
                    model_request_attempted = True
                    provider_response_received = True
                    provider_final_content_received = bool(interactive_findings)
                    call_status = str(interactive_trace.get("stop_reason") or "finished")
                    parse_status = "ok" if interactive_findings else call_status
                    self._record_interactive_trace_usage(interactive_trace)
        if (self.use_model and ranked
                and self.localization_mode != "interactive_code_browser"):
            # Redaction hard-check #2: rebuild prompt from the public spec and
            # assert again right before contacting the model.
            assert_public_clean(public, where=f"{entry_id}:pre-model")
            if self.localization_mode in {"two_stage", "two_stage_select"}:
                try:
                    (system, user, context_manifest,
                     two_stage_trace) = await self._two_stage_prompt(
                        public, ranked, src_root, snap, entry_id)
                except Exception as exc:
                    LOGGER.warning(
                        "two-stage outline failed for %s, falling back to "
                        "window prompt: %s", entry_id, exc)
                    two_stage_trace = {
                        "mode": "two_stage",
                        "status": "fallback_window",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                    system, user, context_manifest = (
                        build_localization_prompt_with_manifest(
                            public, ranked, src_root, max_files=6,
                            max_chars=9000,
                            context_identity={
                                "run_id": self.run_id,
                                "entry_id": entry_id,
                                "report_id": public["report_id"],
                                "repo_url": public["repo_url"],
                                "commit": public["commit"],
                                "snapshot_sha256": snap.tarball_sha256,
                                "snapshot_method": snap.fetch_method,
                            },
                        )
                    )
            else:
                system, user, context_manifest = (
                    build_localization_prompt_with_manifest(
                        public, ranked, src_root, max_files=6, max_chars=9000,
                        context_identity={
                            "run_id": self.run_id,
                            "entry_id": entry_id,
                            "report_id": public["report_id"],
                            "repo_url": public["repo_url"],
                            "commit": public["commit"],
                            "snapshot_sha256": snap.tarball_sha256,
                            "snapshot_method": snap.fetch_method,
                        },
                    )
                )
            step["two_stage"] = two_stage_trace
            try:
                context_manifest_ref = self.model_call_recorder.write_context_manifest(
                    self.decision_dir / self.run_id, context_manifest,
                )
            except Exception as exc:
                context_manifest_error = type(exc).__name__
            # belt-and-braces: the prompt string must not be carrying a
            # label-channel key name as data (source code legitimately repeats
            # the vulnerable lines, so we only check for the literal JSON keys
            # that would only exist if someone forwarded the GT objects).
            for forbidden in ('"entry_point": {', '"critical_operation": {',
                              '"trace": [', '"verify":'):
                if forbidden in user or forbidden in system:
                    raise RedactionLeakError(
                        f"{entry_id}: prompt contains label-channel token "
                        f"{forbidden!r}")
            llm = self.llm
            response = None
            call_started: float | None = None
            call_id = new_model_call_id()
            call_started_at = utc_now_iso()
            call_started = time.perf_counter()
            input_sha256 = sha256_text(system + "\0" + user)
            input_chars = len(system) + len(user)
            cancelled_exception: asyncio.CancelledError | None = None
            try:
                if context_manifest_ref is None:
                    call_status = "preflight_failed"
                    parse_status = "preflight_failed"
                    parse_issues = ["context_manifest_persistence_failed"]
                    model_error = "context_manifest_persistence_failed"
                else:
                    if llm is None:
                        if self.provider_name != "ollama":
                            raise RuntimeError(
                                "DeepSeek BaseLLM is not configured; refusing local fallback"
                            )
                        from vulnagent.llm.ollama_local import OllamaLocalLLM
                        llm = OllamaLocalLLM(
                            model=self.model, base_url=self.base_url,
                            timeout_seconds=self.timeout_seconds,
                            response_limit=4000,
                        )
                    model_kwargs: dict[str, Any] = {
                        "system_prompt": system,
                        "max_tokens": self.max_output_tokens,
                        "temperature": 0.0,
                    }
                    if self.provider_name == "deepseek":
                        model_kwargs["reasoning_effort"] = self.reasoning_effort
                    model_request_attempted = True
                    response = await self._generate_with_downgrade(
                        llm, user, **model_kwargs)

                if response is not None:
                    provider_response_received = True
                    provider_final_content_received = bool(
                        getattr(response, "content_is_final", True)
                    )
                    raw = response.text if provider_final_content_received else ""
                    if provider_final_content_received:
                        location_range_diagnostics = model_location_range_diagnostics(raw)
                    else:
                        location_range_diagnostics = {
                            "status": "unavailable_reasoning_only",
                            "range_values_seen": 0,
                            "range_values_scorable": 0,
                        }
                    provider_attempt_records = [
                        asdict(attempt) for attempt in response.provider_attempts
                    ]
                    request_id = response.request_id
                    call_ended_at = utc_now_iso()
                    call_duration_ms = max(
                        0, int((time.perf_counter() - call_started) * 1000),
                    )
                    response_sha256 = sha256_text(raw) if raw else None
                    response_chars = len(raw)
                    usage_record = self._usage_record(response.usage)
                    self._record_usage(response.usage)
                    if provider_final_content_received:
                        model_picks, parse_status, parse_issues = (
                            parse_model_locations_with_status(raw)
                        )
                        context_valid, context_issues = (
                            validate_localization_manifest_sources(
                                src_root, context_manifest,
                            )
                        )
                        if not context_valid:
                            model_picks = {
                                "entry_point": [], "critical_operation": [],
                            }
                            parse_status = "context_identity_mismatch"
                            parse_issues = context_issues
                        call_status = parse_status
                    else:
                        call_status = "reasoning_only_response"
                        parse_status = "reasoning_only_response"
                        parse_issues = ["provider_final_content_missing"]
                        model_error = "provider_final_content_missing"
                elif call_status == "preflight_failed":
                    call_ended_at = utc_now_iso()
                    call_duration_ms = max(
                        0, int((time.perf_counter() - call_started) * 1000),
                    )
            except asyncio.CancelledError as exc:
                cancelled_exception = exc
                call_ended_at = utc_now_iso()
                call_duration_ms = max(
                    0, int((time.perf_counter() - call_started) * 1000),
                )
                call_status = "cancelled_partial"
                parse_status = "cancelled_partial"
                parse_issues = ["model_call_cancelled"]
                model_error = "cancelled"
                attempts = tuple(
                    getattr(exc, "provider_attempts", ()) or ()
                )
                provider_attempt_records = [
                    asdict(attempt) for attempt in attempts
                ]
                if attempts:
                    request_id = getattr(attempts[-1], "request_id", None)
                usage_record = None
            except Exception as exc:  # model failure -> deterministic fallback
                call_ended_at = utc_now_iso()
                if call_started is not None:
                    call_duration_ms = max(
                        0, int((time.perf_counter() - call_started) * 1000),
                    )
                call_status = "provider_error"
                parse_status = "provider_error"
                parse_issues = ["provider_error"]
                model_error = type(exc).__name__
                attempts = tuple(getattr(exc, "attempts", ()) or ())
                provider_attempt_records = [
                    asdict(attempt) for attempt in attempts
                ]
                provider_response_received = any(
                    getattr(attempt, "status", None) == "response_received"
                    for attempt in attempts
                )
                provider_final_content_received = False
                if attempts:
                    request_id = getattr(attempts[-1], "request_id", None)
                model_error = str(
                    getattr(exc, "category", None) or model_error
                )
                request_id = getattr(exc, "request_id", None) or request_id
                error_usage = getattr(exc, "usage", None)
                if isinstance(error_usage, LLMUsage):
                    usage_record = self._usage_record(error_usage)
                    self._record_usage(error_usage)
                else:
                    usage_record = None
                    if model_request_attempted:
                        self._record_usage(LLMUsage())
            try:
                model_call_refs.append(self.model_call_recorder.record_call(
                    self.decision_dir / self.run_id,
                    {
                        "call_id": call_id,
                        "task_id": f"vulngym:{entry_id}",
                        "run_id": self.run_id,
                        "entry_id": entry_id,
                        "purpose": "vulngym_localization",
                        "provider": self.provider_name,
                        "model": self.model,
                        "reasoning_effort": (
                            self.reasoning_effort
                            if self.provider_name == "deepseek" else None
                        ),
                        "max_output_tokens": self.max_output_tokens,
                        "temperature": 0.0,
                        "response_format": None,
                        "attempt": 1,
                        "status": call_status,
                        "started_at": call_started_at,
                        "ended_at": call_ended_at,
                        "duration_ms": call_duration_ms,
                        "input_sha256": input_sha256,
                        "input_chars": input_chars,
                        "output_sha256": response_sha256,
                        "output_chars": response_chars,
                        "provider_response_received": provider_response_received,
                        "content_is_final": provider_final_content_received,
                        "usage_status": (
                            "available" if usage_record and any(
                                usage_record.get(field_name) is not None
                                for field_name in (
                                    "prompt_tokens", "completion_tokens",
                                    "total_tokens",
                                )
                            ) else "unknown"
                        ),
                        "usage": usage_record,
                        "error_category": model_error,
                        "context_manifest_id": (
                            context_manifest.get("context_manifest_id")
                            if context_manifest else None
                        ),
                        "request_id": request_id,
                        "provider_attempts": provider_attempt_records,
                        "validation_status": parse_status,
                        "fallback_action": (
                            "deterministic_synthesis_and_static_augmentation"
                        ),
                        "downstream_consumer": "synthesize_findings",
                    },
                ))
            except Exception as exc:
                model_call_persistence_error = type(exc).__name__
                # Suggestions without their durable request/context record are
                # not admitted to candidate synthesis. Keep usage and response
                # identity for diagnosis, but use deterministic synthesis.
                model_picks = {"entry_point": [], "critical_operation": []}
                model_error = "model_call_persistence_failed"
                parse_status = "observability_incomplete"
                parse_issues = ["model_call_persistence_failed"]
                call_status = "observability_incomplete"
            if cancelled_exception is not None:
                raise cancelled_exception
        else:
            usage_record = None
        if provider_attempt_records:
            self._record_provider_attempts(provider_attempt_records)
        step["model"] = {
            "provider": self.provider_name,
            "model": self.model,
            "reasoning_effort": (
                self.reasoning_effort
                if self.provider_name == "deepseek" else None
            ),
            "max_output_tokens": self.max_output_tokens,
            "call_id": call_id,
            "call_status": call_status,
            "request_attempted": model_request_attempted,
            "provider_response_received": provider_response_received,
            "provider_final_content_received": provider_final_content_received,
            "location_range_parsing": location_range_diagnostics,
            "call_refs": model_call_refs,
            "context_manifest_id": (
                context_manifest.get("context_manifest_id")
                if context_manifest else None
            ),
            "context_manifest_ref": context_manifest_ref,
            "context_manifest_error": context_manifest_error,
            "call_persistence_error": model_call_persistence_error,
            "input_sha256": input_sha256,
            "response_sha256": response_sha256,
            "response_chars": response_chars,
            "parse_status": parse_status,
            "parse_issues": parse_issues,
            "fallback_action": (
                "deterministic_synthesis_and_static_augmentation"
            ),
            "downstream_consumer": "synthesize_findings",
            "picks": model_picks,
            "usage": usage_record,
            "error": model_error,
        }

        if self.max_findings_per_entry <= 20:
            route_recovery_budget = max(
                1, min(40, self.max_findings_per_entry // 10),
            )
        else:
            route_recovery_budget = min(
                80, self.max_findings_per_entry // 5,
            )
        base_candidate_budget = (
            self.max_findings_per_entry - route_recovery_budget
        )
        synthesis_budget = base_candidate_budget - base_candidate_budget // 2
        augmentation_budget = base_candidate_budget // 2
        synthesis_stats: dict[str, Any] = {}
        skip_static_tail = (
            self.localization_mode == "interactive_code_browser"
            and self.tail_fallback_cap == 0
            and bool(interactive_findings)
        )
        if skip_static_tail:
            findings = []
            n_before_augmentation = 0
            n_after_static_augmentation = 0
            n_before_relation_filter = 0
            n_after_augmentation = 0
            augmentation_stats = {
                "candidate_limit": augmentation_budget,
                "n_added": 0,
                "limit_reached": False,
            }
            pre_relation_findings = []
            endpoint_exploration = []
            relation_evidence = []
            relation_summary = {
                "schema_version": 1,
                "status": "skipped_interactive_only",
                "input_candidate_count": 0,
                "resolved_candidate_count": 0,
                "exploration_candidate_count": 0,
            }
            synthesis_stats["static_tail_skipped_interactive_only"] = True
        else:
            findings = synthesize_findings(
                public, ranked, model_picks, src_root,
                max_findings=synthesis_budget,
                stats=synthesis_stats,
            )
            n_before_augmentation = len(findings)
            # Static augmentation: the model can mis-rank files. Always anchor
            # findings on the top-5 static-ranked files' real sink/source lines,
            # pairing each sink with nearby entry/handler lines in the same file.
            augmentation_stats: dict[str, Any] = {}
            findings = self._static_augment(
                public, ranked, findings, src_root, top_k=10,
                max_added=augmentation_budget,
                stats=augmentation_stats,
            )
            n_after_static_augmentation = len(findings)
            pre_relation_findings = [dict(item) for item in findings]
            n_before_relation_filter = len(findings)
            endpoint_exploration: list[dict[str, Any]] = []
            try:
                program_map = await self._program_map_for(public, snap)
                empty_pool_candidate_template = None
                if not findings and route_recovery_budget:
                    entry_id = public.get("entry_id")
                    if isinstance(entry_id, str) and entry_id.strip():
                        empty_pool_candidate_template = {
                            "finding_id": f"{entry_id.strip()}-route-fallback",
                            "repo_url": public["repo_url"],
                            "commit": public["commit"],
                            "origin": "typescript_route_sink_empty_pool_fallback",
                            "vulnerability_category": str(
                                public.get("vuln_category_l1", "")
                            )[:120],
                        }
                relation_result = link_findings_to_route_callgraph(
                    findings,
                    program_map,
                    source_root=src_root,
                    sink_patterns=tuple(knowledge.sink),
                    max_generated_candidates=route_recovery_budget,
                    empty_pool_candidate_template=empty_pool_candidate_template,
                )
                findings = list(relation_result.findings)
                pre_relation_findings = [
                    dict(item) for item in relation_result.input_findings
                ]
                n_before_relation_filter = len(pre_relation_findings)
                endpoint_exploration = [
                    dict(item) for item in relation_result.exploration
                ]
                relation_summary = dict(relation_result.summary)
                relation_evidence = [dict(item) for item in relation_result.evidence]
            except Exception as exc:
                # Parser failures never promote guessed endpoint pairs. Keep the
                # candidates in an explicit exploration artifact for later review.
                unresolved_candidates = findings
                findings = []
                endpoint_exploration = [{
                    "candidate": {
                        "finding_id": str(item.get("finding_id", "")),
                        "entry_point": item.get("entry_point"),
                        "critical_operation": item.get("critical_operation"),
                        "origin": str(item.get("origin", "unknown")),
                    },
                    "relation_status": "unknown",
                    "reason": "program_map_unavailable",
                } for item in unresolved_candidates]
                relation_summary = {
                    "schema_version": 1,
                    "status": "unavailable_parser_error",
                    "error_kind": type(exc).__name__,
                    "input_candidate_count": n_before_relation_filter,
                    "resolved_candidate_count": 0,
                    "exploration_candidate_count": n_before_relation_filter,
                }
                relation_evidence = []
            n_after_augmentation = len(findings)
            # The endpoint-relation adapter is strongest on Python/TS.  For Go
            # and other unresolved languages it can legitimately return zero
            # findings; VulnGym is recall-only, so keep a bounded static fallback
            # instead of turning a parser gap into a guaranteed miss.
            if not findings and pre_relation_findings:
                kept = pre_relation_findings[:min(
                    route_recovery_budget, len(pre_relation_findings))]
                findings = [dict(item) for item in kept]
                n_after_augmentation = len(findings)
                relation_summary["unresolved_relation_fallback_kept"] = len(findings)
            # Category-vocabulary fallback: production files such as
            # invoke-system-run.ts may be dropped by the route AST adapter even
            # when their source and sink lines are real.  Keep a bounded
            # deterministic set after relation filtering.
            try:
                hint_findings = expand_category_hint_findings(
                    public, ranked, src_root,
                    knowledge.file_hint or ("command", "exec", "run", "invoke", "process"),
                    limit=route_recovery_budget,
                    sink_patterns=tuple(knowledge.sink),
                )
            except Exception as exc:
                LOGGER.warning(
                    "category-hint fallback skipped: %s", type(exc).__name__)
                hint_findings = []
            if hint_findings:
                findings = hint_findings + findings
                n_after_augmentation = len(findings)
            synthesis_stats["n_added_by_category_hint_fallback"] = len(hint_findings)
            # Title-token cross-file fallback: helper/authorization defects whose
            # entry and sink files are named by the public title but are not route
            # registrations.  Injected before the route fallback so it survives
            # the final per-entry cap.
            try:
                token_findings = expand_title_token_findings(
                    public, ranked, src_root, limit=route_recovery_budget,
                )
            except Exception as exc:
                LOGGER.warning(
                    "title-token fallback skipped: %s", type(exc).__name__)
                token_findings = []
            if token_findings:
                findings = token_findings + findings
                n_after_augmentation = len(findings)
            synthesis_stats["n_added_by_title_token_fallback"] = len(token_findings)
            # Route -> controller -> service fallback: the AST adapter already
            # covers direct handlers, but Express object handlers such as
            # ``router.post('/', controller.create)`` can leave the controller
            # outside the candidate pool entirely.  These findings are derived
            # from relative imports and real source lines, not from ground truth.
            try:
                ts_route_controller = expand_typescript_route_controller_findings(
                    public, ranked, src_root, limit=route_recovery_budget,
                )
            except Exception as exc:  # never fail the campaign on a fallback
                LOGGER.warning(
                    "typescript route/controller fallback skipped: %s",
                    type(exc).__name__,
                )
                ts_route_controller = []
            if ts_route_controller:
                findings = ts_route_controller + findings
                n_after_augmentation = len(findings)
            synthesis_stats["n_added_by_ts_route_controller"] = len(
                ts_route_controller)
            # Final safety net: if a category-hinted production file still did
            # not survive the ranked/relation/selection pipeline, scan it directly.
            try:
                forced_findings = force_hint_file_findings(
                    public, src_root,
                    knowledge.file_hint or ("command", "exec", "run", "invoke", "process"),
                    tuple(knowledge.sink),
                    limit=120,
                )
            except Exception as exc:
                LOGGER.warning(
                    "force hint fallback skipped: %s", type(exc).__name__)
                forced_findings = []
            if forced_findings:
                findings = forced_findings + findings
                n_after_augmentation = len(findings)
            synthesis_stats["n_added_by_force_hint_fallback"] = len(forced_findings)
            # Structural pairing over the spans stage B actually fetched. The
            # pairer is truth-blind by construction: it receives only the public
            # advisory, source root, fetched ranges and the category sink table.
            structural_pair_stats: dict[str, Any] = {}
            span_fetch = (context_manifest or {}).get("span_fetch") or {}
            fetched_ranges = span_fetch.get("included_line_ranges") or {}
            if fetched_ranges:
                try:
                    structural_pairs, structural_pair_stats = (
                        structural_span_findings(
                            public, src_root, fetched_ranges,
                            knowledge=knowledge,
                            max_findings=max(60, self.max_findings_per_entry),
                        )
                    )
                except Exception as exc:  # never fail the entry on a fallback
                    LOGGER.warning(
                        "structural span pairing skipped for %s: %s",
                        entry_id, type(exc).__name__,
                    )
                    structural_pairs = []
                if structural_pairs:
                    findings = structural_pairs + findings
                    n_after_augmentation = len(findings)
                synthesis_stats["n_added_by_structural_pair"] = len(
                    structural_pairs)
            step["structural_pair"] = structural_pair_stats
            synthesis_stats["structural_pair"] = structural_pair_stats
            if two_stage_trace:
                pair_details = two_stage_trace.get("pair_details") or []
                if pair_details:
                    adopted_pairs = model_pair_findings(
                        pair_details, entry_id, public)
                    if adopted_pairs:
                        findings = adopted_pairs + findings
                        n_after_augmentation = len(findings)
                    synthesis_stats["n_added_by_model_pair"] = len(adopted_pairs)
                    lifecycle = pair_adoption(pair_details, findings)
                    candidate_total, candidate_missing = pairs_not_proposed(
                        structural_pairs, pair_details)
                    lifecycle["structural_candidate_pairs"] = candidate_total
                    lifecycle["structural_candidate_not_proposed"] = (
                        candidate_missing)
                    two_stage_trace["pair_lifecycle"] = lifecycle
        synthesis_stats["n_before_endpoint_relation"] = n_before_relation_filter
        synthesis_stats["n_after_endpoint_relation"] = min(
            n_after_augmentation, self.max_findings_per_entry,
        )
        synthesis_stats["endpoint_relation"] = relation_summary
        synthesis_stats["endpoint_relation_evidence_count"] = len(relation_evidence)
        # Interactive code-browser findings were verified against real files and
        # 1-based lines on disk. They are prepended only after the endpoint
        # relation adapter ran, so that adapter can never drop them.
        tail_cap = self.effective_tail_fallback_cap(
            interactive_candidates=len(interactive_findings))
        tail_findings = findings
        pre_adjudicator_findings: list[dict[str, Any]] | None = None
        # Ordering contract: every verified interactive candidate precedes every
        # heuristic tail row in the per-entry ranking the evaluator reads, and
        # the tail is capped in interactive mode (see merge_interactive_and_tail).
        findings, merge_stats = merge_interactive_and_tail(
            interactive_findings,
            tail_findings,
            tail_cap=tail_cap,
            max_findings=self.max_findings_per_entry,
        )
        if pre_adjudicator_interactive is not None:
            pre_adjudicator_findings, _ = merge_interactive_and_tail(
                pre_adjudicator_interactive,
                tail_findings,
                tail_cap=tail_cap,
                max_findings=self.max_findings_per_entry,
            )
        synthesis_stats["tail_fallback_cap_effective"] = tail_cap
        synthesis_stats.update(merge_stats)
        if interactive_findings:
            n_after_augmentation = len(findings)
            synthesis_stats["n_added_by_interactive_code_browser"] = len(
                interactive_findings)
        # Defensive final gate: no later enrichment or future augmentation
        # path may exceed the configured per-entry output contract.
        findings = findings[:self.max_findings_per_entry]
        findings = [self._enrich(f, src_root) for f in findings]
        # Defensive wrapper normalisation: a snapshot whose ``source_root`` kept
        # the ``<repo>-<sha>`` staging directory must not leak that prefix into
        # the exported paths, because the evaluator compares repo-relative
        # locations and would score every such finding as a miss.
        repo_name = repo_name_from_url(str(public.get("repo_url") or ""))
        wrapper_paths_rewritten = sum(
            normalize_finding_wrapper_paths(f, repo_name) for f in findings)
        if wrapper_paths_rewritten:
            step["wrapper_prefix_paths_rewritten"] = wrapper_paths_rewritten
        if pre_adjudicator_findings is not None:
            pre_adjudicator_findings = [
                self._enrich(f, src_root)
                for f in pre_adjudicator_findings[:self.max_findings_per_entry]
            ]
            for finding in pre_adjudicator_findings:
                normalize_finding_wrapper_paths(finding, repo_name)
        synthesis_stats.update({
            "n_before_static_augmentation": n_before_augmentation,
            "n_added_by_static_augmentation": max(
                0, n_after_static_augmentation - n_before_augmentation),
            "n_added_by_typescript_route_recovery": (
                relation_summary.get("route_sink_recovery", {}).get(
                    "generated_candidate_count", 0
                ) if (
                    isinstance(relation_summary.get("route_sink_recovery"), dict)
                    and relation_summary.get("route_sink_recovery", {}).get(
                        "generated_candidate_origin"
                    ) == "typescript_route_sink_recovery"
                )
                else 0
            ),
            "n_added_by_python_route_recovery": (
                relation_summary.get("route_sink_generation", {}).get(
                    "generated_candidate_counts_by_origin", {}
                ).get("python_route_sink_recovery", 0)
                if isinstance(relation_summary.get("route_sink_generation"), dict)
                else 0
            ),
            "n_added_by_typescript_route_empty_pool_fallback": (
                relation_summary.get("route_sink_recovery", {}).get(
                    "generated_candidate_count", 0
                ) if (
                    isinstance(relation_summary.get("route_sink_recovery"), dict)
                    and relation_summary.get("route_sink_recovery", {}).get(
                        "generated_candidate_origin"
                    ) == "typescript_route_sink_empty_pool_fallback"
                )
                else 0
            ),
            "n_added_by_python_route_empty_pool_fallback": (
                relation_summary.get("route_sink_generation", {}).get(
                    "generated_candidate_counts_by_origin", {}
                ).get("python_route_sink_empty_pool_fallback", 0)
                if isinstance(relation_summary.get("route_sink_generation"), dict)
                else 0
            ),
            "route_sink_generation_status": relation_summary.get(
                "route_sink_generation", {},
            ).get("status", "unknown")
            if isinstance(relation_summary.get("route_sink_generation"), dict)
            else "unknown",
            "route_sink_generation_limit": relation_summary.get(
                "route_sink_generation", {},
            ).get("candidate_limit", route_recovery_budget)
            if isinstance(relation_summary.get("route_sink_generation"), dict)
            else route_recovery_budget,
            "static_augmentation_candidate_limit": augmentation_stats.get(
                "candidate_limit", augmentation_budget),
            "static_augmentation_limit_reached": bool(
                augmentation_stats.get("limit_reached", False)),
            "n_before_final_output_cap": n_after_augmentation,
            "final_output_cap": self.max_findings_per_entry,
            "final_output_cap_saturated": (
                n_after_augmentation >= self.max_findings_per_entry),
            "final_output_candidates_truncated": max(
                0, n_after_augmentation - self.max_findings_per_entry),
            "final_output_by_origin": dict(sorted(Counter(
                str(item.get("origin", "unknown")) for item in findings
            ).items())),
            "n_findings": len(findings),
        })
        step["synthesize"] = synthesis_stats
        step["endpoint_relation"] = {
            **relation_summary,
            "input_candidate_count": len(pre_relation_findings),
            "output_candidate_count": len(findings),
            "evidence": relation_evidence,
            "exploration_count": len(endpoint_exploration),
            "exploration_artifact": "endpoint_exploration.jsonl",
        }

        return EntryResult(
            entry_id=entry_id, report_id=public["report_id"],
            project=public["project"], repo_url=public["repo_url"],
            commit=public["commit"], findings=findings, n_ranked=len(ranked),
            top_files=step["static_scan"]["top"], model_raw="",
            model_error=model_error, model_picks=model_picks,
            decision_trace=[step], snapshot=snap, error=None,
            endpoint_exploration=endpoint_exploration,
            pre_relation_findings=pre_relation_findings,
            pre_adjudicator_findings=pre_adjudicator_findings,
        )

    @staticmethod
    def _valid_token_count(value: object) -> int | None:
        """Only non-negative real ints are token counts.

        ``bool`` is an ``int`` subclass and a negative count is not a count;
        accepting either would inflate a known total with a value the provider
        never reported.
        """

        return value if type(value) is int and value >= 0 else None

    @classmethod
    def _usage_record(cls, usage: LLMUsage) -> dict[str, Any]:
        """Return provider-reported usage fields safe for a public run trace."""

        cost = usage.cost
        if not (
            type(cost) in (int, float)
            and math.isfinite(float(cost))
            and cost >= 0
        ):
            cost = None
        return {
            "prompt_tokens": cls._valid_token_count(usage.prompt_tokens),
            "completion_tokens": cls._valid_token_count(usage.completion_tokens),
            "total_tokens": cls._valid_token_count(usage.total_tokens),
            "cached_prompt_tokens": cls._valid_token_count(
                usage.cached_prompt_tokens),
            "cost": cost,
            "currency": usage.currency if cost is not None else None,
            "cost_is_estimate": usage.cost_is_estimate if cost is not None else None,
        }

    def _record_usage(self, usage: LLMUsage) -> None:
        """Aggregate reported tokens and estimates without storing model text.

        ``LLMUsage.available`` only means "at least one field arrived"; a bare
        ``prompt_tokens`` is *not* a complete total. Only a validated
        ``total_tokens`` counts as a metered call, so a partial response keeps
        its known input and leaves the definite total unknown.
        """

        totals = self._usage_totals
        totals["calls"] += 1
        total = self._valid_token_count(usage.total_tokens)
        if total is not None:
            totals["usage_calls"] += 1
        for field_name in (
            "prompt_tokens", "completion_tokens", "total_tokens",
            "cached_prompt_tokens",
        ):
            value = self._valid_token_count(getattr(usage, field_name))
            if value is not None:
                totals[field_name] += value
        cost = usage.cost
        if (
            type(cost) in (int, float)
            and math.isfinite(float(cost))
            and cost >= 0
        ):
            if totals["currency"] not in (None, usage.currency):
                totals["cost"] = None
                totals["currency"] = "mixed"
            elif totals["cost"] is not None:
                totals["cost"] += cost
                totals["currency"] = usage.currency
            totals["priced_calls"] += 1

    def _record_interactive_trace_usage(
        self, interactive_trace: dict[str, Any]
    ) -> None:
        """Consume aligned usage + real provider-attempt slots from a trace.

        Each usage entry is charged once; its attempt slot (if present and
        non-empty) is counted as one logical call's real HTTP attempts. Missing
        or empty slots deliberately stay uncounted so the manifest keeps
        ``usage_complete=false`` rather than inventing outcomes.
        """

        raw_usages = interactive_trace.get("llm_usage_records") or []
        raw_attempts = interactive_trace.get("provider_attempt_records") or []
        if not isinstance(raw_attempts, list):
            raw_attempts = []
        for idx, rec in enumerate(raw_usages):
            if not isinstance(rec, dict):
                continue
            self._record_usage(LLMUsage(
                prompt_tokens=rec.get("prompt_tokens"),
                completion_tokens=rec.get("completion_tokens"),
                total_tokens=rec.get("total_tokens"),
                cached_prompt_tokens=rec.get("cached_prompt_tokens"),
                cost=rec.get("cost"),
                currency=rec.get("currency"),
                cost_is_estimate=bool(rec.get("cost_is_estimate", False)),
            ))
            attempt_slot = raw_attempts[idx] if idx < len(raw_attempts) else []
            if isinstance(attempt_slot, list) and attempt_slot:
                self._record_provider_attempts(attempt_slot)

    def _record_provider_attempts(
        self, records: list[dict[str, Any]]
    ) -> None:
        """Count HTTP attempts by their real outcome, not by the call count.

        One logical call may retry; writing the attempt count into "successes"
        hides retry cost and provider failures. A record without a usable status
        is counted as an attempt whose outcome is unknown.
        """

        if not records:
            return
        totals = self._usage_totals
        for key in ("http_attempts", "http_successes", "http_failures",
                    "retry_attempts", "timeout_attempts", "unknown_outcomes",
                    "outcome_counted_attempts", "attempt_counted_calls"):
            totals.setdefault(key, 0)
        totals["http_attempts"] += len(records)
        totals["attempt_counted_calls"] += 1
        for record in records:
            if not isinstance(record, dict):
                totals["unknown_outcomes"] += 1
                continue
            status = str(record.get("status") or "")
            code = record.get("status_code")
            category = str(record.get("error_category") or "")
            if status:
                totals["outcome_counted_attempts"] += 1
            try:
                attempt_no = int(record.get("attempt") or 0)
            except (TypeError, ValueError):
                attempt_no = 0
            if attempt_no > 1:
                totals["retry_attempts"] += 1
            if status == "response_received" or (
                    type(code) is int and 200 <= code < 300):
                totals["http_successes"] += 1
            elif status in ("remote_outcome_unknown",
                            "cancelled_remote_outcome_unknown"):
                totals["unknown_outcomes"] += 1
                if category in ("timeout", "request_timeout"):
                    totals["timeout_attempts"] += 1
            elif category in ("timeout", "request_timeout"):
                totals["timeout_attempts"] += 1
                totals["unknown_outcomes"] += 1
            elif status:
                totals["http_failures"] += 1
            else:
                totals["unknown_outcomes"] += 1

    def _resolve_secondary_llm(self) -> BaseLLM | None:
        """Return the heterogeneous second-pass model, or ``None``.

        Resolution is lazy and cached so a single-pass run never pays for it.
        When ``--secondary-model`` is absent the second pass reuses the primary
        model with a different exploration focus, which needs no separate client.
        """
        if self.ensemble_passes < 2 and not self.enable_selective_second_wave:
            return None
        if self.llm_secondary is not None:
            return self.llm_secondary
        if not self.secondary_model:
            return None
        if self._secondary_llm_cache is not None:
            return self._secondary_llm_cache
        primary = self.llm
        if primary is None:
            return None
        try:
            clone = copy.copy(primary)
            clone.model = self.secondary_model
            if self.secondary_base_url:
                clone.base_url = self.secondary_base_url.rstrip("/")
            if hasattr(clone, "last_response_model"):
                clone.last_response_model = None
        except Exception as exc:  # pragma: no cover - defensive
            LOGGER.warning(
                "secondary model %s unavailable (%s); the second pass will "
                "reuse the primary model", self.secondary_model, exc)
            return None
        self._secondary_llm_cache = clone
        return clone

    # ------------------------------------------------------- neural retrieval
    def _audit_bundle_for_root(
        self,
        source_root: str | Path,
        *,
        query_text: str = "",
    ) -> dict[str, Any] | None:
        """Build (once per source tree + advisory query) the deterministic Slice-First package."""
        if not self.enable_slice_first:
            return None
        try:
            root_key = str(Path(source_root).resolve())
        except Exception:  # noqa: BLE001
            root_key = str(source_root)
        q_norm = " ".join(str(query_text or "").split())
        q_digest = hashlib.sha256(q_norm.encode("utf-8")).hexdigest()[:12] if q_norm else ""
        key = f"{root_key}::{q_digest}" if q_digest else root_key
        if key in self._audit_bundle_cache:
            return self._audit_bundle_cache[key]
        try:
            from vulnagent.benchmark.vulngym.slice_first import build_audit_bundle

            bundle = build_audit_bundle(Path(source_root), query_text=q_norm)
        except Exception as exc:  # noqa: BLE001 - deterministic audit is optional
            LOGGER.warning(
                "slice-first audit bundle failed for %s: %s: %s",
                source_root, type(exc).__name__, exc)
            bundle = None
        self._audit_bundle_cache[key] = bundle
        return bundle

    def _retrieval(self, *, task_scope: str | None = None) -> Any | None:
        """Lazily build the retrieval client; ``None`` means "unavailable".

        The client is created through the configured policy (closed by default),
        so a feature flag alone cannot authorize a paid call. Batch scope is the
        run id, which gives this run its own persistent request quota; the
        per-entry ``task_scope`` adds the single-task request/token cap.
        """
        if not (self.semantic_search or self.neural_rerank):
            return None
        if task_scope and task_scope in self._retrieval_by_task:
            return self._retrieval_by_task[task_scope]
        if self._retrieval_client is None or (task_scope and task_scope not in
                                              self._retrieval_by_task):
            try:
                from vulnagent.llm.retrieval_client import NeuralRetrievalClient

                client = NeuralRetrievalClient.from_settings(
                    self._settings,
                    batch_scope=self.run_id,
                    task_scope=task_scope,
                    spend_metadata={
                        "run_id": self.run_id,
                        "component": "course_vulngym_batch",
                        **({"task_scope": task_scope} if task_scope else {}),
                    },
                )
                if task_scope:
                    self._retrieval_by_task[task_scope] = client
                    self._semantic_summary["status"] = "ready"
                    return client
                self._retrieval_client = client
                self._semantic_summary["status"] = "ready"
            except Exception as exc:  # noqa: BLE001 - optional capability
                self._retrieval_client_error = f"{type(exc).__name__}: {exc}"
                self._semantic_summary["status"] = "unavailable"
                self._semantic_summary["errors"].append(
                    {"stage": "client", "reason": self._retrieval_client_error})
                LOGGER.warning(
                    "semantic retrieval requested but unavailable: %s",
                    self._retrieval_client_error)
                return None
        return (
            self._retrieval_by_task.get(task_scope)
            if task_scope else self._retrieval_client
        )

    async def _semantic_index_for_async(
        self, source_root: str | Path, *, task_scope: str | None = None,
        prefilter_query: str = "",
    ) -> Any | None:
        """Build/reuse the index off the event loop (COST-15).

        ``to_thread`` does not make the blocking gateway call cancellable, but it
        keeps heartbeats, task cancellation and status updates from stalling
        behind a multi-minute build.
        """

        if self._semantic_index_lock is None:
            self._semantic_index_lock = asyncio.Lock()
        async with self._semantic_index_lock:
            return await asyncio.to_thread(
                self._semantic_index_for,
                source_root,
                task_scope=task_scope,
                prefilter_query=prefilter_query,
            )

    def _semantic_index_for(
        self, source_root: str | Path, *, task_scope: str | None = None,
        prefilter_query: str = "",
    ) -> Any | None:
        from vulnagent.research.code_browser import WorkspaceCodeBrowser
        from vulnagent.research.semantic_code_index import SemanticCodeIndex

        # Dense recall is its own capability: asking for rerank must not build a
        # vector index (COST-01 coupling).
        if not self.semantic_search:
            return None
        client = self._retrieval(task_scope=task_scope)
        if client is None:
            return None
        root_key = str(Path(source_root).resolve())
        query = str(prefilter_query or "").strip()
        top_k = max(0, int(getattr(
            self._settings, "semantic_bm25_prefilter_top_k", 250)))
        key = (
            f"{root_key}|{task_scope or ''}|bm25:{top_k}:"
            f"{hashlib.sha256(query.encode('utf-8')).hexdigest()[:16]}"
        )
        if key in self._semantic_indexes:
            return self._semantic_indexes[key]
        settings = self._settings
        browser = WorkspaceCodeBrowser(source_root)
        index = SemanticCodeIndex(
            source_root,
            browser,
            client,
            cache_dir=settings.semantic_cache_dir,
            max_chunks=settings.semantic_index_max_chunks,
            recall_k=settings.semantic_index_recall_k,
            embed_batch_size=settings.embedding_batch_size,
            prefilter_query=query,
            bm25_prefilter_top_k=top_k,
        )
        telemetry = index.ensure_indexed()
        self._semantic_summary["index_builds"] += 0 if telemetry.get("cache_hit") else 1
        self._semantic_summary["cache_hits"] += 1 if telemetry.get("cache_hit") else 0
        self._semantic_summary["chunks"] = max(
            int(self._semantic_summary.get("chunks") or 0),
            int(telemetry.get("chunks") or 0),
        )
        self._semantic_summary["status"] = str(telemetry.get("status") or "unknown")
        cache_status = telemetry.get("cache_status")
        if cache_status:
            statuses = self._semantic_summary.setdefault("cache_statuses", [])
            if cache_status not in statuses:
                statuses.append(str(cache_status))
        if telemetry.get("cache_identity"):
            self._semantic_summary["cache_identity"] = telemetry["cache_identity"]
        # Preserve the real BM25/block-cache facts on both fresh builds and
        # cache hits. These are additive counters, not replacements of the
        # existing chunk aggregate.
        for field_name in (
            "chunks_before_bm25",
            "chunks_after_bm25",
            "bm25_prefilter",
            "block_cache_hits",
            "block_cache_misses",
            "block_embed_texts",
        ):
            if field_name in telemetry:
                self._semantic_summary[field_name] = telemetry[field_name]
        if telemetry.get("requires_rebuild"):
            self._semantic_summary["requires_rebuild"] = True
        if telemetry.get("status") != "ready":
            self._semantic_summary["errors"].append({
                "stage": "index",
                "repo": Path(key).name,
                "reason": telemetry.get("reason") or "",
                "detail": str(telemetry.get("detail") or "")[:160],
            })
        self._semantic_indexes[key] = index
        return index

    def _neural_reranker_for(
        self, source_root: str | Path, *, task_scope: str | None = None,
    ) -> Any | None:
        from vulnagent.research.neural_candidate_reranker import (
            NeuralCandidateReranker,
        )

        # The mirror of the guard above: a vector-index request must not cause
        # cross-encoder scoring on its own.
        if not self.neural_rerank:
            return None
        client = self._retrieval(task_scope=task_scope)
        if client is None:
            return None
        return NeuralCandidateReranker(client, source_root)

    def _merge_semantic_trace(
        self, trace: dict[str, Any], source_root: str | Path
    ) -> None:
        """Fold per-entry index/rerank telemetry into the run-level summary."""
        semantic = trace.get("semantic_search_telemetry")
        if isinstance(semantic, dict):
            for field_name in ("prebrief_calls", "tool_calls", "chunks"):
                value = (semantic.get("telemetry") or {}).get(field_name)
                if isinstance(value, int) and not isinstance(value, bool):
                    self._semantic_summary[field_name] = max(
                        int(self._semantic_summary.get(field_name) or 0), value)
            if semantic.get("status") not in (None, "not_configured", "ok"):
                if len(self._semantic_summary["errors"]) < 12:
                    self._semantic_summary["errors"].append({
                        "stage": "prebrief",
                        "reason": str(semantic.get("status")),
                    })
        neural = trace.get("neural_rerank_telemetry")
        if isinstance(neural, dict) and neural.get("status") == "ok":
            self._semantic_summary["rerank_calls"] += 1
            for field_name in ("score_min", "score_max"):
                value = neural.get(field_name)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    current = self._semantic_summary.get(field_name)
                    if current is None:
                        self._semantic_summary[field_name] = round(float(value), 6)
                    elif field_name == "score_min":
                        self._semantic_summary[field_name] = round(
                            min(float(current), float(value)), 6)
                    else:
                        self._semantic_summary[field_name] = round(
                            max(float(current), float(value)), 6)
        elif isinstance(neural, dict) and neural.get("status") not in (None, "not_run", "skipped"):
            if len(self._semantic_summary["errors"]) < 12:
                self._semantic_summary["errors"].append({
                    "stage": "neural_rerank",
                    "reason": str(neural.get("reason") or neural.get("status")),
                })

    _RETRIEVAL_SUM_KEYS = (
        "http_attempts", "http_successes", "http_4xx", "http_5xx",
        "embed_http_attempts", "embed_http_successes",
        "rerank_http_attempts", "rerank_http_successes",
        "timeout_attempts", "transport_failures", "retry_attempts",
        "denied_attempts", "blocked_attempts",
        "known_total_tokens", "metered_responses",
        "unknown_usage_responses", "invalid_usage_responses",
        "parse_failures",
    )

    def _retrieval_clients(self) -> list[tuple[str | None, Any]]:
        """Every distinct retrieval client of this run, primary first.

        Per-entry clients are the norm once task scopes exist; a run-level
        summary that reads only ``self._retrieval_client`` loses their attempts.
        The same object is never counted twice (it may be both the primary and
        one task's client in a synthetic wiring).
        """

        clients: list[tuple[str | None, Any]] = []
        seen: set[int] = set()
        by_task = getattr(self, "_retrieval_by_task", {}) or {}
        task_scope_by_object = {
            id(client): scope for scope, client in sorted(by_task.items())
            if client is not None
        }
        primary = getattr(self, "_retrieval_client", None)
        if primary is not None:
            # A synthetic wiring may share one client between the run and a
            # task. Keep the task identity rather than labelling it as primary,
            # otherwise that task's cost silently becomes unattributed.
            clients.append((task_scope_by_object.get(id(primary)), primary))
            seen.add(id(primary))
        for scope in sorted(by_task):
            client = by_task[scope]
            if client is None or id(client) in seen:
                continue
            clients.append((scope, client))
            seen.add(id(client))
        return clients

    def _retrieval_telemetry(self) -> dict[str, Any]:
        """Aggregate all retrieval clients once per run, with per-task detail.

        Attempts are counted by client telemetry; clients own disjoint attempt
        sets, so summing distinct clients does not double-bill a retry or a
        derived copy. ``usage_complete`` stays ``None`` when nothing ran, so a
        chat-only run is not declared partial by an unused module.
        """

        totals: dict[str, Any] = {
            key: 0 for key in self._RETRIEVAL_SUM_KEYS}
        errors: list[dict[str, Any]] = []
        tasks: list[dict[str, Any]] = []
        active = 0
        complete = True
        for scope, client in self._retrieval_clients():
            snapshot = client.telemetry_snapshot() or {}
            for key in self._RETRIEVAL_SUM_KEYS:
                value = snapshot.get(key)
                if type(value) is int:
                    totals[key] += value
            attempts = int(snapshot.get("http_attempts") or 0)
            if attempts:
                active += 1
                complete = complete and snapshot.get("usage_complete") is True
            for error in snapshot.get("errors") or []:
                if len(errors) < 12 and isinstance(error, dict):
                    errors.append(error)
            tasks.append({
                "task_scope": scope,
                "http_attempts": attempts,
                "http_successes": int(snapshot.get("http_successes") or 0),
                "known_total_tokens": int(
                    snapshot.get("known_total_tokens") or 0),
                "unknown_usage_responses": int(
                    snapshot.get("unknown_usage_responses") or 0),
                "usage_complete": snapshot.get("usage_complete"),
            })
        totals["clients"] = len(tasks)
        totals["tasks"] = tasks
        totals["errors"] = errors
        totals["usage_complete"] = (
            complete if active else None)
        totals["reported_tokens"] = (
            totals["known_total_tokens"] if active and complete else None)
        return totals

    def _semantic_usage_summary(self, results: list[EntryResult]) -> dict[str, Any]:
        """Manifest-level projection of the neural retrieval stage.

        It keeps the search/index counters and adds every client's *network*
        truth: attempts, successes, known tokens and an explicit completeness
        flag. A warm index cache no longer implies "this run spent nothing",
        and per-task clients are summed rather than silently dropped.
        """

        payload = dict(self._semantic_summary)
        payload["indexed_repos"] = len({
            key.split("|", 1)[0]
            for key in getattr(self, "_semantic_indexes", {})})
        client_error = getattr(self, "_retrieval_client_error", "")
        if client_error:
            payload["client_error"] = client_error
        if not payload["enabled"]:
            payload["status"] = "disabled"
        clients = self._retrieval_clients()
        aggregate = self._retrieval_telemetry()
        payload["query_requests"] = sum(
            int((client.telemetry_snapshot() or {}).get("search_calls") or 0)
            for _scope, client in clients
        ) or None
        payload["client_telemetry"] = aggregate
        payload["task_telemetry"] = aggregate["tasks"]
        for _scope, client in clients:
            policy = getattr(client, "policy", None)
            if policy is not None and hasattr(policy, "as_dict"):
                payload["policy"] = policy.as_dict()
            ledger = getattr(client, "spend_ledger", None)
            if ledger is not None and hasattr(ledger, "snapshot"):
                # All clients of one run share the same ledger file; one
                # snapshot is the run-level truth, not one per task.
                payload["spend"] = ledger.snapshot()
                break
        payload["cache_hit_does_not_imply_zero_spend"] = True
        return payload

    # ------------------------------------------------------- usage reporting
    def _model_usage_operations(self) -> dict[str, Any]:
        """Per-operation accounting for the manifest (``model-usage/2``).

        Chat calls are logical calls with separately recorded HTTP attempts;
        retrieval calls are aggregated across every per-task client. Token
        totals are only reported as a definite number when every call was
        metered. An operation that never ran reports ``usage_complete=None``
        (not applicable) instead of making a chat-only run look partial.
        """

        totals = self._usage_totals
        calls = int(totals["calls"])
        metered = int(totals["usage_calls"])
        unknown = max(0, calls - metered)
        attempts_known = int(totals["attempt_counted_calls"]) == calls and calls > 0
        outcomes_known = (
            attempts_known
            and int(totals.get("outcome_counted_attempts", 0))
            == int(totals.get("http_attempts", 0))
        )
        chat_complete = bool(calls) and unknown == 0 and attempts_known
        chat = {
            "logical_calls": calls,
            "http_attempts": int(totals.get("http_attempts", 0)) if attempts_known else None,
            "http_successes": (
                int(totals.get("http_successes", 0)) if outcomes_known else None),
            "http_failures": (
                int(totals.get("http_failures", 0)) if outcomes_known else None),
            "retry_attempts": (
                int(totals.get("retry_attempts", 0)) if outcomes_known else None),
            "timeout_attempts": (
                int(totals.get("timeout_attempts", 0)) if outcomes_known else None),
            "unknown_outcomes": (
                int(totals.get("unknown_outcomes", 0)) if outcomes_known else None),
            "reported_tokens": int(totals["total_tokens"]) if calls and not unknown else None,
            "known_total_tokens": int(totals["total_tokens"]),
            "unknown_usage_calls": unknown,
            "usage_complete": chat_complete if calls else None,
            "status": (
                "not_called" if not calls
                else ("complete" if chat_complete else "partial")),
        }
        aggregate = self._retrieval_telemetry()

        def _retrieval_operation(
            attempts_key: str, successes_key: str
        ) -> dict[str, Any]:
            attempts = int(aggregate.get(attempts_key) or 0)
            complete = aggregate.get("usage_complete")
            return {
                "http_attempts": attempts,
                "http_successes": int(aggregate.get(successes_key) or 0),
                "reported_tokens": None,
                "unknown_usage_calls": (
                    0 if attempts == 0
                    else int(aggregate.get("unknown_usage_responses") or 0)),
                "usage_complete": (
                    None if attempts == 0
                    else bool(complete)),
                "status": (
                    "not_called" if attempts == 0
                    else ("complete" if complete else "partial")),
            }

        embedding = _retrieval_operation(
            "embed_http_attempts", "embed_http_successes")
        rerank = _retrieval_operation(
            "rerank_http_attempts", "rerank_http_successes")
        retrieval_attempts = int(aggregate.get("http_attempts") or 0)
        retrieval_complete = aggregate.get("usage_complete")
        retrieval = {
            "http_attempts": retrieval_attempts,
            "http_successes": int(aggregate.get("http_successes") or 0),
            "known_total_tokens": int(
                aggregate.get("known_total_tokens") or 0),
            "reported_tokens": aggregate.get("reported_tokens"),
            "unknown_usage_responses": int(
                aggregate.get("unknown_usage_responses") or 0),
            "invalid_usage_responses": int(
                aggregate.get("invalid_usage_responses") or 0),
            "timeout_attempts": int(
                aggregate.get("timeout_attempts") or 0),
            "usage_complete": (
                None if retrieval_attempts == 0
                else bool(retrieval_complete)),
            "status": (
                "not_called" if retrieval_attempts == 0
                else ("complete" if retrieval_complete else "partial")),
            "clients": int(aggregate.get("clients") or 0),
            "tasks": aggregate.get("tasks") or [],
        }
        return {
            "chat": chat,
            "embedding": embedding,
            "rerank": rerank,
            "retrieval": retrieval,
        }

    def _model_usage_block(self) -> dict[str, Any]:
        """Top-level ``model_usage`` payload, keeping legacy keys readable."""

        totals = self._usage_totals
        operations = self._model_usage_operations()
        applicable = [
            op for op in operations.values()
            if op.get("usage_complete") is not None
        ]
        usage_complete = bool(applicable) and all(
            op.get("usage_complete") is True for op in applicable)
        usage_state = (
            "complete" if usage_complete
            else ("partial" if applicable else "unknown"))
        currency = totals.get("currency")
        return {
            **totals,
            "schema": "model-usage/2",
            "usage_complete": usage_complete,
            "usage_state": usage_state,
            "scope": "entire_run",
            "unknown_usage_calls": max(
                0, int(totals["calls"]) - int(totals["usage_calls"])),
            "cost_is_estimate": int(totals["priced_calls"]) > 0,
            "unpriced_calls": max(
                0, int(totals["calls"]) - int(totals["priced_calls"])),
            "attempts_complete": (
                int(totals["attempt_counted_calls"]) == int(totals["calls"])
                and int(totals["calls"]) > 0
            ),
            "operations": operations,
            "billing": {
                # Local estimate and platform points are different units; they
                # are never summed and the platform side stays explicitly unknown
                # unless a reconciliation actually ran.
                "estimated_cost": totals.get("cost"),
                "estimated_currency": currency if currency not in (None, "mixed") else None,
                "actual_charged_points": None,
                "actual_currency": None,
                "reconciled": False,
            },
        }

    @staticmethod
    def _ensemble_usage_summary(
        results: list[EntryResult],
    ) -> dict[str, Any]:
        """Aggregate per-route / per-pass model usage from entry traces.

        Every branch records its own model name and token/cost counters, so the
        run-level manifest can show which pass and which model actually paid for
        each call instead of one blended total.
        """
        routes: dict[tuple[str, str, str, int], dict[str, Any]] = {}
        passes: dict[int, dict[str, Any]] = {}

        def _add(bucket: dict[str, Any], rec: dict[str, Any]) -> None:
            for field_name in ("calls", "prompt_tokens", "cached_prompt_tokens",
                               "completion_tokens", "total_tokens"):
                value = rec.get(field_name)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    bucket[field_name] = bucket.get(field_name, 0) + value
            cost = rec.get("cost")
            if isinstance(cost, (int, float)) and not isinstance(cost, bool):
                bucket["cost"] = round(float(bucket.get("cost") or 0.0) + float(cost), 6)
            if rec.get("cost_is_estimate"):
                bucket["cost_is_estimate"] = True

        for result in results:
            for step in result.decision_trace or []:
                trace = step.get("interactive_code_browser")
                if not isinstance(trace, dict):
                    continue
                ensemble = trace.get("ensemble")
                if not isinstance(ensemble, dict):
                    continue
                for rec in ensemble.get("route_usage") or []:
                    if not isinstance(rec, dict):
                        continue
                    key = (
                        str(rec.get("agent_id") or ""),
                        str(rec.get("route") or ""),
                        str(rec.get("model") or ""),
                        int(rec.get("pass") or 1),
                    )
                    bucket = routes.setdefault(key, {
                        "agent_id": key[0],
                        "route": key[1],
                        "model": key[2],
                        "pass": key[3],
                        "turns_executed": 0,
                        "status": "unknown",
                    })
                    _add(bucket, rec)
                    turns = rec.get("turns_executed")
                    if isinstance(turns, int) and not isinstance(turns, bool):
                        bucket["turns_executed"] += turns
                    if rec.get("status"):
                        bucket["status"] = str(rec["status"])
                for rec in ensemble.get("pass_usage") or []:
                    if not isinstance(rec, dict):
                        continue
                    pass_no = int(rec.get("pass") or 1)
                    bucket = passes.setdefault(pass_no, {
                        "pass": pass_no,
                        "models": [],
                        "calls": 0,
                        "prompt_tokens": 0,
                        "cached_prompt_tokens": 0,
                        "completion_tokens": 0,
                        "cost": 0.0,
                        "degraded_routes": 0,
                    })
                    _add(bucket, rec)
                    for model_name in rec.get("models") or []:
                        name = str(model_name)
                        if name and name not in bucket["models"]:
                            bucket["models"].append(name)
                    degraded = rec.get("degraded_routes")
                    if isinstance(degraded, (list, tuple)):
                        bucket["degraded_routes"] += len(degraded)
                        degraded_names = bucket.setdefault("degraded_agents", [])
                        degraded_names.extend(str(name) for name in degraded)
                    elif isinstance(degraded, int) and not isinstance(degraded, bool):
                        bucket["degraded_routes"] += degraded

        models = sorted({
            str(rec.get("model") or "") for rec in routes.values()
            if rec.get("model")
        })
        return {
            "passes": max(passes) if passes else 1,
            "models": models,
            "routes": sorted(
                routes.values(),
                key=lambda r: (r["pass"], r["route"], r["agent_id"])),
            "pass_usage": [passes[k] for k in sorted(passes)],
        }

    # Route-registration decorators / calls (FastAPI, Starlette, Flask).
    _ROUTE_RE = re.compile(
        r"^\s*@\s*("
        r"(?:app|router|bp|api_router|blueprint|self\.\w+|\w+_router|\w+_app)"
        r")\s*\.\s*"
        r"(?:get|post|put|delete|patch|head|options|websocket|api_route|route)"
        r"\s*\(")
    _ADD_ROUTE_RE = re.compile(
        r"^\s*(?:app|router|bp|api_router)\.(?:add_api_route|add_url_rule)\s*\(")

    @classmethod
    def _route_decorator_lines(cls, src_root: Path, rel: str) -> list[int]:
        """Full-file scan: every route decorator line and the def line below."""
        path = src_root / rel
        try:
            lines = path.read_text(encoding="utf-8",
                                   errors="replace").splitlines()
        except OSError:
            return []
        out: list[int] = []
        for n, line in enumerate(lines, start=1):
            if cls._ROUTE_RE.match(line) or cls._ADD_ROUTE_RE.match(line):
                out.append(n)
                # also the next line (the def/async def under the decorator)
                if n < len(lines):
                    nxt = lines[n]  # 0-based: line n+1
                    if re.match(r"^\s*(async\s+def|def)\s+\w+", nxt):
                        out.append(n + 1)
        return out

    @staticmethod
    def _static_augment(public, ranked, findings, src_root, top_k=10,
                        max_added=3000, stats=None):
        """Deterministic cross-file findings anchored on real scan lines.

        Route decorators are scanned across the WHOLE file (no prefix cap) and
        paired round-robin with sink lines so that deep routes (e.g. line
        1836/1959 in a 2092-line server) are not truncated by an early N-pair
        budget.
        """
        if stats is not None:
            stats.clear()
            stats.update({
                "candidate_limit": max_added,
                "n_added": 0,
                "limit_reached": False,
            })
        if max_added <= 0:
            return findings
        seen = {(f["entry_point"]["file"], f["entry_point"]["line"],
                 f["critical_operation"]["file"], f["critical_operation"]["line"])
                for f in findings}
        added = 0
        top = ranked[:top_k]
        sink_files = [h for h in top if h.sink_lines]
        # Build entry-line list per file: route decorators (full file, no cap)
        # + a bounded set of ordinary def lines.
        ep_by_file: dict[str, list[int]] = {}
        for h in top:
            routes = list(dict.fromkeys([
                *h.entry_surface_lines,
                *CourseVulnGymBatchRunner._route_decorator_lines(
                    src_root, h.relpath),
            ]))
            ordinary = h.source_lines[:20]
            # Observed entry lines first, decorators as a compatibility
            # fallback, then ordinary function definitions.
            merged = list(routes) + [l for l in ordinary if l not in routes]
            ep_by_file[h.relpath] = merged
        # Files with route decorators are the primary entry surface.
        entry_files = [h for h in top if ep_by_file.get(h.relpath)]
        if not entry_files:
            entry_files = sink_files

        def _emit(ep_file, e_line, sink_file, s_line):
            nonlocal added
            key = (ep_file, e_line, sink_file, s_line)
            if key in seen:
                return
            seen.add(key)
            findings.append({
                "repo_url": public["repo_url"],
                "commit": public["commit"],
                "entry_point": {"file": ep_file, "line": e_line},
                "critical_operation": {"file": sink_file, "line": s_line},
                "finding_id": (
                    f"static-x-{ep_file.replace('/','_')}-{e_line}"
                    f"-{sink_file.replace('/','_')}-{s_line}"),
                "origin": "static_cross",
                "trace": [{"file": sink_file, "line": s_line,
                           "symbol": "sink"}],
                "reasoning": (f"route/handler {ep_file}:{e_line} reaches "
                              f"sink {sink_file}:{s_line}"),
            })
            added += 1

        # Round-robin: for each (entry_file, sink_file) pair, pair every route
        # line with every sink line, bounded per pair so deep routes survive.
        for sink_hit in sink_files[:10]:
            for s_line in sink_hit.sink_lines[:15]:
                for ep_hit in entry_files[:10]:
                    # No prefix cap on route decorators (deep routes at
                    # line 1816/1836/1959 must not be truncated).
                    for e_line in ep_by_file.get(ep_hit.relpath, []):
                        _emit(ep_hit.relpath, e_line,
                              sink_hit.relpath, s_line)
                        if added >= max_added:
                            if stats is not None:
                                stats.update({
                                    "n_added": added, "limit_reached": True,
                                })
                            return findings
        # Same-file: route decorator × sink lines in the same file.
        for h in top:
            routes = ep_by_file.get(h.relpath, [])
            for s_line in h.sink_lines[:15]:
                for e_line in routes:
                    _emit(h.relpath, e_line, h.relpath, s_line)
                    if added >= max_added:
                        if stats is not None:
                            stats.update({
                                "n_added": added, "limit_reached": True,
                            })
                        return findings
        if stats is not None:
            stats["n_added"] = added
        return findings

    @staticmethod
    def _read_lines(src_root: Path, rel: str) -> list[str]:
        try:
            return (src_root / rel).read_text(
                encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []

    def _enrich(self, finding: dict[str, Any], src_root: Path) -> dict[str, Any]:
        ep = finding["entry_point"]
        co = finding["critical_operation"]
        ep_lines = self._read_lines(src_root, ep["file"])
        co_lines = self._read_lines(src_root, co["file"])
        sink_text = ""
        if 1 <= co["line"] <= len(co_lines):
            sink_text = co_lines[co["line"] - 1].strip()
        entry_text = ""
        if 1 <= ep["line"] <= len(ep_lines):
            entry_text = ep_lines[ep["line"] - 1].strip()
        trace = [
            {"file": ep["file"], "line": ep["line"]},
            {"file": co["file"], "line": co["line"]},
        ]
        origin = str(finding.get("origin", "static"))
        if origin == "llm":
            method = "model-suggested and source-location checked"
        else:
            method = f"deterministic {origin} source/sink inference"
        reasoning = (
            f"Static localization candidate at the declared commit: possible "
            f"entry at {ep['file']}:{ep['line']} (`{entry_text[:80]}`); "
            f"possible dangerous operation at {co['file']}:{co['line']} "
            f"(`{sink_text[:80]}`). Candidate method: {method}; "
            f"paths are repo-relative and normalized. This is a localization "
            f"hypothesis, not a confirmed vulnerability."
        )
        out = dict(finding)
        out["trace"] = trace
        out["reasoning"] = reasoning
        return out

    def effective_tail_fallback_cap(self, *, interactive_candidates: int) -> int:
        """Per-entry budget for non-interactive tail rows (see the helper)."""
        return effective_tail_cap_for(
            configured=self.tail_fallback_cap,
            localization_mode=self.localization_mode,
            interactive_candidates=interactive_candidates,
        )

    def _implementation_identity(self) -> dict[str, Any]:
        """Hash local code files that affect discovery and score calculation."""
        repo_root = Path(__file__).resolve().parents[3]
        paths = [
            Path(__file__).resolve(),
            Path(__file__).with_name("course_vulngym_localize.py").resolve(),
            (Path(__file__).parent / "vulngym" / "interactive_adapter.py").resolve(),
            Path(__file__).with_name("course_vulngym.py").resolve(),
            Path(__file__).with_name("leak_guard.py").resolve(),
            Path(__file__).with_name("endpoint_relations.py").resolve(),
            Path(__file__).with_name("typescript_endpoint_relations.py").resolve(),
            Path(__file__).with_name("typescript_endpoint_relations.cjs").resolve(),
            repo_root / "src" / "vulnagent" / "research" / "program_model.py",
            repo_root / "src" / "vulnagent" / "research" / "code_browser.py",
            repo_root / "src" / "vulnagent" / "research" / "ast_index.py",
            repo_root / "src" / "vulnagent" / "research" / "symbol_outline.py",
            repo_root / "src" / "vulnagent" / "research" / "localization_critic.py",
            repo_root / "src" / "vulnagent" / "research" / "multi_perspective_explorer.py",
            repo_root / "src" / "vulnagent" / "research" / "ensemble_fusion.py",
            repo_root / "src" / "vulnagent" / "research" / "threat_surface.py",
            repo_root / "src" / "vulnagent" / "research" / "guard_falsifier.py",
            repo_root / "src" / "vulnagent" / "research" / "tiered_escalation.py",
            repo_root / "src" / "vulnagent" / "agent_runtime" / "interactive_loop.py",
            repo_root / "src" / "vulnagent" / "agent_runtime" / "working_memory.py",
            repo_root / "src" / "vulnagent" / "agent_runtime" / "fact_graph.py",
            repo_root / "src" / "vulnagent" / "agent_runtime" / "fanout.py",
            repo_root / "src" / "vulnagent" / "analyzers" / "source" / "parser"
            / "source_project_parser.py",
            repo_root / "src" / "vulnagent" / "analyzers" / "source" / "parser"
            / "languages.py",
        ]
        if self.use_model:
            if self.provider_name == "deepseek":
                paths.extend([
                    repo_root / "src" / "vulnagent" / "llm" / "base.py",
                    repo_root / "src" / "vulnagent" / "llm" / "effort.py",
                    repo_root / "src" / "vulnagent" / "llm" / "observability.py",
                    repo_root / "src" / "vulnagent" / "llm" / "router.py",
                    repo_root / "src" / "vulnagent" / "llm" / "openai_compatible.py",
                    repo_root / "src" / "vulnagent" / "llm" / "task_deadline.py",
                ])
            else:
                paths.append(repo_root / "src" / "vulnagent" / "llm"
                             / "ollama_local.py")
        files: dict[str, str] = {}
        combined = hashlib.sha256()
        for path in sorted(paths):
            relative = path.relative_to(repo_root).as_posix()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            files[relative] = digest
            combined.update(relative.encode("utf-8"))
            combined.update(bytes.fromhex(digest))
        return {"sha256": combined.hexdigest(), "files": files}

    # ------------------------------------------------------------------
    async def run(
        self,
        candidates: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Execute one batch and always leave an honest terminal run state.

        ``run_state.json`` used to be written as ``running`` and then only
        overwritten on success, so a crash or cancellation left the directory
        claiming to be active forever (and the next run refuses to reuse it).
        """
        try:
            return await self._execute(candidates)
        except asyncio.CancelledError:
            # Cooperative cancellation is an interruption, not a failure: the
            # batch may be resumed or relabelled by its owner, and the run state
            # must not claim a crash that never happened.
            raise
        except BaseException as exc:  # noqa: BLE001 - re-raised below
            self._mark_run_failed(exc)
            raise

    def _mark_run_failed(self, exc: BaseException) -> None:
        """Atomically replace a ``running`` state with a terminal failure one.

        Only touches a state file that this run actually created and that is
        still ``running``; a completed run is never rewritten.  Exception text
        is deliberately not stored (adapters can echo request details), only
        the type name and timestamp.
        """
        state_path = self.out_dir / "run_state.json"
        try:
            if not state_path.is_file():
                return
            state = json.loads(state_path.read_text(encoding="utf-8"))
            if not isinstance(state, dict) or state.get("status") != "running":
                return
            state.update({
                "status": "failed",
                "failed_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "error_type": type(exc).__name__,
            })
            _atomic_write_text(
                state_path,
                json.dumps(state, ensure_ascii=False, indent=2) + "\n",
            )
        except Exception:  # never mask the original failure
            LOGGER.warning("could not record VulnGym failure state")

    async def _execute(
        self,
        candidates: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if self._run_started:
            raise RuntimeError(
                "CourseVulnGymBatchRunner instances can execute only one run")

        # Validate identifiers before changing run state or invoking adapters.
        # IDs are external data and must never be used directly as path parts.
        requested_entry_ids: list[str] = []
        seen_entry_ids: set[str] = set()
        validated_candidates: list[dict[str, Any]] = []
        for index, candidate in enumerate(candidates):
            if not isinstance(candidate, dict):
                raise TypeError(f"candidate at index {index} must be an object")
            entry_id = candidate.get("entry_id")
            if not isinstance(entry_id, str) or not entry_id.strip():
                raise ValueError(
                    f"candidate at index {index} requires a non-empty string entry_id")
            if entry_id != entry_id.strip():
                raise ValueError(
                    f"candidate at index {index} entry_id has surrounding whitespace")
            report_id = candidate.get("report_id")
            if not isinstance(report_id, str) or not report_id.strip():
                raise ValueError(
                    f"candidate at index {index} requires a non-empty string report_id")
            if report_id != report_id.strip():
                raise ValueError(
                    f"candidate at index {index} report_id has surrounding whitespace")
            if entry_id in seen_entry_ids:
                raise ValueError(f"duplicate entry_id in batch: {entry_id!r}")
            seen_entry_ids.add(entry_id)
            requested_entry_ids.append(entry_id)
            validated_candidates.append(candidate)

        with _case_history_reservation(self.case_history_root) as history_connection:
            # The constructor snapshot and CLI preselection may be stale when
            # another process starts at the same time. Refresh while holding
            # the shared lock, then atomically claim the selected IDs before
            # any model or source operation can begin.
            self.case_history = load_consumed_case_history(
                self.case_history_root, connection=history_connection,
            )
            excluded_previously_used = [
                candidate for candidate in validated_candidates
                if str(candidate.get("report_id", "")).strip().upper()
                in self.case_history.report_ids
                or str(candidate.get("entry_id", "")).strip()
                in self.case_history.entry_ids
            ]
            excluded_entry_ids = {
                str(candidate["entry_id"])
                for candidate in excluded_previously_used
            }
            candidates = [
                candidate for candidate in validated_candidates
                if str(candidate["entry_id"]) not in excluded_entry_ids
            ]
            if not self.allow_downloads and self.cache.extra_roots:
                cached_only = [
                    candidate for candidate in candidates
                    if self.cache.has_cached_snapshot(
                        str(candidate.get("repo_url", "")),
                        str(candidate.get("commit", "")),
                    )
                ]
                if not cached_only:
                    raise ValueError(
                        "no unconsumed VulnGym candidates exist in the configured "
                        "offline cache roots; pass --allow-downloads or add "
                        "--offline-cache"
                    )
                LOGGER.info(
                    "offline cache pre-filter kept %d/%d unconsumed candidates",
                    len(cached_only), len(candidates),
                )
                candidates = cached_only
            if self.max_entries is not None:
                candidates = candidates[:self.max_entries]
            if not candidates:
                raise ValueError(
                    "all VulnGym candidates were already selected in prior runs; "
                    "no model or source operation was started")

            run_state_path = self.out_dir / "run_state.json"
            if run_state_path.exists():
                try:
                    prior_run_state = json.loads(
                        run_state_path.read_text(encoding="utf-8"),
                    )
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    raise RuntimeError(
                        "existing VulnGym run state is unreadable; refusing "
                        "to share its output directory"
                    ) from None
                if not isinstance(prior_run_state, dict):
                    raise RuntimeError(
                        "existing VulnGym run state is invalid; refusing "
                        "to share its output directory"
                    )
                if prior_run_state.get("status") == "running":
                    raise RuntimeError(
                        "another VulnGym run is marked active in this output "
                        "directory"
                    )

            entry_ids = [str(candidate["entry_id"]) for candidate in candidates]
            run_decision_dir = self.decision_dir / self.run_id
            run_eval_attempt = self.eval_dir / f"eval_report.{self.run_id}.json"
            if run_eval_attempt.exists():
                raise RuntimeError(
                    f"run_id already has an evaluator artifact: {self.run_id}")
            # The run-scoped directory reserves the identity and also prevents
            # a repeated/colliding run_id from overwriting another run's traces.
            run_decision_dir.mkdir(parents=True, exist_ok=False)
            case_selection = {
                "schema": "vulngym-case-selection/1",
                "run_id": self.run_id,
                "selection_mode": self.selection_mode,
                "selection_seed": self.selection_seed,
                "requested_entry_ids": requested_entry_ids,
                "selected_entry_ids": entry_ids,
                "selected_report_ids": sorted({
                    str(candidate["report_id"]).strip().upper()
                    for candidate in candidates
                }),
                "excluded_repeated_entry_ids": sorted({
                    str(candidate["entry_id"])
                    for candidate in excluded_previously_used
                }),
                "excluded_repeated_report_ids": sorted({
                    str(candidate["report_id"]).strip().upper()
                    for candidate in excluded_previously_used
                }),
                "prior_history_root": str(self.case_history_root),
                "prior_history_manifest_count": self.case_history.manifest_count,
                "prior_history_sha256": self.case_history.sha256,
                "prior_used_report_ids": sorted(self.case_history.report_ids),
                "prior_used_entry_ids": sorted(self.case_history.entry_ids),
                "created_at": self.started_at,
            }
            case_selection_path = self.out_dir / "case_selection.json"
            history_selection_path = (
                self.case_history_root / "case_selections" / self.run_id
                / "case_selection.json"
            )
            selection_text = json.dumps(
                case_selection, ensure_ascii=False, indent=2,
            ) + "\n"
            # Keep a central immutable ledger copy inside history_root before
            # publishing the output projection. If the process stops before
            # the SQLite transaction commits, the next run still sees this
            # atomic reservation even when --out is elsewhere.
            _atomic_write_text(history_selection_path, selection_text)
            _atomic_write_text(
                case_selection_path, selection_text,
            )
            _atomic_write_text(
                run_state_path,
                json.dumps({
                    "schema_version": 1,
                    "run_id": self.run_id,
                    "status": "running",
                    "started_at": self.started_at,
                    "manifest_sha256": None,
                }, ensure_ascii=False, indent=2) + "\n",
            )
            selected_at = self.started_at
            history_connection.executemany(
                "INSERT INTO consumed_reports(report_id, run_id, selected_at) "
                "VALUES (?, ?, ?) ON CONFLICT(report_id) DO NOTHING",
                [
                    (str(candidate["report_id"]).strip().upper(),
                     self.run_id, selected_at)
                    for candidate in candidates
                ],
            )
            history_connection.executemany(
                "INSERT INTO consumed_entries(entry_id, report_id, run_id, "
                "selected_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(entry_id) DO NOTHING",
                [
                    (str(candidate["entry_id"]),
                     str(candidate["report_id"]).strip().upper(),
                     self.run_id, selected_at)
                    for candidate in candidates
                ],
            )
            self._run_started = True
        results: list[EntryResult] = []
        decision_trace_artifacts: list[dict[str, Any]] = []
        # Sequential provider calls keep rate and cost behavior predictable.
        for public in candidates:
            LOGGER.info("localizing one public entry")
            try:
                res = await self._localize_one_scoped(public)
            except Exception as exc:
                # One malformed repository or unexpected per-entry failure
                # must not erase completed work for every other public entry.
                # Keep raw exception text out of the manifest/logs because
                # adapters can include request details in their messages.
                LOGGER.error(
                    "localization failed for one entry (%s)",
                    type(exc).__name__,
                )
                res = EntryResult(
                    entry_id=public["entry_id"],
                    report_id=str(public.get("report_id", "")),
                    project=str(public.get("project", "")),
                    repo_url=str(public.get("repo_url", "")),
                    commit=str(public.get("commit", "")),
                    findings=[], n_ranked=0, top_files=[], model_raw="",
                    model_error=None, model_picks={},
                    decision_trace=[{
                        "run_id": self.run_id,
                        "entry_id": public["entry_id"],
                        "status": "failed",
                        "error_kind": type(exc).__name__,
                    }],
                    snapshot=None,
                    error=f"localization_exception:{type(exc).__name__}",
                )
            results.append(res)
            trace_text = json.dumps(
                res.decision_trace, ensure_ascii=False, indent=2,
            )
            trace_name = hashlib.sha256(
                public["entry_id"].encode("utf-8")).hexdigest() + ".json"
            trace_path = run_decision_dir / trace_name
            _atomic_write_text(
                trace_path, trace_text,
            )
            decision_trace_artifacts.append({
                "entry_id": public["entry_id"],
                "path": trace_path.relative_to(self.out_dir).as_posix(),
                "sha256": hashlib.sha256(
                    trace_text.encode("utf-8")).hexdigest(),
                "n_events": len(res.decision_trace),
            })

        # Aggregate three same-run counterfactual projections.  Pruning is
        # repository-scoped, while the evaluator still consumes per-entry order.
        pre_adjudicator_all: list[dict[str, Any]] = []
        pre_prune_all: list[dict[str, Any]] = []
        pre_adjudicator_path: Path | None = None
        pre_prune_path: Path | None = None
        precision_pruning_summary: dict[str, Any] = {
            "enabled": self.enable_precision_pruning,
            "status": "disabled",
            "max_keep_per_repo": 12,
            "repositories": [],
            "findings_before": 0,
            "findings_after": 0,
        }
        if self.enable_precision_pruning:
            original_by_result = {id(result): list(result.findings) for result in results}
            for result in results:
                original = original_by_result[id(result)]
                pre_prune_all.extend(original)
                pre_adjudicator_all.extend(
                    result.pre_adjudicator_findings
                    if result.pre_adjudicator_findings is not None else original
                )
            pre_adjudicator_path = self.out_dir / "findings_pre_adjudicator.jsonl"
            pre_prune_path = self.out_dir / "findings_pre_prune.jsonl"
            _atomic_write_lines(
                pre_adjudicator_path,
                (json.dumps(f, ensure_ascii=False) + "\n" for f in pre_adjudicator_all),
            )
            # This snapshot is written BEFORE any near-duplicate or conservative
            # pruning so a 0-Token counterfactual can always recover the full set.
            _atomic_write_lines(
                pre_prune_path,
                (json.dumps(f, ensure_ascii=False) + "\n" for f in pre_prune_all),
            )
            from vulnagent.research.listwise_adjudicator import (
                prune_adjudicated_findings,
            )

            repo_groups: OrderedDict[tuple[str, str], list[EntryResult]] = OrderedDict()
            for result in results:
                repo_groups.setdefault(
                    (result.repo_url, result.commit), [],
                ).append(result)
            for (repo_url, commit), group_results in repo_groups.items():
                before = [
                    finding for result in group_results
                    for finding in original_by_result[id(result)]
                ]
                after = prune_adjudicated_findings(
                    before, {"source": "same_run_adjudicated_annotations"}, max_keep=12,
                )
                kept_ids = {id(finding) for finding in after}
                for result in group_results:
                    original = original_by_result[id(result)]
                    result.findings = [
                        finding for finding in original if id(finding) in kept_ids
                    ]
                    if result.decision_trace:
                        result.decision_trace[0]["precision_pruning"] = {
                            "repository": repo_url,
                            "commit": commit,
                            "findings_before": len(original),
                            "findings_after": len(result.findings),
                        }
                precision_pruning_summary["repositories"].append({
                    "repo_url": repo_url,
                    "commit": commit,
                    "findings_before": len(before),
                    "findings_after": len(after),
                })
            precision_pruning_summary.update({
                "status": "applied",
                "findings_before": len(pre_prune_all),
                "findings_after": sum(len(result.findings) for result in results),
                "pre_adjudicator_path": pre_adjudicator_path.name,
                "pre_prune_path": pre_prune_path.name,
            })
        all_findings: list[dict[str, Any]] = []
        for res in results:
            all_findings.extend(res.findings)
        per_report = _aggregate_per_report(results)
        findings_path = self.out_dir / "findings.jsonl"
        # Last line of defence before the evaluator reads the file: a wrapper
        # prefix is a guaranteed zero even when the location is exactly right.
        wrapper_paths_rewritten = sum(
            normalize_finding_wrapper_paths(
                finding, repo_name_from_url(str(finding.get("repo_url") or "")))
            for finding in all_findings
        )
        wrapped_findings = assert_no_wrapper_prefix(all_findings)
        _atomic_write_lines(
            findings_path,
            (json.dumps(f, ensure_ascii=False) + "\n" for f in all_findings),
        )
        pre_relation_path = self.out_dir / "endpoint_candidates_pre_relation.jsonl"
        pre_relation_rows = [
            {
                "run_id": self.run_id,
                "entry_id": result.entry_id,
                "candidate": candidate,
            }
            for result in results
            for candidate in result.pre_relation_findings
        ]
        _atomic_write_lines(
            pre_relation_path,
            (json.dumps(item, ensure_ascii=False) + "\n"
             for item in pre_relation_rows),
        )
        exploration_path = self.out_dir / "endpoint_exploration.jsonl"
        exploration_rows = [
            {
                "run_id": self.run_id,
                "entry_id": result.entry_id,
                **candidate,
            }
            for result in results
            for candidate in result.endpoint_exploration
        ]
        _atomic_write_lines(
            exploration_path,
            (json.dumps(item, ensure_ascii=False) + "\n"
             for item in exploration_rows),
        )

        eval_json = self.eval_dir / "eval_report.json"
        eval_stdout = self.eval_dir / "eval_stdout.txt"
        eval_summary: dict[str, Any] = {}
        eval_full_summary: dict[str, Any] = {}
        evaluation_scope = "scoped_to_evaluated_reports"
        # The course judge (01-vulngym/judge.py) narrows the recall denominator
        # to the advisory under evaluation. Mirror that here by scoring against
        # a scoped entries file; the full-dataset numbers are kept separately
        # so the two denominators can never be silently mixed.
        scoped_entries_path = self.eval_dir / f"scoped_entries.{self.run_id}.jsonl"
        scoped_reports = {str(r).strip().upper() for r in per_report}
        scoped_rows: list[str] = []
        all_reports: set[str] = set()
        try:
            with self.entries_path.open("r", encoding="utf-8") as src:
                for line in src:
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    rid = str(row.get("report_id", "")).strip().upper()
                    all_reports.add(rid)
                    if rid in scoped_reports:
                        scoped_rows.append(
                            line if line.endswith("\n") else line + "\n")
            _atomic_write_lines(scoped_entries_path, scoped_rows)
        except (OSError, json.JSONDecodeError):
            scoped_rows = []
        if scoped_rows:
            eval_entries_path = scoped_entries_path
        else:
            eval_entries_path = self.entries_path
            evaluation_scope = "full_dataset_no_scoped_rows"
        evaluation_status = "not_run_no_findings"
        evaluation_exit_code: int | None = None
        evaluation_error: str | None = None
        evaluation_output_path: str | None = None
        evaluation_output_sha256: str | None = None
        evaluation_stdout_written = False
        if findings_path.stat().st_size > 0:
            eval_attempt = self.eval_dir / f"eval_report.{self.run_id}.json"

            def _output_text(value: Any) -> str:
                if isinstance(value, bytes):
                    return value.decode("utf-8", errors="replace")
                return "" if value is None else str(value)

            try:
                proc = subprocess.run(
                    [sys.executable, str(self.evaluate_py), str(findings_path),
                     "--entries", str(eval_entries_path),
                     "--json-out", str(eval_attempt), "--verbose"],
                    capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=300,
                )
                evaluation_exit_code = proc.returncode
                _atomic_write_text(
                    eval_stdout,
                    proc.stdout + "\n--- stderr ---\n" + proc.stderr,
                )
                evaluation_stdout_written = True
                if proc.returncode != 0:
                    evaluation_status = "failed_exit"
                    evaluation_error = (
                        f"evaluator exited with code {proc.returncode}")
                elif not eval_attempt.is_file():
                    evaluation_status = "missing_output"
                    evaluation_error = "evaluator exited successfully without JSON output"
                else:
                    try:
                        parsed = json.loads(eval_attempt.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError) as exc:
                        evaluation_status = "invalid_output"
                        evaluation_error = f"{type(exc).__name__}: {exc}"[:1000]
                    else:
                        if not isinstance(parsed, dict):
                            evaluation_status = "invalid_output"
                            evaluation_error = "evaluator JSON root must be an object"
                        else:
                            schema_error = _evaluation_summary_error(parsed)
                            if schema_error:
                                evaluation_status = "invalid_output"
                                evaluation_error = schema_error
                            else:
                                # Keep the run-scoped report immutable. The
                                # stable path is only a convenience projection;
                                # manifests must point at the artifact that
                                # will not be replaced by a later run.
                                evaluation_output_path = eval_attempt.relative_to(
                                    self.out_dir).as_posix()
                                evaluation_output_sha256 = hashlib.sha256(
                                    eval_attempt.read_bytes()).hexdigest()
                                _atomic_write_text(
                                    eval_json,
                                    eval_attempt.read_text(encoding="utf-8"),
                                )
                                eval_summary = parsed
                                evaluation_status = "succeeded"
            except subprocess.TimeoutExpired as exc:
                evaluation_status = "timeout"
                evaluation_error = "evaluator exceeded 300 second timeout"
                evaluation_exit_code = None
                _atomic_write_text(
                    eval_stdout,
                    _output_text(exc.stdout) + "\n--- stderr ---\n"
                    + _output_text(exc.stderr),
                )
                evaluation_stdout_written = True
            except OSError as exc:
                evaluation_status = (
                    "artifact_error" if evaluation_exit_code is not None
                    else "launch_error")
                evaluation_error = f"{type(exc).__name__}: {exc}"[:1000]
                _atomic_write_text(
                    eval_stdout, f"evaluator launch failed: {evaluation_error}\n",
                )
                evaluation_stdout_written = True
            if eval_attempt.is_file() and evaluation_output_path is None:
                evaluation_output_path = eval_attempt.relative_to(
                    self.out_dir).as_posix()
                evaluation_output_sha256 = hashlib.sha256(
                    eval_attempt.read_bytes()).hexdigest()

            if (evaluation_status == "succeeded" and scoped_reports
                    and scoped_reports != all_reports):
                full_attempt = self.eval_dir / (
                    f"eval_report.{self.run_id}.full.json")
                try:
                    proc_full = subprocess.run(
                        [sys.executable, str(self.evaluate_py),
                         str(findings_path),
                         "--entries", str(self.entries_path),
                         "--json-out", str(full_attempt), "--verbose"],
                        capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=300,
                    )
                    if proc_full.returncode == 0 and full_attempt.is_file():
                        parsed_full = json.loads(
                            full_attempt.read_text(encoding="utf-8"))
                        if isinstance(parsed_full, dict):
                            eval_full_summary = parsed_full
                            _atomic_write_text(
                                self.eval_dir / "eval_stdout_full_dataset.txt",
                                proc_full.stdout + "\n--- stderr ---\n"
                                + proc_full.stderr,
                            )
                except (subprocess.TimeoutExpired, OSError,
                        json.JSONDecodeError):
                    eval_full_summary = {}

        finding_generation = _aggregate_finding_generation(results)
        finding_generation["wrapper_prefix_paths_rewritten"] = (
            wrapper_paths_rewritten)
        finding_generation["wrapper_prefix_guard_findings_checked"] = (
            wrapped_findings)
        recall_block = (
            eval_summary.get("recall")
            if isinstance(eval_summary.get("recall"), dict) else {}
        )
        advisory_block = (
            recall_block.get("advisory_level")
            if isinstance(recall_block.get("advisory_level"), dict) else {}
        )
        total_advisories = int(advisory_block.get("denominator") or 0)
        ranking_metrics = _compute_ranking_metrics(
            all_findings, eval_summary, total_advisories,
        )
        counterfactual_evaluation: dict[str, Any] = {
            "enabled": self.enable_precision_pruning,
            "status": "disabled",
        }
        if (self.enable_precision_pruning and pre_adjudicator_path is not None
                and pre_prune_path is not None):
            counterfactual_evaluation = _evaluate_counterfactual_variants(
                evaluate_py=self.evaluate_py,
                entries_path=eval_entries_path,
                eval_dir=self.eval_dir,
                out_dir=self.out_dir,
                run_id=self.run_id,
                variants=(
                    ("pre_adjudicator", pre_adjudicator_path, pre_adjudicator_all),
                    ("post_adjudicator", pre_prune_path, pre_prune_all),
                    ("post_prune", findings_path, all_findings),
                ),
            )
            counterfactual_evaluation["enabled"] = True
            counterfactual_evaluation["status"] = "completed"

        # Manifest
        covered = sorted(
            a["report_id"] for a in eval_summary.get("advisories", [])
            if a.get("covered"))
        manifest = {
            "run_id": self.run_id,
            "git_head": self._git_head(),
            "code_identity": self._implementation_identity(),
            "model": self.model,
            "provider": self.provider_name,
            "llm_endpoint": self.base_url,
            "vendor_dir": str(self.vendor_dir),
            "out_dir": str(self.out_dir),
            "started_at": self.started_at,
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "n_candidates": len(candidates),
            "selected_entry_ids": entry_ids,
            "requested_entry_ids": requested_entry_ids,
            "excluded_repeated_entry_ids": sorted({
                str(candidate["entry_id"]) for candidate in excluded_previously_used
            }),
            "excluded_repeated_report_ids": sorted({
                str(candidate["report_id"]).strip().upper()
                for candidate in excluded_previously_used
            }),
            "case_selection_path": case_selection_path.relative_to(
                self.out_dir).as_posix(),
            "case_selection_sha256": hashlib.sha256(
                case_selection_path.read_bytes()).hexdigest(),
            "history_case_selection_path": str(history_selection_path),
            "history_case_selection_sha256": hashlib.sha256(
                history_selection_path.read_bytes()).hexdigest(),
            "prior_case_history": {
                "root": str(self.case_history_root),
                "manifest_count": self.case_history.manifest_count,
                "sha256": self.case_history.sha256,
                "report_ids": sorted(self.case_history.report_ids),
                "entry_ids": sorted(self.case_history.entry_ids),
            },
            "n_entries_processed": len(results),
            "n_entries_failed": sum(result.error is not None for result in results),
            "decision_trace_artifacts": decision_trace_artifacts,
            "n_findings": len(all_findings),
            "n_endpoint_exploration_candidates": len(exploration_rows),
            "endpoint_exploration_path": exploration_path.relative_to(
                self.out_dir).as_posix(),
            "endpoint_exploration_sha256": hashlib.sha256(
                exploration_path.read_bytes()).hexdigest(),
            "source_cache_root": str(self.cache.root),
            "source_downloads_enabled": self.allow_downloads,
            "model_used": self.use_model,
            "reasoning_effort": (
                self.reasoning_effort
                if self.provider_name == "deepseek" else None
            ),
            "max_model_output_tokens": self.max_output_tokens,
            "localization_mode": self.localization_mode,
            "interactive_config": {
                "localization_strategy": self.localization_strategy,
                "interactive_max_turns": self.interactive_max_turns,
                "dual_max_turns": self.dual_max_turns,
                "ensemble_passes": self.ensemble_passes,
                "enable_selective_second_wave": self.enable_selective_second_wave,
                "selective_second_wave_max_turns": self.selective_second_wave_max_turns,
                "secondary_model": self.secondary_model,
                "enable_symbol_tools": self.enable_symbol_tools,
                "enable_read_memory": self.enable_read_memory,
                "enable_title_prebrief": self.enable_title_prebrief,
                "enable_verifier": (
                    self.enable_verifier
                    if self.localization_strategy == "single_with_verifier"
                    else False
                ),
                "verifier_max_turns": self.verifier_max_turns,
                "enable_observation_compaction": self.enable_observation_compaction,
                "early_stop_zero_growth_turns": self.early_stop_zero_growth_turns,
                "enable_generic_micro_probe": self.enable_generic_micro_probe,
                "enable_target_micro_exec": self.enable_target_micro_exec,
                "tail_fallback_cap": self.tail_fallback_cap,
                "semantic_search": self.semantic_search,
                "neural_rerank": self.neural_rerank,
                "enable_precision_pruning": self.enable_precision_pruning,
                "enable_subsystem_router": self.enable_subsystem_router,
            },
            "precision_pruning": precision_pruning_summary,
            "counterfactual_evaluation": counterfactual_evaluation,
            # One flat block so the stage report can cite a single path:
            # index chunk counts, cache hits, prebrief/tool calls, rerank scores.
            "semantic_retrieval": self._semantic_usage_summary(results),
            "selection_mode": self.selection_mode,
            "selection_seed": self.selection_seed,
            "manual_report_filter": list(self.selection_report_ids),
            "strict_blind": self.strict_blind,
            "discovery_ground_truth_read": (
                self.selection_mode == "reference_assisted"),
            "evaluation_status": evaluation_status,
            "evaluation_exit_code": evaluation_exit_code,
            "evaluation_error": evaluation_error,
            "evaluation_output_path": evaluation_output_path,
            "evaluation_output_sha256": evaluation_output_sha256,
            "evaluation_stdout_path": (
                eval_stdout.relative_to(self.out_dir).as_posix()
                if evaluation_stdout_written else None
            ),
            "evaluation_reads_reference_labels": (
                evaluation_status == "succeeded"),
            # Top-level disclosure of the tail budget: the value that governs
            # ranking is not buried inside ``interactive_config``.
            "tail_fallback_cap": self.tail_fallback_cap,
            "finding_ordering": {
                "policy": "interactive_candidates_first",
                "interactive_tail_reserve": INTERACTIVE_TAIL_RESERVE,
                "tail_cap_effective_rule": (
                    "explicit cap wins; -1 means unlimited outside "
                    "interactive_code_browser mode and the reserve once an "
                    "entry has at least one interactive candidate"
                ),
            },
            "model_usage": {
                **self._model_usage_block(),
                # Per-route / per-pass disclosure only exists when a second pass
                # ran, so a single-pass manifest is unchanged.
                **(
                    {"ensemble": self._ensemble_usage_summary(results)}
                    if self.ensemble_passes >= 2 else {}
                ),
            },
            "max_findings_per_entry": self.max_findings_per_entry,
            "finding_generation": finding_generation,
            "finding_output_sha256": hashlib.sha256(
                findings_path.read_bytes()).hexdigest(),
            "pre_relation_candidates_path": pre_relation_path.relative_to(
                self.out_dir).as_posix(),
            "pre_relation_candidates_sha256": hashlib.sha256(
                pre_relation_path.read_bytes()).hexdigest(),
            "n_pre_relation_candidates": len(pre_relation_rows),
            "evaluation_identity": {
                "entries_sha256": hashlib.sha256(
                    self.entries_path.read_bytes()).hexdigest(),
                "evaluator_sha256": hashlib.sha256(
                    self.evaluate_py.read_bytes()).hexdigest(),
                "line_tolerance": 5,
                "path_policy": "normalized_exact",
                "direction": "strict",
            },
            "ground_truth_read": (
                self.selection_mode == "reference_assisted"),
            "label_fields_used_for_selection": (
                ["verify", "critical_operation.file"]
                if self.selection_mode == "reference_assisted" else []
            ),
            "redaction_enforced": True,
            "denylist_blocked_roots": [str(p) for p in
                                       self.denylist.blocked_roots],
            "covered_report_ids": covered,
            "n_covered_advisories": len(covered),
            "evaluation_scope": evaluation_scope,
            "scoped_entries_path": (
                scoped_entries_path.relative_to(self.out_dir).as_posix()
                if scoped_entries_path.is_file() else None),
            "scoped_entries_sha256": (
                hashlib.sha256(scoped_entries_path.read_bytes()).hexdigest()
                if scoped_entries_path.is_file() else None),
            "scoped_report_ids": sorted(scoped_reports),
            "advisory_recall": eval_summary.get("recall", {}).get(
                "advisory_level"),
            "ranking_metrics": ranking_metrics,
            "entry_recall": eval_summary.get("recall", {}).get("entry_level"),
            "advisory_recall_full_dataset": (
                eval_full_summary.get("recall", {}).get("advisory_level")
                if eval_full_summary else None),
            "entry_recall_full_dataset": (
                eval_full_summary.get("recall", {}).get("entry_level")
                if eval_full_summary else None),
            "per_report": per_report,
        }
        manifest_path = self.out_dir / "manifest.json"
        _atomic_write_text(
            manifest_path,
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        )
        _atomic_write_text(
            run_state_path,
            json.dumps({
                "schema_version": 1,
                "run_id": self.run_id,
                "status": "completed",
                "started_at": self.started_at,
                "finished_at": manifest["finished_at"],
                "manifest_sha256": hashlib.sha256(
                    manifest_path.read_bytes()).hexdigest(),
            }, ensure_ascii=False, indent=2) + "\n",
        )
        return manifest

    @staticmethod
    def _git_head() -> str | None:
        repo_root = Path(__file__).resolve().parents[3]
        try:
            result = subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        return result.stdout.strip() if result.returncode == 0 else None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Batch VulnGym static localizer")
    p.add_argument("--vendor", required=True, type=Path,
                   help="path to vendor/VulnGym")
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--model", default=None)
    p.add_argument("--provider", choices=("ollama", "deepseek"),
                   default="deepseek",
                   help="provider used by this batch run")
    p.add_argument("--base-url", default=None)
    p.add_argument("--timeout", type=float, default=300.0)
    p.add_argument("--max-findings", type=int, default=200)
    p.add_argument(
        "--tail-fallback-cap", type=int, default=-1,
        help="cap non-interactive tail findings per entry; -1 keeps the historical "
             "max_findings_per_entry fill, 0 keeps only interactive findings")
    p.add_argument("--reasoning-effort",
                   choices=("off", "low", "high", "max"), default="off",
                   help="DeepSeek reasoning budget (default: off; exploration "
                        "and batch review use fast non-thinking responses)")
    p.add_argument("--max-output-tokens", type=int, default=16_384,
                   help="maximum model output tokens per localization request")
    p.add_argument("--localization-mode",
                   choices=("window", "two_stage", "two_stage_select",
                            "interactive_code_browser"),
                   default="window",
                   help="window = fixed excerpt prompt; two_stage = symbol "
                        "outline then on-demand span fetch; "
                        "two_stage_select = model selects among ranked "
                        "structural candidate pairs; "
                        "interactive_code_browser = multi-turn code-browser "
                        "agent reads/verifies the repository on disk")
    p.add_argument("--interactive-max-turns", type=int, default=4,
                   help="maximum interactive code-browser turns per entry (default: 4; strict_turn_cap=3 tool turns + finish)")
    p.add_argument(
        "--localization-strategy",
        choices=("dual_parallel", "single", "single_explorer", "single_with_verifier"),
        default="single",
        help="interactive localization strategy: single (default single explorer, v3 fast path), "
             "dual_parallel (M4 bottom-up || top-down), single_explorer, or single_with_verifier (legacy)",
    )
    p.add_argument(
        "--dual-max-turns",
        type=int,
        default=7,
        help="maximum turns per specialist branch in dual_parallel mode (default: 7)",
    )
    p.add_argument(
        "--ensemble-passes",
        type=int,
        default=1,
        choices=(1, 2),
        help=(
            "bounded ensemble exploration passes (default: 1). 2 adds a "
            "complementary second pass whose candidates are fused with the "
            "first via reciprocal-rank fusion"
        ),
    )
    p.add_argument(
        "--selective-second-wave",
        dest="enable_selective_second_wave",
        action="store_true",
        default=False,
        help=(
            "enable Frontier-Guided Adaptive Second Wave in dual_parallel mode: "
            "runs one bridged deep wave ONLY when Wave 1 fails to converge"
        ),
    )
    p.add_argument(
        "--selective-second-wave-max-turns",
        type=int,
        default=6,
        help="maximum turns for selective_deep_wave when triggered (default: 6)",
    )
    p.add_argument(
        "--secondary-model",
        default=None,
        help=(
            "optional heterogeneous model for the second pass (same provider "
            "and endpoint). Omit to reuse the primary model with a different "
            "exploration focus"
        ),
    )
    p.add_argument(
        "--enable-symbol-tools", dest="enable_symbol_tools",
        action="store_true", default=True,
        help="expose code.get_outline and code.read_symbol in interactive mode (default: enabled)",
    )
    p.add_argument(
        "--no-symbol-tools", dest="enable_symbol_tools",
        action="store_false",
        help="ablation switch: disable code.get_outline and code.read_symbol",
    )
    p.add_argument(
        "--enable-read-memory", dest="enable_read_memory",
        action="store_true", default=True,
        help="enable ReadCoverageMemory overlap skipping and prioritized observation retention (default: enabled)",
    )
    p.add_argument(
        "--no-read-memory", dest="enable_read_memory",
        action="store_false",
        help="ablation switch: disable ReadCoverageMemory and revert to legacy 4-observation window",
    )
    p.add_argument(
        "--enable-title-prebrief", dest="enable_title_prebrief",
        action="store_true", default=True,
        help="pre-inject compact outlines for production files named in vuln_title (default: enabled)",
    )
    p.add_argument(
        "--no-title-prebrief", dest="enable_title_prebrief",
        action="store_false",
        help="ablation switch: disable title-referenced file outline pre-briefing",
    )
    p.add_argument(
        "--enable-verifier", dest="enable_verifier",
        action="store_true", default=True,
        help="enable Stage-2 FactGraph-grounded EndpointGroundingVerifier (default: enabled)",
    )
    p.add_argument(
        "--no-verifier", dest="enable_verifier",
        action="store_false",
        help="ablation switch: disable Stage-2 EndpointGroundingVerifier",
    )
    p.add_argument(
        "--verifier-max-turns", type=int, default=3,
        help="maximum turns for Stage-2 EndpointGroundingVerifier (default: 3)",
    )
    p.add_argument("--max-entries", type=int, default=None,
                   help="cap fresh entries after deterministic ordering and history reservation")
    p.add_argument("--reranker", choices=("heuristic", "linear_v1"),
                   default="heuristic",
                   help="candidate ordering: hand-weighted heuristic (default) or the "
                        "frozen linear model from configs/reranker")
    p.add_argument("--reranker-config", default="configs/reranker/vulngym_linear_v1.json",
                   help="frozen reranker JSON used when --reranker linear_v1")
    p.add_argument("--enable-skeptic", action="store_true", default=True,
                   help="review the top candidates with the evidence-grounded "
                        "skeptic (default on; disk-verified refutations only)")
    p.add_argument("--no-skeptic", dest="enable_skeptic", action="store_false",
                   help="disable the Top-10 skeptic arbitration pass")
    p.add_argument("--skeptic-top-k", type=int, default=5,
                   help="how many ranked candidates the skeptic reviews (default 5)")
    p.add_argument("--no-listwise-adjudicator", dest="enable_listwise_adjudicator",
                   action="store_false", default=True,
                   help="disable the single-shot evidence-grounded listwise Top-K adjudicator")
    p.add_argument("--enable-precision-pruning", action="store_true", default=False,
                   help="enable conservative disk-quote-gated precision pruning; "
                        "always exports pre-adjudicator and pre-prune counterfactuals")
    p.add_argument("--slice-first", dest="enable_slice_first",
                   action="store_true", default=True,
                   help="run the deterministic AuthMatrix/Slice/ConfigSurface "
                        "packet builder before exploration (default on)")
    p.add_argument("--no-slice-first", dest="enable_slice_first",
                   action="store_false",
                   help="disable the Slice-First deterministic packet builder")
    p.add_argument("--no-repo-atlas", dest="enable_repo_atlas",
                   action="store_false", default=True,
                   help="disable the Turn-0 repository atlas injection")
    p.add_argument("--enable-subsystem-router", action="store_true",
                   default=False,
                   help="opt in to Turn-0 MonorepoSubsystemRouter dual-branch "
                        "hints (off by default; fail-closed when the program "
                        "graph was alphabetically truncated)")
    p.add_argument("--no-call-graph", dest="enable_trace_calls_tool",
                   action="store_false", default=True,
                   help="remove code.trace_calls from the L3 tool profile")
    p.add_argument("--no-micro-poc", dest="enable_micro_poc_tool",
                   action="store_false", default=True,
                   help="remove code.prove_micro_poc and its real sandbox runtime")
    p.add_argument("--enable-generic-micro-probe", action="store_true",
                   default=False,
                   help="opt in to the generic MicroSandboxRuntime probe "
                        "(L3 guard probe + code.prove_micro_poc); off by default "
                        "because it adds latency without target-level gain")
    p.add_argument("--enable-target-micro-exec", action="store_true",
                   default=False,
                   help="opt in to real target-code micro-execution "
                        "(isolated benign vs adversarial differential); off by "
                        "default because heavy repos usually report "
                        "runtime_unavailable without confirming/refuting")
    p.add_argument("--no-tiered-escalation", dest="enable_tiered_escalation",
                   action="store_false", default=True,
                   help="disable the L4 strong-reasoner escalation tier")
    p.add_argument("--semantic-search", action="store_true", default=False,
                   help="opt in to the bge-m3 function index: Turn-0 semantic "
                        "prebrief plus the code.semantic_search tool "
                        "(caches under _external/semantic_cache)")
    p.add_argument("--neural-rerank", action="store_true", default=True,
                   help="bge-reranker-v2-m3 source-card rerank fused with the "
                        "heuristic order via a fixed RRF (default on)")
    p.add_argument("--no-neural-rerank", dest="neural_rerank",
                   action="store_false",
                   help="disable the neural source-card reranker")
    p.add_argument("--selection-mode",
                   choices=("blind_public", "reference_assisted"),
                   default="blind_public",
                   help="public-only blind sampling by default; reference-assisted is diagnostic only")
    p.add_argument("--selection-seed", default="vulnagent-public-v1",
                   help="stable seed used for public-only sample ordering")
    p.add_argument("--balance-projects", action="store_true",
                   help="round-robin across public project names in blind_public mode")
    p.add_argument("--one-entry-per-report", action="store_true",
                   help="select at most one entry per report_id so a batch covers more advisories")
    p.add_argument("--only-reports", default="",
                   help="comma-separated public report_ids; any manual subset is marked non-blind")
    p.add_argument("--only-entries", default="",
                   help="comma-separated public entry_ids; exact reproduction of a frozen case panel")
    p.add_argument("--no-model", action="store_true")
    p.add_argument("--offline-cache", type=Path, action="append", default=None,
                   help="reuse this existing snapshot cache and fail closed "
                        "on misses; repeat to search several cache roots")
    p.add_argument(
        "--case-history-root", type=Path,
        default=Path(__file__).resolve().parents[3] / "artifacts" / "course_exam",
        help="prior VulnGym run manifests used to avoid reselecting consumed cases",
    )
    p.add_argument("--allow-downloads", action="store_true",
                   help="explicitly allow fetching missing source snapshots")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    report_ids = None
    if args.only_reports:
        report_ids = {
            value.strip().upper() for value in args.only_reports.split(",")
            if value.strip()
        }
    history = load_consumed_case_history(args.case_history_root)
    candidates = load_redacted_candidates(
        args.vendor / "data" / "entries.jsonl",
        selection_mode=args.selection_mode,
        selection_seed=args.selection_seed,
        report_ids=report_ids,
        exclude_report_ids=set(history.report_ids),
        exclude_entry_ids=set(history.entry_ids),
        # Keep the full deterministic order through reservation. The Runner
        # applies the cap under the inter-process case-history lock so a
        # concurrent run cannot make this preselected slice underfill.
        max_entries=None,
        balance_projects=args.balance_projects,
        one_entry_per_report=args.one_entry_per_report,
    )
    if args.only_entries:
        wanted_entries = {
            value.strip() for value in args.only_entries.split(",")
            if value.strip()
        }
        candidates = [
            candidate for candidate in candidates
            if str(candidate.get("entry_id") or "") in wanted_entries
        ]
        present = {
            str(candidate.get("entry_id") or "") for candidate in candidates
        }
        missing = sorted(wanted_entries - present)
        if missing:
            raise SystemExit(
                "requested entry ids missing from vendor/history: "
                + ",".join(missing))
    LOGGER.info("selected %d candidate advisories", len(candidates))
    if not candidates:
        raise SystemExit(
            "no unconsumed VulnGym candidates remain after applying case history")

    llm: BaseLLM | None = None
    escalation_llm: BaseLLM | None = None
    model = args.model or "qwen2.5:7b-instruct-q4_K_M"
    base_url = args.base_url or "http://127.0.0.1:11434"
    timeout = args.timeout
    # The effective configuration snapshot shared by the model client and the
    # retrieval/cache path; ``None`` means "resolve the process defaults".
    settings: Any | None = None
    if args.provider == "deepseek" and not args.no_model:
        from vulnagent.llm.router import LLMRouter
        from vulnagent.settings import get_settings

        settings = get_settings()
        updates: dict[str, Any] = {}
        if args.model:
            updates["deepseek_model"] = args.model
        if args.base_url:
            updates["deepseek_base_url"] = args.base_url
        if updates:
            settings = settings.model_copy(update=updates)
        # Explicit remote-rerank opt-in plus selected neural rerank means the
        # Slice-First path should not silently block every rerank because the
        # provider does not report usage; Settings default stays False.
        if (args.neural_rerank
                and bool(getattr(settings, "remote_rerank_enabled", False))
                and not bool(getattr(settings, "rerank_allow_unmetered_usage", False))):
            settings = settings.model_copy(
                update={"rerank_allow_unmetered_usage": True})
        router = LLMRouter.from_settings(settings)
        llm = router.get("deepseek")
        escalation_llm = router.get("escalation")
        model = settings.deepseek_model
        base_url = settings.deepseek_base_url
        timeout = max(settings.llm_timeout_seconds, 120.0)

    reranker = None
    if args.reranker == "linear_v1":
        from vulnagent.research.candidate_reranker import load_reranker

        reranker = load_reranker(args.reranker_config)

    runner = CourseVulnGymBatchRunner(
        vendor_dir=args.vendor, out_dir=args.out, model=model,
        base_url=base_url, timeout_seconds=timeout,
        max_findings_per_entry=args.max_findings,
        tail_fallback_cap=args.tail_fallback_cap,
        max_entries=args.max_entries,
        reasoning_effort=args.reasoning_effort,
        max_output_tokens=args.max_output_tokens,
        use_model=not args.no_model,
        localization_mode=args.localization_mode,
        interactive_max_turns=args.interactive_max_turns,
        localization_strategy=args.localization_strategy,
        dual_max_turns=args.dual_max_turns,
        ensemble_passes=args.ensemble_passes,
        enable_selective_second_wave=args.enable_selective_second_wave,
        selective_second_wave_max_turns=args.selective_second_wave_max_turns,
        reranker=reranker,
        enable_skeptic=args.enable_skeptic,
        skeptic_top_k=args.skeptic_top_k,
        enable_listwise_adjudicator=args.enable_listwise_adjudicator,
        enable_precision_pruning=args.enable_precision_pruning,
        enable_slice_first=args.enable_slice_first,
        enable_repo_atlas=args.enable_repo_atlas,
        enable_subsystem_router=args.enable_subsystem_router,
        enable_trace_calls_tool=args.enable_trace_calls_tool,
        enable_micro_poc_tool=args.enable_micro_poc_tool,
        enable_generic_micro_probe=args.enable_generic_micro_probe,
        enable_target_micro_exec=args.enable_target_micro_exec,
        enable_tiered_escalation=args.enable_tiered_escalation,
        escalation_llm=escalation_llm,
        secondary_model=args.secondary_model,
        enable_symbol_tools=args.enable_symbol_tools,
        enable_read_memory=args.enable_read_memory,
        enable_title_prebrief=args.enable_title_prebrief,
        semantic_search=args.semantic_search,
        neural_rerank=args.neural_rerank,
        settings=settings,
        enable_verifier=args.enable_verifier,
        verifier_max_turns=args.verifier_max_turns,
        enable_observation_compaction=getattr(
            settings, "enable_observation_compaction", True),
        early_stop_zero_growth_turns=getattr(
            settings, "early_stop_zero_growth_turns", 0),
        cache_dir=args.offline_cache,
        allow_downloads=args.allow_downloads,
        case_history_root=args.case_history_root,
        llm=llm, provider_name=args.provider,
        selection_mode=args.selection_mode,
        selection_seed=args.selection_seed,
        strict_blind=(
            args.selection_mode == "blind_public" and report_ids is None),
        selection_report_ids=report_ids,
    )
    manifest = asyncio.run(runner.run(candidates))
    ar = manifest.get("advisory_recall") or {}
    print(f"\nrun_id: {manifest['run_id']}")
    print(f"covered advisories: {ar.get('numerator')}/{ar.get('denominator')}")
    print(f"covered report_ids: {manifest['covered_report_ids']}")
    print(f"manifest: {args.out}/manifest.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
