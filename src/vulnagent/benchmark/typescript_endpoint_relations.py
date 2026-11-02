"""Optional AST-backed TypeScript route/sink relation adapter.

The adapter reuses a workspace-local TypeScript compiler package when present.
It never installs dependencies, loads target modules, or turns unresolved paths
into findings. The shipped Node helper receives only a bounded source inventory
and candidate coordinates over stdin.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

SUPPORTED_SUFFIXES = frozenset({".ts", ".tsx", ".mts", ".cts", ".js", ".jsx"})
MAX_CANDIDATES = 500
MAX_FILES = 2500
MAX_GENERATED_CANDIDATES = 100
PROCESS_TIMEOUT_SECONDS = 90.0
MAX_STDOUT_BYTES = 4 * 1024 * 1024


def link_typescript_candidates(
    findings: list[dict[str, Any]],
    program_map: Any,
    *,
    source_root: Path,
    sink_patterns: tuple[str, ...],
    max_depth: int,
    max_nodes: int,
    max_suggestions: int = 0,
) -> dict[str, Any]:
    """Resolve TS/JS candidates using route registrations and AST call edges.

    Candidate indices in the returned ``results`` match the supplied findings.
    Any unavailable parser, identity problem, timeout, or invalid adapter output
    is returned as an explicit unavailable state for the caller to preserve as
    exploration evidence.
    """
    if len(findings) > MAX_CANDIDATES:
        return _unavailable("candidate_budget_exceeded", len(findings))
    if (isinstance(max_suggestions, bool) or not isinstance(max_suggestions, int)
            or max_suggestions < 0 or max_suggestions > MAX_GENERATED_CANDIDATES):
        return _unavailable("suggestion_budget_invalid", len(findings))
    root = Path(source_root).resolve(strict=True)
    helper = Path(__file__).with_suffix(".cjs")
    if not helper.is_file() or helper.is_symlink():
        return _unavailable("adapter_helper_unavailable", len(findings))
    node = shutil.which("node")
    typescript_entry = _typescript_entry()
    if node is None or typescript_entry is None:
        return _unavailable("typescript_runtime_unavailable", len(findings))

    files: list[dict[str, str]] = []
    expected_hashes = getattr(program_map.snapshot, "full_file_hashes", {})
    inventory_file_count = 0
    inventory_missing_hash_count = 0
    for raw_path in getattr(program_map.snapshot, "files", ()):
        relative = _safe_relative(raw_path)
        if relative is None or PurePosixPath(relative).suffix.casefold() not in SUPPORTED_SUFFIXES:
            continue
        inventory_file_count += 1
        expected = expected_hashes.get(relative)
        if not isinstance(expected, str) or len(expected) != 64:
            inventory_missing_hash_count += 1
            continue
        if len(files) < MAX_FILES:
            files.append({"path": relative, "sha256": expected})
    files.sort(key=lambda item: item["path"])

    candidates: list[dict[str, Any]] = []
    for item in findings:
        entry = item.get("entry_point")
        sink = item.get("critical_operation")
        candidates.append({
            "entry_file": entry.get("file") if isinstance(entry, dict) else None,
            "entry_line": _positive_line(entry.get("line")) if isinstance(entry, dict) else None,
            "sink_file": sink.get("file") if isinstance(sink, dict) else None,
            "sink_line": _positive_line(sink.get("line")) if isinstance(sink, dict) else None,
        })

    request = {
        "root": str(root),
        "files": files,
        "candidates": candidates,
        "sink_patterns": list(sink_patterns),
        "max_depth": max_depth,
        "max_nodes": max_nodes,
        "max_suggestions": max_suggestions,
    }
    environment = {
        key: value for key in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR")
        if (value := os.environ.get(key)) is not None
    }
    environment["VULNAGENT_TYPESCRIPT_ENTRY"] = str(typescript_entry)
    try:
        completed = subprocess.run(
            [node, str(helper)],
            input=json.dumps(request, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=root,
            env=environment,
            timeout=PROCESS_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _unavailable("adapter_timeout", len(findings))
    except OSError as exc:
        return _unavailable(f"adapter_launch_{type(exc).__name__.lower()}", len(findings))

    if len(completed.stdout.encode("utf-8", errors="replace")) > MAX_STDOUT_BYTES:
        return _unavailable("adapter_output_limit", len(findings))
    try:
        response = json.loads(completed.stdout)
    except (TypeError, json.JSONDecodeError):
        return _unavailable("adapter_invalid_output", len(findings))
    if (completed.returncode != 0 or not isinstance(response, dict)
            or response.get("schema_version") != 1
            or response.get("status") != "completed"):
        error_kind = response.get("error_kind") if isinstance(response, dict) else None
        return _unavailable(
            f"adapter_failed_{error_kind}" if isinstance(error_kind, str)
            else "adapter_failed",
            len(findings),
        )

    rows = response.get("results")
    if (not isinstance(rows, list) or len(rows) != len(findings)
            or any(not isinstance(row, dict) or row.get("index") != index
                   for index, row in enumerate(rows))):
        return _unavailable("adapter_result_inventory_mismatch", len(findings))

    resolved: dict[int, dict[str, Any]] = {}
    unresolved: dict[int, str] = {}
    for index, row in enumerate(rows):
        if row.get("status") != "resolved":
            reason = row.get("reason")
            unresolved[index] = (
                reason[:96] if isinstance(reason, str) and reason
                else "typescript_relation_unknown"
            )
            continue
        link = _validated_link(root, row, expected_hashes)
        if link is None:
            unresolved[index] = "source_identity_mismatch"
            continue
        resolved[index] = link

    raw_suggestions = response.get("suggestions", [])
    if (not isinstance(raw_suggestions, list)
            or len(raw_suggestions) > max_suggestions):
        return _unavailable("adapter_suggestion_inventory_mismatch", len(findings))
    suggestions: list[dict[str, Any]] = []
    for row in raw_suggestions:
        if not isinstance(row, dict) or row.get("status") != "resolved":
            continue
        link = _validated_link(root, row, expected_hashes)
        if link is not None:
            suggestions.append(link)
    raw_suggestion_stats = response.get("suggestion_stats")
    suggestion_stats = (
        raw_suggestion_stats if isinstance(raw_suggestion_stats, dict) else {}
    )

    def _count(value: Any) -> int | None:
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None

    summary = {
        "status": "available",
        "parser": "typescript_compiler_ast",
        "inventory_file_count": inventory_file_count,
        "inventory_files_skipped_by_cap": max(0, inventory_file_count - len(files)
                                               - inventory_missing_hash_count),
        "inventory_missing_hash_count": inventory_missing_hash_count,
        "files_seen": response.get("files_seen"),
        "files_parsed": response.get("files_parsed"),
        "files_skipped_by_budget": response.get("files_skipped_by_budget"),
        "file_status_counts": response.get("file_status_counts"),
        "parse_error_count": response.get("parse_error_count"),
        "identity_error_count": response.get("identity_error_count"),
        "unsupported_route_count": response.get("unsupported_route_count"),
        "route_count": response.get("route_count"),
        "sink_call_count": response.get("sink_call_count"),
        "ast_node_count": response.get("ast_node_count"),
        "node_version": response.get("node_version"),
        "typescript_version": response.get("typescript_version"),
        "typescript_module_sha256": _sha256_file(typescript_entry),
        "resolved_candidate_count": len(resolved),
        "exploration_candidate_count": len(unresolved),
        "route_sink_suggestion_count": len(suggestions),
        "route_sink_suggestion_limit": max_suggestions,
        "route_sink_suggestion_stats": {
            "route_count_available": _count(
                suggestion_stats.get("route_count_available"),
            ),
            "routes_considered": _count(suggestion_stats.get("routes_considered")),
            "relation_pairs_examined": _count(
                suggestion_stats.get("relation_pairs_examined"),
            ),
            "search_truncated": (
                suggestion_stats.get("search_truncated")
                if isinstance(suggestion_stats.get("search_truncated"), bool)
                else None
            ),
        },
        "counts": _reason_counts(unresolved),
    }
    if not files:
        summary["status"] = "unavailable_no_hashed_typescript_files"
    summary["coverage_complete"] = (
        summary.get("status") == "available"
        and summary.get("inventory_files_skipped_by_cap") == 0
        and summary.get("inventory_missing_hash_count") == 0
        and summary.get("files_skipped_by_budget") == 0
        and summary.get("parse_error_count") == 0
        and summary.get("identity_error_count") == 0
        and isinstance(summary.get("file_status_counts"), dict)
        and set(summary["file_status_counts"]) <= {"parsed"}
    )
    return {
        "resolved": resolved,
        "unresolved": unresolved,
        "suggestions": suggestions,
        "summary": summary,
    }


def _typescript_entry() -> Path | None:
    roots = (Path(__file__).resolve().parents[3], Path.cwd().resolve())
    seen: set[Path] = set()
    for root in roots:
        candidate = root / "node_modules" / "typescript" / "lib" / "typescript.js"
        try:
            candidate = candidate.resolve(strict=True)
        except OSError:
            continue
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        return candidate
    return None


def _validated_link(
    root: Path,
    row: dict[str, Any],
    expected_hashes: dict[str, str],
) -> dict[str, Any] | None:
    route = row.get("route")
    sink = row.get("sink")
    call_path = row.get("call_path")
    used_hashes = row.get("used_file_hashes")
    if (not isinstance(route, dict) or not isinstance(sink, dict)
            or not isinstance(call_path, list) or not call_path
            or not all(isinstance(item, str) and item for item in call_path)
            or not isinstance(used_hashes, dict) or not used_hashes):
        return None

    canonical_hashes: dict[str, str] = {}
    for raw_path, digest in used_hashes.items():
        relative = _safe_relative(raw_path)
        expected = expected_hashes.get(relative) if relative is not None else None
        if (relative is None or not isinstance(digest, str) or expected != digest
                or _sha256_under_root(root, relative) != digest):
            return None
        canonical_hashes[relative] = digest

    route_file = _safe_relative(route.get("route_file"))
    handler_file = _safe_relative(route.get("handler_file"))
    sink_file = _safe_relative(sink.get("file"))
    route_line = _positive_line(route.get("route_line"))
    handler_line = _positive_line(route.get("handler_start_line"))
    sink_line = _positive_line(sink.get("line"))
    if (not route_file or not handler_file or not sink_file or not route_line
            or not handler_line or not sink_line
            or route_file not in canonical_hashes
            or handler_file not in canonical_hashes
            or sink_file not in canonical_hashes):
        return None
    for item in call_path:
        source_file = item.split("::", 1)[0]
        if source_file not in canonical_hashes:
            return None
    if not isinstance(route.get("route_path"), str) or not isinstance(route.get("method"), str):
        return None
    if not isinstance(sink.get("callee"), str) or not isinstance(sink.get("end_line"), int):
        return None

    return {
        "entry": {
            "symbol": str(route.get("handler_name", ""))[:256],
            "file": handler_file,
            "line": handler_line,
            "route_file": route_file,
            "route_line": route_line,
            "route_path": route["route_path"][:512],
            "methods": [route["method"][:32]],
            "file_sha256": canonical_hashes[handler_file],
            "route_file_sha256": canonical_hashes[route_file],
        },
        "sink": {
            "symbol": "",
            "callee": sink["callee"][:512],
            "file": sink_file,
            "line": sink_line,
            "file_sha256": canonical_hashes[sink_file],
        },
        "path": call_path,
        "used_file_hashes": canonical_hashes,
    }


def _reason_counts(unresolved: dict[int, str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for reason in unresolved.values():
        counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items()))


def _unavailable(status: str, count: int) -> dict[str, Any]:
    return {
        "resolved": {},
        "unresolved": {index: status for index in range(count)},
        "suggestions": [],
        "summary": {
            "status": status,
            "parser": "typescript_compiler_ast",
            "resolved_candidate_count": 0,
            "exploration_candidate_count": count,
            "counts": {status: count} if count else {},
        },
    }


def _safe_relative(value: object) -> str | None:
    if not isinstance(value, str) or not value or "\\" in value:
        return None
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        return None
    return path.as_posix()


def _positive_line(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _sha256_under_root(root: Path, relative: str) -> str | None:
    path = root.joinpath(*PurePosixPath(relative).parts)
    try:
        if path.is_symlink():
            return None
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_file():
            return None
        digest = hashlib.sha256()
        with resolved.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, ValueError):
        return None


def _sha256_file(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


__all__ = ["SUPPORTED_SUFFIXES", "link_typescript_candidates"]
