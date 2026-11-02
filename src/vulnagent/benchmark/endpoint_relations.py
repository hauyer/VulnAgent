"""Evidence-bound endpoint pairing for Python VulnGym localization.

This layer consumes the existing ProgramMap and emits evaluator candidates only
when an explicitly declared HTTP route has a bounded static call-graph path to
an AST-confirmed sink call. Missing or incomplete facts stay in an exploration
queue; call-graph reachability is never described as taint flow or a verdict.
"""

from __future__ import annotations

import ast
import hashlib
import re
import tokenize
from collections import deque
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from vulnagent.research.program_model import ProgramMap, SymbolRef
from vulnagent.benchmark.typescript_endpoint_relations import (
    SUPPORTED_SUFFIXES as _TYPESCRIPT_SUFFIXES,
    link_typescript_candidates,
)


_ROUTE_PARSER_SUFFIXES = frozenset({".py", ".pyi"})
_MAX_EMPTY_POOL_ROUTE_SCANS = 500
_MAX_EMPTY_POOL_PAIR_SCANS = 100_000
_KNOWN_SOURCE_SUFFIXES = frozenset({
    ".py", ".pyi", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp",
    ".go", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs",
    ".cjs", ".php", ".rb", ".rs", ".swift",
})


@dataclass(frozen=True, slots=True)
class EndpointLinkResult:
    """Separated evaluator predictions, path evidence, and unknown leads."""

    findings: tuple[dict[str, Any], ...]
    evidence: tuple[dict[str, Any], ...]
    exploration: tuple[dict[str, Any], ...]
    summary: dict[str, Any]
    input_findings: tuple[dict[str, Any], ...]


@dataclass(frozen=True, slots=True)
class _SinkCall:
    file: str
    line: int
    end_line: int
    callee: str
    enclosing: str
    file_sha256: str


def link_findings_to_route_callgraph(
    findings: list[dict[str, Any]],
    program_map: ProgramMap,
    *,
    source_root: Path,
    sink_patterns: tuple[str, ...],
    max_depth: int = 16,
    max_nodes: int = 4096,
    max_generated_candidates: int = 0,
    empty_pool_candidate_template: dict[str, Any] | None = None,
) -> EndpointLinkResult:
    """Split weak endpoint pairs from pairs with a source-backed route path.

    Candidate endpoint lines can point anywhere inside a route handler or a
    multiline sink call; the emitted evaluator record is canonicalized to the
    handler definition and AST call line. The original guess remains in the
    exploration record when it cannot be proven.
    """
    root = Path(source_root).resolve()
    if (isinstance(max_generated_candidates, bool)
            or not isinstance(max_generated_candidates, int)
            or max_generated_candidates < 0 or max_generated_candidates > 100):
        raise ValueError("max_generated_candidates must be in [0, 100]")
    if (isinstance(max_depth, bool) or not isinstance(max_depth, int)
            or max_depth < 0):
        raise ValueError("max_depth must be a non-negative integer")
    if (isinstance(max_nodes, bool) or not isinstance(max_nodes, int)
            or max_nodes < 1):
        raise ValueError("max_nodes must be a positive integer")
    if (empty_pool_candidate_template is not None
            and not isinstance(empty_pool_candidate_template, dict)):
        raise ValueError("empty_pool_candidate_template must be a dictionary")
    counters: dict[str, int] = {
        "resolved": 0,
        "unknown_route": 0,
        "unsupported_route_language": 0,
        "unknown_sink": 0,
        "unsupported_sink_language": 0,
        "unknown_call_path": 0,
        "source_identity_mismatch": 0,
        "parse_unavailable": 0,
        "duplicate_resolved_pair": 0,
        "python_recovered_route_sink_candidates": 0,
        "recovered_route_sink_candidates": 0,
        "fallback_route_sink_candidates": 0,
    }
    routes_by_file: dict[str, list[dict[str, Any]]] = {}
    symbols_by_file: dict[str, list[SymbolRef]] = {}
    for symbol in program_map.symbols:
        if symbol.kind in {"function", "method"}:
            symbols_by_file.setdefault(symbol.file, []).append(symbol)
    for point in program_map.entry_points:
        if not isinstance(point, dict) or point.get("kind") != "http_route":
            continue
        name = point.get("name") or point.get("qualified_name")
        rel = _safe_relative(point.get("file"))
        line = point.get("line")
        if (not isinstance(name, str) or not name or rel is None
                or isinstance(line, bool) or not isinstance(line, int) or line < 1):
            continue
        symbol = next((item for item in symbols_by_file.get(rel, ())
                       if item.qualified_name == name
                       and item.line_start == line), None)
        if symbol is None:
            continue
        routes_by_file.setdefault(rel, []).append({
            "name": name,
            "line": line,
            "end_line": symbol.line_end,
            "decorator_lines": tuple(
                value for value in point.get("decorator_lines", ())
                if isinstance(value, int) and not isinstance(value, bool)
            ),
            "route_path": str(point.get("route_path", ""))[:240],
            "methods": tuple(str(item)[:16] for item in point.get("methods", ())
                             if isinstance(item, str)),
            "file_sha256": _file_digest(root, rel),
        })

    sink_calls, unavailable_files = _extract_sink_calls(
        root, program_map, sink_patterns,
    )
    sink_calls_by_file: dict[str, list[_SinkCall]] = {}
    for call in sink_calls:
        sink_calls_by_file.setdefault(call.file, []).append(call)

    source_file_counts: dict[str, int] = {}
    for relative in program_map.snapshot.files:
        suffix = Path(relative).suffix.casefold()
        if suffix in _KNOWN_SOURCE_SUFFIXES:
            source_file_counts[suffix] = source_file_counts.get(suffix, 0) + 1
    unsupported_source_file_count = sum(
        count for suffix, count in source_file_counts.items()
        if suffix not in _ROUTE_PARSER_SUFFIXES
    )

    linked_findings: list[dict[str, Any]] = []
    input_findings = [dict(item) for item in findings]
    evidence: list[dict[str, Any]] = []
    exploration: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()
    python_candidate_indices: list[int] = []
    python_resolved_count = 0
    typescript_candidate_indices: list[int] = []

    for candidate_index, candidate in enumerate(findings):
        entry = candidate.get("entry_point")
        sink = candidate.get("critical_operation")
        entry_file = _safe_relative(entry.get("file")) if isinstance(entry, dict) else None
        sink_file = _safe_relative(sink.get("file")) if isinstance(sink, dict) else None
        entry_line = _positive_line(entry.get("line")) if isinstance(entry, dict) else None
        sink_line = _positive_line(sink.get("line")) if isinstance(sink, dict) else None
        reason: str | None = None

        if (entry_file is not None
                and Path(entry_file).suffix.casefold() in _ROUTE_PARSER_SUFFIXES):
            python_candidate_indices.append(candidate_index)
        if entry_file is None or entry_line is None:
            reason = "entry_location_not_resolved"
            counters["unknown_route"] += 1
        elif Path(entry_file).suffix.casefold() in _TYPESCRIPT_SUFFIXES:
            typescript_candidate_indices.append(candidate_index)
            continue
        elif Path(entry_file).suffix.casefold() not in _ROUTE_PARSER_SUFFIXES:
            reason = "route_language_unsupported"
            counters["unsupported_route_language"] += 1
        elif not routes_by_file.get(entry_file):
            reason = "no_route_recognized_by_python_adapter"
            counters["unknown_route"] += 1
        elif sink_file is None or sink_line is None:
            reason = "sink_location_not_resolved"
            counters["unknown_sink"] += 1
        elif Path(sink_file).suffix.casefold() not in _ROUTE_PARSER_SUFFIXES:
            reason = "sink_language_unsupported"
            counters["unsupported_sink_language"] += 1
        elif sink_file in unavailable_files:
            reason = "python_parse_unavailable"
            counters["parse_unavailable"] += 1
        else:
            current_entry_hash = _file_digest(root, entry_file)
            expected_entry_hash = program_map.snapshot.file_hashes.get(entry_file, "")
            current_sink_hash = _file_digest(root, sink_file)
            expected_sink_hash = program_map.snapshot.file_hashes.get(sink_file, "")
            if (not current_entry_hash or not current_sink_hash
                    or not expected_entry_hash or not expected_sink_hash
                    or not current_entry_hash.startswith(expected_entry_hash)
                    or not current_sink_hash.startswith(expected_sink_hash)):
                reason = "source_identity_mismatch"
                counters["source_identity_mismatch"] += 1
            else:
                route_matches = [
                    route for route in routes_by_file[entry_file]
                    if entry_line == route["line"]
                    or entry_line in route["decorator_lines"]
                    or route["line"] <= entry_line <= route["end_line"]
                ]
                if not route_matches:
                    reason = "candidate_entry_not_inside_http_route"
                    counters["unknown_route"] += 1
                else:
                    sink_match = _nearest_sink_call(
                        sink_calls_by_file.get(sink_file, ()), sink_line,
                    )
                    if sink_match is None:
                        reason = "candidate_sink_not_ast_confirmed"
                        counters["unknown_sink"] += 1
                    else:
                        route_paths = [
                            (route, _shortest_call_path(
                                program_map.call_graph,
                                route["name"], sink_match.enclosing,
                                max_depth=max_depth, max_nodes=max_nodes,
                            ))
                            for route in route_matches
                        ]
                        resolved = [
                            (route, path) for route, path in route_paths
                            if path is not None
                        ]
                        if not resolved:
                            reason = "no_static_callgraph_path"
                            counters["unknown_call_path"] += 1
                        else:
                            resolved.sort(key=lambda item: (
                                len(item[1] or ()),
                                item[0]["line"], item[0]["name"],
                            ))
                            route, path = resolved[0]
                            pair = (
                                entry_file, route["line"], sink_match.file,
                                sink_match.line,
                            )
                            if pair in seen:
                                counters["duplicate_resolved_pair"] += 1
                                python_resolved_count += 1
                                continue
                            seen.add(pair)
                            normalized = dict(candidate)
                            normalized["entry_point"] = {
                                "file": entry_file, "line": route["line"],
                            }
                            normalized["critical_operation"] = {
                                "file": sink_match.file, "line": sink_match.line,
                            }
                            linked_findings.append(normalized)
                            evidence.append({
                                "finding_id": str(candidate.get("finding_id", "")),
                                "status": "resolved",
                                "basis": "static_call_graph",
                                "source_snapshot_id": program_map.snapshot.snapshot_id,
                                "source_commit": program_map.snapshot.commit,
                                "project_identity": program_map.snapshot.project_identity,
                                "entry": {
                                    "symbol": route["name"],
                                    "file": entry_file,
                                    "line": route["line"],
                                    "route_path": route["route_path"],
                                    "methods": list(route["methods"]),
                                    "file_sha256": current_entry_hash,
                                },
                                "sink": {
                                    "symbol": sink_match.enclosing,
                                    "callee": sink_match.callee,
                                    "file": sink_match.file,
                                    "line": sink_match.line,
                                    "file_sha256": sink_match.file_sha256,
                                },
                                "path": list(path or ()),
                                "limitations": [
                                    "call-graph reachability is not taint flow",
                                    "dynamic dispatch and runtime registration may be unresolved",
                                ],
                            })
                            counters["resolved"] += 1
                            python_resolved_count += 1
                            continue

        exploration.append({
            "candidate": {
                "finding_id": str(candidate.get("finding_id", "")),
                "entry_point": entry,
                "critical_operation": sink,
                "origin": str(candidate.get("origin", "unknown")),
            },
            "relation_status": "unknown",
            "reason": reason or "unclassified_relation_failure",
        })

    typescript_summary: dict[str, Any] = {"status": "not_used"}
    empty_pool_fallback_enabled = (
        not findings
        and max_generated_candidates > 0
        and isinstance(empty_pool_candidate_template, dict)
        and bool(empty_pool_candidate_template)
    )
    if empty_pool_fallback_enabled:
        template = empty_pool_candidate_template or {}
        if any(not isinstance(template.get(key), str) or not template[key].strip()
               for key in ("finding_id", "repo_url", "commit")):
            raise ValueError("empty-pool candidate template identity is incomplete")
        if template["commit"] != program_map.snapshot.commit:
            raise ValueError("empty-pool candidate template commit does not match source")
        if template["repo_url"] != program_map.snapshot.project_identity:
            raise ValueError("empty-pool candidate template project does not match source")

    python_fallback_stats: dict[str, Any] = {
        "route_count_available": 0,
        "routes_considered": 0,
        "relation_pairs_examined": 0,
        "search_truncated": False,
        "identity_mismatch_count": 0,
    }
    python_fallback_count = 0
    python_recovery_requested = bool(
        max_generated_candidates
        and (
            empty_pool_fallback_enabled
            or (python_candidate_indices and python_resolved_count == 0)
        )
    )
    python_recovery_empty_pool = empty_pool_fallback_enabled
    python_recovery_template: dict[str, Any] | None = None
    python_recovery_identity_valid = True
    if empty_pool_fallback_enabled:
        python_recovery_template = empty_pool_candidate_template
    elif python_recovery_requested:
        python_recovery_template = findings[python_candidate_indices[0]]
        candidate_project = python_recovery_template.get("repo_url")
        candidate_commit = python_recovery_template.get("commit")
        if (candidate_project != program_map.snapshot.project_identity
                or candidate_commit != program_map.snapshot.commit):
            python_recovery_identity_valid = False
            python_fallback_stats["identity_mismatch_count"] += 1

    python_recovery_count = 0
    if python_recovery_requested and python_recovery_identity_valid:
        python_suggestions, python_fallback_stats = (
            _python_route_sink_suggestions(
                routes_by_file,
                sink_calls,
                program_map,
                source_root=root,
                max_suggestions=max_generated_candidates,
                max_depth=max_depth,
                max_nodes=max_nodes,
            )
        )
        template = python_recovery_template
        assert isinstance(template, dict)
        template_id = str(template.get("finding_id") or "candidate")
        namespace = template_id.rsplit("-", 1)[0] if "-" in template_id else template_id
        for link in python_suggestions:
            if python_recovery_count >= max_generated_candidates:
                break
            entry = link["entry"]
            sink = link["sink"]
            pair = (entry["file"], entry["line"], sink["file"], sink["line"])
            if pair in seen:
                continue
            seen.add(pair)
            identity = "\0".join(str(item) for item in pair)
            generated_id = (
                f"{namespace}-pyroute-"
                f"{hashlib.sha256(identity.encode('utf-8')).hexdigest()[:12]}"
            )
            generated = dict(template)
            generated.pop("trace", None)
            generated.pop("reasoning", None)
            origin = (
                "python_route_sink_empty_pool_fallback"
                if python_recovery_empty_pool
                else "python_route_sink_recovery"
            )
            basis = (
                "python_ast_route_sink_empty_pool_fallback"
                if python_recovery_empty_pool
                else "python_ast_route_sink_closure"
            )
            generated.update({
                "finding_id": generated_id,
                "origin": origin,
                "entry_point": {"file": entry["file"], "line": entry["line"]},
                "critical_operation": {"file": sink["file"], "line": sink["line"]},
            })
            input_findings.append(generated)
            linked_findings.append(generated)
            evidence.append({
                "finding_id": generated_id,
                "status": "resolved",
                "basis": basis,
                "source_snapshot_id": program_map.snapshot.snapshot_id,
                "source_commit": program_map.snapshot.commit,
                "project_identity": program_map.snapshot.project_identity,
                "candidate_origin": generated["origin"],
                "entry": entry,
                "sink": sink,
                "path": link["path"],
                "source_file_hashes": link["used_file_hashes"],
                "limitations": [
                    "generated from category-matched sink patterns and bounded Python call-graph reachability",
                    "static call-graph reachability is not taint flow",
                    "dynamic dispatch and runtime route registration may be unresolved",
                ],
            })
            counters["resolved"] += 1
            if python_recovery_empty_pool:
                counters["fallback_route_sink_candidates"] += 1
                python_fallback_count += 1
            else:
                counters["python_recovered_route_sink_candidates"] += 1
                python_recovery_count += 1

    python_generated_count = python_fallback_count + python_recovery_count
    typescript_suggestion_limit = max(
        0, max_generated_candidates - python_generated_count,
    )
    typescript_empty_fallback_count = 0
    has_typescript_source = any(
        suffix in _TYPESCRIPT_SUFFIXES for suffix in source_file_counts
    )
    if typescript_candidate_indices or empty_pool_fallback_enabled:
        if empty_pool_fallback_enabled and not typescript_candidate_indices \
                and not has_typescript_source:
            typescript_candidates = []
            typescript_result = None
        else:
            typescript_candidates = [findings[index] for index in typescript_candidate_indices]
            try:
                typescript_result = link_typescript_candidates(
                    typescript_candidates,
                    program_map,
                    source_root=root,
                    sink_patterns=sink_patterns,
                    max_depth=max_depth,
                    max_nodes=max_nodes,
                    max_suggestions=typescript_suggestion_limit,
                )
            except Exception as exc:
                # The optional language adapter must never promote candidates when
                # its bridge, runtime, or response handling fails.
                typescript_result = {
                    "resolved": {},
                    "unresolved": {
                        index: f"adapter_internal_{type(exc).__name__.lower()}"
                        for index in range(len(typescript_candidates))
                    },
                    "suggestions": [],
                    "summary": {"status": "adapter_internal_error"},
                }
        if typescript_result is not None:
            typescript_summary = dict(typescript_result.get("summary") or {})
        else:
            typescript_summary = {"status": "not_used_no_typescript_source"}
        ts_resolved = typescript_result.get("resolved") or {} if typescript_result else {}
        ts_unresolved = typescript_result.get("unresolved") or {} if typescript_result else {}
        ts_resolved_count = 0
        for local_index, candidate_index in enumerate(typescript_candidate_indices):
            candidate = findings[candidate_index]
            link = ts_resolved.get(local_index)
            if not isinstance(link, dict):
                reason = ts_unresolved.get(local_index, "typescript_relation_unknown")
                if not isinstance(reason, str):
                    reason = "typescript_relation_unknown"
                if "route" in reason:
                    counters["unknown_route"] += 1
                elif "sink" in reason:
                    counters["unknown_sink"] += 1
                elif "identity" in reason:
                    counters["source_identity_mismatch"] += 1
                elif "adapter" in reason or "runtime" in reason:
                    counters["typescript_adapter_unavailable"] = (
                        counters.get("typescript_adapter_unavailable", 0) + 1
                    )
                else:
                    counters["unknown_call_path"] += 1
                entry = candidate.get("entry_point")
                sink = candidate.get("critical_operation")
                exploration.append({
                    "candidate": {
                        "finding_id": str(candidate.get("finding_id", "")),
                        "entry_point": entry,
                        "critical_operation": sink,
                        "origin": str(candidate.get("origin", "unknown")),
                    },
                    "relation_status": "unknown",
                    "reason": reason[:128],
                })
                continue

            entry = link["entry"]
            sink = link["sink"]
            pair = (entry["file"], entry["line"], sink["file"], sink["line"])
            if pair in seen:
                counters["duplicate_resolved_pair"] += 1
                continue
            seen.add(pair)
            normalized = dict(candidate)
            normalized["entry_point"] = {"file": entry["file"], "line": entry["line"]}
            normalized["critical_operation"] = {"file": sink["file"], "line": sink["line"]}
            linked_findings.append(normalized)
            evidence.append({
                "finding_id": str(candidate.get("finding_id", "")),
                "status": "resolved",
                "basis": "typescript_ast_import_callgraph",
                "source_snapshot_id": program_map.snapshot.snapshot_id,
                "source_commit": program_map.snapshot.commit,
                "project_identity": program_map.snapshot.project_identity,
                "entry": entry,
                "sink": sink,
                "path": link["path"],
                "source_file_hashes": link["used_file_hashes"],
                "limitations": [
                    "TypeScript compiler AST parsing does not perform type checking",
                    "static call-graph reachability is not taint flow",
                    "dynamic dispatch, dependency injection and runtime route registration may be unresolved",
                ],
            })
            counters["resolved"] += 1
            ts_resolved_count += 1

        generated_count = 0
        suggestions = typescript_result.get("suggestions") or [] if typescript_result else []
        if (not ts_resolved_count and max_generated_candidates
                and (typescript_candidates or empty_pool_fallback_enabled)
                and isinstance(suggestions, list)):
            is_empty_pool_fallback = not typescript_candidates
            template = (
                empty_pool_candidate_template if is_empty_pool_fallback
                else typescript_candidates[0]
            )
            assert isinstance(template, dict)
            template_id = str(template.get("finding_id", "candidate"))
            namespace = template_id.rsplit("-", 1)[0] if "-" in template_id else template_id
            for link in suggestions:
                if generated_count >= max_generated_candidates:
                    break
                if not isinstance(link, dict):
                    continue
                entry = link.get("entry")
                sink = link.get("sink")
                call_path = link.get("path")
                file_hashes = link.get("used_file_hashes")
                if (not isinstance(entry, dict) or not isinstance(sink, dict)
                        or not isinstance(call_path, list) or not call_path
                        or not isinstance(file_hashes, dict)):
                    continue
                pair = (entry.get("file"), entry.get("line"),
                        sink.get("file"), sink.get("line"))
                if (not isinstance(pair[0], str) or not isinstance(pair[1], int)
                        or isinstance(pair[1], bool) or pair[1] < 1
                        or not isinstance(pair[2], str) or not isinstance(pair[3], int)
                        or isinstance(pair[3], bool) or pair[3] < 1 or pair in seen):
                    continue
                seen.add(pair)
                identity = "\0".join(str(item) for item in pair)
                generated_id = (
                    f"{namespace}-tsroute-"
                    f"{hashlib.sha256(identity.encode('utf-8')).hexdigest()[:12]}"
                )
                generated = dict(template)
                generated.pop("trace", None)
                generated.pop("reasoning", None)
                generated.update({
                    "finding_id": generated_id,
                    "origin": (
                        "typescript_route_sink_empty_pool_fallback"
                        if is_empty_pool_fallback
                        else "typescript_route_sink_recovery"
                    ),
                    "entry_point": {"file": entry["file"], "line": entry["line"]},
                    "critical_operation": {"file": sink["file"], "line": sink["line"]},
                })
                input_findings.append(generated)
                linked_findings.append(generated)
                evidence.append({
                    "finding_id": generated_id,
                    "status": "resolved",
                    "basis": (
                        "typescript_ast_route_sink_empty_pool_fallback"
                        if is_empty_pool_fallback
                        else "typescript_ast_route_sink_closure"
                    ),
                    "source_snapshot_id": program_map.snapshot.snapshot_id,
                    "source_commit": program_map.snapshot.commit,
                    "project_identity": program_map.snapshot.project_identity,
                    "candidate_origin": generated["origin"],
                    "entry": entry,
                    "sink": sink,
                    "path": call_path,
                    "source_file_hashes": file_hashes,
                    "limitations": [
                        "generated from category-matched sink patterns and bounded static reachability",
                        "TypeScript compiler AST parsing does not perform type checking",
                        "static call-graph reachability is not taint flow",
                        "dynamic dispatch, dependency injection and runtime route registration may be unresolved",
                    ],
                })
                counters["resolved"] += 1
                counters[
                    "fallback_route_sink_candidates" if is_empty_pool_fallback
                    else "recovered_route_sink_candidates"
                ] += 1
                generated_count += 1
        typescript_summary["route_sink_recovery"] = {
            "status": (
                "used" if generated_count
                else "disabled" if not max_generated_candidates
                else "unavailable" if typescript_summary.get("status") != "available"
                else "no_candidates"
            ),
            "candidate_mode": (
                "empty_pool_fallback" if empty_pool_fallback_enabled
                else "mislocalized_candidate_recovery"
                if typescript_candidate_indices else "not_applicable"
            ),
            "candidate_limit": typescript_suggestion_limit,
            "generated_candidate_count": generated_count,
            "generated_candidate_origin": (
                "typescript_route_sink_empty_pool_fallback"
                if generated_count and empty_pool_fallback_enabled
                else "typescript_route_sink_recovery" if generated_count else None
            ),
            "search": typescript_summary.get(
                "route_sink_suggestion_stats", {},
            ),
        }
        if empty_pool_fallback_enabled and not typescript_candidates:
            typescript_empty_fallback_count = generated_count

    route_sink_generated_count = (
        counters["python_recovered_route_sink_candidates"]
        + counters["fallback_route_sink_candidates"]
        + counters["recovered_route_sink_candidates"]
    )
    route_sink_candidate_mode = (
        "empty_pool_fallback" if empty_pool_fallback_enabled
        else "mislocalized_candidate_recovery"
        if max_generated_candidates
        and (python_recovery_requested or typescript_candidate_indices)
        else "disabled"
    )
    route_sink_generation_status = "disabled"
    if route_sink_generated_count:
        route_sink_generation_status = "used"
    elif python_recovery_requested and not python_recovery_identity_valid:
        route_sink_generation_status = "identity_mismatch"
    elif empty_pool_fallback_enabled:
        route_sink_generation_status = (
            "unavailable"
            if has_typescript_source and typescript_summary.get("status") != "available"
            else "no_candidates"
        )
    elif python_recovery_requested or (
        typescript_candidate_indices and max_generated_candidates
    ):
        route_sink_generation_status = (
            "unavailable"
            if typescript_candidate_indices
            and typescript_summary.get("status") != "available"
            else "no_candidates"
        )
    route_sink_generation_summary = {
        "status": route_sink_generation_status,
        "candidate_mode": route_sink_candidate_mode,
        "candidate_limit": max_generated_candidates,
        "generated_candidate_count": route_sink_generated_count,
        "generated_candidate_counts_by_origin": {
            "typescript_route_sink_recovery": counters[
                "recovered_route_sink_candidates"
            ],
            "python_route_sink_recovery": counters[
                "python_recovered_route_sink_candidates"
            ],
            "typescript_route_sink_empty_pool_fallback": typescript_empty_fallback_count,
            "python_route_sink_empty_pool_fallback": python_fallback_count,
        },
        "search": {
            "python": python_fallback_stats,
            "typescript": typescript_summary.get(
                "route_sink_suggestion_stats", {},
            ),
        },
    }

    typescript_available = typescript_summary.get("status") == "available"
    route_parser_languages = ["python"]
    if typescript_available:
        route_parser_languages.append("typescript")
    supported_source_suffixes = set(_ROUTE_PARSER_SUFFIXES)
    if typescript_available:
        supported_source_suffixes.update(_TYPESCRIPT_SUFFIXES)
    unsupported_source_file_count = sum(
        count for suffix, count in source_file_counts.items()
        if suffix not in supported_source_suffixes
    )
    typescript_route_count = typescript_summary.get("route_count")
    route_entry_count = sum(len(items) for items in routes_by_file.values())
    if isinstance(typescript_route_count, int) and not isinstance(typescript_route_count, bool):
        route_entry_count += typescript_route_count
    typescript_coverage_incomplete = (
        typescript_available
        and typescript_summary.get("coverage_complete") is not True
    )
    if route_entry_count:
        relation_status = (
            "partial_available" if typescript_coverage_incomplete else "available"
        )
    elif typescript_coverage_incomplete:
        relation_status = "coverage_incomplete_typescript_analysis"
    elif unsupported_source_file_count:
        relation_status = "coverage_incomplete_unsupported_source_languages"
    else:
        relation_status = "no_routes_recognized"

    return EndpointLinkResult(
        findings=tuple(linked_findings),
        evidence=tuple(evidence),
        exploration=tuple(exploration),
        summary={
            "schema_version": 1,
            "status": relation_status,
            "parser": (
                "python_and_typescript_ast" if typescript_available
                else "source_project_python_callgraph"
            ),
            "route_parser_languages": route_parser_languages,
            "sink_parser_languages": route_parser_languages,
            "typescript_adapter": typescript_summary,
            "route_sink_generation": route_sink_generation_summary,
            "source_file_counts_by_extension": dict(sorted(
                source_file_counts.items(),
            )),
            "unsupported_source_file_count": unsupported_source_file_count,
            "source_snapshot_id": program_map.snapshot.snapshot_id,
            "source_commit": program_map.snapshot.commit,
            "project_identity": program_map.snapshot.project_identity,
            "route_entry_count": route_entry_count,
            "ast_sink_call_count": len(sink_calls) + (
                typescript_summary.get("sink_call_count", 0)
                if isinstance(typescript_summary.get("sink_call_count"), int) else 0
            ),
            "parse_unavailable_files": sorted(unavailable_files),
            "source_parse_errors": len(program_map.snapshot.parse_errors),
            "source_truncated_files": program_map.snapshot.skipped_oversized,
            "input_candidate_count": len(input_findings),
            "resolved_candidate_count": len(linked_findings),
            "exploration_candidate_count": len(exploration),
            "counts": counters,
        },
        input_findings=tuple(input_findings),
    )


def _extract_sink_calls(
    root: Path, program_map: ProgramMap, sink_patterns: tuple[str, ...],
) -> tuple[list[_SinkCall], set[str]]:
    if not sink_patterns:
        return [], set()
    sink_re = re.compile("|".join(sink_patterns))
    symbols_by_file: dict[str, list[SymbolRef]] = {}
    for symbol in program_map.symbols:
        if symbol.kind in {"function", "method"}:
            symbols_by_file.setdefault(symbol.file, []).append(symbol)

    calls: list[_SinkCall] = []
    unavailable: set[str] = set()
    for rel in sorted(symbols_by_file):
        if not rel.casefold().endswith(".py"):
            continue
        path = _resolve_under_root(root, rel)
        if path is None:
            unavailable.add(rel)
            continue
        try:
            with tokenize.open(path) as source_file:
                source = source_file.read()
            tree = ast.parse(source, filename=rel)
        except (OSError, SyntaxError, UnicodeError):
            unavailable.add(rel)
            continue
        try:
            file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            unavailable.add(rel)
            continue
        symbols = symbols_by_file[rel]
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            segment = ast.get_source_segment(source, node) or ""
            if not sink_re.search(segment):
                continue
            enclosing = _enclosing_function(symbols, node.lineno)
            if enclosing is None:
                continue
            calls.append(_SinkCall(
                file=rel,
                line=node.lineno,
                end_line=getattr(node, "end_lineno", node.lineno),
                callee=_call_name(node.func),
                enclosing=enclosing.qualified_name,
                file_sha256=file_hash,
            ))
    calls.sort(key=lambda call: (call.file, call.line, call.end_line, call.callee))
    return calls, unavailable


def _enclosing_function(
    symbols: list[SymbolRef], line: int,
) -> SymbolRef | None:
    containing = [
        symbol for symbol in symbols
        if symbol.line_start <= line <= symbol.line_end
    ]
    return min(containing, key=lambda symbol: (
        symbol.line_end - symbol.line_start, symbol.qualified_name,
    )) if containing else None


def _nearest_sink_call(
    calls: Any, candidate_line: int,
) -> _SinkCall | None:
    eligible = [
        call for call in calls
        if call.line - 2 <= candidate_line <= call.end_line + 2
    ]
    eligible.sort(key=lambda call: (
        0 if call.line <= candidate_line <= call.end_line else 1,
        min(abs(candidate_line - call.line), abs(candidate_line - call.end_line)),
        call.line, call.callee,
    ))
    if not eligible:
        return None
    if (len(eligible) > 1
            and _sink_distance(eligible[0], candidate_line)
            == _sink_distance(eligible[1], candidate_line)):
        return None
    return eligible[0]


def _sink_distance(call: _SinkCall, line: int) -> int:
    if call.line <= line <= call.end_line:
        return 0
    return min(abs(line - call.line), abs(line - call.end_line))


def _shortest_call_path(
    graph: dict[str, tuple[str, ...]],
    source: str,
    destination: str,
    *,
    max_depth: int,
    max_nodes: int,
) -> tuple[str, ...] | None:
    if source == destination:
        return (source,)
    queue = deque([(source, (source,))])
    visited = {source}
    while queue and len(visited) <= max_nodes:
        current, path = queue.popleft()
        if len(path) - 1 >= max_depth:
            continue
        for callee in sorted(graph.get(current, ())):
            if callee in visited:
                continue
            next_path = (*path, callee)
            if callee == destination:
                return next_path
            visited.add(callee)
            queue.append((callee, next_path))
    return None


def _python_route_sink_suggestions(
    routes_by_file: dict[str, list[dict[str, Any]]],
    sink_calls: list[_SinkCall],
    program_map: ProgramMap,
    *,
    source_root: Path,
    max_suggestions: int,
    max_depth: int,
    max_nodes: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build bounded Python route-to-sink candidates for an empty or weak pool.

    This is a localization fallback only. It relies on the same source map,
    category sink patterns, call graph, and source hashes as normal relation
    validation; it does not infer taint flow or confirm a vulnerability.
    """
    stats: dict[str, Any] = {
        "route_count_available": 0,
        "routes_considered": 0,
        "relation_pairs_examined": 0,
        "identity_mismatch_count": 0,
        "search_truncated": False,
        "output_limited": False,
    }
    if max_suggestions <= 0:
        return [], stats

    route_rows = [
        (relative, route)
        for relative, routes in routes_by_file.items()
        if not _is_test_or_fixture_path(relative)
        for route in routes
    ]
    route_rows.sort(key=lambda item: (
        item[0], item[1]["line"], item[1]["name"],
    ))
    stats["route_count_available"] = len(route_rows)

    snapshot = program_map.snapshot
    full_hashes = getattr(snapshot, "full_file_hashes", {})
    short_hashes = getattr(snapshot, "file_hashes", {})
    sink_by_function: dict[str, list[_SinkCall]] = {}
    sink_hashes: dict[str, str] = {}
    for sink in sink_calls:
        if _is_test_or_fixture_path(sink.file):
            continue
        actual_hash = _file_digest(source_root, sink.file)
        expected_hash = full_hashes.get(sink.file) or short_hashes.get(sink.file)
        if (not actual_hash or not isinstance(expected_hash, str)
                or not expected_hash or not actual_hash.startswith(expected_hash)):
            stats["identity_mismatch_count"] += 1
            continue
        sink_hashes[sink.file] = actual_hash
        sink_by_function.setdefault(sink.enclosing, []).append(sink)
    for sinks in sink_by_function.values():
        sinks.sort(key=lambda item: (item.file, item.line, item.callee))

    bounded_routes = route_rows[:_MAX_EMPTY_POOL_ROUTE_SCANS]
    if len(bounded_routes) < len(route_rows):
        stats["search_truncated"] = True
    suggestions: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, int, str, int]] = set()
    depth = max(0, min(max_depth, 16)) if isinstance(max_depth, int) else 16
    node_limit = max(1, min(max_nodes, 4096)) if isinstance(max_nodes, int) else 4096

    for route_file, route in bounded_routes:
        if stats["relation_pairs_examined"] >= _MAX_EMPTY_POOL_PAIR_SCANS:
            stats["search_truncated"] = True
            break
        actual_route_hash = _file_digest(source_root, route_file)
        expected_route_hash = full_hashes.get(route_file) or short_hashes.get(route_file)
        if (not actual_route_hash or not isinstance(expected_route_hash, str)
                or not expected_route_hash
                or not actual_route_hash.startswith(expected_route_hash)):
            stats["identity_mismatch_count"] += 1
            continue
        stats["routes_considered"] += 1
        reachable_paths, callgraph_truncated = _bounded_reachable_call_paths(
            program_map.call_graph,
            route["name"],
            max_depth=depth,
            max_nodes=node_limit,
        )
        stats["search_truncated"] = bool(
            stats["search_truncated"] or callgraph_truncated
        )
        route_suggestions: list[dict[str, Any]] = []
        pair_budget_hit = False
        for function_name, call_path in reachable_paths.items():
            for sink in sink_by_function.get(function_name, ()):
                if stats["relation_pairs_examined"] >= _MAX_EMPTY_POOL_PAIR_SCANS:
                    stats["search_truncated"] = True
                    pair_budget_hit = True
                    break
                stats["relation_pairs_examined"] += 1
                pair = (route_file, route["line"], sink.file, sink.line)
                if pair in seen_pairs:
                    continue
                route_suggestions.append({
                    "entry": {
                        "symbol": route["name"],
                        "file": route_file,
                        "line": route["line"],
                        "route_path": route["route_path"],
                        "methods": list(route["methods"]),
                        "file_sha256": actual_route_hash,
                    },
                    "sink": {
                        "symbol": sink.enclosing,
                        "callee": sink.callee,
                        "file": sink.file,
                        "line": sink.line,
                        "file_sha256": sink_hashes[sink.file],
                    },
                    "path": list(call_path),
                    "used_file_hashes": {
                        route_file: actual_route_hash,
                        sink.file: sink_hashes[sink.file],
                    },
                })
            if pair_budget_hit:
                break
        route_suggestions.sort(key=lambda link: (
            len(link["path"]),
            link["entry"]["file"] != link["sink"]["file"],
            link["entry"]["file"],
            link["sink"]["file"],
            link["sink"]["line"],
            link["entry"]["line"],
        ))
        if len(route_suggestions) > 8:
            stats["search_truncated"] = True
        for link in route_suggestions[:8]:
            entry = link["entry"]
            sink = link["sink"]
            pair = (entry["file"], entry["line"], sink["file"], sink["line"])
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            suggestions.append(link)
        if pair_budget_hit:
            break
    suggestions.sort(key=lambda link: (
        len(link["path"]),
        link["entry"]["file"] != link["sink"]["file"],
        link["entry"]["file"],
        link["sink"]["file"],
        link["sink"]["line"],
        link["entry"]["line"],
    ))
    unchanged_suggestions: list[dict[str, Any]] = []
    for link in suggestions:
        identity_valid = True
        for relative, expected_hash in link["used_file_hashes"].items():
            current_hash = _file_digest(source_root, relative)
            if current_hash != expected_hash:
                identity_valid = False
                stats["identity_mismatch_count"] += 1
                break
        if identity_valid:
            unchanged_suggestions.append(link)
    if len(unchanged_suggestions) > max_suggestions:
        stats["output_limited"] = True
    return unchanged_suggestions[:max_suggestions], stats


def _bounded_reachable_call_paths(
    graph: dict[str, tuple[str, ...]],
    source: str,
    *,
    max_depth: int,
    max_nodes: int,
) -> tuple[dict[str, tuple[str, ...]], bool]:
    """Return shortest deterministic source paths within hard resource bounds."""
    paths: dict[str, tuple[str, ...]] = {source: (source,)}
    queue = deque([source])
    truncated = False
    while queue:
        current = queue.popleft()
        path = paths[current]
        callees = sorted(graph.get(current, ()))
        if len(path) - 1 >= max_depth:
            truncated = truncated or bool(callees)
            continue
        for callee in callees:
            if callee in paths:
                continue
            if len(paths) >= max_nodes:
                truncated = True
                break
            paths[callee] = (*path, callee)
            queue.append(callee)
        if len(paths) >= max_nodes and queue:
            truncated = True
            break
    return paths, truncated


def _is_test_or_fixture_path(relative: str) -> bool:
    parts = [part.casefold() for part in PurePosixPath(relative).parts]
    markers = {"test", "tests", "__tests__", "fixture", "fixtures", "spec", "specs"}
    return any(part in markers or part.startswith("test_")
               or part.endswith("_test.py") for part in parts)


def _call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        owner = _call_name(node.value)
        return f"{owner}.{node.attr}" if owner else node.attr
    return type(node).__name__


def _safe_relative(value: object) -> str | None:
    if not isinstance(value, str) or not value or "\\" in value:
        return None
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        return None
    return path.as_posix()


def _resolve_under_root(root: Path, relative: str) -> Path | None:
    safe = _safe_relative(relative)
    if safe is None:
        return None
    path = root.joinpath(*PurePosixPath(safe).parts)
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    return resolved if resolved.is_file() else None


def _file_digest(root: Path, relative: str) -> str:
    path = _resolve_under_root(root, relative)
    if path is None:
        return ""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _positive_line(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        line = int(str(value).split("-", 1)[0])
    except (TypeError, ValueError):
        return None
    return line if line > 0 else None


__all__ = ["EndpointLinkResult", "link_findings_to_route_callgraph"]
