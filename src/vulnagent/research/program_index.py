"""WP2: one authoritative program understanding per formal task.

Before WP2 the target understanding lived in two parallel places with two
parallel identities:

* :class:`~vulnagent.automation.target_ingest.TargetIngestor` built a
  :class:`~vulnagent.research.target_ref.CallSiteRegistry` of *header
  declarations* (public entry APIs) under one snapshot id;
* :func:`~vulnagent.research.call_site.build_call_site_registry` built a
  *separate* registry of AST call-expression facts under a different snapshot
  id, and :func:`~vulnagent.research.experiment_spec.locate_target` rebuilt
  it on every call.

A header declaration is **not** an executed call site and **not** a
vulnerability location. This module assembles both populations into ONE object
with ONE source snapshot identity and ONE shared
:class:`~vulnagent.research.target_ref.CallSiteRegistry`:

* ``declared_entries`` -- public API declarations found in headers (``line``
  is ``None``, so they are never returned by ``resolve(file, line)``; they are
  consumed by harness entry selection);
* ``call_sites`` -- precise AST call-expression facts (consumed by hypotheses,
  experiment specs and verification expected positions).

Harness entry choice, hypothesis operation point, experiment target and
verification location all reference the same internal
:class:`~vulnagent.research.target_ref.TargetRef` id. Indirect, ambiguous or
unknown paths stay unresolved -- never guessed.

Research-internal only. The frozen public contracts
(``vulnagent.contracts.Task / AgentMessage / VulnerabilityCandidate /
Evidence``) are not touched.
"""

from __future__ import annotations

from collections import deque
from copy import deepcopy
from dataclasses import dataclass, field, replace
import hashlib
import json
import re
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from vulnagent.research.target_ref import (
    AMBIGUOUS,
    RESOLVED,
    UNRESOLVED,
    CallSiteRegistry,
    TargetRef,
    stable_callsite_id,
)

if TYPE_CHECKING:
    from vulnagent.research.reachability import ReachabilitySummary
    from vulnagent.research.taint import TaintCaps, TaintSummary

__all__ = [
    "ProgramIndex", "SourceFunctionRange", "build_program_index",
    "index_from_ingest_and_map", "index_digest", "ensure_reachability",
    "ensure_taint",
]


def _rebind_snapshot(ref: TargetRef, snapshot_id: str) -> TargetRef:
    """Re-derive a ref's stable id under one unified snapshot identity.

    The id is a pure function of the source facts, so rebinding is
    deterministic. Used only to fold the ingest-time declared-entry registry
    (built under the ingest snapshot id) into the same identity as the
    ProgramMap AST facts.
    """
    line = ref.line or 0
    column = ref.column if ref.column is not None else -1
    sid = stable_callsite_id(
        source_snapshot_id=snapshot_id,
        file_path=ref.file,
        file_hash=ref.file_hash,
        enclosing_function=ref.enclosing_function,
        callee_name=ref.callee_name,
        line_start=line,
        line_end=line,
        column=column,
        occurrence=0,
    )
    return replace(ref, source_snapshot_id=snapshot_id, stable_callsite_id=sid)


def _rebind_callsite_snapshot(
    ref: TargetRef, snapshot_id: str, *, occurrence: int = 0,
) -> TargetRef:
    """Bind an AST/call-graph ref to the task snapshot without losing identity.

    Located AST sites are distinguished by line and column. An unresolved
    call-graph edge has no source line, so its deterministic per-edge ordinal
    is retained as the tie-breaker.
    """
    if ref.source_snapshot_id == snapshot_id:
        return ref
    line = ref.line or 0
    column = ref.column if ref.column is not None else -1
    sid = stable_callsite_id(
        source_snapshot_id=snapshot_id,
        file_path=ref.file,
        file_hash=ref.file_hash,
        enclosing_function=ref.enclosing_function,
        callee_name=ref.callee_name,
        line_start=line,
        line_end=line,
        column=column,
        occurrence=occurrence,
    )
    return replace(ref, source_snapshot_id=snapshot_id, stable_callsite_id=sid)


def _cfg_reaches(
    adjacency: dict[str, tuple[str, ...]],
    start: str,
    target: str,
    *,
    forbidden: frozenset[str] = frozenset(),
) -> bool:
    """Check reachability in an already size-validated, bounded statement CFG."""
    if not start or not target or start in forbidden or target in forbidden:
        return False
    pending = deque([start])
    visited = {start}
    while pending:
        current = pending.popleft()
        if current == target:
            return True
        for neighbor in adjacency.get(current, ()):
            if neighbor in forbidden or neighbor in visited:
                continue
            visited.add(neighbor)
            pending.append(neighbor)
    return False


_SIMPLE_STATE_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SIMPLE_STATE_VALUE = re.compile(
    r"(?:[A-Za-z_][A-Za-z0-9_]*|0[xX][0-9A-Fa-f]+|[0-9]+)"
)


def _lifecycle_name_hint(callee: str) -> str:
    """Return a deliberately weak API-name hint, never a semantic verdict."""
    leaf = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].lower()
    words = set(re.findall(r"[a-z0-9]+", leaf))
    if words & {"free", "release", "destroy", "close", "dispose"}:
        return "release_name_candidate"
    if words & {"reset", "clear", "reinit"}:
        return "reset_name_candidate"
    if words & {"init", "initialize", "create", "alloc", "open", "new"}:
        return "initialize_name_candidate"
    return "unclassified_call"


def _project_state_lifecycle_candidates(
    *,
    local_facts: list[dict[str, Any]],
    function: str,
    file_hash: str,
    callsite_line: int,
    source_snapshot_id: str,
    callsite_id: str,
    related_identifiers: set[str],
) -> dict[str, Any]:
    """Project bounded state-write/guard and related-call syntax candidates.

    This joins only facts already parsed from the same function and file hash.
    It does not resolve fields, aliases, values, branch polarity, or API
    semantics. The output is context for a researcher, not proof of a state
    transition or resource lifecycle.
    """
    window_start = max(1, callsite_line - 120)
    window_end = callsite_line + 80
    window = [
        item for item in local_facts
        if item.get("file_hash") == file_hash
        and (item.get("qualified_function") or item.get("function"))
        == function
        and item.get("kind") in {"assignment", "condition", "call"}
        and type(item.get("line")) is int
        and window_start <= item["line"] <= window_end
    ]
    window.sort(key=lambda item: (
        int(item.get("line") or 0), str(item.get("kind") or ""),
        int(item.get("column") or 0),
    ))
    fact_cap = 384
    truncated = len(window) > fact_cap
    examined = window[:fact_cap]

    assignments_by_identifier: dict[str, list[dict[str, Any]]] = {}
    for item in examined:
        if item.get("kind") != "assignment":
            continue
        expression = item.get("expression")
        targets = item.get("targets")
        if (
            not isinstance(expression, str)
            or _SIMPLE_STATE_VALUE.fullmatch(expression.strip()) is None
            or not isinstance(targets, list)
        ):
            continue
        for target in targets:
            if (
                isinstance(target, str)
                and _SIMPLE_STATE_IDENTIFIER.fullmatch(target) is not None
            ):
                assignments_by_identifier.setdefault(target, []).append(item)

    state_candidates: list[dict[str, Any]] = []
    state_identifiers: set[str] = set()
    for condition in examined:
        if condition.get("kind") != "condition":
            continue
        comparisons = condition.get("comparisons")
        if not isinstance(comparisons, list):
            continue
        for comparison in comparisons[:8]:
            if not isinstance(comparison, dict):
                continue
            operator = comparison.get("operator")
            if operator not in {"==", "!="}:
                continue
            left = comparison.get("left")
            right = comparison.get("right")
            if not isinstance(left, str) or not isinstance(right, str):
                continue
            for variable, value in ((left.strip(), right.strip()),
                                    (right.strip(), left.strip())):
                if (
                    _SIMPLE_STATE_IDENTIFIER.fullmatch(variable) is None
                    or _SIMPLE_STATE_VALUE.fullmatch(value) is None
                    or variable not in assignments_by_identifier
                ):
                    continue
                prior_writes = [
                    item for item in assignments_by_identifier[variable]
                    if type(item.get("line")) is int
                    and item["line"] <= condition.get("line", 0)
                    and condition["line"] - item["line"] <= 120
                    and item.get("expression", "").strip() == value
                ]
                if not prior_writes:
                    continue
                condition_line = int(condition["line"])
                nearby_updates = [
                    {
                        "line": int(item["line"]),
                        "value_expression": str(item["expression"])[:120],
                        "file_hash": file_hash,
                    }
                    for item in assignments_by_identifier[variable]
                    if type(item.get("line")) is int
                    and condition_line < item["line"] <= window_end
                ][:4]
                prior_write = max(
                    prior_writes, key=lambda item: int(item["line"]),
                )
                state_identifiers.add(variable)
                state_candidates.append({
                    "state_identifier": variable,
                    "operator": operator,
                    "compared_value": value,
                    "write_line": int(prior_write["line"]),
                    "write_expression": str(prior_write["expression"])[:120],
                    "condition_line": condition_line,
                    "condition_expression": str(
                        condition.get("expression") or ""
                    )[:180],
                    "nearby_writes": nearby_updates,
                    "file_hash": file_hash,
                    "basis": "same_function_write_and_equality_syntax_candidate",
                })
                break

    state_candidates.sort(key=lambda item: (
        item["condition_line"], item["state_identifier"],
        item["compared_value"],
    ))

    related_calls: list[dict[str, Any]] = []
    linked_identifiers = state_identifiers | related_identifiers
    for item in examined:
        if item.get("kind") != "call":
            continue
        arguments = item.get("argument_identifiers")
        if not isinstance(arguments, list):
            continue
        overlaps: set[str] = set()
        positions: list[int] = []
        for position, argument in enumerate(arguments[:8]):
            if isinstance(argument, list):
                names = {name for name in argument if isinstance(name, str)}
                matched = names & linked_identifiers
                if matched:
                    positions.append(position)
                    overlaps.update(matched)
        if not overlaps:
            continue
        callee = str(item.get("callee") or "")[:180]
        related_calls.append({
            "callee": callee,
            "line": int(item["line"]),
            "argument_positions": positions[:8],
            "related_identifiers": sorted(overlaps)[:12],
            "name_hint": _lifecycle_name_hint(callee),
            "file_hash": file_hash,
            "basis": "same_function_argument_identifier_overlap_only",
        })
    related_calls.sort(key=lambda item: (item["line"], item["callee"]))

    state_truncated = len(state_candidates) > 8
    calls_truncated = len(related_calls) > 8
    return {
        "schema": "state-lifecycle-candidates/1",
        "status": (
            "partial" if truncated or state_truncated or calls_truncated else
            "available" if state_candidates or related_calls else
            "no_related_candidates"
        ),
        "reason": (
            "candidate_or_fact_cap_reached"
            if truncated or state_truncated or calls_truncated else ""
        ),
        "source_snapshot_id": source_snapshot_id,
        "callsite_id": callsite_id,
        "file_hash": file_hash,
        "function": function,
        "line_window": [window_start, window_end],
        "examined_fact_count": len(examined),
        "fact_cap": fact_cap,
        "state_write_guard_candidates": state_candidates[:8],
        "related_call_candidates": related_calls[:8],
        "truncated": truncated or state_truncated or calls_truncated,
        "limitations": [
            "identifier overlap is not field-sensitive data flow or alias resolution",
            "write/compare syntax does not prove a state transition or branch execution",
            "callee-name hints do not prove initialization, release, reset, or ownership",
            "same-function window misses interprocedural lifecycle behavior",
        ],
    }


def _bounded_cfg_assignment_dominates_call(
    *,
    all_facts: list[dict[str, Any]],
    function: str,
    file_hash: str,
    assignment: dict[str, Any],
    call: dict[str, Any],
) -> bool:
    """Require one complete syntax CFG to place a source assignment before a call.

    The check is intentionally local and bounded. It rejects loops, unsupported
    syntax, ambiguous same-line statements, and any CFG path from entry to the
    call that bypasses the assignment. A positive result is still only a
    parser-derived candidate, never a runtime or value-flow proof.
    """
    local = [
        item for item in all_facts
        if (item.get("qualified_function") or item.get("function")) == function
        and item.get("file_hash") == file_hash
    ]
    summaries = [
        item for item in local if item.get("kind") == "control_flow_summary"
    ]
    manifests = [item for item in local if item.get("kind") == "cfg_manifest"]
    if len(summaries) != 1 or len(manifests) != 1:
        return False
    summary = summaries[0]
    manifest = manifests[0]
    unsupported = manifest.get("unsupported_node_types")
    node_count = manifest.get("node_count")
    edge_count = manifest.get("edge_count")
    if (
        manifest.get("basis") != "native_statement_cfg/1"
        or manifest.get("truncated") is True
        or summary.get("syntax_error") is True
        or summary.get("truncated") is True
        or not isinstance(unsupported, list)
        or unsupported
        or summary.get("unsupported_node_types") != unsupported
        or type(node_count) is not int or not 1 <= node_count <= 256
        or type(edge_count) is not int or not 0 <= edge_count <= 512
    ):
        return False
    cfg_nodes = [item for item in local if item.get("kind") == "cfg_node"]
    cfg_edges = [item for item in local if item.get("kind") == "cfg_edge"]
    if len(cfg_nodes) != node_count or len(cfg_edges) != edge_count:
        return False

    nodes: dict[str, dict[str, Any]] = {}
    for item in cfg_nodes:
        node_id = item.get("node_id")
        line = item.get("line")
        if (
            not isinstance(node_id, str)
            or re.fullmatch(r"cfg-[1-9][0-9]{0,5}", node_id) is None
            or node_id in nodes
            or type(line) is not int or line < 1
            or not isinstance(item.get("node_type"), str)
            or not isinstance(item.get("text"), str)
        ):
            return False
        nodes[node_id] = item

    adjacency: dict[str, list[str]] = {}
    seen_edges: set[tuple[str, str, str]] = set()
    for item in cfg_edges:
        source = item.get("source")
        target = item.get("target")
        edge_kind = item.get("edge_kind")
        if (
            not isinstance(source, str) or source not in nodes
            or not isinstance(target, str) or target not in nodes
            or not isinstance(edge_kind, str)
            or edge_kind not in {"next", "true", "false", "back", "return"}
        ):
            return False
        identity = (source, target, str(edge_kind))
        if identity in seen_edges or edge_kind == "back":
            return False
        seen_edges.add(identity)
        adjacency.setdefault(source, []).append(target)
    adjacency_tuple = {key: tuple(value) for key, value in adjacency.items()}

    entries = [
        node_id for node_id, item in nodes.items()
        if item.get("node_type") == "entry"
    ]
    if len(entries) != 1:
        return False

    assignment_line = assignment.get("line")
    call_line = call.get("line")
    targets = assignment.get("targets")
    expression = assignment.get("expression")
    callee = call.get("callee")
    if (
        type(assignment_line) is not int or type(call_line) is not int
        or assignment_line >= call_line
        or not isinstance(targets, list) or len(targets) != 1
        or not isinstance(targets[0], str)
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", targets[0]) is None
        or not isinstance(expression, str) or not expression.strip()
        or not isinstance(callee, str)
        or (assignment.get("qualified_function") or assignment.get("function"))
        != function
        or (call.get("qualified_function") or call.get("function")) != function
        or assignment.get("file_hash") != file_hash
        or call.get("file_hash") != file_hash
    ):
        return False
    callee_name = callee.rsplit(".", 1)[-1]
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", callee_name) is None:
        return False

    assignment_pattern = re.compile(
        rf"(?<![A-Za-z0-9_]){re.escape(targets[0])}"
        rf"\s*=\s*([^;,]+)",
    )

    def assignment_matches(text: str) -> bool:
        match = assignment_pattern.search(text)
        return bool(
            match
            and re.sub(r"\s+", "", match.group(1))
            == re.sub(r"\s+", "", expression)
        )

    assignment_nodes = [
        node_id for node_id, item in nodes.items()
        if item.get("line") == assignment_line
        and item.get("node_type") not in {
            "entry", "exit", "condition", "loop_condition", "join",
        }
        and assignment_matches(str(item.get("text") or ""))
    ]
    call_pattern = re.compile(
        rf"(?<![A-Za-z0-9_]){re.escape(callee_name)}\s*\(",
    )
    call_nodes = [
        node_id for node_id, item in nodes.items()
        if item.get("line") == call_line
        and item.get("node_type") not in {
            "entry", "exit", "condition", "loop_condition", "join",
        }
        and call_pattern.search(str(item.get("text") or ""))
    ]
    if len(assignment_nodes) != 1 or len(call_nodes) != 1:
        return False
    assignment_id = assignment_nodes[0]
    call_id = call_nodes[0]
    entry_id = entries[0]
    if (
        not _cfg_reaches(adjacency_tuple, entry_id, assignment_id)
        or not _cfg_reaches(adjacency_tuple, assignment_id, call_id)
        or _cfg_reaches(
            adjacency_tuple, entry_id, call_id,
            forbidden=frozenset({assignment_id}),
        )
    ):
        return False

    mutation_pattern = re.compile(
        rf"(?:\+\+|--)\s*{re.escape(targets[0])}\b"
        rf"|\b{re.escape(targets[0])}\s*(?:\+\+|--|\+=|-=|=(?!=))",
    )
    if any(
        node_id != assignment_id
        and type(item.get("line")) is int
        and assignment_line <= item["line"] < call_line
        and mutation_pattern.search(str(item.get("text") or ""))
        for node_id, item in nodes.items()
    ):
        return False

    # The local value must not be explicitly escaped by address between the
    # unique assignment and the call whose argument is being followed.
    escaped_pattern = re.compile(
        rf"&\s*{re.escape(targets[0])}(?=\s*(?:[,)]|$))",
    )
    for item in local:
        if (
            item.get("kind") == "call"
            and type(item.get("line")) is int
            and assignment_line < item["line"] < call_line
            and isinstance(item.get("arguments"), list)
            and any(
                isinstance(argument, str) and escaped_pattern.search(argument)
                for argument in item["arguments"][:16]
            )
        ):
            return False
    return True


def _bounded_source_identifier(expression: object) -> str | None:
    """Return the sole identifier in a simple local source expression.

    This deliberately accepts only an identifier optionally indexed by one
    integer literal or adjusted by one integer literal. It is lexical
    provenance, not type, alias, or taint analysis.
    """
    if not isinstance(expression, str):
        return None
    value = expression.strip()
    match = re.fullmatch(
        r"([A-Za-z_][A-Za-z0-9_]*)(?:"
        r"\[\s*(?:0[xX][0-9A-Fa-f]+|[0-9]+)\s*\]"
        r"|\s*[+-]\s*(?:0[xX][0-9A-Fa-f]+|[0-9]+))?",
        value,
    )
    return match.group(1) if match is not None else None


def _bounded_pointer_offset(expression: object) -> tuple[str, int] | None:
    """Parse ``identifier`` or ``identifier + integer`` as syntax only."""
    if not isinstance(expression, str):
        return None
    match = re.fullmatch(
        r"([A-Za-z_][A-Za-z0-9_]*)(?:\s*\+\s*(0[xX][0-9A-Fa-f]+|[0-9]+))?",
        expression.strip(),
    )
    if match is None:
        return None
    raw_offset = match.group(2)
    if raw_offset is None:
        return match.group(1), 0
    return (
        match.group(1),
        int(raw_offset, 16 if raw_offset.lower().startswith("0x") else 10),
    )


def _is_bounded_byte_pointer(parameter: Mapping[str, object]) -> bool:
    """Accept only explicit pointer/array parameters with a known byte type."""
    type_name = parameter.get("type")
    declarator = parameter.get("declarator")
    if not isinstance(type_name, str) or not isinstance(declarator, str):
        return False
    normalized = re.sub(
        r"\b(const|volatile|restrict|__restrict__)\b", " ", type_name,
    )
    normalized = " ".join(normalized.split())
    return (
        ("*" in declarator or "[" in declarator)
        and re.fullmatch(
            r"(?:(?:std::)?u?int8_t|unsigned char|signed char|char|std::byte)",
            normalized,
        ) is not None
    )


def _bounded_nonnegative_integer(value: object) -> int | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if re.fullmatch(r"(?:0[xX][0-9A-Fa-f]+|[0-9]+)", raw) is None:
        return None
    return int(raw, 16 if raw.lower().startswith("0x") else 10)


def _bounded_field_read_cfg_relation(
    *,
    all_facts: list[dict[str, Any]],
    function: str,
    file_hash: str,
    field_line: int,
    field_refs: list[tuple[str, int]],
    condition_line: int,
    condition_text: str,
) -> dict[str, object]:
    """Relate a same-function extent comparison to an indexed read in CFG.

    This is an approximate statement-graph path candidate. It deliberately
    makes no dominance, condition-polarity, input-control, or runtime claim.
    """
    result: dict[str, object] = {
        "status": "unavailable",
        "reason": "native_cfg_missing",
        "basis": "native_statement_cfg/1",
        "control_flow": "not_proven",
        "dominance": "not_proven",
        "external_control": "unknown",
    }
    local = [
        item for item in all_facts
        if (item.get("qualified_function") or item.get("function")) == function
        and item.get("file_hash") == file_hash
    ]
    manifests = [item for item in local if item.get("kind") == "cfg_manifest"]
    if len(manifests) != 1:
        result["reason"] = (
            "native_cfg_manifest_ambiguous" if manifests
            else "native_cfg_missing"
        )
        return result
    manifest = manifests[0]
    unsupported = manifest.get("unsupported_node_types")
    if (
        manifest.get("basis") != "native_statement_cfg/1"
        or not isinstance(unsupported, list)
        or len(unsupported) > 16
        or any(not isinstance(item, str) for item in unsupported)
    ):
        result["reason"] = "native_cfg_manifest_invalid"
        return result
    if manifest.get("truncated") is True:
        result["reason"] = "native_cfg_truncated"
        return result
    if unsupported:
        result["reason"] = "unsupported_control_construct"
        return result
    if not field_refs or len(field_refs) > 8:
        result["reason"] = "field_read_reference_count_out_of_bounds"
        return result

    cfg_nodes = [item for item in local if item.get("kind") == "cfg_node"]
    cfg_edges = [item for item in local if item.get("kind") == "cfg_edge"]
    node_count = manifest.get("node_count")
    edge_count = manifest.get("edge_count")
    if (
        type(node_count) is not int or type(edge_count) is not int
        or not 1 <= node_count <= 256 or not 0 <= edge_count <= 512
        or len(cfg_nodes) != node_count or len(cfg_edges) != edge_count
    ):
        result["reason"] = "native_cfg_shape_invalid"
        return result

    nodes_by_id: dict[str, dict[str, Any]] = {}
    for item in cfg_nodes:
        node_id = item.get("node_id")
        line = item.get("line")
        if (
            not isinstance(node_id, str)
            or re.fullmatch(r"cfg-[1-9][0-9]{0,5}", node_id) is None
            or node_id in nodes_by_id
            or type(line) is not int or line < 1
            or not isinstance(item.get("node_type"), str)
            or not isinstance(item.get("text"), str)
        ):
            result["reason"] = "native_cfg_shape_invalid"
            return result
        nodes_by_id[node_id] = item

    valid_edge_kinds = {"next", "true", "false", "back", "return"}
    adjacency: dict[str, list[str]] = {}
    typed_edges: dict[str, list[dict[str, str]]] = {}
    edge_identities: set[tuple[str, str, str]] = set()
    for item in cfg_edges:
        source = item.get("source")
        target = item.get("target")
        edge_kind = item.get("edge_kind")
        if (
            not isinstance(source, str) or source not in nodes_by_id
            or not isinstance(target, str) or target not in nodes_by_id
            or not isinstance(edge_kind, str) or edge_kind not in valid_edge_kinds
        ):
            result["reason"] = "native_cfg_shape_invalid"
            return result
        edge_identity = (source, target, edge_kind)
        if edge_identity in edge_identities:
            result["reason"] = "native_cfg_shape_invalid"
            return result
        edge_identities.add(edge_identity)
        adjacency.setdefault(source, []).append(target)
        typed_edges.setdefault(source, []).append({
            "target": target, "kind": edge_kind,
        })

    entries = [
        node_id for node_id, item in nodes_by_id.items()
        if item.get("node_type") == "entry"
    ]
    if len(entries) != 1:
        result["reason"] = "native_cfg_entry_ambiguous"
        return result
    field_patterns = [
        re.compile(
            rf"(?<![A-Za-z0-9_]){re.escape(name)}\s*\[\s*{index}\s*\]",
        )
        for name, index in field_refs
    ]
    field_nodes = [
        node_id for node_id, item in nodes_by_id.items()
        if item.get("line") == field_line
        and item.get("node_type") not in {
            "entry", "exit", "condition", "loop_condition", "join",
        }
        and all(pattern.search(str(item.get("text") or "")) for pattern in field_patterns)
    ]
    if len(field_nodes) != 1:
        result["reason"] = (
            "field_read_cfg_node_ambiguous" if field_nodes
            else "field_read_cfg_node_unresolved"
        )
        return result
    conditions = [
        node_id for node_id, item in nodes_by_id.items()
        if item.get("node_type") in {"condition", "loop_condition"}
        and item.get("line") == condition_line
        and str(item.get("text") or "").strip() == condition_text.strip()
    ]
    if len(conditions) != 1:
        result["reason"] = (
            "condition_cfg_node_ambiguous" if conditions
            else "condition_cfg_node_unresolved"
        )
        return result
    condition_id = conditions[0]
    branches = typed_edges.get(condition_id, [])
    true_edges = [item for item in branches if item["kind"] == "true"]
    false_edges = [item for item in branches if item["kind"] == "false"]
    if len(true_edges) != 1 or len(false_edges) != 1:
        result["reason"] = "unresolved_branch_edges"
        return result

    adjacency_tuple = {
        key: tuple(value) for key, value in adjacency.items()
    }
    field_node = field_nodes[0]
    entry_id = entries[0]
    result.update({
        "status": "bounded_syntax_cfg_candidate",
        "reason": "",
        "entry_cfg_node_id": entry_id,
        "condition_cfg_node_id": condition_id,
        "field_read_cfg_node_id": field_node,
        "true_branch_reaches_field_read": _cfg_reaches(
            adjacency_tuple, true_edges[0]["target"], field_node,
        ),
        "false_branch_reaches_field_read": _cfg_reaches(
            adjacency_tuple, false_edges[0]["target"], field_node,
        ),
        "entry_reaches_field_read_without_condition": _cfg_reaches(
            adjacency_tuple, entry_id, field_node,
            forbidden=frozenset({condition_id}),
        ),
    })
    return result


def _has_prior_pointer_rebind(
    *,
    all_facts: list[dict[str, Any]],
    function: str,
    file_hash: str,
    identifier: str,
    before_or_on_line: int,
) -> bool:
    """Reject a pointer origin if its local binding may have changed first."""
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", identifier) is None:
        return True
    update_pattern = re.compile(
        rf"(?:\+\+|--)\s*{re.escape(identifier)}\b"
        rf"|\b{re.escape(identifier)}\s*(?:\+\+|--|\+=|-=|=(?!=))",
    )
    address_pattern = re.compile(
        rf"&\s*{re.escape(identifier)}(?=\s*(?:[,)]|$))",
    )
    for fact in all_facts:
        if (
            (fact.get("qualified_function") or fact.get("function")) != function
            or fact.get("file_hash") != file_hash
            or type(fact.get("line")) is not int
            or fact["line"] > before_or_on_line
        ):
            continue
        targets = fact.get("targets")
        if fact.get("kind") == "assignment" and isinstance(targets, list):
            if any(target == identifier for target in targets):
                return True
        if fact.get("kind") == "call":
            arguments = fact.get("arguments")
            if isinstance(arguments, list) and any(
                isinstance(argument, str) and address_pattern.search(argument)
                for argument in arguments[:16]
            ):
                return True
        if (
            fact.get("kind") == "cfg_node"
            and isinstance(fact.get("text"), str)
            and update_pattern.search(fact["text"])
        ):
            return True
    return False


def _project_input_extent_candidates(
    *,
    source_assignments: list[dict[str, Any]],
    input_parameter_origins: list[dict[str, object]],
    parameter_facts: list[dict[str, Any]],
    all_facts: list[dict[str, Any]],
    size_variables: set[str],
    entry_path: tuple[str, ...],
    file_hash: str,
    source_snapshot_id: str,
    callsite_id: str,
) -> dict[str, object]:
    """Project bounded indexed-read extents and nearby input-size comparisons.

    The result is syntax evidence only. It intentionally does not assert that a
    comparison dominates the field read or that the size argument is trusted.
    """
    base: dict[str, object] = {
        "schema": "input-extent-candidates/1",
        "status": "unavailable",
        "reason": "input_field_source_unresolved",
        "source_snapshot_id": source_snapshot_id,
        "callsite_id": callsite_id,
        "file_hash": file_hash,
        "control_flow": "not_proven",
        "external_control": "unknown",
        "claim_status": "syntactic_candidates_only",
        "field_candidates": [],
        "limitations": [
            "indexed field reads do not prove runtime access or external control",
            "size comparisons do not prove branch polarity, dominance, or sufficiency",
            "only literal nonnegative indexes and same-file entry parameters are projected",
        ],
    }
    if not entry_path or len(entry_path) > 8:
        base["reason"] = "entry_path_unavailable_or_over_bound"
        return base

    byte_parameters: dict[tuple[str, str], dict[str, Any]] = {}
    for origin in input_parameter_origins:
        if origin.get("origin_status") not in {
            "entry_function_parameter_candidate",
            "entry_function_assignment_candidate",
        }:
            continue
        entry = origin.get("entry_parameter")
        if (
            not isinstance(entry, dict)
            or entry.get("function") not in entry_path
            or entry.get("file_hash") != file_hash
            or not _is_bounded_byte_pointer(entry)
        ):
            continue
        entry_function = entry.get("function")
        entry_name = entry.get("name")
        if isinstance(entry_function, str) and isinstance(entry_name, str):
            byte_parameters[(entry_function, entry_name)] = entry
    if not byte_parameters:
        base["reason"] = "byte_input_parameter_unresolved"
        return base
    entry_facts_by_function: dict[str, list[dict[str, Any]]] = {}
    for fact in all_facts:
        fact_function = str(
            fact.get("qualified_function") or fact.get("function") or ""
        )
        if (
            fact_function in entry_path
            and fact.get("file_hash") == file_hash
        ):
            entry_facts_by_function.setdefault(fact_function, []).append(fact)

    field_candidates: list[dict[str, object]] = []
    rejected_rebound_input_pointer = False
    for assignment in source_assignments:
        if (
            assignment.get("file_hash") != file_hash
            or assignment.get("function") not in entry_path
            or type(assignment.get("line")) is not int
        ):
            continue
        targets = assignment.get("targets")
        if not isinstance(targets, list) or not size_variables.intersection(
            item for item in targets if isinstance(item, str)
        ):
            continue
        indexes = assignment.get("index_expressions")
        if (
            not isinstance(indexes, list)
            or not indexes
            or assignment.get("index_expressions_truncated") is True
        ):
            continue
        matched_indexes: list[tuple[dict[str, object], dict[str, Any], int]] = []
        invalid_index = False
        for index in indexes:
            if not isinstance(index, dict):
                invalid_index = True
                break
            containers = index.get("container_identifiers")
            container = index.get("container")
            if (
                not isinstance(containers, list)
                or not isinstance(container, str)
                or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", container.strip()) is None
                or containers != [container.strip()]
            ):
                invalid_index = True
                break
            matched_parameters = [
                parameter
                for (entry_function, entry_name), parameter in byte_parameters.items()
                if entry_function == assignment.get("function")
                and entry_name == container.strip()
            ]
            if len(matched_parameters) != 1:
                invalid_index = True
                break
            field_index = _bounded_nonnegative_integer(index.get("index"))
            if field_index is None:
                invalid_index = True
                break
            matched_indexes.append((index, matched_parameters[0], field_index))
        if invalid_index or len(matched_indexes) != len(indexes):
            continue
        entry_parameters = {item[1]["name"]: item[1] for item in matched_indexes}
        if len(entry_parameters) != 1:
            continue
        entry_parameter = next(iter(entry_parameters.values()))
        if _has_prior_pointer_rebind(
            all_facts=all_facts,
            function=str(assignment.get("function") or ""),
            file_hash=file_hash,
            identifier=str(entry_parameter.get("name") or ""),
            before_or_on_line=assignment["line"],
        ):
            rejected_rebound_input_pointer = True
            continue
        field_indexes = sorted({item[2] for item in matched_indexes})
        if len(field_indexes) != len(matched_indexes):
            continue

        extent_parameters = [
            item for item in parameter_facts
            if (item.get("qualified_function") or item.get("function"))
            == assignment.get("function")
            and item.get("file_hash") == file_hash
            and isinstance(item.get("name"), str)
            and isinstance(item.get("type"), str)
            and not ("*" in str(item.get("declarator") or "")
                     or "[" in str(item.get("declarator") or ""))
            and re.fullmatch(
                r"(?:(?:std::)?(?:u?int(?:8|16|32|64)_t|size_t|ssize_t|ptrdiff_t)"
                r"|(?:unsigned|signed)?\s*(?:char|short|int|long)(?:\s+int)?)",
                " ".join(re.sub(
                    r"\b(const|volatile|restrict|__restrict__)\b", " ",
                    str(item.get("type") or ""),
                ).split()),
            ) is not None
        ]
        extent_checks: list[dict[str, object]] = []
        for condition in entry_facts_by_function.get(
            str(assignment.get("function") or ""), [],
        ):
            if (
                condition.get("kind") != "condition"
                or (condition.get("qualified_function") or condition.get("function"))
                != assignment.get("function")
                or condition.get("file_hash") != file_hash
                or type(condition.get("line")) is not int
                or condition["line"] > assignment["line"]
            ):
                continue
            comparisons = condition.get("comparisons")
            if not isinstance(comparisons, list):
                continue
            for comparison in comparisons[:8]:
                if not isinstance(comparison, dict):
                    continue
                left_ids = comparison.get("left_identifiers")
                right_ids = comparison.get("right_identifiers")
                left = comparison.get("left")
                right = comparison.get("right")
                if not isinstance(left_ids, list) or not isinstance(right_ids, list):
                    continue
                for parameter in extent_parameters:
                    parameter_name = parameter.get("name")
                    if not isinstance(parameter_name, str):
                        continue
                    if left == parameter_name and left_ids == [parameter_name]:
                        constant = _bounded_nonnegative_integer(right)
                        compared_side = "left"
                    elif right == parameter_name and right_ids == [parameter_name]:
                        constant = _bounded_nonnegative_integer(left)
                        compared_side = "right"
                    else:
                        continue
                    if constant is None:
                        continue
                    field_read_flow = _bounded_field_read_cfg_relation(
                        all_facts=all_facts,
                        function=str(assignment.get("function") or ""),
                        file_hash=file_hash,
                        field_line=assignment["line"],
                        field_refs=[
                            (str(item[1]["name"]), item[2])
                            for item in matched_indexes
                        ],
                        condition_line=condition["line"],
                        condition_text=str(
                            condition.get("expression") or ""
                        ),
                    )
                    extent_checks.append({
                        "parameter": parameter_name,
                        "parameter_position": parameter.get("parameter_position"),
                        "parameter_type": str(parameter.get("type") or "")[:160],
                        "condition": str(condition.get("expression") or "")[:240],
                        "condition_line": condition["line"],
                        "operator": str(comparison.get("operator") or "")[:8],
                        "constant": constant,
                        "parameter_operand_side": compared_side,
                        "field_read_line": assignment["line"],
                        "relation": "same_entry_function_comparison_candidate",
                        "control_flow": "not_proven",
                        "external_control": "unknown",
                        "basis": "native_ast_comparison_syntax_only",
                        "field_read_control_flow": field_read_flow,
                    })
        field_candidates.append({
            "entry_parameter": entry_parameter,
            "entry_parameter_indexed_fields": field_indexes[:8],
            "required_input_bytes_candidate": max(field_indexes) + 1,
            "field_assignment": {
                "function": assignment.get("function"),
                "line": assignment.get("line"),
                "targets": targets[:8],
                "expression": assignment.get("expression"),
                "file_hash": file_hash,
            },
            "extent_check_status": "available" if extent_checks else "no_candidate",
            "extent_check_candidates": extent_checks[:8],
            "sufficiency": "unknown",
        })

    if len(field_candidates) != 1:
        base["reason"] = (
            "input_field_source_ambiguous" if field_candidates
            else "input_byte_pointer_reassigned_before_field_read"
            if rejected_rebound_input_pointer
            else "input_field_source_unresolved"
        )
        base["candidate_count"] = len(field_candidates)
        return base
    base.update({
        "status": "available",
        "reason": "",
        "field_candidates": field_candidates,
    })
    return base


def _entry_roots(program_map: object, declared: list[TargetRef]) -> dict[str, str]:
    """Resolve declared API names to unique call-graph nodes.

    Only exact graph nodes or unambiguous symbol aliases are accepted. We do
    not infer a path from filename proximity, a model suggestion, or a partial
    function-name match.
    """
    graph = getattr(program_map, "call_graph", {}) or {}
    nodes = {str(name) for name in graph}
    for callees in graph.values():
        nodes.update(str(name) for name in callees)

    aliases: dict[str, set[str]] = {}
    for symbol in getattr(program_map, "symbols", ()) or ():
        qualified = str(getattr(symbol, "qualified_name", "") or "")
        name = str(getattr(symbol, "name", "") or "")
        if qualified:
            aliases.setdefault(qualified, set()).add(qualified)
            nodes.add(qualified)
        if name and qualified:
            aliases.setdefault(name, set()).add(qualified)
    for node in nodes:
        aliases.setdefault(node, set()).add(node)

    roots: dict[str, str] = {}
    for ref in declared:
        api = ref.callee_name.strip()
        candidates = aliases.get(api, set())
        if api in nodes:
            candidates = {api}
        if len(candidates) == 1:
            roots[api] = next(iter(candidates))
    return roots


def _entry_path(
    program_map: object,
    roots: dict[str, str],
    target_function: str,
) -> tuple[str, tuple[str, ...]]:
    """Return a unique declared API witness path to a function, if present.

    This records positive static call-graph reachability only. No path means
    unknown, not unreachable. When multiple public APIs reach the target the
    selected entry would be ambiguous, so the result remains unresolved.
    """
    graph_raw = getattr(program_map, "call_graph", {}) or {}
    symbols = getattr(program_map, "symbols", ()) or ()
    aliases: dict[str, set[str]] = {}
    qualified_names: set[str] = set()
    for symbol in symbols:
        qualified = str(getattr(symbol, "qualified_name", "") or "")
        name = str(getattr(symbol, "name", "") or "")
        if qualified:
            qualified_names.add(qualified)
            aliases.setdefault(qualified, set()).add(qualified)
            if name:
                aliases.setdefault(name, set()).add(qualified)

    def canonical(raw: object) -> str:
        name = str(raw)
        if name in qualified_names:
            return name
        candidates = aliases.get(name, set())
        return next(iter(candidates)) if len(candidates) == 1 else name

    graph: dict[str, tuple[str, ...]] = {}
    for caller, callees in graph_raw.items():
        graph[canonical(caller)] = tuple(sorted({canonical(callee) for callee in callees}))
    if not target_function:
        return "", ()
    target_candidates = {canonical(target_function)}
    target_candidates.discard("")

    matched: list[tuple[str, tuple[str, ...]]] = []
    for api, root in roots.items():
        queue = deque([(root, (root,))])
        visited: set[str] = set()
        found: tuple[str, ...] = ()
        while queue:
            node, path = queue.popleft()
            if node in visited:
                continue
            visited.add(node)
            if node in target_candidates:
                found = path
                break
            for child in graph.get(node, ()):
                if child not in visited:
                    queue.append((child, (*path, child)))
        if found:
            matched.append((api, found))
    if len(matched) != 1:
        return "", ()
    api, path = matched[0]
    return api, path


@dataclass(frozen=True, slots=True)
class SourceFunctionRange:
    """Parser-located function range bound to one source file identity."""

    name: str
    qualified_name: str
    kind: str
    file: str
    line_start: int
    line_end: int
    file_hash: str
    completeness: str = "complete"


@dataclass(frozen=True, slots=True)
class ProgramIndex:
    """The single program understanding for one authorized task.

    Exactly one source snapshot identity, one shared registry, and two clearly
    separated populations. Harness entry selection reads ``declared_entries``;
    hypotheses, experiment specs and verification read ``call_sites`` (by id or
    by ``file:line``).
    """

    source_snapshot_id: str
    registry: CallSiteRegistry
    declared_entries: tuple[TargetRef, ...]
    call_sites: tuple[TargetRef, ...]
    parser: str = "unknown"
    limitations: tuple[str, ...] = ()
    #: Parser-derived function ranges available for bounded, identity-checked
    #: source context. Regex fallback indexes leave this empty.
    function_ranges: tuple[SourceFunctionRange, ...] = ()
    #: Original, parser-produced facts for the same immutable source snapshot.
    #: The tuple is shared with ProgramMap where possible; retaining it lets
    #: bounded consumers derive callsite-local context without reparsing or
    #: copying the whole fact set.
    source_facts: tuple[dict[str, Any], ...] = ()
    #: Compact callsite projections are retained for formal consumers instead
    #: of keeping the potentially large native AST fact set alive for a
    #: long-running Discovery task.
    semantic_contexts: dict[str, dict[str, object]] = field(default_factory=dict)
    semantic_contexts_truncated: bool = False
    #: Research-internal frozen reachability projection computed once at
    #: index time (see ``index_from_ingest_and_map``). ``None`` means "not
    #: computed", never "no sink is reachable".
    reachability: ReachabilitySummary | None = None
    #: AUD-15 cross-procedure taint projection, computed ONCE at index time
    #: while ``source_facts`` is still present (the tuple is released below to
    #: bound long-running memory). ``None`` means "not computed"; consumers
    #: must go through :func:`ensure_taint`, never read raw facts again.
    taint: TaintSummary | None = None
    #: AUD-18: the explicit entry population this taint projection was computed
    #: for, normalized and frozen at index time (empty = the conservative
    #: fallback chain supplied the names). Frozen here so ``taint_digest_for``
    #: can re-derive the same anchor after ``source_facts`` is released, and so
    #: two entry sets on one snapshot can never share a taint digest.
    taint_entry_basis: tuple[str, ...] = ()
    #: AUD-18 scope: the source-file scope this taint projection was computed
    #: for, normalized and frozen at index time (empty = no scope requested).
    #: Frozen here so ``taint_digest_for`` can re-derive the same anchor after
    #: ``source_facts`` is released, and so the same snapshot under two scopes
    #: can never share a taint digest.
    taint_scope_files: tuple[str, ...] = ()
    #: AUD-20: configured macro-read names (profile data) this taint projection
    #: treated as read sinks, normalized at index time (empty = no extra macro
    #: sink). Frozen for the same reason as the entry basis and scope: the
    #: digest must be re-derivable after ``source_facts`` is released, and two
    #: macro configurations on one snapshot must never share a taint digest.
    taint_macro_reads: tuple[str, ...] = ()

    @property
    def entry_api_names(self) -> tuple[str, ...]:
        """Public entry API names the harness may call (declarations only)."""
        return tuple(ref.callee_name for ref in self.declared_entries)

    def locate(
        self,
        *,
        symbol: str = "",
        file: str = "",
        line: int = 0,
        callsite_id: str = "",
    ) -> dict:
        """Resolve a locator against the SHARED registry.

        Returns ``{status, callsite_id, symbol, file, line}`` with status
        ``resolved`` / ``ambiguous`` / ``unresolved`` -- never a guessed
        identity. Header declarations have ``line=None``, so a ``file:line``
        query lands only on a real AST call site, never on a declaration.
        """
        if callsite_id:
            ref = self.registry.lookup_by_id(callsite_id)
            if ref is not None:
                return {
                    "status": RESOLVED, "callsite_id": ref.stable_callsite_id,
                    "symbol": ref.enclosing_function or symbol,
                    "file": ref.file, "line": ref.line or 0,
                }
            return {
                "status": UNRESOLVED, "callsite_id": callsite_id,
                "symbol": symbol, "file": file, "line": line,
            }

        if file and line:
            status = self.registry.resolve_status(file, line)
            if status == RESOLVED:
                ref = self.registry.resolve(file, line)
                return {
                    "status": RESOLVED, "callsite_id": ref.stable_callsite_id,
                    "symbol": ref.enclosing_function or symbol,
                    "file": ref.file, "line": ref.line or 0,
                }
            if status == AMBIGUOUS:
                return {
                    "status": AMBIGUOUS, "callsite_id": "",
                    "symbol": symbol, "file": file, "line": line,
                }
            return {
                "status": UNRESOLVED, "callsite_id": "",
                "symbol": symbol, "file": file, "line": line,
            }

        if symbol:
            for ref in self.call_sites:
                if ref.enclosing_function == symbol or ref.callee_name == symbol:
                    return {
                        "status": RESOLVED, "callsite_id": ref.stable_callsite_id,
                        "symbol": ref.enclosing_function,
                        "file": ref.file, "line": ref.line or 0,
                    }
        return {
            "status": UNRESOLVED, "callsite_id": "",
            "symbol": symbol, "file": file, "line": line,
        }

    def semantic_context_for_callsite(
        self, callsite_id: str, *, max_facts: int = 8,
    ) -> dict[str, object]:
        """Return a small identity-checked static slice around one callsite.

        This projection is intentionally conservative: it retains same-file,
        same-function assignments, conditions, indexes, and array declarations
        that share identifiers with a known size argument. It does not prove
        attacker control, reaching definitions, branch dominance, or taint.
        Unknown and fallback-parser cases remain explicit.
        """
        ref = self.registry.lookup_by_id(callsite_id)
        base: dict[str, object] = {
            "schema": "callsite-semantic-context/1",
            "source_snapshot_id": self.source_snapshot_id,
            "callsite_id": callsite_id,
            "status": "unavailable",
            "reason": "callsite_or_native_facts_unavailable",
            "facts": [],
            "control_flow_projection": {
                "schema": "callsite-control-flow/1",
                "status": "unavailable",
                "reason": "callsite_or_native_facts_unavailable",
                "candidates": [],
            },
            "limitations": [
                "static syntax facts are not taint or path-sensitive proof",
            ],
        }
        if (
            ref is None or ref.resolution_status != RESOLVED
            or ref.source_snapshot_id != self.source_snapshot_id
            or not ref.file or not ref.file_hash or ref.line is None
        ):
            return base
        if type(max_facts) is not int or max_facts < 1:
            base["reason"] = "fact_limit_invalid"
            return base
        limit = min(max_facts, 16)
        cached = self.semantic_contexts.get(callsite_id)
        if cached is not None:
            cached_callsite = cached.get("callsite")
            if (
                cached.get("source_snapshot_id") == self.source_snapshot_id
                and cached.get("callsite_id") == callsite_id
                and (
                    cached_callsite is None
                    or (
                        isinstance(cached_callsite, dict)
                        and cached_callsite.get("file") == ref.file
                        and cached_callsite.get("file_hash") == ref.file_hash
                        and cached_callsite.get("line") == ref.line
                    )
                )
            ):
                result = deepcopy(cached)
                facts = result.get("facts")
                if isinstance(facts, list):
                    result["facts"] = facts[:limit]
                    result["truncated"] = bool(
                        result.get("truncated") or len(facts) > limit
                    )
                return result
            base["reason"] = "cached_semantic_context_identity_mismatch"
            return base
        if self.parser != "tree_sitter" or not self.source_facts:
            base["reason"] = (
                "semantic_context_not_materialized_within_cap"
                if self.semantic_contexts_truncated
                else "native_ast_facts_unavailable"
            )
            return base
        function = ref.enclosing_function
        if not function:
            base["reason"] = "enclosing_function_unresolved"
            return base

        local = [
            fact for fact in self.source_facts
            if isinstance(fact, dict)
            and fact.get("file") == ref.file
            and fact.get("file_hash") == ref.file_hash
            and (fact.get("qualified_function") or fact.get("function"))
            == function
        ]
        matching_calls = [
            fact for fact in local
            if fact.get("kind") == "call"
            and int(fact.get("line") or 0) == ref.line
            and (ref.column is None or fact.get("column") == ref.column)
            and str(fact.get("callee") or "").rsplit(".", 1)[-1]
            == ref.callee_name
        ]
        if len(matching_calls) != 1:
            base["reason"] = (
                "sink_call_fact_ambiguous" if matching_calls
                else "sink_call_fact_missing"
            )
            return base
        sink = matching_calls[0]
        arguments = sink.get("arguments")
        argument_ids = sink.get("argument_identifiers")
        if not isinstance(arguments, list) or not isinstance(argument_ids, list):
            base["reason"] = "sink_call_arguments_unavailable"
            return base

        # These positions describe common C API name conventions. Since this
        # parser does not resolve external symbols, they only seed a candidate
        # slice and are explicitly marked unverified below.
        size_positions: dict[str, tuple[int, ...]] = {
            "memcpy": (2,), "memmove": (2,), "memset": (2,),
            "strncpy": (2,), "strncat": (2,), "snprintf": (1,),
            "vsnprintf": (1,), "malloc": (0,), "realloc": (1,),
            "read": (2,), "recv": (2,), "fread": (1, 2),
        }
        destination_positions: dict[str, tuple[int, ...]] = {
            "memcpy": (0,), "memmove": (0,), "memset": (0,),
            "strncpy": (0,), "strncat": (0,), "snprintf": (0,),
            "vsnprintf": (0,), "read": (1,), "recv": (1,),
            "fread": (0,),
        }
        positions = size_positions.get(ref.callee_name, ())
        destination_argument_positions = destination_positions.get(
            ref.callee_name, (),
        )

        def flatten_names(value: object) -> set[str]:
            output: set[str] = set()
            pending = [value]
            while pending:
                current = pending.pop()
                if isinstance(current, list):
                    pending.extend(current)
                elif isinstance(current, str) and current.strip():
                    output.add(current.strip())
            return output

        size_variables: set[str] = set()
        size_arguments: list[dict[str, object]] = []
        for position in positions:
            if position >= len(arguments):
                continue
            expression = str(arguments[position])[:180]
            names = flatten_names(argument_ids[position]) if position < len(argument_ids) else set()
            size_variables.update(names)
            size_arguments.append({
                "position": position,
                "expression": expression,
                "identifiers": sorted(names)[:12],
                "basis": "callee_name_convention_unverified",
            })
        length_value_variables = set(size_variables)
        sink_arguments: list[dict[str, object]] = []
        destination_variables: set[str] = set()
        for position, expression_value in enumerate(arguments[:8]):
            expression = str(expression_value)[:180]
            names = (
                flatten_names(argument_ids[position])
                if position < len(argument_ids) else set()
            )
            is_destination_candidate = position in destination_argument_positions
            if is_destination_candidate:
                destination_variables.update(names)
            sink_arguments.append({
                "position": position,
                "expression": expression,
                "identifiers": sorted(names)[:12],
                "role_candidate": (
                    "destination_unverified" if is_destination_candidate
                    else "unknown"
                ),
                "basis": (
                    "callee_name_convention_unverified"
                    if is_destination_candidate else "not_classified"
                ),
            })

        before = [
            fact for fact in local
            if type(fact.get("line")) is int
            and 0 < ref.line - fact["line"] <= 120
            and fact is not sink
        ]
        tracked = set(size_variables)
        selected: list[dict[str, Any]] = []
        # Bounded, lexical may-slice: walk definitions backward from the known
        # size argument. Branching, aliasing, and call side effects stay unknown.
        assignments = [fact for fact in before if fact.get("kind") == "assignment"]
        for _ in range(4):
            changed = False
            for fact in reversed(assignments):
                targets = flatten_names(fact.get("targets"))
                if not targets.intersection(tracked):
                    continue
                if fact not in selected:
                    selected.append(fact)
                sources = flatten_names(fact.get("expression_identifiers"))
                before_size = len(tracked)
                tracked.update(sources)
                changed = changed or len(tracked) != before_size
            if not changed:
                break
        for fact in before:
            kind = fact.get("kind")
            identifiers = flatten_names(
                fact.get("identifiers")
                or fact.get("index_identifiers")
                or fact.get("size_identifiers")
            )
            if kind == "condition" and identifiers.intersection(tracked):
                selected.append(fact)
            elif kind == "index" and identifiers.intersection(tracked):
                selected.append(fact)
            elif kind == "array_declaration":
                array_name = str(fact.get("name") or "")
                if (
                    identifiers.intersection(tracked)
                    or array_name in destination_variables
                ):
                    selected.append(fact)

        selected.sort(key=lambda item: (
            int(item.get("line") or 0), str(item.get("kind") or ""),
            int(item.get("column") or 0),
        ))
        unique: list[dict[str, Any]] = []
        seen: set[tuple[object, ...]] = set()
        for fact in selected:
            key = (
                fact.get("kind"), fact.get("line"), fact.get("column"),
                fact.get("text") or fact.get("expression"),
            )
            if key in seen:
                continue
            seen.add(key)
            ids = sorted(flatten_names(
                fact.get("identifiers")
                or fact.get("index_identifiers")
                or fact.get("size_identifiers")
                or fact.get("expression_identifiers")
            ))
            comparisons: list[dict[str, object]] = []
            raw_comparisons = fact.get("comparisons")
            if fact.get("kind") == "condition" and isinstance(
                raw_comparisons, list,
            ):
                for comparison in raw_comparisons[:8]:
                    if not isinstance(comparison, dict):
                        continue
                    operator = comparison.get("operator")
                    left = comparison.get("left")
                    right = comparison.get("right")
                    if (
                        not isinstance(operator, str)
                        or operator not in {"<", "<=", ">", ">=", "==", "!="}
                        or not isinstance(left, str)
                        or not isinstance(right, str)
                    ):
                        continue
                    left_ids = sorted(flatten_names(
                        comparison.get("left_identifiers"),
                    ))[:12]
                    right_ids = sorted(flatten_names(
                        comparison.get("right_identifiers"),
                    ))[:12]
                    comparisons.append({
                        "operator": operator,
                        "left": left[:120],
                        "right": right[:120],
                        "left_identifiers": left_ids,
                        "right_identifiers": right_ids,
                        "size_argument_identifier_overlap": sorted(
                            (set(left_ids) | set(right_ids)) & tracked
                        )[:12],
                        "sink_destination_identifier_overlap": sorted(
                            (set(left_ids) | set(right_ids))
                            & destination_variables
                        )[:12],
                        "basis": "native_ast_syntax_only",
                    })
            array_name = str(fact.get("name") or "")
            is_sink_destination_declaration = (
                fact.get("kind") == "array_declaration"
                and array_name in destination_variables
            )
            relation = (
                "sink_destination_name_overlap_unverified"
                if is_sink_destination_declaration
                else "same_function_identifier_overlap"
            )
            extra: dict[str, object] = {}
            if fact.get("kind") == "array_declaration":
                declared_size = str(fact.get("size") or "")[:120]
                literal_capacity: int | None = None
                if re.fullmatch(r"(?:0[xX][0-9A-Fa-f]+|[0-9]+)", declared_size):
                    try:
                        literal_capacity = int(
                            declared_size,
                            16 if declared_size.lower().startswith("0x") else 10,
                        )
                    except ValueError:
                        literal_capacity = None
                extra = {
                    "name": array_name[:120],
                    "declared_size": declared_size,
                    "declared_capacity_literal": literal_capacity,
                    "capacity_basis": "array_declarator_literal_only",
                    "sink_destination_match": is_sink_destination_declaration,
                }
            elif fact.get("kind") == "assignment":
                raw_indexes = fact.get("index_expressions")
                if isinstance(raw_indexes, list):
                    extra = {
                        "index_expressions": [
                            {
                                "container": str(item.get("container") or "")[:120],
                                "index": str(item.get("index") or "")[:120],
                                "container_identifiers": sorted(flatten_names(
                                    item.get("container_identifiers"),
                                ))[:12],
                                "index_identifiers": sorted(flatten_names(
                                    item.get("index_identifiers"),
                                ))[:12],
                                "basis": "native_ast_index_expression",
                            }
                            for item in raw_indexes[:8]
                            if isinstance(item, dict)
                        ],
                        "index_expressions_truncated": (
                            fact.get("index_expressions_truncated") is True
                        ),
                    }
            unique.append({
                "kind": str(fact.get("kind") or "unknown"),
                "file": ref.file,
                "line": int(fact.get("line") or 0),
                "column": int(fact.get("column") or 0),
                "file_hash": ref.file_hash,
                "function": function,
                "text": str(
                    fact.get("text") or fact.get("expression") or ""
                )[:240],
                "targets": sorted(flatten_names(fact.get("targets")))[:12],
                "identifiers": ids[:12],
                **({"comparisons": comparisons} if comparisons else {}),
                **({
                    "comparisons_truncated": bool(
                        fact.get("comparisons_truncated") is True
                        or (
                            isinstance(raw_comparisons, list)
                            and len(raw_comparisons) > 8
                        )
                    ),
                } if fact.get("kind") == "condition" else {}),
                **extra,
                "relation": relation,
            })

        def short_function(value: object) -> str:
            name = str(value or "").split("(", 1)[0]
            return name.rsplit("::", 1)[-1].rsplit(".", 1)[-1].strip()

        all_facts = [fact for fact in self.source_facts if isinstance(fact, dict)]
        function_identities = {
            (
                item.qualified_name, item.file, item.file_hash,
            )
            for item in self.function_ranges
            if item.qualified_name and item.file and item.file_hash
        }

        def fact_function_identity_matches(fact: dict[str, Any]) -> bool:
            function_name = str(
                fact.get("qualified_function") or fact.get("function") or ""
            )
            if not function_identities:
                return False
            return (
                function_name,
                str(fact.get("file") or ""),
                str(fact.get("file_hash") or ""),
            ) in function_identities

        parameter_facts = [
            fact for fact in all_facts
            if fact.get("kind") == "parameter"
            and isinstance(fact.get("name"), str)
            and fact.get("file_hash")
            and fact_function_identity_matches(fact)
        ]
        sink_variables = set().union(*(
            flatten_names(value) for value in argument_ids
        )) if argument_ids else set()
        relevant_parameters = [
            fact for fact in parameter_facts
            if (fact.get("qualified_function") or fact.get("function"))
            == function
            and fact.get("name") in (sink_variables | tracked)
        ][:8]
        static_path = tuple(ref.entry_to_callsite_path or ())
        call_argument_bindings: list[dict[str, object]] = []
        input_origin_statuses: list[str] = []

        input_parameter_origins: list[dict[str, object]] = []
        input_origin_assignments: list[dict[str, object]] = []

        def record_input_origin(
            parameter: dict[str, Any],
            status: str,
            *,
            entry_parameter: dict[str, Any] | None = None,
            assignment_chain: list[dict[str, object]] | None = None,
        ) -> None:
            input_origin_statuses.append(status)
            raw_position = parameter.get("parameter_position")
            item: dict[str, object] = {
                "function": str(
                    parameter.get("qualified_function")
                    or parameter.get("function") or ""
                )[:180],
                "name": str(parameter.get("name") or "")[:120],
                "position": raw_position if type(raw_position) is int else None,
                "file_hash": str(parameter.get("file_hash") or ""),
                "type": str(parameter.get("type") or "")[:160],
                "declarator": str(parameter.get("declarator") or "")[:160],
                "origin_status": status,
            }
            if entry_parameter is not None:
                entry_position = entry_parameter.get("parameter_position")
                item["entry_parameter"] = {
                    "function": str(
                        entry_parameter.get("qualified_function")
                        or entry_parameter.get("function") or ""
                    )[:180],
                    "name": str(entry_parameter.get("name") or "")[:120],
                    "position": (
                        entry_position if type(entry_position) is int else None
                    ),
                    "type": str(entry_parameter.get("type") or "")[:160],
                    "declarator": str(
                        entry_parameter.get("declarator") or ""
                    )[:160],
                    "file": str(entry_parameter.get("file") or "")[:240],
                    "file_hash": str(entry_parameter.get("file_hash") or ""),
                }
            if assignment_chain:
                item["assignment_chain"] = assignment_chain[:8]
            input_parameter_origins.append(item)

        def caller_assignment_context_is_bounded(
            caller: str,
            call: dict[str, Any],
            assignment: dict[str, Any],
        ) -> bool:
            call_file_hash = str(call.get("file_hash") or "")
            summaries = [
                fact for fact in all_facts
                if fact.get("kind") == "control_flow_summary"
                and (fact.get("qualified_function") or fact.get("function"))
                == caller
                and fact.get("file_hash") == call_file_hash
            ]
            if len(summaries) != 1:
                return False
            summary = summaries[0]
            unsupported = summary.get("unsupported_node_types")
            if (
                summary.get("truncated") is True
                or summary.get("syntax_error") is True
                or not isinstance(unsupported, list)
                or unsupported
            ):
                return False
            call_line = call.get("line")
            if type(call_line) is not int:
                return False
            preceding_conditions = [
                fact.get("kind") == "condition"
                and (fact.get("qualified_function") or fact.get("function"))
                == caller
                and fact.get("file_hash") == call_file_hash
                and type(fact.get("line")) is int
                and fact["line"] <= call_line
                for fact in all_facts
            ]
            if not any(preceding_conditions):
                return True
            return _bounded_cfg_assignment_dominates_call(
                all_facts=all_facts,
                function=caller,
                file_hash=call_file_hash,
                assignment=assignment,
                call=call,
            )

        for parameter in relevant_parameters:
            parameter_name = str(parameter.get("name") or "")
            try:
                parameter_position = int(parameter.get("parameter_position"))
            except (TypeError, ValueError):
                record_input_origin(parameter, "parameter_position_unknown")
                continue
            cursor_function = function
            cursor_name = parameter_name
            path_resolved = bool(
                static_path and short_function(static_path[-1])
                == short_function(function)
            )
            if not path_resolved:
                record_input_origin(parameter, "entry_path_unresolved")
                continue
            if len(static_path) > 8:
                record_input_origin(parameter, "entry_path_exceeds_bound")
                continue
            path_failed = ""
            assignment_chain: list[dict[str, object]] = []
            for edge_index in range(len(static_path) - 2, -1, -1):
                caller = str(static_path[edge_index])
                callee = str(static_path[edge_index + 1])
                callee_parameters = [
                    item for item in parameter_facts
                    if (item.get("qualified_function") or item.get("function"))
                    == callee and item.get("name") == cursor_name
                ]
                if len(callee_parameters) != 1:
                    path_failed = "callee_parameter_ambiguous_or_missing"
                    break
                position = callee_parameters[0].get("parameter_position")
                if type(position) is not int or position < 0:
                    path_failed = "callee_parameter_position_unknown"
                    break
                calls = [
                    item for item in all_facts
                    if item.get("kind") == "call"
                    and (item.get("qualified_function") or item.get("function"))
                    == caller
                    and fact_function_identity_matches(item)
                    and short_function(item.get("callee")) == short_function(callee)
                    and isinstance(item.get("arguments"), list)
                    and len(item["arguments"]) > position
                ]
                if len(calls) != 1:
                    path_failed = "caller_callsite_ambiguous_or_missing"
                    break
                call = calls[0]
                expression = str(call["arguments"][position])[:180]
                source_name = _bounded_source_identifier(expression)
                call_argument_bindings.append({
                    "caller": caller,
                    "callee": callee,
                    "parameter": cursor_name,
                    "parameter_position": position,
                    "argument_expression": expression,
                    "file": str(call.get("file") or "")[:240],
                    "line": call.get("line"),
                    "file_hash": str(call.get("file_hash") or ""),
                    "relation": "static_call_argument_binding",
                    "control_status": "not_proven",
                    "source_identifier": source_name or "",
                })
                if source_name is None:
                    path_failed = "caller_argument_expression_unsupported"
                    break
                caller_parameters = [
                    item for item in parameter_facts
                    if (item.get("qualified_function") or item.get("function"))
                    == caller and item.get("name") == source_name
                    and item.get("file_hash") == call.get("file_hash")
                ]
                call_line = call.get("line")
                preceding_assignments = [
                    fact for fact in all_facts
                    if fact.get("kind") == "assignment"
                    and (fact.get("qualified_function") or fact.get("function"))
                    == caller
                    and fact.get("file_hash") == call.get("file_hash")
                    and type(call_line) is int
                    and type(fact.get("line")) is int
                    and fact["line"] < call_line
                    and source_name in flatten_names(fact.get("targets"))
                    and fact_function_identity_matches(fact)
                ]
                if len(caller_parameters) == 1 and not preceding_assignments:
                    cursor_name = source_name
                    cursor_function = caller
                    continue
                if len(preceding_assignments) != 1:
                    path_failed = "caller_assignment_ambiguous_or_control_flow_unknown"
                    break
                assignment = preceding_assignments[0]
                branch_sensitive_assignment = any(
                    fact.get("kind") == "condition"
                    and (fact.get("qualified_function") or fact.get("function"))
                    == caller
                    and fact.get("file_hash") == call.get("file_hash")
                    and type(fact.get("line")) is int
                    and fact["line"] <= call_line
                    for fact in all_facts
                )
                if not caller_assignment_context_is_bounded(
                    caller, call, assignment,
                ):
                    path_failed = "caller_assignment_ambiguous_or_control_flow_unknown"
                    break
                assigned_expression = str(
                    assignment.get("expression") or ""
                )[:180]
                assigned_source_name = _bounded_source_identifier(
                    assigned_expression,
                )
                expression_identifiers = flatten_names(
                    assignment.get("expression_identifiers"),
                )
                assigned_parameters = [
                    item for item in parameter_facts
                    if (item.get("qualified_function") or item.get("function"))
                    == caller and item.get("name") == assigned_source_name
                    and item.get("file_hash") == call.get("file_hash")
                ]
                if (
                    assigned_source_name is None
                    or expression_identifiers != {assigned_source_name}
                    or len(assigned_parameters) != 1
                ):
                    path_failed = "caller_assignment_source_unresolved"
                    break
                raw_indexes = assignment.get("index_expressions")
                normalized_indexes = [
                    {
                        "container": str(item.get("container") or "")[:120],
                        "index": str(item.get("index") or "")[:120],
                        "container_identifiers": sorted(flatten_names(
                            item.get("container_identifiers"),
                        ))[:12],
                        "index_identifiers": sorted(flatten_names(
                            item.get("index_identifiers"),
                        ))[:12],
                        "basis": "native_ast_index_expression",
                    }
                    for item in raw_indexes[:8]
                    if isinstance(item, dict)
                ] if isinstance(raw_indexes, list) else []
                assignment_chain.append({
                    "function": caller,
                    "file": str(assignment.get("file") or "")[:240],
                    "file_hash": str(assignment.get("file_hash") or ""),
                    "line": assignment.get("line"),
                    "targets": sorted(flatten_names(
                        assignment.get("targets"),
                    ))[:12],
                    "expression": assigned_expression,
                    "expression_identifiers": sorted(
                        expression_identifiers,
                    )[:12],
                    "index_expressions": normalized_indexes,
                    "index_expressions_truncated": (
                        assignment.get("index_expressions_truncated") is True
                    ),
                    "basis": (
                        "bounded_cfg_dominance_candidate"
                        if branch_sensitive_assignment
                        else "single_lexical_assignment_candidate"
                    ),
                })
                cursor_name = assigned_source_name
                cursor_function = caller

            if path_failed:
                record_input_origin(
                    parameter, path_failed, assignment_chain=assignment_chain,
                )
                continue
            entry_parameters = [
                item for item in parameter_facts
                if (item.get("qualified_function") or item.get("function"))
                == cursor_function and item.get("name") == cursor_name
            ]
            if len(entry_parameters) == 1:
                status = (
                    "entry_function_assignment_candidate"
                    if assignment_chain else "entry_function_parameter_candidate"
                )
                for assignment in assignment_chain:
                    input_origin_assignments.append({
                        **assignment,
                        "sink_parameter": parameter_name[:120],
                        "sink_parameter_position": parameter_position,
                    })
            else:
                status = "entry_parameter_unresolved"
            record_input_origin(
                parameter,
                status,
                entry_parameter=entry_parameters[0]
                if len(entry_parameters) == 1 else None,
                assignment_chain=assignment_chain,
            )

        input_parameter_candidates = [
            {
                "function": str(
                    item.get("qualified_function") or item.get("function") or ""
                )[:180],
                "name": str(item.get("name") or "")[:120],
                "type": str(item.get("type") or "")[:160],
                "declarator": str(item.get("declarator") or "")[:160],
                "position": item.get("parameter_position"),
                "file": str(item.get("file") or "")[:240],
                "line": item.get("line"),
                "file_hash": str(item.get("file_hash") or ""),
                "source_kind": "function_parameter",
                "external_control": "unknown",
            }
            for item in relevant_parameters
        ]
        payload_offset_projection: dict[str, object] = {
            "schema": "payload-offset-candidates/1",
            "status": "unavailable",
            "reason": "unsupported_sink_or_source_argument",
            "candidates": [],
            "basis": "bounded_same_file_pointer_syntax",
        }
        if ref.callee_name in {"memcpy", "memmove"} and len(arguments) > 1:
            source_expression = str(arguments[1])[:180]
            parsed_source = _bounded_pointer_offset(source_expression)
            if parsed_source is None:
                payload_offset_projection["reason"] = "source_pointer_expression_unsupported"
            else:
                source_name, source_offset = parsed_source
                origins_for_source = [
                    item for item in input_parameter_origins
                    if item.get("function") == function
                    and item.get("name") == source_name
                    and item.get("file_hash") == ref.file_hash
                    and item.get("origin_status") in {
                        "entry_function_parameter_candidate",
                        "entry_function_assignment_candidate",
                    }
                    and isinstance(item.get("entry_parameter"), dict)
                ]
                source_pointer_rebound = _has_prior_pointer_rebind(
                    all_facts=all_facts,
                    function=function,
                    file_hash=ref.file_hash,
                    identifier=source_name,
                    before_or_on_line=ref.line,
                )
                offset_candidates: list[dict[str, object]] = []
                rejected_source_origin = source_pointer_rebound
                for origin in origins_for_source:
                    if source_pointer_rebound:
                        continue
                    source_parameters = [
                        item for item in parameter_facts
                        if (item.get("qualified_function") or item.get("function"))
                        == function
                        and item.get("name") == source_name
                        and item.get("file_hash") == ref.file_hash
                    ]
                    if source_offset and (
                        len(source_parameters) != 1
                        or not _is_bounded_byte_pointer(source_parameters[0])
                    ):
                        rejected_source_origin = True
                        continue
                    entry_parameter = origin["entry_parameter"]
                    if not isinstance(entry_parameter, dict):
                        rejected_source_origin = True
                        continue
                    entry_function = entry_parameter.get("function")
                    entry_name = entry_parameter.get("name")
                    entry_file_hash = entry_parameter.get("file_hash")
                    entry_declarator = entry_parameter.get("declarator")
                    if (
                        not isinstance(entry_function, str)
                        or not isinstance(entry_name, str)
                        or entry_file_hash != ref.file_hash
                        or not isinstance(entry_declarator, str)
                        or ("*" not in entry_declarator and "[" not in entry_declarator)
                    ):
                        rejected_source_origin = True
                        continue

                    cursor_function = function
                    cursor_name = source_name
                    total_offset = source_offset
                    used_assignments: set[int] = set()
                    chain_trace: list[dict[str, object]] = []
                    offset_components: list[dict[str, object]] = []
                    if source_offset:
                        source_parameter = source_parameters[0]
                        offset_components.append({
                            "function": function,
                            "identifier": source_name,
                            "expression": source_expression,
                            "offset": source_offset,
                            "type": source_parameter.get("type"),
                            "declarator": source_parameter.get("declarator"),
                            "file_hash": ref.file_hash,
                            "basis": "byte_parameter_pointer_arithmetic",
                        })
                    resolved = False
                    for _ in range(9):
                        if (
                            cursor_function == entry_function
                            and cursor_name == entry_name
                        ):
                            resolved = True
                            break
                        bindings = [
                            binding for binding in call_argument_bindings
                            if binding.get("callee") == cursor_function
                            and binding.get("parameter") == cursor_name
                        ]
                        if len(bindings) != 1:
                            break
                        binding = bindings[0]
                        if binding.get("file_hash") != ref.file_hash:
                            break
                        parsed_binding = _bounded_pointer_offset(
                            binding.get("argument_expression"),
                        )
                        caller = binding.get("caller")
                        if (
                            parsed_binding is None
                            or not isinstance(caller, str)
                        ):
                            break
                        caller_name, binding_offset = parsed_binding
                        if binding_offset:
                            binding_source_parameters = [
                                item for item in parameter_facts
                                if (item.get("qualified_function") or item.get("function"))
                                == caller
                                and item.get("name") == caller_name
                                and item.get("file_hash") == ref.file_hash
                            ]
                            if (
                                len(binding_source_parameters) != 1
                                or not _is_bounded_byte_pointer(
                                    binding_source_parameters[0],
                                )
                            ):
                                break
                            binding_source_parameter = binding_source_parameters[0]
                            offset_components.append({
                                "function": caller,
                                "identifier": caller_name,
                                "expression": binding.get("argument_expression"),
                                "offset": binding_offset,
                                "type": binding_source_parameter.get("type"),
                                "declarator": binding_source_parameter.get("declarator"),
                                "file_hash": ref.file_hash,
                                "basis": "byte_parameter_pointer_arithmetic",
                            })
                        total_offset += binding_offset
                        chain_trace.append({
                            "kind": "call_argument",
                            "function": caller,
                            "callee": cursor_function,
                            "parameter": cursor_name,
                            "expression": binding.get("argument_expression"),
                            "file_hash": ref.file_hash,
                        })
                        cursor_function = caller
                        cursor_name = caller_name

                        assignment_chain = origin.get("assignment_chain", [])
                        if not isinstance(assignment_chain, list):
                            break
                        matching_assignments = [
                            (index, assignment)
                            for index, assignment in enumerate(assignment_chain)
                            if isinstance(assignment, dict)
                            and assignment.get("function") == cursor_function
                            and assignment.get("file_hash") == ref.file_hash
                            and isinstance(assignment.get("targets"), list)
                            and cursor_name in assignment["targets"]
                        ]
                        if matching_assignments:
                            if len(matching_assignments) != 1:
                                break
                            assignment_index, assignment = matching_assignments[0]
                            if assignment_index in used_assignments:
                                break
                            parsed_assignment = _bounded_pointer_offset(
                                assignment.get("expression"),
                            )
                            if parsed_assignment is None:
                                break
                            assigned_source, assignment_offset = parsed_assignment
                            assigned_source_parameters = [
                                item for item in parameter_facts
                                if (item.get("qualified_function") or item.get("function"))
                                == cursor_function
                                and item.get("name") == assigned_source
                                and item.get("file_hash") == ref.file_hash
                            ]
                            if assignment_offset and (
                                len(assigned_source_parameters) != 1
                                or not _is_bounded_byte_pointer(
                                    assigned_source_parameters[0],
                                )
                            ):
                                break
                            if assignment_offset:
                                assigned_source_parameter = (
                                    assigned_source_parameters[0]
                                )
                                offset_components.append({
                                    "function": cursor_function,
                                    "identifier": assigned_source,
                                    "expression": assignment.get("expression"),
                                    "offset": assignment_offset,
                                    "type": assigned_source_parameter.get("type"),
                                    "declarator": assigned_source_parameter.get(
                                        "declarator",
                                    ),
                                    "file_hash": ref.file_hash,
                                    "basis": "byte_parameter_pointer_arithmetic",
                                })
                            total_offset += assignment_offset
                            used_assignments.add(assignment_index)
                            chain_trace.append({
                                "kind": "assignment",
                                "function": cursor_function,
                                "target": cursor_name,
                                "expression": assignment.get("expression"),
                                "file_hash": ref.file_hash,
                            })
                            cursor_name = assigned_source
                    if not resolved:
                        rejected_source_origin = True
                        continue
                    assignment_chain = origin.get("assignment_chain", [])
                    if (
                        not isinstance(assignment_chain, list)
                        or len(used_assignments) != len(assignment_chain)
                    ):
                        rejected_source_origin = True
                        continue
                    offset_candidates.append({
                        "status": "bounded_syntax_candidate",
                        "callsite_function": function,
                        "callsite_source_identifier": source_name,
                        "source_expression": source_expression,
                        "entry_parameter": entry_parameter,
                        "entry_type": entry_parameter.get("type"),
                        "offset": total_offset,
                        "offset_components": offset_components[:16],
                        "file_hash": ref.file_hash,
                        "trace": chain_trace[:16],
                    })
                payload_offset_projection.update({
                    "status": (
                        "available" if len(offset_candidates) == 1 else
                        "ambiguous" if len(offset_candidates) > 1 else
                        "unavailable"
                    ),
                    "reason": (
                        "" if len(offset_candidates) == 1 else
                        "source_origin_ambiguous" if len(offset_candidates) > 1 else
                        "source_pointer_reassigned_before_callsite"
                        if source_pointer_rebound else
                        "source_origin_chain_unresolved"
                        if rejected_source_origin or origins_for_source else
                        "source_origin_missing"
                    ),
                    "source_argument_position": 1,
                    "candidates": offset_candidates[:4],
                })
        visible_facts = unique[:limit]
        source_assignments = [
            {
                "file": item["file"],
                "line": item["line"],
                "function": item["function"],
                "file_hash": item["file_hash"],
                "targets": item["targets"],
                "expression": item["text"],
                "index_expressions": item.get("index_expressions", []),
                "index_expressions_truncated": item.get(
                    "index_expressions_truncated", False,
                ),
                "basis": "bounded_lexical_assignment_slice",
            }
            for item in visible_facts
            if item.get("kind") == "assignment"
            and set(item.get("targets", ())) & length_value_variables
        ][:8]
        argument_source_assignments = [
            {
                "file": item["file"],
                "line": item["line"],
                "function": item["function"],
                "file_hash": item["file_hash"],
                "targets": item["targets"],
                "expression": item["expression"],
                "index_expressions": item["index_expressions"],
                "index_expressions_truncated": item[
                    "index_expressions_truncated"
                ],
                "sink_parameter": item["sink_parameter"],
                "sink_parameter_position": item["sink_parameter_position"],
                "basis": "bounded_call_argument_source_assignment",
            }
            for item in input_origin_assignments[:8]
        ]
        source_assignments = [
            *source_assignments,
            *argument_source_assignments,
        ][:16]
        boundary_comparisons: list[dict[str, object]] = []
        for item in visible_facts:
            if item.get("kind") != "condition":
                continue
            for comparison in item.get("comparisons", ()):
                if (
                    not isinstance(comparison, dict)
                    or not comparison.get("size_argument_identifier_overlap")
                ):
                    continue
                boundary_comparisons.append({
                    "file": item["file"],
                    "line": item["line"],
                    "function": item["function"],
                    "file_hash": item["file_hash"],
                    "condition": item["text"],
                    **comparison,
                })
                if len(boundary_comparisons) >= 8:
                    break
            if len(boundary_comparisons) >= 8:
                break
        destination_declarations = [
            {
                "name": item["name"],
                "declared_size": item["declared_size"],
                "declared_capacity_literal": item["declared_capacity_literal"],
                "file": item["file"],
                "line": item["line"],
                "function": item["function"],
                "file_hash": item["file_hash"],
                "relation": item["relation"],
                "basis": item["capacity_basis"],
            }
            for item in visible_facts
            if item.get("kind") == "array_declaration"
            and item.get("sink_destination_match") is True
        ][:8]
        input_extent_projection = _project_input_extent_candidates(
            source_assignments=source_assignments,
            input_parameter_origins=input_parameter_origins,
            parameter_facts=parameter_facts,
            all_facts=all_facts,
            size_variables=size_variables,
            entry_path=static_path,
            file_hash=ref.file_hash,
            source_snapshot_id=self.source_snapshot_id,
            callsite_id=ref.stable_callsite_id,
        )
        state_lifecycle_projection = _project_state_lifecycle_candidates(
            local_facts=local,
            function=function,
            file_hash=ref.file_hash,
            callsite_line=ref.line,
            source_snapshot_id=self.source_snapshot_id,
            callsite_id=ref.stable_callsite_id,
            related_identifiers=(size_variables | destination_variables),
        )

        control_flow_projection: dict[str, object] = {
            "schema": "callsite-control-flow/1",
            "status": "unavailable",
            "reason": "native_cfg_missing",
            "basis": "native_statement_cfg/1",
            "source_snapshot_id": self.source_snapshot_id,
            "callsite_id": ref.stable_callsite_id,
            "candidates": [],
            "limitations": [
                "statement CFG is an approximate syntax graph, not compiler CFG",
                "branch reachability does not prove condition polarity, taint, or runtime reachability",
            ],
        }
        manifests = [item for item in local if item.get("kind") == "cfg_manifest"]
        if len(manifests) != 1:
            control_flow_projection["reason"] = (
                "native_cfg_manifest_ambiguous" if manifests
                else "native_cfg_missing"
            )
        else:
            manifest = manifests[0]
            unsupported = manifest.get("unsupported_node_types")
            unsupported_types = (
                [item for item in unsupported if isinstance(item, str)]
                if isinstance(unsupported, list) else []
            )
            if manifest.get("truncated") is True:
                control_flow_projection["status"] = "unavailable"
                control_flow_projection["reason"] = "native_cfg_truncated"
            elif unsupported_types:
                control_flow_projection["status"] = "unavailable"
                control_flow_projection["reason"] = "unsupported_control_construct"
                control_flow_projection["unsupported_node_types"] = unsupported_types[:16]
            else:
                cfg_nodes = [item for item in local if item.get("kind") == "cfg_node"]
                cfg_edges = [item for item in local if item.get("kind") == "cfg_edge"]
                node_count = manifest.get("node_count")
                edge_count = manifest.get("edge_count")
                if (
                    type(node_count) is not int or type(edge_count) is not int
                    or not 1 <= node_count <= 256 or not 0 <= edge_count <= 512
                    or len(cfg_nodes) != node_count or len(cfg_edges) != edge_count
                ):
                    control_flow_projection["reason"] = "native_cfg_shape_invalid"
                else:
                    nodes_by_id: dict[str, dict[str, Any]] = {}
                    invalid_nodes = False
                    for item in cfg_nodes:
                        node_id = item.get("node_id")
                        line = item.get("line")
                        if (
                            not isinstance(node_id, str)
                            or re.fullmatch(r"cfg-[1-9][0-9]{0,5}", node_id) is None
                            or node_id in nodes_by_id
                            or type(line) is not int or line < 1
                            or not isinstance(item.get("node_type"), str)
                            or not isinstance(item.get("text"), str)
                        ):
                            invalid_nodes = True
                            break
                        nodes_by_id[node_id] = item
                    valid_edge_kinds = {"next", "true", "false", "back", "return"}
                    adjacency: dict[str, list[str]] = {}
                    typed_edges: dict[str, list[dict[str, str]]] = {}
                    invalid_edges = False
                    if not invalid_nodes:
                        for item in cfg_edges:
                            source = item.get("source")
                            target = item.get("target")
                            edge_kind = item.get("edge_kind")
                            if (
                                not isinstance(source, str)
                                or not isinstance(target, str)
                                or source not in nodes_by_id or target not in nodes_by_id
                                or not isinstance(edge_kind, str)
                                or edge_kind not in valid_edge_kinds
                            ):
                                invalid_edges = True
                                break
                            adjacency.setdefault(source, []).append(target)
                            typed_edges.setdefault(source, []).append({
                                "target": target, "kind": edge_kind,
                            })
                    entry_nodes = [
                        node_id for node_id, item in nodes_by_id.items()
                        if item.get("node_type") == "entry"
                    ]
                    sink_nodes = [
                        node_id for node_id, item in nodes_by_id.items()
                        if item.get("line") == ref.line
                        and re.search(
                            rf"(?<![A-Za-z0-9_]){re.escape(ref.callee_name)}(?![A-Za-z0-9_])",
                            str(item.get("text") or ""),
                        )
                    ]
                    if invalid_nodes or invalid_edges:
                        control_flow_projection["reason"] = "native_cfg_shape_invalid"
                    elif len(entry_nodes) != 1:
                        control_flow_projection["reason"] = "native_cfg_entry_ambiguous"
                    elif len(sink_nodes) != 1:
                        control_flow_projection["reason"] = (
                            "native_cfg_sink_ambiguous" if sink_nodes
                            else "native_cfg_sink_node_unresolved"
                        )
                    else:
                        entry_id = entry_nodes[0]
                        sink_id = sink_nodes[0]
                        adjacency_tuple = {
                            key: tuple(value) for key, value in adjacency.items()
                        }
                        condition_candidates: list[dict[str, object]] = []
                        state_condition_keys = {
                            (
                                item.get("condition_line"),
                                item.get("condition_expression"),
                            )
                            for item in state_lifecycle_projection.get(
                                "state_write_guard_candidates", [],
                            )
                            if isinstance(item, dict)
                        }
                        related_condition_map: dict[
                            tuple[object, object], dict[str, Any]
                        ] = {}
                        for fact in local:
                            if fact.get("kind") != "condition":
                                continue
                            key = (
                                fact.get("line"),
                                str(fact.get("expression") or fact.get("text") or "").strip(),
                            )
                            if key in state_condition_keys:
                                related_condition_map[key] = fact
                        for fact in selected:
                            if fact.get("kind") != "condition":
                                continue
                            key = (
                                fact.get("line"),
                                str(fact.get("expression") or fact.get("text") or "").strip(),
                            )
                            related_condition_map.setdefault(key, fact)
                        related_conditions = sorted(
                            related_condition_map.values(),
                            key=lambda fact: (
                                int(fact.get("line") or 0),
                                str(fact.get("expression") or ""),
                            ),
                        )[:8]
                        for condition in related_conditions[:8]:
                            condition_text = str(
                                condition.get("expression") or condition.get("text") or ""
                            ).strip()
                            condition_nodes = [
                                node_id for node_id, item in nodes_by_id.items()
                                if item.get("node_type") in {"condition", "loop_condition"}
                                and item.get("line") == condition.get("line")
                                and str(item.get("text") or "").strip() == condition_text
                            ]
                            if len(condition_nodes) != 1:
                                condition_candidates.append({
                                    "status": "unresolved_condition_node",
                                    "condition_line": condition.get("line"),
                                    "condition": condition_text[:240],
                                })
                                continue
                            condition_id = condition_nodes[0]
                            branches = typed_edges.get(condition_id, [])
                            true_edges = [
                                edge for edge in branches if edge["kind"] == "true"
                            ]
                            false_edges = [
                                edge for edge in branches if edge["kind"] == "false"
                            ]
                            if len(true_edges) != 1 or len(false_edges) != 1:
                                condition_candidates.append({
                                    "status": "unresolved_branch_edges",
                                    "condition_line": condition.get("line"),
                                    "condition": condition_text[:240],
                                })
                                continue
                            condition_candidates.append({
                                "status": "bounded_syntax_candidate",
                                "condition_line": condition.get("line"),
                                "condition": condition_text[:240],
                                "comparisons": condition.get("comparisons", [])[:8]
                                if isinstance(condition.get("comparisons"), list) else [],
                                "true_branch_reaches_sink": _cfg_reaches(
                                    adjacency_tuple, true_edges[0]["target"], sink_id,
                                ),
                                "false_branch_reaches_sink": _cfg_reaches(
                                    adjacency_tuple, false_edges[0]["target"], sink_id,
                                ),
                                "entry_reaches_condition": _cfg_reaches(
                                    adjacency_tuple, entry_id, condition_id,
                                ),
                                "entry_reaches_sink_without_condition": _cfg_reaches(
                                    adjacency_tuple, entry_id, sink_id,
                                    forbidden=frozenset({condition_id}),
                                ),
                                "condition_cfg_node_id": condition_id,
                                "sink_cfg_node_id": sink_id,
                            })
                        resolved_candidates = [
                            item for item in condition_candidates
                            if item.get("status") == "bounded_syntax_candidate"
                        ]
                        control_flow_projection.update({
                            "status": (
                                "available" if resolved_candidates else
                                "unavailable" if condition_candidates else
                                "no_related_conditions"
                            ),
                            "reason": (
                                "" if resolved_candidates else
                                "cfg_condition_relation_unresolved"
                                if condition_candidates else
                                "no_related_cfg_conditions"
                            ),
                            "entry_cfg_node_id": entry_id,
                            "sink_cfg_node_id": sink_id,
                            "node_count": node_count,
                            "edge_count": edge_count,
                            "candidates": condition_candidates,
                        })
        state_guard_keys = {
            (
                item.get("condition_line"),
                item.get("condition_expression"),
            )
            for item in state_lifecycle_projection.get(
                "state_write_guard_candidates", [],
            )
            if isinstance(item, dict)
        }
        state_cfg_candidates = [
            item for item in control_flow_projection.get("candidates", [])
            if isinstance(item, dict)
            and (
                item.get("condition_line"), item.get("condition"),
            ) in state_guard_keys
        ]
        state_lifecycle_projection["guard_control_flow_status"] = (
            "available"
            if any(
                item.get("status") == "bounded_syntax_candidate"
                for item in state_cfg_candidates
            )
            else "unavailable"
        )
        state_lifecycle_projection["guard_control_flow_reason"] = (
            "" if state_lifecycle_projection["guard_control_flow_status"] == "available"
            else str(control_flow_projection.get("reason") or "state_guard_not_mapped_to_cfg")
        )
        state_lifecycle_projection["guard_control_flow_candidates"] = (
            state_cfg_candidates[:8]
        )
        state_candidates = state_lifecycle_projection.get(
            "state_write_guard_candidates", [],
        )
        if isinstance(state_candidates, list):
            for candidate in state_candidates:
                if not isinstance(candidate, dict):
                    continue
                matches = [
                    item for item in state_cfg_candidates
                    if item.get("condition_line") == candidate.get("condition_line")
                    and item.get("condition") == candidate.get("condition_expression")
                ]
                candidate["condition_to_sink_control_flow"] = (
                    matches[0] if len(matches) == 1 else {
                        "status": "unavailable",
                        "reason": (
                            "ambiguous_state_guard_cfg" if matches else
                            state_lifecycle_projection["guard_control_flow_reason"]
                        ),
                        "condition_line": candidate.get("condition_line"),
                    }
                )
        length_semantics_status = (
            "connected"
            if (
                size_arguments and source_assignments
                and boundary_comparisons and destination_declarations
            )
            else "partial"
            if (
                size_arguments or source_assignments
                or boundary_comparisons or destination_declarations
            )
            else "unavailable"
        )
        length_semantics = {
            "schema": "length-semantics-candidates/1",
            "status": length_semantics_status,
            "size_arguments": size_arguments[:8],
            "source_assignments": source_assignments,
            "boundary_comparisons": boundary_comparisons,
            "destination_declarations": destination_declarations,
            "input_parameter_candidates": input_parameter_candidates,
            "input_parameter_origins": input_parameter_origins,
            "input_origin_assignments": input_origin_assignments[:16],
            "payload_offset_projection": payload_offset_projection,
            "input_extent_projection": input_extent_projection,
            "input_origin_statuses": sorted(set(input_origin_statuses)),
            "entry_to_callsite_path": list(static_path),
            "control_flow": "not_proven",
            "control_flow_projection_status": str(
                control_flow_projection.get("status") or "unavailable"
            ),
            "external_control": "unknown",
            "claim_status": "syntactic_candidates_only",
            "truncated": len(unique) > limit,
            "source_snapshot_id": self.source_snapshot_id,
            "callsite_id": ref.stable_callsite_id,
            "limitations": [
                "callee argument roles use unverified name conventions",
                "lexical assignments do not prove reaching definitions or taint",
                "comparison and CFG candidates do not prove branch polarity or guard dominance",
                "simplified statement CFG does not prove compiler control flow or runtime reachability",
                "array capacity is concrete only for a literal local array declarator",
                "static call bindings do not prove runtime reachability",
                "caller assignments require one same-file source assignment; "
                "branches need complete CFG evidence that the assignment "
                "reaches and dominates the call, and remain unproven candidates",
                "payload offsets are syntax-only sums along one bounded pointer argument chain",
                "input extent comparisons do not prove the guard reaches or protects the field read",
            ],
        }

        base.update({
            "status": "available" if unique else "no_related_facts",
            "reason": "" if unique else "no_bounded_same_function_relation",
            "parser": self.parser,
            "callsite": {
                "file": ref.file, "line": ref.line, "column": ref.column,
                "callee": ref.callee_name, "function": function,
                "file_hash": ref.file_hash,
            },
            "size_arguments": size_arguments,
            "sink_arguments": sink_arguments,
            "tracking_identifiers": sorted(tracked)[:24],
            "entry_to_callsite_path": list(static_path),
            "input_parameter_candidates": input_parameter_candidates,
            "call_argument_bindings": call_argument_bindings[:16],
            "input_origin_statuses": sorted(set(input_origin_statuses)),
            "length_semantics": length_semantics,
            "control_flow_projection": control_flow_projection,
            "state_lifecycle_projection": state_lifecycle_projection,
            "facts": visible_facts,
            "truncated": len(unique) > limit,
            "limitations": [
                "syntactic identifiers do not prove attacker control",
                "assignment slice is lexical and not path-sensitive",
                "CFG branch paths do not prove guard dominance; they are bounded syntax candidates",
                "indirect calls, aliases, macros, and interprocedural data flow may be unresolved",
            ],
        })
        return base


def build_program_index(
    *,
    source_snapshot_id: str,
    declared_entries: Iterable[TargetRef] = (),
    call_sites: Iterable[TargetRef] = (),
    parser: str = "unknown",
    limitations: Iterable[str] = (),
    function_ranges: Iterable[SourceFunctionRange] = (),
    source_facts: Iterable[dict[str, Any]] = (),
) -> ProgramIndex:
    """Assemble one index from already-built refs under one snapshot id.

    Both populations are registered into a single
    :class:`CallSiteRegistry`. Declared entries carry ``line=None`` and
    therefore never answer a ``file:line`` lookup.
    """
    registry = CallSiteRegistry()
    declared = tuple(declared_entries)
    sites = tuple(call_sites)
    for ref in (*declared, *sites):
        registry.register(ref)
    return ProgramIndex(
        source_snapshot_id=source_snapshot_id,
        registry=registry,
        declared_entries=declared,
        call_sites=sites,
        parser=parser,
        limitations=tuple(limitations),
        function_ranges=tuple(function_ranges),
        source_facts=(
            source_facts if isinstance(source_facts, tuple)
            else tuple(source_facts)
        ),
    )


def index_digest(index: ProgramIndex) -> str:
    """Stable digest of the index identity a reachability summary was built on.

    The digest covers exactly the facts the classification depends on --
    ``source_snapshot_id``, ``parser`` and the sorted stable callsite ids --
    so it is order independent and changes when any of those change. It is
    never used as a vulnerability or evidence identity.
    """
    payload = {
        "source_snapshot_id": index.source_snapshot_id,
        "parser": index.parser,
        "callsite_ids": sorted(ref.stable_callsite_id for ref in index.call_sites),
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _summarize_index(
    index: ProgramIndex,
    *,
    dangerous: set[str],
    program_map: object | None,
    covered: set[str] | None = None,
) -> ReachabilitySummary:
    """Build the reachability summary bound to the *current* index digest.

    When the call graph is unavailable (cache without a ProgramMap), the
    honest result is ``unknown`` for every sink -- never a fabricated
    classification.
    """
    from vulnagent.research.reachability import (
        ReachabilitySummary,
        summarize_reachability,
    )

    digest = index_digest(index)
    unattributed = sum(1 for ref in index.call_sites if not ref.path_resolved)
    if program_map is None:
        return ReachabilitySummary(
            status="unknown",
            unknown_sinks=tuple(sorted(dangerous)),
            reason="program map unavailable; no call graph to classify",
            sink_count=len(dangerous),
            unattributed_callsites=unattributed,
            index_digest=digest,
        )
    return summarize_reachability(
        program_map,
        set(dangerous),
        covered=covered,
        unattributed_callsites=unattributed,
        index_digest=digest,
    )


def ensure_reachability(
    index: ProgramIndex,
    *,
    program_map: object | None = None,
    sinks: set[str] | None = None,
    covered: set[str] | None = None,
) -> ProgramIndex:
    """Return an index whose reachability summary matches its current digest.

    Cache reuse MUST go through this function. A summary is reused only when
    its ``index_digest`` still equals :func:`index_digest`; otherwise it is
    recomputed against the current index identity. Recomputation needs the
    call graph, so a cache without ``program_map`` degrades to an explicit
    ``unknown`` summary instead of guessing.
    """
    existing = index.reachability
    digest = index_digest(index)
    if existing is not None and existing.index_digest == digest:
        return index

    from vulnagent.research.hypothesis_generator import DANGEROUS

    dangerous = set(sinks) if sinks is not None else set(DANGEROUS)
    return replace(
        index,
        reachability=_summarize_index(
            index,
            dangerous=dangerous,
            program_map=program_map,
            covered=covered,
        ),
    )


def ensure_taint(
    index: ProgramIndex,
    *,
    caps: TaintCaps | None = None,
    program_map: object | None = None,
) -> ProgramIndex:
    """Return an index whose taint summary matches its current identity.

    Cache reuse MUST go through this function (mirrors
    :func:`ensure_reachability`). The cached summary is valid while its
    ``taint_digest`` still equals :func:`taint_digest_for` under the requested
    caps; otherwise it is recomputed. After ``source_facts`` has been released,
    recomputation without raw facts degrades to an explicit ``unavailable``
    instead of silently reusing a stale summary or guessing.
    """
    from vulnagent.research.taint import (
        TaintCaps,
        build_taint_summary,
        taint_digest_for,
    )

    active_caps = caps if isinstance(caps, TaintCaps) else TaintCaps()
    existing = index.taint
    if (
        existing is not None
        and existing.taint_digest == taint_digest_for(index, active_caps)
    ):
        return index
    return replace(
        index,
        taint=build_taint_summary(
            index, program_map=program_map, caps=active_caps,
        ),
    )


def index_from_ingest_and_map(
    ingest_result: object | None = None,
    program_map: object | None = None,
    *,
    dangerous_names: set[str] | None = None,
    source_snapshot_id: str | None = None,
    taint_caps: TaintCaps | None = None,
    taint_entry_names: object | None = None,
    taint_scope_files: object | None = None,
    taint_macro_reads: object | None = None,
) -> ProgramIndex:
    """Fold the ingest result (declared entries) and a ProgramMap (AST call
    facts) into ONE index under ONE snapshot identity.

    Args:
        ingest_result: a ``TargetIngestResult`` (its registry holds the
            header declarations). May be ``None`` when only the AST map is
            available.
        program_map: a ``ProgramMap``; its ``call_facts`` drive the real call
            sites. May be ``None``.
        dangerous_names: the call surface to extract from the map; defaults to
            the research ``DANGEROUS`` set.
        source_snapshot_id: explicit unified identity. When omitted it is taken
            from the ProgramMap snapshot, else from the ingest spec.
        taint_entry_names: AUD-18 explicit entry population (target/format
            knowledge carried by the request). Normalized and frozen into
            ``taint_entry_basis``; empty/absent keeps the historical fallback.
        taint_scope_files: AUD-18 explicit source-file scope (the format source
            files the request declares). ``None`` means "no scope requested";
            a requested scope is frozen into ``taint_scope_files`` and only
            functions defined in those files produce taint facts/paths.
        taint_macro_reads: AUD-20 configured macro-read names (profile data:
            a macro whose call reads its first argument). ``None``/empty keeps
            the historical sink surface; a non-empty list is normalized and
            frozen into ``taint_macro_reads`` before the projection.

    The declared-entry refs are re-derived under the unified snapshot id so
    both populations share one identity. Indirect entry->callsite paths stay
    :data:`~vulnagent.research.target_ref.UNRESOLVED_PATH`.
    """
    from vulnagent.research.call_site import extract_call_sites
    from vulnagent.research.hypothesis_generator import (
        DANGEROUS,
        _is_product_callsite_path,
    )
    from vulnagent.research.sink_catalog import DANGEROUS_SINKS
    from vulnagent.research.taint import normalize_taint_macro_reads

    dangerous = dangerous_names or DANGEROUS
    # AUD-20: the call-site registry is the only source of ``file:line``
    # identities for taint sinks. Its historical surface (write/exec +
    # reachability leads) therefore withheld ``read``-tier sinks and configured
    # macro reads: their parser facts existed but the taint resolver could
    # never bind them, so no path could be emitted. We widen ONLY the
    # extraction surface here; ``dangerous`` (reachability classification and
    # lead ranking) stays unchanged.
    taint_surface = set(dangerous) | {sink.name for sink in DANGEROUS_SINKS}
    taint_surface |= set(normalize_taint_macro_reads(taint_macro_reads))

    # 1. Unified snapshot identity: explicit > ProgramMap > ingest spec.
    unified_id = source_snapshot_id or ""
    if not unified_id and program_map is not None:
        unified_id = program_map.snapshot.snapshot_id
    if not unified_id and ingest_result is not None:
        unified_id = ingest_result.spec.source_snapshot_id
    if not unified_id:
        unified_id = "snap-unknown"

    # 2. Declared entries (header declarations) re-bound to the unified id.
    declared: list[TargetRef] = []
    if ingest_result is not None:
        for ref in ingest_result.registry.all_refs():
            declared.append(_rebind_snapshot(ref, unified_id))

    # 3. Resolve only positive paths witnessed by the existing static graph.
    roots = _entry_roots(program_map, declared) if program_map is not None else {}

    # 4. Real AST call sites from the ProgramMap.
    sites: list[TargetRef] = []
    if program_map is not None:
        unresolved_occurrences: dict[tuple[str, str, str, str], int] = {}
        for cs in extract_call_sites(program_map, taint_surface):
            entry_api, path = ("", ())
            if cs.resolution_status == "resolved":
                entry_api, path = _entry_path(
                    program_map, roots, cs.enclosing_symbol)
            ref = cs.to_target_ref(
                entry_api=entry_api,
                entry_to_callsite_path=path,
            )
            occurrence = 0
            if ref.line is None:
                key = (ref.file, ref.file_hash, ref.enclosing_function, ref.callee_name)
                occurrence = unresolved_occurrences.get(key, 0) + 1
                unresolved_occurrences[key] = occurrence
            sites.append(_rebind_callsite_snapshot(
                ref, unified_id, occurrence=occurrence,
            ))

    index = build_program_index(
        source_snapshot_id=unified_id,
        declared_entries=declared,
        call_sites=sites,
        parser=(str(getattr(program_map, "parser_version", "unknown"))
                if program_map is not None else "unavailable"),
        function_ranges=tuple(
            SourceFunctionRange(
                name=str(getattr(symbol, "name", "")),
                qualified_name=str(getattr(symbol, "qualified_name", "")),
                kind=str(getattr(symbol, "kind", "")),
                file=str(getattr(symbol, "file", "")),
                line_start=int(getattr(symbol, "line_start", 0) or 0),
                line_end=int(getattr(symbol, "line_end", 0) or 0),
                file_hash=str(getattr(symbol, "file_hash", "")),
                completeness=str(getattr(symbol, "completeness", "unknown")),
            )
            for symbol in tuple(getattr(program_map, "symbols", ()) or ())
            if str(getattr(symbol, "kind", "")) in {"function", "method"}
        ),
        source_facts=tuple(getattr(program_map, "call_facts", ()) or ()),
        limitations=tuple(
            str(item) for item in (
                tuple(getattr(getattr(program_map, "snapshot", None), "parse_errors", ()) or ())
                + tuple(getattr(program_map, "truncated_paths", ()) or ())
                + tuple(getattr(program_map, "unresolved_paths", ()) or ())
            )
        ) if program_map is not None else (),
    )
    # Q3: compute the reachability projection once, on the same dangerous
    # surface used to extract the call sites, and freeze it into the index.
    # Every cache consumer must go through ``ensure_reachability``.
    index = replace(
        index,
        reachability=_summarize_index(
            index,
            dangerous=set(dangerous),
            program_map=program_map,
        ),
    )
    # AUD-15 T5: the cross-procedure taint projection must be computed HERE,
    # while ``source_facts`` is still on the index. Computing it after the
    # final ``source_facts=()`` replace would see no facts and make every
    # production index report ``unavailable`` (see the guard test in
    # ``tests/research/test_taint_index_wiring.py``).
    from vulnagent.research.taint import (
        build_taint_summary,
        normalize_taint_entry_names,
        normalize_taint_macro_reads,
        normalize_taint_scope_files,
    )

    basis = normalize_taint_entry_names(taint_entry_names)
    if basis:
        # AUD-18: the explicit entry set is frozen BEFORE the projection so the
        # same construction call both taints it and records its identity; there
        # is no "rebuild later with a different entry set" path.
        index = replace(index, taint_entry_basis=basis)
    if taint_scope_files is not None:
        scope = normalize_taint_scope_files(taint_scope_files)
        if scope:
            # Freeze the scope for the same reason as the basis. An explicitly
            # empty scope is NOT frozen (it would look like "no scope"); it is
            # passed through so ``build_taint_summary`` fail-closes it.
            index = replace(index, taint_scope_files=scope)
    macro_names = normalize_taint_macro_reads(taint_macro_reads)
    if macro_names:
        # AUD-20: the configured macro surface must be part of the frozen
        # identity BEFORE tainting, so ``taint_digest_for`` re-derives it.
        index = replace(index, taint_macro_reads=macro_names)
    index = replace(
        index,
        taint=build_taint_summary(
            index, program_map=program_map, caps=taint_caps,
            scope_files=taint_scope_files,
        ),
    )
    if program_map is None or not index.source_facts:
        return index

    # Precompute only the bounded lead population. Keeping every parser fact
    # through a multi-hour campaign wastes memory; the formal hypothesis set
    # is capped at eight and these first 16 ranked contexts cover that set with
    # a margin while making truncation explicit.
    ranked_context_refs = []
    declared_names = set(index.entry_api_names)
    for ref in index.call_sites:
        if (
            ref.callee_name.casefold() not in dangerous
            or not _is_product_callsite_path(ref.file)
        ):
            continue
        if ref.path_resolved:
            rank = 0
        elif ref.enclosing_function in declared_names:
            rank = 1
        else:
            rank = 2
        ranked_context_refs.append((rank, ref))
    ranked_context_refs.sort(
        key=lambda item: (
            item[0], item[1].file, item[1].line or 0,
            item[1].column if item[1].column is not None else -1,
        )
    )
    context_cap = 16
    semantic_contexts = {
        ref.stable_callsite_id: index.semantic_context_for_callsite(
            ref.stable_callsite_id,
        )
        for _, ref in ranked_context_refs[:context_cap]
        if ref.stable_callsite_id
    }
    return replace(
        index,
        source_facts=(),
        semantic_contexts=semantic_contexts,
        semantic_contexts_truncated=len(ranked_context_refs) > context_cap,
    )
