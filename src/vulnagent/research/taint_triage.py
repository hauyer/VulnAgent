"""AUD-21: deterministic read-only triage view over the frozen taint projection.

The projection (``TaintSummary.paths``) stays authoritative and untouched: this
module only *classifies* paths into a human-reviewable lead view. A suppressed
path is never deleted — it keeps its ``path_id`` and is listed with a fixed
reason, so a text hit stays visible in two places.

Fixed rules (see ``.trae/specs/AUD-21-taint-read-triage/spec.md``):

* ``redundant_fanout`` -- two paths share the same source identity and the same
  sink location; one representative is kept, the rest are folded. This is
  redundancy removal, not evidence removal.
* ``deep_global_chain`` -- a ``read``-tier path with ``confidence="low"`` (a
  global/indirect hop) and at least :data:`DEEP_CHAIN_MIN_EDGES` call edges.
  Such a path expresses "the whole object is tainted", not a direct source ->
  sink relation, so it is demoted (not deleted).

Fail-closed: a summary that is not ``path_found`` yields ``not_applicable`` and
an explicitly empty view. An empty view must never be read as "no lead".

AUD-22 adds an ordering only (``.trae/specs/AUD-22-taint-lead-ranking/spec.md``):
leads keep the same location set, but are sorted by a fully reproducible key
(tier, danger, source controllability, cross-function distance, breadth, path
length, then location identity). No path is removed or hidden, and
``taint.py`` is untouched.

AUD-23 adds a *read-only annotation* (``.trae/specs/AUD-23-capacity-facts/spec.md``):
when a :class:`CapacityFactIndex` is injected, every lead also carries a
``capacity_state`` / ``capacity_evidence`` pair derived from source-text
facts (array and heap capacities, exact-width bounds, explicit comparisons).
The annotation never deletes, demotes or reorders a lead: lead membership, order
and counts stay identical to the AUD-22 view.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Any

from vulnagent.research.taint import TaintPath, TaintSummary

__all__ = [
    "STATUS_TRIAGED",
    "STATUS_TRIAGED_PARTIAL",
    "STATUS_NOT_APPLICABLE",
    "REASON_REDUNDANT_FANOUT",
    "REASON_DEEP_GLOBAL_CHAIN",
    "DEEP_CHAIN_MIN_EDGES",
    "MAX_TRIAGE_LEADS",
    "MAX_TRIAGE_SUPPRESSED_PER_REASON",
    "DANGER_RANK",
    "SOURCE_RANK",
    "RANKING_KEY_FIELDS",
    "TriageLead",
    "TriageLocation",
    "TriageSuppressed",
    "TriageReport",
    "cross_function_edges",
    "triage_taint_paths",
]

STATUS_TRIAGED = "triaged"
STATUS_TRIAGED_PARTIAL = "triaged_partial"
STATUS_NOT_APPLICABLE = "not_applicable"

#: Fixed reason codes (free text is forbidden).
REASON_REDUNDANT_FANOUT = "redundant_fanout"
REASON_DEEP_GLOBAL_CHAIN = "deep_global_chain"

#: Spec-frozen threshold: ``confidence="low"`` plus at least this many call
#: edges means the path is a whole-object propagation closure, not a direct
#: data relation. Changing it requires a new spec revision, not a code edit.
DEEP_CHAIN_MIN_EDGES = 8

#: Bounded view sizes. Totals stay authoritative in the counters; a truncated
#: view always says so.
MAX_TRIAGE_LEADS = 4096
MAX_TRIAGE_SUPPRESSED_PER_REASON = 20

_TIER_RANK: dict[str, int] = {"write": 0, "exec": 1, "leak": 2, "read": 3}
_CONFIDENCE_RANK: dict[str, int] = {"medium": 0, "low": 1}

#: AUD-22 fixed hazard order inside a tier (spec §3.2). Free text is not used:
#: an unknown subtype always sorts after every known one.
DANGER_RANK: dict[str, dict[str, int]] = {
    "write": {
        "memcpy_dst": 0,
        "use_after_free": 1,
        "str_write": 2,
        "array_index_write": 3,
        "alloc_size": 4,
    },
    "exec": {"command_exec": 0, "path_traversal": 1, "privilege_change": 2},
    "leak": {"format_string": 0},
    "read": {"array_index_read": 0, "macro_read": 1, "lib_read": 2},
}

#: AUD-22 source controllability (spec §3.2): a length/count parameter selects
#: the offset directly; a buffer parameter only supplies content.
SOURCE_RANK: dict[str, int] = {"entry_param_length": 0, "entry_param_buffer": 1}

#: Fields of the frozen ordering key, in precedence order (spec §4).
RANKING_KEY_FIELDS: tuple[str, ...] = (
    "tier_rank",
    "danger_rank",
    "source_rank",
    "min_cross_function_edges",
    "-source_count",
    "min_path_len",
    "file",
    "line",
    "function",
    "subtype",
    "tier",
)


@dataclass(frozen=True, slots=True)
class TriageLead:
    """One sink location that still carries at least one surviving path."""

    file: str
    line: int
    function: str
    subtype: str
    tier: str
    representative_path_id: str
    confidence: str
    max_path_len: int
    source_count: int
    path_count: int
    suppressed_path_count: int
    sources: tuple[str, ...]
    field: str
    #: AUD-22 ordering facts (all recomputable from the frozen paths).
    rank: int = 0
    danger_rank: int = 9
    source_rank: int = 2
    source_kinds: tuple[str, ...] = ()
    min_cross_function_edges: int = 0
    min_path_len: int = 0
    cwe: str = ""
    driven_by: str = ""
    #: AUD-23 capacity annotation (empty when no index was injected).
    capacity_state: str = ""
    capacity_evidence: str = ""
    capacity_object: str = ""
    capacity_expr: str = ""
    capacity_note: str = ""


@dataclass(frozen=True, slots=True)
class TriageLocation:
    """A sink location whose every path was demoted."""

    file: str
    line: int
    function: str
    subtype: str
    tier: str
    path_count: int
    source_count: int
    reason: str


@dataclass(frozen=True, slots=True)
class TriageSuppressed:
    """One suppressed path (kept addressable by ``path_id``)."""

    path_id: str
    reason: str
    tier: str
    subtype: str
    file: str
    line: int
    function: str
    source_function: str
    source_name: str
    source_kind: str
    path_len: int
    confidence: str
    field: str


@dataclass(frozen=True, slots=True)
class TriageReport:
    status: str
    taint_digest: str
    reason: str = ""
    total_paths: int = 0
    lead_path_count: int = 0
    suppressed_path_count: int = 0
    location_count: int = 0
    lead_location_count: int = 0
    demoted_location_count: int = 0
    by_reason: dict[str, int] | None = None
    by_tier: dict[str, dict[str, int]] | None = None
    leads: tuple[TriageLead, ...] = ()
    demoted_locations: tuple[TriageLocation, ...] = ()
    suppressed: tuple[TriageSuppressed, ...] = ()
    leads_truncated: bool = False
    #: AUD-23: annotation totals; ``None`` means "not computed", never "bounded".
    capacity: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "taint_digest": self.taint_digest,
            "total_paths": self.total_paths,
            "lead_path_count": self.lead_path_count,
            "suppressed_path_count": self.suppressed_path_count,
            "location_count": self.location_count,
            "lead_location_count": self.lead_location_count,
            "demoted_location_count": self.demoted_location_count,
            "by_reason": dict(self.by_reason or {}),
            "by_tier": {key: dict(value) for key, value in (self.by_tier or {}).items()},
            "rules": {
                "deep_chain_min_edges": DEEP_CHAIN_MIN_EDGES,
                "max_leads": MAX_TRIAGE_LEADS,
                "suppressed_sample_per_reason": MAX_TRIAGE_SUPPRESSED_PER_REASON,
                "ranking_key_fields": list(RANKING_KEY_FIELDS),
                "tier_rank": dict(_TIER_RANK),
                "danger_rank": {key: dict(value) for key, value in DANGER_RANK.items()},
                "source_rank": dict(SOURCE_RANK),
            },
            "leads": [_lead_dict(item) for item in self.leads],
            "demoted_locations": [_location_dict(item) for item in self.demoted_locations],
            "suppressed": [_suppressed_dict(item) for item in self.suppressed],
            "leads_truncated": self.leads_truncated,
            "capacity": dict(self.capacity or {}),
        }


def _lead_dict(item: TriageLead) -> dict[str, Any]:
    return {
        "file": item.file,
        "line": item.line,
        "function": item.function,
        "subtype": item.subtype,
        "tier": item.tier,
        "representative_path_id": item.representative_path_id,
        "confidence": item.confidence,
        "max_path_len": item.max_path_len,
        "source_count": item.source_count,
        "path_count": item.path_count,
        "suppressed_path_count": item.suppressed_path_count,
        "sources": list(item.sources),
        "field": item.field,
        "rank": item.rank,
        "danger_rank": item.danger_rank,
        "source_rank": item.source_rank,
        "source_kinds": list(item.source_kinds),
        "min_cross_function_edges": item.min_cross_function_edges,
        "min_path_len": item.min_path_len,
        "cwe": item.cwe,
        "driven_by": item.driven_by,
        "capacity_state": item.capacity_state,
        "capacity_evidence": item.capacity_evidence,
        "capacity_object": item.capacity_object,
        "capacity_expr": item.capacity_expr,
        "capacity_note": item.capacity_note,
    }


def _location_dict(item: TriageLocation) -> dict[str, Any]:
    return {
        "file": item.file,
        "line": item.line,
        "function": item.function,
        "subtype": item.subtype,
        "tier": item.tier,
        "path_count": item.path_count,
        "source_count": item.source_count,
        "reason": item.reason,
    }


def _suppressed_dict(item: TriageSuppressed) -> dict[str, Any]:
    return {
        "path_id": item.path_id,
        "reason": item.reason,
        "tier": item.tier,
        "subtype": item.subtype,
        "file": item.file,
        "line": item.line,
        "function": item.function,
        "source_function": item.source_function,
        "source_name": item.source_name,
        "source_kind": item.source_kind,
        "path_len": item.path_len,
        "confidence": item.confidence,
        "field": item.field,
    }


def _location_key(path: TaintPath) -> tuple[str, int, str, str, str]:
    """Sink location plus hazard class.

    ``tier`` belongs in the key: one ``memcpy`` call line carries a write-tier
    destination path and a read-tier source path, and folding them together
    would mislabel both the lead tier and the per-tier counters.
    """

    sink = path.sink
    return (sink.file, int(sink.line or 0), sink.function, sink.subtype, sink.tier)


def _source_key(path: TaintPath) -> tuple[str, str, str]:
    source = path.source
    return (source.kind, source.function, source.name)


def _source_label(path: TaintPath) -> str:
    return f"{path.source.function}:{path.source.name}"


def _is_deep_global_chain(path: TaintPath) -> bool:
    return (
        path.sink.tier == "read"
        and path.confidence == "low"
        and int(path.path_len or 0) >= DEEP_CHAIN_MIN_EDGES
    )


def _suppressed_row(path: TaintPath, reason: str) -> TriageSuppressed:
    sink = path.sink
    return TriageSuppressed(
        path_id=path.path_id,
        reason=reason,
        tier=sink.tier,
        subtype=sink.subtype,
        file=sink.file,
        line=int(sink.line or 0),
        function=sink.function,
        source_function=path.source.function,
        source_name=path.source.name,
        source_kind=path.source.kind,
        path_len=int(path.path_len or 0),
        confidence=path.confidence,
        field=sink.field,
    )


def _representative_key(path: TaintPath) -> tuple[int, int, str]:
    return (
        _CONFIDENCE_RANK.get(path.confidence, 2),
        int(path.path_len or 0),
        path.path_id,
    )


def cross_function_edges(path: TaintPath) -> int:
    """Number of function transitions in the frozen step sequence (AUD-22 §3.1).

    Each cross-function hop appends a ``call_arg`` step whose ``function`` is
    the caller, so comparing consecutive steps recovers the real edge count
    without relying on ``path_len`` (call sinks carry one extra terminal step).
    Empty function names are skipped rather than counted as a transition.
    """

    previous = ""
    edges = 0
    for step in path.steps:
        current = str(step.function or "")
        if not current:
            continue
        if previous and current != previous:
            edges += 1
        previous = current
    return edges


def _danger_rank(tier: str, subtype: str) -> int:
    return DANGER_RANK.get(tier, {}).get(subtype, 9)


def _source_rank(kind: str) -> int:
    return SOURCE_RANK.get(kind, 2)


def _lead_sort_key(item: TriageLead) -> tuple[int, int, int, int, int, int, str, int, str, str, str]:
    """Frozen AUD-22 precedence (spec §4); higher-precedence fields first."""

    return (
        _TIER_RANK.get(item.tier, 9),
        item.danger_rank,
        item.source_rank,
        item.min_cross_function_edges,
        -item.source_count,
        item.min_path_len,
        item.file,
        item.line,
        item.function,
        item.subtype,
        item.tier,
    )


def _sample(rows: list[TriageSuppressed], size: int, seed: str) -> tuple[TriageSuppressed, ...]:
    """Deterministic sample: same digest + same reason -> same rows."""

    ordered = sorted(rows, key=lambda item: item.path_id)
    if len(ordered) <= size:
        return tuple(ordered)
    start = int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8], 16) % len(ordered)
    stride = max(1, len(ordered) // size)
    return tuple(ordered[(start + index * stride) % len(ordered)] for index in range(size))


def triage_taint_paths(
    summary: TaintSummary, *, capacity_index: Any | None = None,
) -> TriageReport:
    """Classify the frozen paths into leads, demoted locations and suppressions.

    ``capacity_index`` is an optional read-only
    :class:`~vulnagent.research.capacity_facts.CapacityFactIndex`. It only adds
    per-lead annotation fields; membership, order and counters are unchanged.
    """

    digest = str(summary.taint_digest or "")
    if summary.status != "path_found":
        return TriageReport(
            status=STATUS_NOT_APPLICABLE,
            taint_digest=digest,
            reason=summary.status,
            by_reason={REASON_REDUNDANT_FANOUT: 0, REASON_DEEP_GLOBAL_CHAIN: 0},
            by_tier={},
            capacity=_capacity_block(capacity_index, (), annotated=False),
        )

    paths = list(summary.paths or ())
    by_location: dict[tuple[str, int, str, str, str], list[TaintPath]] = {}
    for path in paths:
        by_location.setdefault(_location_key(path), []).append(path)

    lead_rows: list[TriageLead] = []
    demoted_rows: list[TriageLocation] = []
    redundant: list[TriageSuppressed] = []
    deep: list[TriageSuppressed] = []
    by_tier: dict[str, dict[str, int]] = {}
    lead_path_count = 0

    for key, group in by_location.items():
        tier = key[4]
        bucket = by_tier.setdefault(
            tier,
            {
                "paths": 0,
                "locations": 0,
                "lead_locations": 0,
                "demoted_locations": 0,
                REASON_REDUNDANT_FANOUT: 0,
                REASON_DEEP_GLOBAL_CHAIN: 0,
            },
        )
        bucket["paths"] += len(group)
        bucket["locations"] += 1

        survivors: list[TaintPath] = []
        for path in group:
            if _is_deep_global_chain(path):
                deep.append(_suppressed_row(path, REASON_DEEP_GLOBAL_CHAIN))
                bucket[REASON_DEEP_GLOBAL_CHAIN] += 1
            else:
                survivors.append(path)

        representatives: list[TaintPath] = []
        if survivors:
            seen_sources: set[tuple[str, str, str]] = set()
            for path in sorted(survivors, key=_representative_key):
                source_key = _source_key(path)
                if source_key in seen_sources:
                    redundant.append(_suppressed_row(path, REASON_REDUNDANT_FANOUT))
                    bucket[REASON_REDUNDANT_FANOUT] += 1
                    continue
                seen_sources.add(source_key)
                representatives.append(path)
            lead_path_count += len(representatives)
            bucket["lead_locations"] += 1
        else:
            demoted_rows.append(
                TriageLocation(
                    file=key[0],
                    line=key[1],
                    function=key[2],
                    subtype=key[3],
                    tier=tier,
                    path_count=len(group),
                    source_count=len({_source_key(item) for item in group}),
                    reason=REASON_DEEP_GLOBAL_CHAIN,
                )
            )
            bucket["demoted_locations"] += 1

        if representatives:
            best = representatives[0]
            source_kinds = tuple(sorted({str(item.source.kind or "") for item in survivors}))
            lead_rows.append(
                TriageLead(
                    file=key[0],
                    line=key[1],
                    function=key[2],
                    subtype=key[3],
                    tier=tier,
                    representative_path_id=best.path_id,
                    confidence=best.confidence,
                    max_path_len=max(int(item.path_len or 0) for item in representatives),
                    source_count=len({_source_key(item) for item in representatives}),
                    path_count=len(group),
                    suppressed_path_count=len(group) - len(representatives),
                    sources=tuple(
                        sorted({_source_label(item) for item in representatives})
                    ),
                    field=best.sink.field,
                    danger_rank=_danger_rank(tier, key[3]),
                    source_rank=min(_source_rank(str(item.source.kind or "")) for item in survivors),
                    source_kinds=source_kinds,
                    min_cross_function_edges=min(
                        cross_function_edges(item) for item in survivors
                    ),
                    min_path_len=min(int(item.path_len or 0) for item in survivors),
                    cwe=best.sink.cwe,
                    driven_by=best.sink.driven_by,
                )
            )

    lead_rows.sort(key=_lead_sort_key)
    lead_rows = _annotate_capacity(lead_rows, capacity_index)
    truncated = len(lead_rows) > MAX_TRIAGE_LEADS
    if truncated:
        lead_rows = lead_rows[:MAX_TRIAGE_LEADS]

    seed = f"{digest}:{REASON_REDUNDANT_FANOUT}"
    redundant_sample = _sample(redundant, MAX_TRIAGE_SUPPRESSED_PER_REASON, seed)
    seed = f"{digest}:{REASON_DEEP_GLOBAL_CHAIN}"
    deep_sample = _sample(deep, MAX_TRIAGE_SUPPRESSED_PER_REASON, seed)

    return TriageReport(
        status=STATUS_TRIAGED_PARTIAL if summary.truncated else STATUS_TRIAGED,
        taint_digest=digest,
        reason="",
        total_paths=len(paths),
        lead_path_count=lead_path_count,
        suppressed_path_count=len(redundant) + len(deep),
        location_count=len(by_location),
        lead_location_count=sum(bucket["lead_locations"] for bucket in by_tier.values()),
        demoted_location_count=len(demoted_rows),
        by_reason={
            REASON_REDUNDANT_FANOUT: len(redundant),
            REASON_DEEP_GLOBAL_CHAIN: len(deep),
        },
        by_tier=by_tier,
        leads=tuple(lead_rows),
        demoted_locations=tuple(demoted_rows[:MAX_TRIAGE_LEADS]),
        suppressed=redundant_sample + deep_sample,
        leads_truncated=truncated,
        capacity=_capacity_block(capacity_index, lead_rows, annotated=True),
    )


CAPACITY_STATES: tuple[str, ...] = (
    "capacity_proven_bounded", "capacity_unresolved", "capacity_violatible",
)


def _annotate_capacity(
    leads: list[TriageLead], capacity_index: Any | None,
) -> list[TriageLead]:
    """Sort order is already fixed here; only extra fields are added."""
    if capacity_index is None:
        return [replace(item, rank=index) for index, item in enumerate(leads, start=1)]
    annotated: list[TriageLead] = []
    for index, item in enumerate(leads, start=1):
        verdict = capacity_index.classify_sink(
            file=item.file, line=item.line, subtype=item.subtype,
            field=item.field, function=item.function,
        )
        annotated.append(
            replace(
                item,
                rank=index,
                capacity_state=verdict.state,
                capacity_evidence=verdict.evidence,
                capacity_object=verdict.object,
                capacity_expr=verdict.capacity_expr,
                capacity_note=verdict.note,
            )
        )
    return annotated


def _capacity_block(
    capacity_index: Any | None, leads: list[TriageLead] | tuple[()] | tuple,
    *, annotated: bool,
) -> dict[str, Any]:
    """Annotation totals. Absent index => explicit ``unavailable``, never bounded."""
    if capacity_index is None:
        return {
            "status": "unavailable",
            "reason": "no_capacity_index",
            "annotated_lead_count": 0,
            "states": {},
            "evidence": {},
            "states_by_evidence": {},
            "facts": {},
        }
    states: dict[str, int] = {state: 0 for state in CAPACITY_STATES}
    evidence: dict[str, int] = {}
    combos: dict[str, int] = {}
    for item in leads:
        state = item.capacity_state or "unannotated"
        states[state] = states.get(state, 0) + 1
        kind = item.capacity_evidence or "none"
        evidence[kind] = evidence.get(kind, 0) + 1
        key = f"{state}/{kind}"
        combos[key] = combos.get(key, 0) + 1
    return {
        "status": getattr(capacity_index, "status", "unavailable"),
        "reason": getattr(capacity_index, "reason", ""),
        "digest": getattr(capacity_index, "digest", ""),
        "annotated_lead_count": len(leads) if annotated else 0,
        "states": dict(sorted(states.items())),
        "evidence": dict(sorted(evidence.items())),
        "states_by_evidence": dict(sorted(combos.items())),
        "facts": capacity_index.counts(),
    }
