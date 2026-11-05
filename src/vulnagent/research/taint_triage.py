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
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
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
    "TriageLead",
    "TriageLocation",
    "TriageSuppressed",
    "TriageReport",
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
            },
            "leads": [_lead_dict(item) for item in self.leads],
            "demoted_locations": [_location_dict(item) for item in self.demoted_locations],
            "suppressed": [_suppressed_dict(item) for item in self.suppressed],
            "leads_truncated": self.leads_truncated,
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


def _sample(rows: list[TriageSuppressed], size: int, seed: str) -> tuple[TriageSuppressed, ...]:
    """Deterministic sample: same digest + same reason -> same rows."""

    ordered = sorted(rows, key=lambda item: item.path_id)
    if len(ordered) <= size:
        return tuple(ordered)
    start = int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8], 16) % len(ordered)
    stride = max(1, len(ordered) // size)
    return tuple(ordered[(start + index * stride) % len(ordered)] for index in range(size))


def triage_taint_paths(summary: TaintSummary) -> TriageReport:
    """Classify the frozen paths into leads, demoted locations and suppressions."""

    digest = str(summary.taint_digest or "")
    if summary.status != "path_found":
        return TriageReport(
            status=STATUS_NOT_APPLICABLE,
            taint_digest=digest,
            reason=summary.status,
            by_reason={REASON_REDUNDANT_FANOUT: 0, REASON_DEEP_GLOBAL_CHAIN: 0},
            by_tier={},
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
                )
            )

    lead_rows.sort(
        key=lambda item: (
            _TIER_RANK.get(item.tier, 9),
            -item.source_count,
            item.max_path_len,
            item.file,
            item.line,
            item.function,
        )
    )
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
    )
