"""AUD-15 §3.1/§2.5-§2.7: bounded cross-procedure taint summary.

Data source: ``ProgramIndex.source_facts`` (the full native fact set retained
with ``ProgramMap.call_facts``), never a new parser. A summary is a *lead*, not
a verdict: it never writes ``confirmed``/``rejected``/``uncertain``.

T4 adds: SCC-ordered bottom-up substitution, entry-parameter sources, forward
path construction with per-step :class:`TaintStep`s, tier ordering
(``write > exec > leak > read``), global-variable flows and all seven caps with
failure-closing (``status="budget_exhausted"``, never an empty ``no_path``).
Indexing-time wiring and caching stay in T5.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace

from vulnagent.research.program_index import ProgramIndex, index_digest
from vulnagent.research.program_model import ProgramMap
from vulnagent.research.reachability import reachable_function_names
from vulnagent.research.sink_catalog import (
    ARRAY_INDEX_READ,
    ARRAY_INDEX_WRITE,
    SINK_BY_NAME,
    USE_AFTER_FREE,
    Sink,
)

__all__ = [
    "TaintCaps",
    "TaintSource",
    "SinkRef",
    "TaintStep",
    "TaintPath",
    "FunctionSummary",
    "TaintSummary",
    "TAINT_SCOPE",
    "MAX_TAINT_ENTRY_NAMES",
    "normalize_taint_entry_names",
    "normalize_taint_scope_files",
    "build_taint_summary",
    "build_taint_path_sample",
    "MAX_TAINT_PATH_SAMPLE_PER_TIER",
    "taint_digest_for",
]

TAINT_SCOPE = "bounded_static_cross_procedure"

#: Fixed reason codes (free text is forbidden).
REASON_NO_ENTRY_POINTS = "no_entry_points"
REASON_NATIVE_FACTS_UNAVAILABLE = "native_ast_facts_unavailable"
REASON_FUNCTION_IDENTITY_MISSING = "function_identity_missing"
REASON_RECURSIVE_INCOMPLETE = "recursive_incomplete"
REASON_BUDGET_PREFIX = "taint_budget_exhausted:"
#: AUD-18 scope: a requested scope that cannot be honoured closes the whole
#: projection. Never an empty ``no_path``.
REASON_SCOPE_EMPTY = "taint_scope_empty"
REASON_SCOPE_FILES_MISSING = "taint_scope_files_missing"

#: AUD-18: upper bound on one explicit entry population. Calibrated on the real
#: libarchive 03b4260 workspace (2026-11-05): the largest admitted population is
#: 690 declared entries, so 2x = 1380 -> the smallest power of two, 2048.
#: Exceeding it is a fail-closed ``budget_exhausted`` (never ``no_path``).
MAX_TAINT_ENTRY_NAMES = 2048

#: Synthetic callsite prefix for assignment stores (no real call site exists).
STORE_CALLSITE_PREFIX = "store:"

#: Synthetic callsite prefix for indexed loads (no real call site exists).
INDEX_READ_CALLSITE_PREFIX = "index:"

#: Bounded on-disk path sample per sink tier. Rationale (2026-11-05): the
#: real libarchive run has 51 607 ``write`` and 2 032 ``read`` paths, so a
#: per-tier cap of 200 keeps the evidence file <= 400 rows (human-reviewable,
#: ~40 KB) while still naming concrete source -> sink pairs. This is a SAMPLE,
#: never a full export: ``sampled_of_total`` states the ratio, and the totals
#: stay authoritative in ``taint_summary.json``.
MAX_TAINT_PATH_SAMPLE_PER_TIER = 200

#: Tier processing order (§2.3): high tiers first, ``read`` deferred.
_TIER_ORDER: tuple[str, ...] = ("write", "exec", "leak", "read")

#: AUD-29: supported producers. ``auto`` = forward tracer, degrading to
#: summary paths only at a ``max_path_len`` wall; ``legacy`` = tracer only
#: (exact pre-AUD-29 behaviour); ``summary`` = summary projection only.
_PROJECTIONS: frozenset[str] = frozenset({"auto", "legacy", "summary"})

#: AUD-29: hard bound on how many summary-only leads one source may contribute
#: through depth-wall hops. This does NOT enlarge any existing cap: it
#: *restricts* the new producer so it cannot consume (and blow) the forward
#: tracer's ``max_paths_per_source``. Hitting it truncates the lead surface
#: (reported as ``unresolved_hops``), it never invents or re-enables evidence.
_SUMMARY_HOP_LIMIT = 1024


@dataclass(frozen=True, slots=True)
class TaintCaps:
    """Injection-friendly caps (§2.7); every counter can be hit on purpose."""

    # Calibrated 2026-11-05 on the real libarchive 03b4260 workspace: each entry
    # population (all 690 admitted declarations, 7z/RAR5 only, tar only) was run
    # once with every cap lifted to ``1 << 31``. Default = smallest power of two
    # that is >= 2x the measured peak. Peaks below are maxima over those runs.
    max_functions: int = 4096
    #: Peak measured: 1133 analyzed functions (all-declared, 2026-11-05);
    #: 2x = 2266 -> 2**12.
    #: Per-function fact-scan budget. Peak measured: 1_176_553 scans of one
    #: function in a single-source trace (unbounded all-declared run,
    #: 2026-11-05); 2x = 2_353_106 -> 2**22. It counts re-scans, so it follows
    #: the per-source fan-out rather than the largest single function size.
    max_steps_per_function: int = 4_194_304
    #: Peak measured: 7 (2x = 14 -> 2**4).
    max_summary_depth: int = 16
    #: Per-source path budget. The 2026-11-05 unbounded run of the 17-entry
    #: profile set did NOT finish inside the 120 s external hard timeout
    #: (parse 45.42 s, then no entry source completed), so this value is a
    #: lower-bound derivation, not a complete measurement:
    #: cap 取已知下界×2，非完整测量，依据为实测 truncated 于 131 072
    #: (known lower bound > 131_072 from the real truncated run; 2x -> 2**18).
    max_paths_per_source: int = 262_144
    #: Peak measured: 435_847 paths (all-declared population, 2026-11-05);
    #: 2x = 871_694 -> 2**20.
    max_total_paths: int = 1_048_576
    #: Peak measured: 16 call-chain edges (2x = 32 -> 2**5).
    max_path_len: int = 32
    #: Peak measured: 67_440 global flows in one trace (all-declared, 2026-11-05);
    #: 2x = 134_880 -> 2**18.
    max_global_flows: int = 262_144

    def to_dict(self) -> dict[str, int]:
        return {
            "max_functions": self.max_functions,
            "max_steps_per_function": self.max_steps_per_function,
            "max_summary_depth": self.max_summary_depth,
            "max_paths_per_source": self.max_paths_per_source,
            "max_total_paths": self.max_total_paths,
            "max_path_len": self.max_path_len,
            "max_global_flows": self.max_global_flows,
        }


@dataclass(frozen=True, slots=True)
class TaintSource:
    kind: str
    name: str
    function: str
    file: str
    line: int
    callsite_id: str
    trust_level: str


@dataclass(frozen=True, slots=True)
class SinkRef:
    callsite_id: str
    sink_name: str
    tier: str
    subtype: str
    cwe: str
    file: str
    line: int
    function: str
    #: Why this path was emitted: ``""`` (destination argument),
    #: ``"length_argument"`` (memcpy length driven by a field/parameter) or
    #: ``"indexed_store"`` (assignment store). Explanation only.
    driven_by: str = ""
    #: Call argument position that carried the taint (``None`` for stores).
    argument_index: int | None = None
    #: The concrete field/argument text (e.g. ``s->len`` / ``out[i]``).
    field: str = ""


@dataclass(frozen=True, slots=True)
class TaintStep:
    kind: str
    function: str
    file: str
    line: int
    expression: str
    via_global: bool


@dataclass(frozen=True, slots=True)
class TaintPath:
    path_id: str
    source: TaintSource
    sink: SinkRef
    steps: tuple[TaintStep, ...]
    path_len: int
    confidence: str
    control_status: str
    #: AUD-29: ``"steps"`` is a real forward traversal; ``"summary_only"`` is a
    #: bounded placeholder produced from a callee ``param_to_sinks`` summary
    #: when the step cap would otherwise close the whole projection. A summary
    #: witness proves "this source parameter reaches this sink per the summary",
    #: never a concrete runtime chain, and must be reported as such.
    witness_kind: str = "steps"


@dataclass(frozen=True, slots=True)
class FunctionSummary:
    """Per-function summary; tuples are sorted and deduplicated."""

    function: str
    file: str
    file_hash: str
    #: (parameter_position, return_shape) -- shape is ``value|pointee|field``.
    param_to_return: tuple[tuple[int, str], ...] = ()
    #: (parameter_position, argument_position, shape) for output parameters.
    param_to_out: tuple[tuple[int, int, str], ...] = ()
    #: (parameter_position, sink_callsite_id, tier) -- after substitution.
    param_to_sinks: tuple[tuple[int, str, str], ...] = ()
    #: (source_kind, return_shape) for sources originating in this function.
    source_to_return: tuple[tuple[str, str], ...] = ()
    #: Sink callsites directly present in this function.
    direct_sinks: tuple[str, ...] = ()
    completeness: str = "complete"
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TaintSummary:
    status: str
    taint_digest: str
    index_digest: str
    paths: tuple[TaintPath, ...] = ()
    paths_by_callsite: dict[str, str] = field(default_factory=dict)
    #: AUD-28: representative ``path_id`` -> the concrete ``path_id`` values it
    #: folded in. Merge key is source identity + sink function/location + hazard
    #: class (tier/subtype) + confidence; the shortest path is the
    #: representative, so every suppressed id stays recoverable from here.
    merged_path_ids: dict[str, tuple[str, ...]] = field(default_factory=dict)
    summary_table: dict[str, FunctionSummary] = field(default_factory=dict)
    truncated: bool = False
    reason: str = ""
    counters: dict[str, int] = field(default_factory=dict)
    caps: dict[str, int] = field(default_factory=dict)
    scope: str = TAINT_SCOPE
    #: AUD-18: canonical digest of the frozen entry basis this summary was
    #: computed for (``""`` when the conservative fallback supplied the names).
    #: It is part of ``taint_digest``, so two entry sets on one snapshot can
    #: never share an anchor. Read-only fact, not a verdict field.
    entry_basis_digest: str = ""
    #: Number of explicit entry names carried by the basis (0 = fallback chain).
    entry_count: int = 0
    #: AUD-18 scope: canonical digest of the requested file scope (``""`` when
    #: no scope was requested). Part of ``taint_digest`` so the same snapshot
    #: under two different scopes cannot share an anchor.
    scope_basis_digest: str = ""
    #: The normalized file scope this summary was computed for (``()`` = none).
    scope_files: tuple[str, ...] = ()


class _BudgetExceeded(Exception):
    """Internal signal: a cap was hit, the result MUST be fail-closed."""

    def __init__(self, counter: str) -> None:
        super().__init__(counter)
        self.counter = counter


def _callee_base(callee: str) -> str:
    """Last C/C++ name segment, case folded (``std::memcpy`` -> ``memcpy``)."""

    return (
        str(callee or "").replace("::", ".").rsplit(".", 1)[-1].strip().casefold()
    )


def _tier_for_argument(sink: Sink, index: int) -> str:
    """Per-argument bucket. Only ``memcpy`` splits its arguments by hazard."""

    if sink.subtype == "memcpy_dst" and index == 1:
        return "read"
    return sink.tier


def normalize_taint_entry_names(raw: object) -> tuple[str, ...]:
    """AUD-18: normalize one entry population (str, drop empty, dedupe, sort).

    Anything that is not a string / sequence of strings is treated as "no
    clue" (``()``), never as "no entry points".
    """

    if isinstance(raw, str):
        items: tuple[object, ...] = (raw,)
    elif isinstance(raw, (list, tuple, set, frozenset)):
        items = tuple(raw)
    else:
        return ()
    names = {
        item.strip() for item in items
        if isinstance(item, str) and item.strip()
    }
    return tuple(sorted(names))


def _entry_basis_digest(names: tuple[str, ...]) -> str:
    """Canonical anchor of an explicit entry basis (``""`` when empty)."""

    if not names:
        return ""
    canonical = json.dumps(
        list(names), sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _canonical_source_file(value: object) -> str:
    """One repository-relative path spelling (``a\\b`` -> ``a/b``, no ``./``)."""

    text = str(value or "").strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def normalize_taint_scope_files(raw: object) -> tuple[str, ...]:
    """AUD-18 scope: normalize the declared source-file scope.

    Mirrors :func:`normalize_taint_entry_names`: a scalar or a sequence of
    strings, empty items dropped, deduplicated, sorted. Anything else is "no
    usable scope" and the caller decides whether that is a fail-closed request
    (a requested scope) or "no scope" (``None``, never this helper).
    """

    if isinstance(raw, str):
        items: tuple[object, ...] = (raw,)
    elif isinstance(raw, (list, tuple, set, frozenset)):
        items = tuple(raw)
    else:
        return ()
    files = {
        _canonical_source_file(item) for item in items
        if isinstance(item, str) and _canonical_source_file(item)
    }
    return tuple(sorted(files))


def _scope_basis_digest(files: tuple[str, ...]) -> str:
    """Canonical anchor of a file scope (``""`` when no scope was requested)."""

    if not files:
        return ""
    canonical = json.dumps(
        list(files), sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_taint_macro_reads(raw: object) -> tuple[str, ...]:
    """AUD-20: normalize one configured macro-read name list.

    The *names* come from the caller's profile/profile config, never from this
    module. Normalization mirrors :func:`normalize_taint_entry_names` but
    deduplicates by casefolded identity (matching :func:`_callee_base`) while
    keeping the caller's original spelling for the report.
    """

    names = normalize_taint_entry_names(raw)
    deduped: dict[str, str] = {}
    for name in names:
        deduped.setdefault(name.casefold(), name)
    return tuple(deduped[key] for key in sorted(deduped))


def _macro_reads_digest(names: tuple[str, ...]) -> str:
    """Canonical anchor of the configured macro-read names (``""`` when empty)."""

    if not names:
        return ""
    canonical = json.dumps(
        sorted(name.casefold() for name in names),
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _macro_read_sinks(names: tuple[str, ...]) -> dict[str, Sink]:
    """Build the configured macro-read sink surface keyed by casefolded name.

    These sinks are *configured*, not curated: they never enter
    :data:`DANGEROUS_SINKS`, and an empty configuration yields ``{}`` so the
    default projection stays byte-for-byte unchanged.
    """

    return {
        name.casefold(): Sink(
            name=name,
            kind="read",
            arg_index=0,
            cwe="CWE-125",
            needs_length_check=False,
            tier="read",
            subtype="macro_read",
            danger_arg_indices=(0,),
        )
        for name in names
    }


def _digest(
    index: ProgramIndex,
    caps: TaintCaps,
    entry_basis_digest: str = "",
    scope_basis_digest: str = "",
    macro_reads_digest: str = "",
    projection: str = "",
) -> str:
    """Explicit ``taint_digest`` (§2.5): a superset anchor of ``index_digest``."""

    functions = sorted(
        (item.qualified_name or item.name, item.file, item.file_hash)
        for item in index.function_ranges
    )
    sink_surface = sorted((sink.name, sink.tier) for sink in SINK_BY_NAME.values())
    payload = {
        "index_digest": index_digest(index),
        "caps": caps.to_dict(),
        "functions": functions,
        "sink_surface": sink_surface,
    }
    if entry_basis_digest:
        # AUD-18: same snapshot + different explicit entry set MUST NOT share
        # an anchor, otherwise ``ensure_taint`` would accept A's summary for B.
        # An empty basis keeps the historical digest byte-for-byte identical.
        payload["entry_basis_digest"] = entry_basis_digest
    if scope_basis_digest:
        # Same rule for the file scope: a narrower scope produces a different
        # projection on one snapshot, so it cannot reuse a cached anchor.
        payload["scope_basis_digest"] = scope_basis_digest
    if macro_reads_digest:
        # AUD-20: configured macro-read names change the sink surface, so two
        # configurations on one snapshot must never share an anchor.
        payload["macro_reads_digest"] = macro_reads_digest
    if projection:
        # AUD-29: a non-default projection is a different producer, so it must
        # not reuse an anchor computed for the default one. The default
        # (``"auto"``) keeps the historical digest byte-for-byte identical.
        payload["propagation_projection"] = projection
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def taint_digest_for(index: ProgramIndex, caps: TaintCaps | None = None) -> str:
    """Recompute the cache anchor from the index alone (no raw facts needed).

    ``_digest`` only reads ``index.function_ranges``, ``index.call_sites``, the
    fixed sink surface and the frozen ``index.taint_entry_basis`` /
    ``index.taint_scope_files``, so ``ensure_taint`` can validate a cached
    summary after ``source_facts`` has been released.
    """

    basis = normalize_taint_entry_names(index.taint_entry_basis)
    scope = normalize_taint_scope_files(index.taint_scope_files)
    macro = normalize_taint_macro_reads(index.taint_macro_reads)
    return _digest(
        index,
        caps or TaintCaps(),
        _entry_basis_digest(basis),
        _scope_basis_digest(scope),
        _macro_reads_digest(macro),
    )


def build_taint_path_sample(
    summary: TaintSummary,
    *,
    per_tier: int = MAX_TAINT_PATH_SAMPLE_PER_TIER,
) -> dict[str, object]:
    """AUD-18 evidence: bounded, deterministic path sample for the report.

    Takes the first ``per_tier`` paths of each sink tier after sorting that
    tier by ``path_id``. The sample is explicitly partial: ``sampled_of_total``
    (``"400/53639"``) is written next to ``sample_digest`` so a reader can never
    mistake it for the full projection. ``sample_digest`` covers the summary
    anchor plus the sampled rows; recomputing it from the file bytes is the
    on-disk integrity check.
    """

    if type(per_tier) is not int or per_tier <= 0:
        raise ValueError("per_tier must be a positive int")
    by_tier: dict[str, list[TaintPath]] = {}
    for item in summary.paths:
        by_tier.setdefault(item.sink.tier, []).append(item)
    rows: list[dict[str, object]] = []
    for tier in sorted(by_tier):
        for item in sorted(by_tier[tier], key=lambda path: path.path_id)[:per_tier]:
            rows.append({
                "path_id": item.path_id,
                "source_symbol": item.source.function or item.source.name,
                "sink_symbol": item.sink.function,
                "sink_name": item.sink.sink_name,
                "sink_location": f"{item.sink.file}:{item.sink.line}",
                "sink_tier": item.sink.tier,
                "path_len": item.path_len,
                "confidence": item.confidence,
            })
    canonical = json.dumps(
        {"taint_digest": summary.taint_digest, "paths": rows},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    total = len(summary.paths)
    return {
        "sample_version": 1,
        "per_tier": per_tier,
        "sampled": len(rows),
        "total": total,
        "sampled_of_total": f"{len(rows)}/{total}",
        "taint_digest": summary.taint_digest,
        "sample_digest": hashlib.sha256(
            canonical.encode("utf-8")
        ).hexdigest(),
        "paths": rows,
    }


def _entry_names(program_map: ProgramMap) -> list[str]:
    names: list[str] = []
    for entry in program_map.entry_points:
        if isinstance(entry, dict):
            for key in ("name", "qualified_name", "symbol"):
                value = entry.get(key)
                if isinstance(value, str) and value:
                    names.append(value)
    return names


class _CallResolver:
    """Callsite identity lookup: only real ``index.call_sites`` entries."""

    def __init__(self, index: ProgramIndex) -> None:
        self._refs: dict[tuple[str, int, str], list[str]] = {}
        for ref in index.call_sites:
            key = (ref.file, int(ref.line or 0), _callee_base(ref.callee_name))
            self._refs.setdefault(key, []).append(ref.stable_callsite_id)

    def resolve(
        self, *, file: str, line: int, function: str, callee: str,
    ) -> str:
        ids = self._refs.get((file, int(line), _callee_base(callee)))
        if not ids:
            return ""
        return sorted(ids)[0]


def _facts_by_function(source_facts: tuple[dict, ...]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for fact in source_facts:
        name = str(fact.get("qualified_function") or fact.get("function") or "")
        if not name or fact.get("kind") == "control_flow_summary":
            continue
        grouped.setdefault(name, []).append(fact)
    return grouped


def _parameters(facts: list[dict]) -> dict[str, int]:
    params: dict[str, int] = {}
    for fact in facts:
        if fact.get("kind") == "parameter":
            name = str(fact.get("name") or "")
            position = fact.get("parameter_position")
            if name and type(position) is int and position >= 0:
                params[name] = position
    return params


def _identity(facts: list[dict]) -> tuple[str, str, str]:
    function = str(
        facts[0].get("qualified_function") or facts[0].get("function") or ""
    )
    file = str(facts[0].get("file") or "")
    hashes = sorted(
        str(fact.get("file_hash") or "")
        for fact in facts
        if str(fact.get("file_hash") or "")
    )
    return function, file, (hashes[0] if hashes else "")


def _sink_of(
    fact: dict, extra_sinks: dict[str, Sink] | None = None,
) -> tuple[Sink, str] | None:
    base = _callee_base(str(fact.get("callee") or ""))
    sink = SINK_BY_NAME.get(base)
    if sink is None and extra_sinks:
        sink = extra_sinks.get(base)
    return (sink, base) if sink is not None else None


def _danger_indices(sink: Sink, arguments: list) -> list[int]:
    indices = list(sink.danger_arg_indices)
    if sink.pattern == "varargs" and indices:
        indices = list(range(indices[0], len(arguments)))
    return indices


def _argument_text(fact: dict, position: int) -> str:
    """Verbatim argument text for explanation fields (bounded, never guessed)."""

    values = list(fact.get("arguments") or ())
    if 0 <= position < len(values):
        return str(values[position] or "").strip()[:120]
    return ""


def _is_field_access(text: str) -> bool:
    """Syntactic field access only (``s->f`` / ``s.f``); never a name guess."""

    value = str(text or "").strip()
    return "->" in value or "." in value


def _deref_base(text: str) -> str:
    """Base pointer of a syntactic dereference (``p->f`` / ``p.f`` / ``*p``).

    Returns ``""`` unless the shape is provable from the text alone; a bare
    identifier is NOT a dereference and therefore never a use-after-free.
    """

    value = str(text or "").strip()
    if not value:
        return ""
    if value.startswith("*"):
        inner = value[1:].strip()
        return inner if inner.isidentifier() else ""
    for marker in ("->", "."):
        position = value.find(marker)
        if position > 0:
            head = value[:position].strip()
            if head.isidentifier():
                return head
    return ""


def _store_target(fact: dict) -> dict | None:
    """Indexed store target: ``write_targets`` kind in {index, field} WITH an index.

    This is syntactic evidence from the parser (an index expression must exist),
    never a callee-name heuristic. A plain field write (``s->len = n``) has no
    index and therefore yields no ``array_index_write``.
    """

    for target in fact.get("write_targets") or ():
        if not isinstance(target, dict):
            continue
        if target.get("kind") not in {"index", "field"}:
            continue
        if not str(target.get("index") or "").strip():
            continue
        return target
    return None


def _field_write_step_kind(fact: dict) -> str:
    """Step label for one assignment: ``index_write`` / ``field_write`` / ``assign``."""

    targets = [
        item for item in (fact.get("write_targets") or ())
        if isinstance(item, dict)
    ]
    if any(item.get("kind") == "index" and item.get("index") for item in targets):
        return "index_write"
    if any(item.get("kind") == "field" for item in targets):
        return "field_write"
    return "assign"


def _store_callsite_id(fact: dict, function: str) -> str:
    """Synthetic callsite id for an indexed store (shape-proven, not a name)."""

    return (
        f"{STORE_CALLSITE_PREFIX}{str(fact.get('file') or '')}:"
        f"{int(fact.get('line') or 0)}:{function}"
    )


def _index_read_callsite_id(fact: dict, function: str) -> str:
    """Synthetic callsite id for an indexed load (shape-proven, not a name)."""

    return (
        f"{INDEX_READ_CALLSITE_PREFIX}{str(fact.get('file') or '')}:"
        f"{int(fact.get('line') or 0)}:{function}:"
        f"{int(fact.get('column') or 0)}"
    )


def _direct_summary(
    resolver: _CallResolver,
    facts: list[dict],
    extra_sinks: dict[str, Sink] | None = None,
) -> FunctionSummary:
    """Direct (intra-procedural) summary: params -> sink / return only."""

    function, file, file_hash = _identity(facts)
    params = _parameters(facts)

    param_to_sinks: set[tuple[int, str, str]] = set()
    param_to_return: set[tuple[int, str]] = set()
    direct_sinks: set[str] = set()

    for fact in facts:
        kind = fact.get("kind")
        if kind == "call":
            found = _sink_of(fact, extra_sinks)
            if found is None:
                continue
            sink, _ = found
            callsite_id = resolver.resolve(
                file=str(fact.get("file") or file),
                line=int(fact.get("line") or 0),
                function=function,
                callee=str(fact.get("callee") or ""),
            )
            if not callsite_id:
                continue
            direct_sinks.add(callsite_id)
            arguments = list(fact.get("argument_identifiers") or ())
            for position in _danger_indices(sink, arguments):
                if position >= len(arguments):
                    continue
                tier = _tier_for_argument(sink, position)
                for identifier in arguments[position] or ():
                    parameter_position = params.get(str(identifier))
                    if parameter_position is not None:
                        param_to_sinks.add((parameter_position, callsite_id, tier))
        elif kind == "return":
            for identifier in fact.get("expression_identifiers") or ():
                parameter_position = params.get(str(identifier))
                if parameter_position is not None:
                    param_to_return.add((parameter_position, "value"))

    reasons: list[str] = []
    if not file_hash:
        reasons.append(REASON_FUNCTION_IDENTITY_MISSING)

    return FunctionSummary(
        function=function,
        file=file,
        file_hash=file_hash,
        param_to_return=tuple(sorted(param_to_return)),
        param_to_out=(),
        param_to_sinks=tuple(sorted(param_to_sinks)),
        source_to_return=(),
        direct_sinks=tuple(sorted(direct_sinks)),
        completeness="partial" if reasons else "complete",
        reasons=tuple(reasons),
    )


def _components(
    call_graph: dict[str, tuple[str, ...]], names: set[str],
) -> list[list[str]]:
    """Tarjan SCC over the analysed subset (callees finish before callers)."""

    index_of: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    output: list[list[str]] = []
    counter = 0

    def walk(root: str) -> None:
        nonlocal counter
        work = [(root, iter(call_graph.get(root, ())))]
        index_of[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, children = work[-1]
            advanced = False
            for child in children:
                if child not in names:
                    continue
                if child not in index_of:
                    index_of[child] = low[child] = counter
                    counter += 1
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(call_graph.get(child, ()))))
                    advanced = True
                    break
                if child in on_stack:
                    low[node] = min(low[node], index_of[child])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index_of[node]:
                component: list[str] = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                output.append(component)

    for name in sorted(names):
        if name not in index_of:
            walk(name)
    return output


def _global_names(grouped: dict[str, list[dict]]) -> set[str]:
    """D-5: a name written in >= 2 different functions is a cross-function global."""

    writers: dict[str, set[str]] = {}
    for function, facts in grouped.items():
        params = _parameters(facts)
        for fact in facts:
            if fact.get("kind") != "assignment":
                continue
            for target in fact.get("write_targets") or ():
                base = str(target.get("base") or "")
                if not base or base in params:
                    continue
                writers.setdefault(base, set()).add(function)
    return {name for name, owners in writers.items() if len(owners) >= 2}


def _substitute(
    function: str,
    facts: list[dict],
    summaries: dict[str, FunctionSummary],
    by_base: dict[str, list[str]],
    caps: TaintCaps,
    depth: dict[str, int],
    steps: dict[str, int],
    extra_sinks: dict[str, Sink] | None = None,
) -> FunctionSummary:
    """Bottom-up substitution of callee summaries into this caller."""

    current = summaries[function]
    params = _parameters(facts)
    param_to_sinks = set(current.param_to_sinks)
    param_to_return = set(current.param_to_return)

    for fact in facts:
        if fact.get("kind") != "call":
            continue
        found = _sink_of(fact, extra_sinks)
        if found is not None:
            continue  # direct sink already handled
        base = _callee_base(str(fact.get("callee") or ""))
        targets = by_base.get(base, ())
        if len(targets) != 1:
            continue  # ambiguous or external: never guess
        callee = targets[0]
        if callee == function:
            continue  # recursion handled by the SCC check
        callee_summary = summaries.get(callee)
        if callee_summary is None:
            continue
        arguments = list(fact.get("argument_identifiers") or ())
        for position, callsite_id, tier in callee_summary.param_to_sinks:
            if position >= len(arguments):
                continue
            steps[function] = steps.get(function, 0) + 1
            if steps[function] > caps.max_steps_per_function:
                raise _BudgetExceeded("max_steps_per_function")
            for identifier in arguments[position] or ():
                parameter_position = params.get(str(identifier))
                if parameter_position is not None:
                    param_to_sinks.add((parameter_position, callsite_id, tier))
        if callee_summary.param_to_return:
            depth[function] = max(depth.get(function, 0), depth.get(callee, 0) + 1)
            if depth[function] > caps.max_summary_depth:
                raise _BudgetExceeded("max_summary_depth")
            for assigned in fact.get("assigned_to") or ():
                target = str(assigned)
                parameter_position = params.get(target)
                if parameter_position is None:
                    continue
                for position, shape in callee_summary.param_to_return:
                    if position >= len(arguments):
                        continue
                    if any(
                        params.get(str(identifier)) == parameter_position
                        for identifier in arguments[position] or ()
                    ):
                        param_to_return.add((parameter_position, shape))

    return replace(
        current,
        param_to_sinks=tuple(sorted(param_to_sinks)),
        param_to_return=tuple(sorted(param_to_return)),
    )


# ---------------------------------------------------------------------------
# AUD-29: bounded propagation summaries.
#
# The frozen ``_direct_summary`` / ``_substitute`` pair above answers "which
# sinks can a *parameter* reach if it is passed straight through as an
# argument". Real programs taint locals first (``buf = data; memcpy(dst, buf,
# n)``) and the forward tracer paid for that with a full step-by-step walk.
# These summaries add NOTHING to the legacy result: they are only consumed when
# the forward trace hits ``max_path_len`` (or when the caller explicitly asks
# for ``projection="summary"``). They never create verdicts; every path they
# produce carries ``witness_kind="summary_only"``.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _SinkSite:
    """Everything needed to rebuild one ``SinkRef`` from a summary callsite id."""

    sink_name: str
    tier: str
    subtype: str
    cwe: str
    file: str
    line: int
    function: str
    driven_by: str
    argument_index: int | None
    field: str
    fact: dict


def _mask_union(identifiers: object, masks: dict[str, set[int]]) -> set[int]:
    """Union of the parameter positions that taint any of ``identifiers``."""

    merged: set[int] = set()
    for identifier in identifiers or ():
        merged |= masks.get(str(identifier), set())
    return merged


class _LazyPropagationSummaries:
    """Build the AUD-29 propagation summaries only on the first depth wall.

    Building them eagerly cost ~50% of the libarchive baseline wall time even
    though no wall was hit. This holder makes the substitute free until a
    ``max_path_len`` wall actually needs it, and caches both success and the
    budget counter that disabled it.
    """

    def __init__(self, builder) -> None:
        self._builder = builder
        self._value: tuple[
            dict[str, FunctionSummary],
            dict[str, _SinkSite],
            dict[str, tuple[tuple[int, str, str], ...]],
        ] | None = None
        self.failure: str = ""

    def get(self) -> tuple[
        dict[str, FunctionSummary],
        dict[str, _SinkSite],
        dict[str, tuple[tuple[int, str, str], ...]],
    ] | None:
        if self._value is None and not self.failure:
            try:
                self._value = self._builder()
            except _BudgetExceeded as exc:
                self.failure = exc.counter
        return self._value


def _sink_site_table(
    resolver: _CallResolver,
    grouped: dict[str, list[dict]],
    analyzed: set[str],
    extra_sinks: dict[str, Sink] | None = None,
) -> dict[str, _SinkSite]:
    """``callsite_id -> _SinkSite`` for every sink shape in the analysed subset."""

    sites: dict[str, _SinkSite] = {}
    for name in sorted(analyzed):
        facts = grouped[name]
        for fact in facts:
            kind = fact.get("kind")
            if kind == "call":
                found = _sink_of(fact, extra_sinks)
                if found is None:
                    continue
                sink, _ = found
                callsite_id = resolver.resolve(
                    file=str(fact.get("file") or ""),
                    line=int(fact.get("line") or 0),
                    function=name,
                    callee=str(fact.get("callee") or ""),
                )
                if not callsite_id:
                    continue
                arguments = list(fact.get("argument_identifiers") or ())
                danger = _danger_indices(sink, arguments)
                position = danger[0] if danger and danger[0] < len(arguments) else None
                sites.setdefault(callsite_id, _SinkSite(
                    sink_name=sink.name,
                    tier=sink.tier,
                    subtype=sink.subtype,
                    cwe=sink.cwe,
                    file=str(fact.get("file") or ""),
                    line=int(fact.get("line") or 0),
                    function=name,
                    driven_by="",
                    argument_index=position,
                    field=(
                        _argument_text(fact, position)
                        if position is not None else ""
                    ),
                    fact=fact,
                ))
            elif kind == "assignment":
                target = _store_target(fact)
                if target is None:
                    continue
                sites.setdefault(_store_callsite_id(fact, name), _SinkSite(
                    sink_name=ARRAY_INDEX_WRITE,
                    tier="write",
                    subtype=ARRAY_INDEX_WRITE,
                    cwe="CWE-787",
                    file=str(fact.get("file") or ""),
                    line=int(fact.get("line") or 0),
                    function=name,
                    driven_by="indexed_store",
                    argument_index=None,
                    field=str(target.get("text") or "")[:120],
                    fact=fact,
                ))
            elif kind == "index":
                if str(fact.get("role") or "") != "load":
                    continue
                sites.setdefault(_index_read_callsite_id(fact, name), _SinkSite(
                    sink_name=ARRAY_INDEX_READ,
                    tier="read",
                    subtype=ARRAY_INDEX_READ,
                    cwe="CWE-125",
                    file=str(fact.get("file") or ""),
                    line=int(fact.get("line") or 0),
                    function=name,
                    driven_by="indexed_load",
                    argument_index=None,
                    field=str(fact.get("text") or "")[:120],
                    fact=fact,
                ))
    return sites


def _closure_summary(
    resolver: _CallResolver,
    function: str,
    facts: list[dict],
    summaries: dict[str, FunctionSummary],
    by_base: dict[str, list[str]],
    caps: TaintCaps,
    depth: dict[str, int],
    steps: dict[str, int],
    extra_sinks: dict[str, Sink] | None = None,
) -> FunctionSummary:
    """One function summary with an intra-procedural taint closure.

    Unlike ``_direct_summary`` the closure follows taint through local
    assignments (``masks`` maps every local to the parameter positions that
    reach it), so ``parameter -> local -> sink`` is summarised too. Callee
    summaries are substituted only for *single* resolved targets, never for an
    ambiguous/external callee. Budget hits raise ``_BudgetExceeded`` exactly
    like the legacy path; nothing here is fail-open.
    """

    identity, file, file_hash = _identity(facts)
    params = _parameters(facts)
    masks: dict[str, set[int]] = {name: {position} for name, position in params.items()}
    param_to_sinks: set[tuple[int, str, str]] = set()
    param_to_return: set[tuple[int, str]] = set()
    direct_sinks: set[str] = set()

    for fact in facts:
        steps[function] = steps.get(function, 0) + 1
        if steps[function] > caps.max_steps_per_function:
            raise _BudgetExceeded("max_steps_per_function")

        kind = fact.get("kind")
        if kind == "assignment":
            expression_mask = _mask_union(
                fact.get("expression_identifiers"), masks,
            )
            if not expression_mask:
                continue
            targets = {str(item) for item in fact.get("targets") or ()}
            if not targets:
                continue
            for target in targets:
                masks[target] = masks.get(target, set()) | expression_mask
            store = _store_target(fact)
            if store is not None:
                callsite_id = _store_callsite_id(fact, function)
                for position in expression_mask:
                    param_to_sinks.add((position, callsite_id, "write"))
        elif kind == "index":
            if str(fact.get("role") or "") != "load":
                continue
            text = str(fact.get("container") or "").strip()
            base = text if text.isidentifier() else _deref_base(text)
            identifiers = [base] if base else []
            identifiers.extend(
                str(item) for item in fact.get("index_identifiers") or ()
                if isinstance(item, str) and item
            )
            hit = _mask_union(identifiers, masks)
            if not hit:
                continue
            callsite_id = _index_read_callsite_id(fact, function)
            for position in hit:
                param_to_sinks.add((position, callsite_id, "read"))
        elif kind == "return":
            for position in _mask_union(fact.get("expression_identifiers"), masks):
                param_to_return.add((position, "value"))
        elif kind == "call":
            arguments = [
                list(item or ()) for item in fact.get("argument_identifiers") or ()
            ]
            found = _sink_of(fact, extra_sinks)
            if found is not None:
                sink, _ = found
                callsite_id = resolver.resolve(
                    file=str(fact.get("file") or file),
                    line=int(fact.get("line") or 0),
                    function=identity,
                    callee=str(fact.get("callee") or ""),
                )
                if not callsite_id:
                    continue
                direct_sinks.add(callsite_id)
                length_driven = False
                if sink.kind == "memcpy":
                    position = int(sink.arg_index)
                    if 0 < position < len(arguments):
                        destination = _argument_text(fact, 0)
                        length_text = _argument_text(fact, position)
                        if _is_field_access(destination) or _is_field_access(length_text):
                            for tainted_position in _mask_union(
                                arguments[position], masks,
                            ):
                                param_to_sinks.add(
                                    (tainted_position, callsite_id, sink.tier)
                                )
                                length_driven = True
                if length_driven:
                    continue
                for position in _danger_indices(sink, arguments):
                    if position >= len(arguments):
                        continue
                    tier = _tier_for_argument(sink, position)
                    for tainted_position in _mask_union(
                        arguments[position], masks,
                    ):
                        param_to_sinks.add((tainted_position, callsite_id, tier))
                continue

            base = _callee_base(str(fact.get("callee") or ""))
            targets = by_base.get(base, ())
            if len(targets) != 1:
                continue  # ambiguous or external: never guess
            callee = targets[0]
            if callee == function:
                continue  # recursion stays intra-procedural
            callee_summary = summaries.get(callee)
            if callee_summary is None:
                continue
            for callee_position, callsite_id, tier in callee_summary.param_to_sinks:
                if callee_position >= len(arguments):
                    continue
                for tainted_position in _mask_union(
                    arguments[callee_position], masks,
                ):
                    param_to_sinks.add((tainted_position, callsite_id, tier))
            if callee_summary.param_to_return:
                assigned = [str(item) for item in fact.get("assigned_to") or ()]
                if assigned:
                    depth[function] = max(
                        depth.get(function, 0), depth.get(callee, 0) + 1,
                    )
                    if depth[function] > caps.max_summary_depth:
                        raise _BudgetExceeded("max_summary_depth")
                    for callee_position, shape in callee_summary.param_to_return:
                        if callee_position >= len(arguments):
                            continue
                        source_mask = _mask_union(arguments[callee_position], masks)
                        if not source_mask:
                            continue
                        for target in assigned:
                            masks[target] = masks.get(target, set()) | source_mask
                        for position in source_mask:
                            param_to_return.add((position, shape))

    reasons: list[str] = []
    if not file_hash:
        reasons.append(REASON_FUNCTION_IDENTITY_MISSING)

    return FunctionSummary(
        function=function,
        file=file,
        file_hash=file_hash,
        param_to_return=tuple(sorted(param_to_return)),
        param_to_out=(),
        param_to_sinks=tuple(sorted(param_to_sinks)),
        source_to_return=(),
        direct_sinks=tuple(sorted(direct_sinks)),
        completeness="partial" if reasons else "complete",
        reasons=tuple(reasons),
    )


def _propagation_summaries(
    resolver: _CallResolver,
    grouped: dict[str, list[dict]],
    analyzed: set[str],
    call_graph: dict[str, tuple[str, ...]],
    by_base: dict[str, list[str]],
    caps: TaintCaps,
    extra_sinks: dict[str, Sink] | None = None,
) -> tuple[dict[str, FunctionSummary], dict[str, int]]:
    """Bottom-up closure summaries over the SCC order (callees first)."""

    summaries: dict[str, FunctionSummary] = {}
    depth: dict[str, int] = {}
    steps: dict[str, int] = {}
    for component in _components(call_graph, analyzed):
        for name in component:
            summaries[name] = _closure_summary(
                resolver,
                name,
                grouped[name],
                summaries,
                by_base,
                caps,
                depth,
                steps,
                extra_sinks,
            )
    return summaries, steps


def _summary_path(
    *,
    source: TaintSource,
    entry: str,
    parameter_fact: dict,
    site: _SinkSite,
    callsite_id: str,
    tier: str,
) -> TaintPath:
    """One ``witness_kind="summary_only"`` path (bounded, never a verdict)."""

    if callsite_id.startswith(STORE_CALLSITE_PREFIX):
        terminal_kind = "index_write"
    elif callsite_id.startswith(INDEX_READ_CALLSITE_PREFIX):
        terminal_kind = "index_read"
    else:
        terminal_kind = "call_arg"
    terminal = _step(site.fact, terminal_kind, function=site.function)
    if site.function == entry:
        steps: tuple[TaintStep, ...] = (terminal,)
    else:
        steps = (
            _step(parameter_fact, "summary", function=entry),
            terminal,
        )
    sink_ref = SinkRef(
        callsite_id=callsite_id,
        sink_name=site.sink_name,
        tier=tier,
        subtype=site.subtype,
        cwe=site.cwe,
        file=site.file,
        line=site.line,
        function=site.function,
        driven_by=site.driven_by,
        argument_index=site.argument_index,
        field=site.field,
    )
    return TaintPath(
        path_id=_path_id(source, sink_ref, steps),
        source=source,
        sink=sink_ref,
        steps=steps,
        path_len=max(1, len(steps)),
        confidence="medium",
        control_status="unknown",
        witness_kind="summary_only",
    )


def _summary_projection(
    *,
    entry_functions: tuple[str, ...],
    grouped: dict[str, list[dict]],
    summaries: dict[str, FunctionSummary],
    sites: dict[str, _SinkSite],
    caps: TaintCaps,
) -> tuple[list[TaintPath], dict[str, tuple[str, ...]], dict[str, int]]:
    """Project entry ``param_to_sinks`` into paths (no forward traversal).

    Same fail-closed accounting as the tracer: ``max_paths_per_source`` and
    ``max_total_paths`` raise, they never return a partial result.
    """

    counters = {
        "summary_paths": 0,
        "summary_unresolved_sinks": 0,
        "summary_entries": 0,
    }
    representatives: dict[tuple, TaintPath] = {}
    folded: dict[str, list[str]] = {}
    per_source: dict[tuple[str, str, str], int] = {}

    def _fold(path: TaintPath) -> None:
        key = _merge_key(path)
        current = representatives.get(key)
        if current is None:
            representatives[key] = path
            return
        if path.path_id == current.path_id:
            return
        if (path.path_len, path.path_id) < (current.path_len, current.path_id):
            merged = list(folded.pop(current.path_id, []))
            merged.append(current.path_id)
            merged.extend(folded.pop(path.path_id, []))
            folded[path.path_id] = merged
            representatives[key] = path
            return
        folded.setdefault(current.path_id, []).append(path.path_id)

    for entry in entry_functions:
        summary = summaries.get(entry)
        if summary is None:
            continue
        counters["summary_entries"] += 1
        for fact in grouped.get(entry, ()):
            if fact.get("kind") != "parameter":
                continue
            position = fact.get("parameter_position")
            if type(position) is not int or position < 0:
                continue
            name = str(fact.get("name") or "")
            source = _source_of(entry, name, fact, position)
            source_key = (source.kind, source.function, source.name)
            for parameter_position, callsite_id, tier in summary.param_to_sinks:
                if parameter_position != position or tier not in _TIER_ORDER:
                    continue
                site = sites.get(callsite_id)
                if site is None:
                    counters["summary_unresolved_sinks"] += 1
                    continue
                counters["summary_paths"] += 1
                per_source[source_key] = per_source.get(source_key, 0) + 1
                if per_source[source_key] > caps.max_paths_per_source:
                    raise _BudgetExceeded("max_paths_per_source")
                _fold(_summary_path(
                    source=source,
                    entry=entry,
                    parameter_fact=fact,
                    site=site,
                    callsite_id=callsite_id,
                    tier=tier,
                ))

    high = [
        path for path in representatives.values() if path.sink.tier != "read"
    ]
    reads = [
        path for path in representatives.values() if path.sink.tier == "read"
    ]
    if len(high) > caps.max_total_paths:
        raise _BudgetExceeded("max_total_paths")
    paths = high
    if len(high) + len(reads) <= caps.max_total_paths:
        paths = high + reads
    if len(paths) > caps.max_total_paths:
        raise _BudgetExceeded("max_total_paths")
    kept = {path.path_id for path in paths}
    merged_ids = {
        representative: tuple(folded.get(representative, ()))
        for representative in kept
    }
    return paths, merged_ids, counters


def _step(fact: dict, kind: str, *, via_global: bool = False, function: str = "") -> TaintStep:
    return TaintStep(
        kind=kind,
        function=str(fact.get("qualified_function") or fact.get("function") or function),
        file=str(fact.get("file") or ""),
        line=int(fact.get("line") or 0),
        expression=str(fact.get("text") or "")[:160],
        via_global=via_global,
    )


def _merge_key(path: TaintPath) -> tuple:
    """AUD-28: equivalence key for one path (the shortest one is the lead).

    ``(source identity, sink function, sink location)`` plus the hazard class
    and confidence. The extra two fields are not cosmetic: the existing triage
    keys one ``memcpy`` line by ``subtype``/``tier`` (destination write vs
    source read) and picks representatives by confidence, so folding across
    them would relabel the lead tier and change the frozen 369-location view.
    """

    source = path.source
    sink = path.sink
    return (
        source.kind,
        source.function,
        source.name,
        source.file,
        int(source.line or 0),
        sink.function,
        sink.file,
        int(sink.line or 0),
        sink.tier,
        sink.subtype,
        path.confidence,
    )


def _path_id(source: TaintSource, sink: SinkRef, steps: tuple[TaintStep, ...]) -> str:
    payload = [
        source.kind,
        source.name,
        source.function,
        sink.callsite_id,
        *[(step.kind, step.function, str(step.line), step.expression) for step in steps],
    ]
    return hashlib.sha256(
        json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]


class _Tracer:
    """Forward symbolic traversal from one entry parameter."""

    def __init__(
        self,
        *,
        grouped: dict[str, list[dict]],
        summaries: dict[str, FunctionSummary],
        by_base: dict[str, list[str]],
        resolver: _CallResolver,
        globals_: set[str],
        caps: TaintCaps,
        source: TaintSource,
        extra_sinks: dict[str, Sink] | None = None,
        propagation: _LazyPropagationSummaries | None = None,
    ) -> None:
        self.grouped = grouped
        self.summaries = summaries
        self.by_base = by_base
        self.resolver = resolver
        self.globals = globals_
        self.caps = caps
        self.source = source
        self.extra_sinks = extra_sinks or {}
        #: AUD-29: when provided, a ``max_path_len`` wall degrades to summary
        #: paths instead of closing the whole projection. ``None`` keeps the
        #: legacy fail-closed behaviour (``projection="legacy"``).
        self.propagation = propagation
        self.summary_hops = 0
        self.unresolved_hops = 0
        self.summary_emitted = 0
        self.paths: dict[str, list[TaintPath]] = {tier: [] for tier in _TIER_ORDER}
        self.global_flows = 0
        self.per_source = 0
        self.steps_per_function: dict[str, int] = {}
        #: AUD-27: budget accounting, not taint semantics. A repeated read of the
        #: same global inside the same function is the same unit of work; it is
        #: charged once per source trace. Hits/reachability are unchanged.
        self.global_hit_pairs: set[tuple[str, str]] = set()
        #: AUD-28: one representative per equivalence key; the shortest path
        #: wins. ``merged_path_ids`` keeps every folded ``path_id`` recoverable.
        self.representatives: dict[tuple, TaintPath] = {}
        self.merged_path_ids: dict[str, list[str]] = {}
        self.paths_visited = 0
        self.merged_paths = 0

    def trace(self, function: str, parameter_name: str) -> None:
        self._walk(
            function,
            {parameter_name},
            steps=(),
            edges=0,
            visited=frozenset({function}),
            via_global=False,
        )
        for tier in _TIER_ORDER:
            self.paths[tier] = [
                path for path in self.representatives.values()
                if path.sink.tier == tier
            ]

    def _walk(
        self,
        function: str,
        tainted: set[str],
        *,
        steps: tuple[TaintStep, ...],
        edges: int,
        visited: frozenset[str],
        via_global: bool,
    ) -> None:
        facts = self.grouped.get(function, ())
        # A8: lifetimes are per-function. ``pending`` maps a tainted pointer to
        # ``(free_callsite_id, free_fact, used_global)``; it never crosses a
        # call boundary (cross-function UAF stays unknown).
        pending: dict[str, tuple[str, dict, bool]] = {}
        for fact in facts:
            # §2.7: per-function step budget, checked before every fact.
            self.steps_per_function[function] = (
                self.steps_per_function.get(function, 0) + 1
            )
            if self.steps_per_function[function] > self.caps.max_steps_per_function:
                raise _BudgetExceeded("max_steps_per_function")

            kind = fact.get("kind")
            if kind == "assignment":
                identifiers = {
                    str(item) for item in fact.get("expression_identifiers") or ()
                }
                # A8: a dereference of a pointer freed earlier in THIS function
                # is a use-after-free. Checked before the taint gate because a
                # pending entry is already tainted (an untainted ``free`` never
                # registers).
                use = self._uaf_assignment(fact, pending)
                if use is not None:
                    pointer, step_kind, text = use
                    self._emit_use_after_free(
                        function=function,
                        freed=pending[pointer],
                        use_fact=fact,
                        step_kind=step_kind,
                        steps=steps,
                        via_global=via_global,
                        field=text,
                    )
                # Writing the pointer variable itself ends the freed lifetime.
                for target in fact.get("write_targets") or ():
                    if isinstance(target, dict) and target.get("kind") == "name":
                        pending.pop(str(target.get("base") or ""), None)
                if not identifiers & tainted:
                    continue
                targets = {str(item) for item in fact.get("targets") or ()}
                if not targets:
                    continue
                tainted |= targets
                steps = steps + (
                    _step(
                        fact, _field_write_step_kind(fact), via_global=via_global,
                    ),
                )
                store = _store_target(fact)
                if store is not None:
                    # T11: an indexed store target is a write-tier sink whose
                    # shape (not a function name) proves ``array_index_write``.
                    self._emit_store(fact, function, store, steps, edges, via_global)
            elif kind == "index":
                # AUD-20: an indexed LOAD is a read-tier sink (CWE-125). The
                # role comes from the parser (store = assignment LHS), so a
                # store never produces a read path and vice versa.
                self._maybe_index_read(
                    fact, function, tainted, steps, edges, via_global,
                )
            elif kind == "call":
                arguments = [list(item or ()) for item in fact.get("argument_identifiers") or ()]
                callee = _callee_base(str(fact.get("callee") or ""))

                # A8: an argument that dereferences a freed pointer is a read
                # use-after-free (checked before the fresh lifetime handling).
                self._uaf_call(
                    fact, arguments, pending,
                    function=function, steps=steps, via_global=via_global,
                )

                found = _sink_of(fact, self.extra_sinks)
                if found is not None:
                    sink, _ = found
                    callsite_id = self.resolver.resolve(
                        file=str(fact.get("file") or ""),
                        line=int(fact.get("line") or 0),
                        function=function,
                        callee=str(fact.get("callee") or ""),
                    )
                    if not callsite_id:
                        continue
                    if sink.kind == "free":
                        # A8: a lone ``free`` only ends a lifetime; it never
                        # emits a path on its own. Only a tainted pointer can
                        # produce a later use-after-free.
                        if arguments:
                            hit, from_global = self._tainted_arg(
                                arguments[0], tainted, function,
                            )
                            if hit:
                                for pointer in sorted(
                                    {str(item) for item in arguments[0]}
                                    & (tainted | self.globals)
                                ):
                                    pending[pointer] = (
                                        callsite_id, fact, from_global,
                                    )
                        continue
                    length_driven = self._length_driven(
                        fact, sink, arguments, tainted,
                    )
                    if length_driven is not None:
                        position, length_text = length_driven
                        self._emit(
                            fact, function, sink, sink.tier, callsite_id,
                            steps, edges, via_global, False,
                            driven_by="length_argument",
                            argument_index=position,
                            field=length_text,
                        )
                        continue
                    for position in _danger_indices(sink, arguments):
                        if position >= len(arguments):
                            continue
                        hit, used_global = self._tainted_arg(
                            arguments[position], tainted, function,
                        )
                        if not hit:
                            continue
                        tier = _tier_for_argument(sink, position)
                        self._emit(
                            fact, function, sink, tier, callsite_id,
                            steps, edges, via_global, used_global,
                            argument_index=position,
                            field=_argument_text(fact, position),
                        )
                    continue

                targets = self.by_base.get(callee, ())
                if len(targets) != 1 or targets[0] in visited:
                    continue
                callee_name = targets[0]
                callee_facts = self.grouped.get(callee_name, ())
                callee_params = _parameters(callee_facts)
                bound: set[str] = set()
                used_global = False
                for name, position in callee_params.items():
                    if position >= len(arguments):
                        continue
                    hit, from_global = self._tainted_arg(
                        arguments[position], tainted, function,
                    )
                    if hit:
                        bound.add(name)
                        used_global = used_global or from_global
                if not bound:
                    continue
                if edges + 1 > self.caps.max_path_len:
                    if self.propagation is not None:
                        # AUD-29: a depth wall is no longer a global fail-closed.
                        # With summary evidence we emit summary-only paths;
                        # without it we skip ONLY this branch and report the
                        # result as truncated (unvisited callsites stay
                        # ``unknown``). Legacy mode keeps the hard failure.
                        ready = self.propagation.get()
                        if ready is not None and self._emit_summary_hop(
                            ready,
                            callee_name,
                            callee_params,
                            bound,
                            fact,
                            steps,
                            edges,
                            via_global,
                            used_global,
                        ):
                            pass
                        else:
                            self.unresolved_hops += 1
                        continue
                    raise _BudgetExceeded("max_path_len")
                crossing = steps
                if used_global and (not steps or steps[-1].kind != "global"):
                    crossing = steps + (_step(fact, "global", via_global=True),)
                self._walk(
                    callee_name,
                    bound,
                    steps=crossing + (_step(
                        fact, "call_arg", via_global=via_global or used_global,
                    ),),
                    edges=edges + 1,
                    visited=visited | {callee_name},
                    via_global=via_global or used_global,
                )

    def _tainted_arg(
        self, identifiers: list, tainted: set[str], function: str,
    ) -> tuple[bool, bool]:
        """Return ``(hit, used_global)``; a global read counts as a low-trust hit.

        AUD-27: ``global_flows`` charges each distinct ``(function, global)``
        pair once per source trace. The taint result is identical to the old
        per-occurrence rule; only the resource counter stops double-charging
        the same work reached through different call contexts.
        """

        hits = {str(item) for item in identifiers} & tainted
        used_global = False
        for identifier in {str(item) for item in identifiers} & self.globals:
            pair = (function, identifier)
            if pair not in self.global_hit_pairs:
                self.global_hit_pairs.add(pair)
                self.global_flows += 1
                if self.global_flows > self.caps.max_global_flows:
                    raise _BudgetExceeded("max_global_flows")
            hits.add(identifier)
            used_global = True
        return bool(hits), used_global

    def _length_driven(
        self,
        fact: dict,
        sink: Sink,
        arguments: list,
        tainted: set[str],
    ) -> tuple[int, str] | None:
        """T12: tainted ``memcpy`` length where the call shape carries a field.

        The length position comes from the catalog's ``arg_index`` (2 for the
        ``memcpy`` family), never a hard-coded literal. At least one of the
        destination / length arguments must be a syntactic field access
        (``s->len`` / ``s.buf``); a plain scalar copy keeps its
        destination-driven path and is NOT re-labelled here. This is a lead
        shape, not a verdict, and it never widens a ``no_path``.
        """

        if sink.kind != "memcpy":
            return None
        position = int(sink.arg_index)
        if position <= 0 or position >= len(arguments):
            return None
        destination_text = _argument_text(fact, 0)
        length_text = _argument_text(fact, position)
        if not (_is_field_access(destination_text) or _is_field_access(length_text)):
            return None
        if not {str(item) for item in arguments[position]} & tainted:
            return None
        return position, length_text

    def _uaf_assignment(
        self, fact: dict, pending: dict[str, tuple[str, dict, bool]],
    ) -> tuple[str, str, str] | None:
        """A8: the freed pointer used by one assignment, if any (write first)."""

        for target in fact.get("write_targets") or ():
            if not isinstance(target, dict):
                continue
            kind = target.get("kind")
            if kind not in {"field", "deref"}:
                continue
            base = str(target.get("base") or "").strip()
            if base not in pending:
                continue
            step_kind = "field_write" if kind == "field" else "deref"
            return base, step_kind, str(target.get("text") or "")[:120]
        expression = str(fact.get("expression") or "")
        base = _deref_base(expression)
        if base not in pending:
            return None
        step_kind = "field_read" if _is_field_access(expression) else "deref"
        return base, step_kind, expression.strip()[:120]

    def _uaf_call(
        self,
        fact: dict,
        arguments: list,
        pending: dict[str, tuple[str, dict, bool]],
        *,
        function: str,
        steps: tuple[TaintStep, ...],
        via_global: bool,
    ) -> None:
        """A8: one read use-after-free per argument that dereferences a freed pointer."""

        for position in range(len(arguments)):
            text = _argument_text(fact, position)
            pointer = _deref_base(text)
            if pointer not in pending:
                continue
            step_kind = "field_read" if _is_field_access(text) else "deref"
            self._emit_use_after_free(
                function=function,
                freed=pending[pointer],
                use_fact=fact,
                step_kind=step_kind,
                steps=steps,
                via_global=via_global,
                field=text,
            )

    def _emit_use_after_free(
        self,
        *,
        function: str,
        freed: tuple[str, dict, bool],
        use_fact: dict,
        step_kind: str,
        steps: tuple[TaintStep, ...],
        via_global: bool,
        field: str,
    ) -> None:
        """A8: one ``use_after_free`` write-tier path anchored on the free site."""

        callsite_id, free_fact, freed_global = freed
        lifetime = SINK_BY_NAME["free"]
        low_trust = via_global or freed_global
        sink_ref = SinkRef(
            callsite_id=callsite_id,
            sink_name=lifetime.name,
            tier="write",
            subtype=USE_AFTER_FREE,
            cwe="CWE-416",
            file=str(free_fact.get("file") or ""),
            line=int(free_fact.get("line") or 0),
            function=function,
            driven_by=USE_AFTER_FREE,
            argument_index=(
                int(lifetime.danger_arg_indices[0])
                if lifetime.danger_arg_indices else None
            ),
            field=field,
        )
        full_steps = steps + (
            _step(use_fact, step_kind, via_global=low_trust, function=function),
        )
        path = TaintPath(
            path_id=_path_id(self.source, sink_ref, full_steps),
            source=self.source,
            sink=sink_ref,
            steps=full_steps,
            path_len=len(full_steps),
            confidence="low" if low_trust else "medium",
            control_status="unknown",
        )
        self._record(path, "write")

    def _emit_summary_hop(
        self,
        ready: tuple[
            dict[str, FunctionSummary],
            dict[str, _SinkSite],
            dict[str, tuple[tuple[int, str, str], ...]],
        ],
        callee: str,
        callee_params: dict[str, int],
        bound: set[str],
        fact: dict,
        steps: tuple[TaintStep, ...],
        edges: int,
        via_global: bool,
        used_global: bool,
    ) -> bool:
        """AUD-29: replace one too-deep callee with its summary.

        Returns ``True`` only when at least one path was emitted; otherwise
        the caller skips this branch (auto) or keeps the legacy
        ``max_path_len`` failure. Every emitted path is a ``summary_only``
        witness: it proves the summary relation, not a concrete runtime chain.

        The per-source ``_SUMMARY_HOP_LIMIT`` keeps this bounded substitute
        from charging the forward tracer's own ``max_paths_per_source``.
        """

        summaries, sites, ordered = ready
        if self.summary_emitted >= _SUMMARY_HOP_LIMIT:
            return False
        summary = summaries.get(callee)
        if summary is None:
            return False
        position_by_name = {name: position for name, position in callee_params.items()}
        crossing = steps + (
            _step(fact, "call_arg", via_global=via_global or used_global),)
        emitted = False
        for parameter_position, callsite_id, tier in ordered.get(callee, ()):
            if self.summary_emitted >= _SUMMARY_HOP_LIMIT:
                break
            if tier not in _TIER_ORDER:
                continue
            name = next(
                (key for key, value in position_by_name.items()
                 if value == parameter_position),
                None,
            )
            if name is None or name not in bound:
                continue
            site = sites.get(callsite_id)
            if site is None:
                continue
            terminal = _step(
                site.fact,
                "index_write" if callsite_id.startswith(STORE_CALLSITE_PREFIX)
                else "index_read" if callsite_id.startswith(INDEX_READ_CALLSITE_PREFIX)
                else "call_arg",
                via_global=via_global or used_global,
                function=site.function,
            )
            full_steps = crossing + (terminal,)
            sink_ref = SinkRef(
                callsite_id=callsite_id,
                sink_name=site.sink_name,
                tier=tier,
                subtype=site.subtype,
                cwe=site.cwe,
                file=site.file,
                line=site.line,
                function=site.function,
                driven_by=site.driven_by,
                argument_index=site.argument_index,
                field=site.field,
            )
            candidate = TaintPath(
                path_id=_path_id(self.source, sink_ref, full_steps),
                source=self.source,
                sink=sink_ref,
                steps=full_steps,
                path_len=edges + 1,
                confidence="low" if via_global or used_global else "medium",
                control_status="unknown",
                witness_kind="summary_only",
            )
            # AUD-29: a summary hop can fire at many depth walls along one
            # trace. Folding already treats an identical (source, sink) as no
            # new evidence, so do not charge ``max_paths_per_source`` again
            # for it; otherwise repeated walls recreate the all-or-nothing
            # budget failure this change exists to remove.
            if _merge_key(candidate) in self.representatives:
                continue
            self._record(candidate, tier)
            self.summary_emitted += 1
            emitted = True
        if emitted:
            self.summary_hops += 1
        return emitted

    def _emit(
        self,
        fact: dict,
        function: str,
        sink: Sink,
        tier: str,
        callsite_id: str,
        steps: tuple[TaintStep, ...],
        edges: int,
        via_global: bool,
        used_global: bool,
        *,
        driven_by: str = "",
        argument_index: int | None = None,
        field: str = "",
    ) -> None:
        full_steps = steps
        if used_global and (not full_steps or full_steps[-1].kind != "global"):
            full_steps = full_steps + (_step(fact, "global", via_global=True),)
        final = _step(
            fact, "call_arg", via_global=via_global or used_global, function=function,
        )
        full_steps = full_steps + (final,)
        low_trust = via_global or used_global
        sink_ref = SinkRef(
            callsite_id=callsite_id,
            sink_name=sink.name,
            tier=tier,
            subtype=sink.subtype,
            cwe=sink.cwe,
            file=str(fact.get("file") or ""),
            line=int(fact.get("line") or 0),
            function=function,
            driven_by=driven_by,
            argument_index=argument_index,
            field=field,
        )
        path = TaintPath(
            path_id=_path_id(self.source, sink_ref, full_steps),
            source=self.source,
            sink=sink_ref,
            steps=full_steps,
            path_len=edges + 1,
            confidence="low" if low_trust else "medium",
            control_status="unknown",
        )
        self._record(path, tier)

    def _emit_store(
        self,
        fact: dict,
        function: str,
        target: dict,
        steps: tuple[TaintStep, ...],
        edges: int,
        via_global: bool,
    ) -> None:
        """T11: emit one ``array_index_write`` store path (annotation only)."""

        callsite_id = _store_callsite_id(fact, function)
        sink_ref = SinkRef(
            callsite_id=callsite_id,
            sink_name=ARRAY_INDEX_WRITE,
            tier="write",
            subtype=ARRAY_INDEX_WRITE,
            cwe="CWE-787",
            file=str(fact.get("file") or ""),
            line=int(fact.get("line") or 0),
            function=function,
            driven_by="indexed_store",
            argument_index=None,
            field=str(target.get("text") or "")[:120],
        )
        path = TaintPath(
            path_id=_path_id(self.source, sink_ref, steps),
            source=self.source,
            sink=sink_ref,
            steps=steps,
            path_len=edges,
            confidence="low" if via_global else "medium",
            control_status="unknown",
        )
        self._record(path, "write")

    def _maybe_index_read(
        self,
        fact: dict,
        function: str,
        tainted: set[str],
        steps: tuple[TaintStep, ...],
        edges: int,
        via_global: bool,
    ) -> None:
        """AUD-20: emit one ``array_index_read`` path for a tainted indexed load.

        Trigger: the parser marked the subscript as a ``load`` AND either the
        container base is a tainted identifier (``buf[i]`` / ``p->buf[i]`` ->
        ``p``) or one of the index identifiers is tainted. Anything else stays
        silent; no names, no types and no bounds are guessed.
        """

        if str(fact.get("role") or "") != "load":
            return
        text = str(fact.get("container") or "").strip()
        base = text if text.isidentifier() else _deref_base(text)
        identifiers = [base] if base else []
        identifiers.extend(
            str(item) for item in fact.get("index_identifiers") or ()
            if isinstance(item, str) and item
        )
        hit, used_global = self._tainted_arg(identifiers, tainted, function)
        if not hit:
            return
        low_trust = via_global or used_global
        callsite_id = _index_read_callsite_id(fact, function)
        sink_ref = SinkRef(
            callsite_id=callsite_id,
            sink_name=ARRAY_INDEX_READ,
            tier="read",
            subtype=ARRAY_INDEX_READ,
            cwe="CWE-125",
            file=str(fact.get("file") or ""),
            line=int(fact.get("line") or 0),
            function=function,
            driven_by="indexed_load",
            argument_index=None,
            field=str(fact.get("text") or "")[:120],
        )
        full_steps = steps + (
            _step(fact, "index_read", via_global=low_trust, function=function),
        )
        path = TaintPath(
            path_id=_path_id(self.source, sink_ref, full_steps),
            source=self.source,
            sink=sink_ref,
            steps=full_steps,
            path_len=edges,
            confidence="low" if low_trust else "medium",
            control_status="unknown",
        )
        self._record(path, "read")

    def _record(self, path: TaintPath, tier: str) -> None:
        """Count and store one path; every cap hit MUST fail closed.

        AUD-28: paths are folded on ``_merge_key`` while the trace runs, so
        neither memory nor ``summary.paths`` grows with the different routes
        that reach the same sink from the same source. ``per_source`` still
        charges every visited path, keeping the cap maths and its fail-closed
        semantics unchanged.
        """

        self.per_source += 1
        self.paths_visited += 1
        if self.per_source > self.caps.max_paths_per_source:
            raise _BudgetExceeded("max_paths_per_source")
        key = _merge_key(path)
        current = self.representatives.get(key)
        if current is None:
            self.representatives[key] = path
            return
        self.merged_paths += 1
        if path.path_id == current.path_id:
            return
        if (path.path_len, path.path_id) < (current.path_len, current.path_id):
            # The new path is a better (shorter) representative: the previous
            # one joins the folded set, carrying its own folded ids with it.
            folded = self.merged_path_ids.pop(current.path_id, [])
            folded.append(current.path_id)
            folded.extend(self.merged_path_ids.pop(path.path_id, []))
            self.merged_path_ids[path.path_id] = folded
            self.representatives[key] = path
            return
        self.merged_path_ids.setdefault(current.path_id, []).append(path.path_id)


def _source_of(function: str, name: str, fact: dict, position: int) -> TaintSource:
    shape = f"{fact.get('type') or ''} {fact.get('declarator') or ''}"
    kind = "entry_param_buffer" if "*" in shape or "[" in shape else "entry_param_length"
    return TaintSource(
        kind=kind,
        name=name,
        function=function,
        file=str(fact.get("file") or ""),
        line=int(fact.get("line") or 0),
        callsite_id="",
        trust_level="attacker",
    )


def _resolve_entry(name: str, analyzed: set[str]) -> str:
    """Exact identity, else the ONE analysed function sharing the name segment."""

    if name in analyzed:
        return name
    base = _callee_base(name)
    matches = [item for item in analyzed if _callee_base(item) == base]
    return matches[0] if len(matches) == 1 else ""


def _entry_functions(entries: list[str], analyzed: set[str]) -> tuple[str, ...]:
    """Join declared entry names to parsed function identities (no guessing).

    Call facts qualify names with the file prefix (``lib.c:parse``), while the
    graph/reachability layer uses the name level. An entry is accepted when
    its identity is exact, or when exactly ONE analysed function shares its
    name segment; ambiguity stays unresolved.
    """

    unique: list[str] = []
    for entry in entries:
        resolved = _resolve_entry(entry, analyzed)
        if resolved and resolved not in unique:
            unique.append(resolved)
    return tuple(unique)


def _normalized_call_graph(
    program_map: ProgramMap,
    analyzed: set[str],
    by_base: dict[str, list[str]],
) -> dict[str, tuple[str, ...]]:
    """Bounded graph over analysed qualified names only.

    Raw ``ProgramMap.call_graph`` keys are qualified while its values are bare
    names; edges are re-bound through ``by_base`` and dropped when the callee
    is ambiguous or outside the analysed subset -- never guessed.
    """

    raw = {
        str(key): tuple(str(item) for item in value)
        for key, value in program_map.call_graph.items()
    }
    keys_by_base: dict[str, list[str]] = {}
    for key in raw:
        keys_by_base.setdefault(_callee_base(key), []).append(key)

    graph: dict[str, tuple[str, ...]] = {}
    for caller in analyzed:
        if caller in raw:
            raw_keys: list[str] = [caller]
        else:
            candidates = keys_by_base.get(_callee_base(caller), [])
            raw_keys = candidates if len(candidates) == 1 else []
        resolved: set[str] = set()
        for key in raw_keys:
            for callee in raw.get(key, ()):
                targets = by_base.get(_callee_base(callee), ())
                if len(targets) == 1:
                    resolved.add(targets[0])
        if resolved:
            graph[caller] = tuple(sorted(resolved))
    return graph


def _reachable_names(program_map: ProgramMap, entries: list[str]) -> set[str]:
    """Name-level reachability, delegated to the single existing BFS.

    ``ProgramMap.call_graph`` keys are file-qualified while its values (and
    declared entry names) are bare; :func:`reachable_function_names` is defined
    at the function-name level, so the graph is projected to that level before
    the one traversal. Projection over-approximates (same-named functions in
    different files collapse), which can only widen the analysed subset.
    """

    name_graph: dict[str, set[str]] = {}
    for caller, callees in program_map.call_graph.items():
        name_graph.setdefault(_callee_base(str(caller)), set()).update(
            _callee_base(str(callee)) for callee in callees
        )
    shim = replace(
        program_map,
        call_graph={key: tuple(sorted(value)) for key, value in name_graph.items()},
        entry_points=tuple({"name": _callee_base(entry)} for entry in entries),
    )
    return reachable_function_names(shim)


def build_taint_summary(
    index: ProgramIndex,
    *,
    program_map: ProgramMap | None = None,
    caps: TaintCaps | None = None,
    entries: object | None = None,
    scope_files: object | None = None,
    macro_reads: object | None = None,
    projection: str = "auto",
) -> TaintSummary:
    """Build the frozen bounded summary for the *current* index.

    Reads ``index.source_facts`` only. Without ``program_map`` every function
    gets its direct summary and no path is claimed (T3 behaviour).

    AUD-18: ``entries`` is the explicit entry population the caller brought in
    with the request. When it is empty/absent the frozen
    ``index.taint_entry_basis`` is used, and only when that is also empty does
    the historical fallback chain (``ProgramMap.entry_points`` ->
    ``index.entry_api_names``) apply -- unchanged, including its
    ``no_entry_points`` outcome.

    AUD-18 scope: ``scope_files`` is the explicit file scope carried by the
    request (the format source files). ``None`` means "no scope requested" and
    keeps the historical projection byte-for-byte; a *requested* scope that is
    empty or resolves to no defined function is fail-closed (``unavailable`` +
    reason, never ``no_path``). When given, only functions DEFINED in those
    files produce facts/paths; cross-procedure summaries keep the existing SCC
    order over that subset.

    AUD-20: ``macro_reads`` is the optional configured macro-read name list
    (profile data). ``None`` takes the frozen ``index.taint_macro_reads``; an
    empty list keeps the historical projection byte-for-byte. The names are
    never interpreted here beyond "this callee reads its first argument".
    """

    caps = caps or TaintCaps()
    if projection not in _PROJECTIONS:
        raise ValueError(f"unknown taint projection: {projection!r}")
    explicit = normalize_taint_entry_names(entries)
    basis = explicit or normalize_taint_entry_names(index.taint_entry_basis)
    basis_digest = _entry_basis_digest(basis)
    scope_requested = scope_files is not None
    scope = (
        normalize_taint_scope_files(scope_files)
        if scope_requested
        else normalize_taint_scope_files(index.taint_scope_files)
    )
    scope_digest = _scope_basis_digest(scope)
    macro_names = normalize_taint_macro_reads(
        index.taint_macro_reads if macro_reads is None else macro_reads
    )
    macro_digest = _macro_reads_digest(macro_names)
    extra_sinks = _macro_read_sinks(macro_names)
    digest = _digest(
        index,
        caps,
        basis_digest,
        scope_digest,
        macro_digest,
        "" if projection == "auto" else projection,
    )
    basis_fields = {
        "entry_basis_digest": basis_digest,
        "entry_count": len(basis),
    }
    scope_fields = {
        "scope_basis_digest": scope_digest,
        "scope_files": scope,
    }

    if scope_requested and not scope:
        # A request that names no usable file is NOT "no scope": it cannot be
        # honoured, so the whole projection closes instead of silently widening
        # back to the full program.
        return TaintSummary(
            status="unavailable",
            taint_digest=digest,
            index_digest=index_digest(index),
            truncated=True,
            reason=REASON_SCOPE_EMPTY,
            counters={"functions_analyzed": 0, "steps": 0, "paths": 0},
            caps=caps.to_dict(),
            **basis_fields,
            **scope_fields,
        )

    if index.parser != "tree_sitter" or not index.source_facts:
        return TaintSummary(
            status="unavailable",
            taint_digest=digest,
            index_digest=index_digest(index),
            reason=REASON_NATIVE_FACTS_UNAVAILABLE,
            counters={"functions_analyzed": 0, "steps": 0, "paths": 0},
            caps=caps.to_dict(),
            **basis_fields,
            **scope_fields,
        )

    grouped = _facts_by_function(index.source_facts)
    if scope:
        # A scope file is "present" when the snapshot defines at least one
        # function in it (parser range) or produced at least one real fact
        # there. Any requested file that resolves to neither is fail-closed:
        # analysing only the matched remainder would silently answer a
        # different question than the request asked.
        defined_files = {
            _canonical_source_file(item.file) for item in index.function_ranges
        } | {
            _canonical_source_file(fact.get("file")) for fact in index.source_facts
        }
        missing = [item for item in scope if item not in defined_files]
        if missing:
            return TaintSummary(
                status="unavailable",
                taint_digest=digest,
                index_digest=index_digest(index),
                truncated=True,
                reason=REASON_SCOPE_FILES_MISSING,
                counters={
                    "functions_analyzed": 0,
                    "steps": 0,
                    "paths": 0,
                    "scope_files_missing": len(missing),
                },
                caps=caps.to_dict(),
                **basis_fields,
                **scope_fields,
            )
        scope_set = set(scope)
        grouped = {
            name: facts for name, facts in grouped.items()
            if _canonical_source_file(_identity(facts)[1]) in scope_set
        }
    resolver = _CallResolver(index)
    summaries: dict[str, FunctionSummary] = {
        name: _direct_summary(resolver, facts, extra_sinks)
        for name, facts in grouped.items()
    }
    counters = {
        "functions_analyzed": 0,
        "steps": 0,
        "paths": 0,
        "global_flows": 0,
        #: AUD-28: raw paths emitted before folding vs folded duplicates.
        "paths_visited": 0,
        "paths_merged": 0,
        #: AUD-29: deep callees replaced by their summary (witness degraded).
        "summary_hops": 0,
        #: AUD-29: deep callees skipped because the summary had no sink for
        #: the bound parameters. Not a budget hit; only completeness is lost.
        "unresolved_hops": 0,
    }
    if scope:
        counters["scope_files"] = len(scope)
        counters["scope_defined_functions"] = len(grouped)

    if program_map is None:
        return TaintSummary(
            status="unknown",
            taint_digest=digest,
            index_digest=index_digest(index),
            summary_table=summaries,
            reason=(
                REASON_FUNCTION_IDENTITY_MISSING
                if any(item.completeness != "complete" for item in summaries.values())
                else ""
            ),
            counters={**counters, "functions_analyzed": len(summaries)},
            caps=caps.to_dict(),
            **basis_fields,
            **scope_fields,
        )

    entry_names: list[str] = list(basis)
    if not entry_names:
        entry_names = _entry_names(program_map)
    if not entry_names:
        # Native C targets carry no ``entry_points`` metadata, so the AST map
        # alone always looked entry-less. The header declarations admitted by
        # ``TargetIngestor`` are the SAME admission projection, kept on the index
        # as ``declared_entries``; reuse them instead of inventing an entry.
        # Both empty still means "no entry points" -- never merged with
        # ``no_path``.
        entry_names = [name for name in index.entry_api_names if name]
    if not entry_names:
        return TaintSummary(
            status="unknown",
            taint_digest=digest,
            index_digest=index_digest(index),
            summary_table=summaries,
            reason=REASON_NO_ENTRY_POINTS,
            counters={**counters, "functions_analyzed": len(summaries)},
            caps=caps.to_dict(),
            **basis_fields,
            **scope_fields,
        )
    if len(entry_names) > MAX_TAINT_ENTRY_NAMES:
        # AUD-18 (the ONLY new fail-closed branch): an entry population too
        # large to taint within the bounded budget closes the whole projection.
        # ``budget_exhausted`` is never ``no_path`` and never returns paths.
        return TaintSummary(
            status="budget_exhausted",
            taint_digest=digest,
            index_digest=index_digest(index),
            truncated=True,
            reason=REASON_BUDGET_PREFIX + "max_entry_names",
            counters={**counters, "functions_analyzed": 0},
            caps=caps.to_dict(),
            **basis_fields,
            **scope_fields,
        )

    reachable = _reachable_names(program_map, entry_names)
    reachable_bases = {_callee_base(item) for item in reachable}
    analyzed = {
        name for name in grouped
        if name in reachable or _callee_base(name) in reachable_bases
    }
    if len(analyzed) > caps.max_functions:
        return TaintSummary(
            status="budget_exhausted",
            taint_digest=digest,
            index_digest=index_digest(index),
            truncated=True,
            reason=REASON_BUDGET_PREFIX + "max_functions",
            counters={**counters, "functions_analyzed": 0},
            caps=caps.to_dict(),
            **basis_fields,
            **scope_fields,
        )

    by_base: dict[str, list[str]] = {}
    for name in sorted(analyzed):
        by_base.setdefault(_callee_base(name), []).append(name)

    if basis:
        # AUD-18: only an explicit population can leave names unresolved; the
        # fallback chain keeps its historical counter set unchanged.
        counters["unresolved_entry_names"] = sum(
            1 for name in basis if not _resolve_entry(name, analyzed)
        )
    entry_functions = _entry_functions(entry_names, analyzed)
    if not entry_functions:
        return TaintSummary(
            status="unknown",
            taint_digest=digest,
            index_digest=index_digest(index),
            summary_table=summaries,
            reason=REASON_FUNCTION_IDENTITY_MISSING,
            counters={**counters, "functions_analyzed": len(analyzed)},
            caps=caps.to_dict(),
            **basis_fields,
            **scope_fields,
        )

    call_graph = _normalized_call_graph(program_map, analyzed, by_base)
    depth: dict[str, int] = {}
    steps_per_function: dict[str, int] = {}
    budget: str = ""
    recursive: set[str] = set()
    try:
        for component in _components(call_graph, analyzed):
            if len(component) > 1 or any(
                name in call_graph.get(name, ()) for name in component
            ):
                recursive.update(component)
                for name in component:
                    summaries[name] = replace(
                        summaries[name],
                        reasons=tuple(
                            sorted(
                                set(summaries[name].reasons)
                                | {REASON_RECURSIVE_INCOMPLETE}
                            )
                        ),
                        completeness="partial",
                    )
                continue
            for name in component:
                summaries[name] = _substitute(
                    name,
                    grouped[name],
                    summaries,
                    by_base,
                    caps,
                    depth,
                    steps_per_function,
                    extra_sinks,
                )
    except _BudgetExceeded as exc:
        budget = exc.counter

    analyzed_summaries = {name: summaries[name] for name in analyzed}
    sink_ids: set[str] = set()
    for name, summary in analyzed_summaries.items():
        sink_ids.update(summary.direct_sinks)

    global_names = _global_names({name: grouped[name] for name in analyzed})
    subset = {name: grouped[name] for name in analyzed}
    # AUD-29: propagation summaries are a *bounded substitute* for deep
    # recursion, not a second decision maker. They are built lazily on the
    # first ``max_path_len`` wall, so a run without a wall pays nothing. A
    # budget hit while building them only disables the substitute (auto) or
    # propagates as the real budget counter (explicit ``summary`` projection).
    propagation: _LazyPropagationSummaries | None = None
    if projection != "legacy" and not budget:
        def _build_propagation() -> tuple[
            dict[str, FunctionSummary],
            dict[str, _SinkSite],
            dict[str, tuple[tuple[int, str, str], ...]],
        ]:
            sites = _sink_site_table(resolver, grouped, analyzed, extra_sinks)
            summaries, _propagation_steps = _propagation_summaries(
                resolver,
                subset,
                analyzed,
                call_graph,
                by_base,
                caps,
                extra_sinks,
            )
            # Deterministic hop order: write before exec/leak/read, then
            # callsite id. Sorting once per callee keeps repeated walls cheap.
            ordered = {
                name: tuple(sorted(
                    summary.param_to_sinks,
                    key=lambda item: (_TIER_ORDER.index(item[2]), item[1]),
                ))
                for name, summary in summaries.items()
            }
            return summaries, sites, ordered

        propagation = _LazyPropagationSummaries(_build_propagation)
    paths: list[TaintPath] = []
    merged_path_ids: dict[str, tuple[str, ...]] = {}
    if not budget and projection == "summary":
        ready = propagation.get() if propagation is not None else None
        if ready is None:
            budget = (propagation.failure if propagation is not None
                      else "max_summary_depth")
        else:
            try:
                summary_paths, summary_merged, summary_counters = _summary_projection(
                    entry_functions=entry_functions,
                    grouped=subset,
                    summaries=ready[0],
                    sites=ready[1],
                    caps=caps,
                )
                paths.extend(summary_paths)
                merged_path_ids.update(summary_merged)
                counters.update(summary_counters)
            except _BudgetExceeded as exc:
                budget = exc.counter
    tracer_budget: str = ""
    if not budget and projection != "summary":
        try:
            for entry in entry_functions:
                entry_facts = subset[entry]
                for fact in entry_facts:
                    if fact.get("kind") != "parameter":
                        continue
                    position = fact.get("parameter_position")
                    if type(position) is not int or position < 0:
                        continue
                    name = str(fact.get("name") or "")
                    source = _source_of(entry, name, fact, position)
                    tracer = _Tracer(
                        grouped=subset,
                        summaries=analyzed_summaries,
                        by_base=by_base,
                        resolver=resolver,
                        globals_=global_names,
                        caps=caps,
                        source=source,
                        extra_sinks=extra_sinks,
                        propagation=propagation,
                    )
                    try:
                        tracer.trace(entry, name)
                    finally:
                        # Preserve the failed tracer's real counters even when
                        # a cap closes it: without them the JSON only showed
                        # ``paths_visited=0`` and the exploded counter was
                        # unknowable. Paths stay untouched (fail-closed below).
                        counters["global_flows"] += tracer.global_flows
                        counters["paths_visited"] += tracer.paths_visited
                        counters["paths_merged"] += tracer.merged_paths
                        counters["summary_hops"] += tracer.summary_hops
                        counters["unresolved_hops"] += tracer.unresolved_hops
                        for representative, folded in tracer.merged_path_ids.items():
                            merged_path_ids[representative] = tuple(folded)
                    # High tiers first; ``read`` is deferred and cannot eat budget.
                    for tier in ("write", "exec", "leak"):
                        paths.extend(tracer.paths[tier])
                    read_paths = list(tracer.paths["read"])
                    if len(paths) + len(read_paths) > caps.max_total_paths:
                        read_paths = []
                    paths.extend(read_paths)
                    if len(paths) > caps.max_total_paths:
                        raise _BudgetExceeded("max_total_paths")
        except _BudgetExceeded as exc:
            if (
                projection == "auto"
                and propagation is not None
                and exc.counter == "max_paths_per_source"
            ):
                # AUD-29: only the enumeration's per-source fan-out is a
                # structural artefact of path enumeration. ``auto`` keeps the
                # tracer as the primary producer (frozen legacy behaviour) and
                # substitutes the bounded summary producer instead of closing.
                # Every other cap (steps, globals, total paths, functions,
                # depth) stays a hard fail-closed budget hit.
                tracer_budget = exc.counter
            else:
                budget = exc.counter
    if tracer_budget and not budget:
        ready = propagation.get() if propagation is not None else None
        if ready is None:
            budget = (propagation.failure if propagation is not None
                      else "max_summary_depth")
        else:
            try:
                fallback_paths, fallback_merged, fallback_counters = (
                    _summary_projection(
                        entry_functions=entry_functions,
                        grouped=subset,
                        summaries=ready[0],
                        sites=ready[1],
                        caps=caps,
                    )
                )
            except _BudgetExceeded as exc:
                budget = exc.counter
            else:
                if fallback_paths:
                    # A substitute producer replaces the enumeration wholly;
                    # no partial tracer evidence is kept.
                    paths = list(fallback_paths)
                    merged_path_ids = dict(fallback_merged)
                    counters.update(fallback_counters)
                    counters["tracer_budget_fallback"] = 1
                    counters[f"tracer_budget_{tracer_budget}"] = 1
                else:
                    # The substitute proved nothing: the original cap hit
                    # stands as a fail-closed budget (never an invented
                    # ``unknown`` reason, never partial evidence).
                    budget = tracer_budget
    if propagation is not None and propagation.failure:
        counters["propagation_budget_hits"] = 1
    counters["summary_paths"] = sum(
        1 for path in paths if path.witness_kind == "summary_only"
    )

    paths_by_callsite: dict[str, str] = {}
    found = {path.sink.callsite_id for path in paths}
    # A summary hop means deeper callsites were NOT visited, so they can only
    # be ``unknown`` -- never ``no_path``.
    analysis_complete = (
        not budget
        and not counters.get("tracer_budget_fallback", 0)
        and not counters.get("summary_hops", 0)
        and not counters.get("unresolved_hops", 0)
        and all(
            summary.completeness == "complete"
            for summary in analyzed_summaries.values()
        )
    )
    for callsite_id in sorted(sink_ids):
        if budget:
            paths_by_callsite[callsite_id] = "budget_exhausted"
        elif callsite_id in found:
            paths_by_callsite[callsite_id] = "path_found"
        elif analysis_complete:
            paths_by_callsite[callsite_id] = "no_path"
        else:
            paths_by_callsite[callsite_id] = "unknown"

    counters["functions_analyzed"] = len(analyzed_summaries)
    counters["steps"] = sum(steps_per_function.values())

    if budget:
        status, truncated, reason = "budget_exhausted", True, REASON_BUDGET_PREFIX + budget
        # Fail closed: a cap hit never leaks partially folded paths or their
        # folded-id map (``budget_exhausted => paths == ()``).
        paths = []
        merged_path_ids = {}
    elif paths:
        # A summary hop proves the sink relation but not the full chain, so the
        # result is explicitly truncated even though it is not budget-closed.
        status = "path_found"
        truncated = bool(
            counters.get("summary_hops", 0)
            + counters.get("unresolved_hops", 0)
            + counters.get("tracer_budget_fallback", 0)
        )
        reason = ""
    elif analysis_complete:
        status, truncated, reason = "no_path", False, ""
    else:
        status, truncated = "unknown", False
        reason = (
            REASON_FUNCTION_IDENTITY_MISSING
            if any(
                item.completeness != "complete" for item in analyzed_summaries.values()
            )
            else REASON_RECURSIVE_INCOMPLETE
        )

    counters["paths"] = len(paths)

    return TaintSummary(
        status=status,
        taint_digest=digest,
        index_digest=index_digest(index),
        paths=tuple(sorted(paths, key=lambda item: item.path_id)),
        paths_by_callsite=paths_by_callsite,
        merged_path_ids=merged_path_ids,
        summary_table=analyzed_summaries,
        truncated=truncated,
        reason=reason,
        counters=counters,
        caps=caps.to_dict(),
        **basis_fields,
        **scope_fields,
    )
