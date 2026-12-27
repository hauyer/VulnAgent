"""Batch B: stable CallSite registry and unified TargetRef (course guide §4.B).

The old ``CallSiteRef.site_id`` was derived from ``(file, enclosing, callee,
occurrence)`` where ``occurrence`` was the running count of *already seen*
sites. Filtering with a different dangerous-name set changed that ordinal, so
the same physical call site acquired a different ID across runs, and the ID
never bound the containing file's hash.

This module makes the call-site ID a *pure function of the source facts*:

    (source_snapshot_id, file_path, file_hash, enclosing_function,
     callee_name, line_start, line_end)

It does not depend on list order, on how many other sites were seen first,
or on the filter set. A process-local :class:`CallSiteRegistry` then maps
``file:line`` -> :class:`TargetRef` and stable id -> :class:`TargetRef`, so a
model-emitted ``file:line`` locator resolves to the same reference the
discovery layer registered.

This is research-internal only. The frozen public contracts
(``vulnagent.contracts.Task / AgentMessage / VulnerabilityCandidate /
Evidence``) are not touched.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256

__all__ = [
    "TargetRef",
    "CallSiteRegistry",
    "stable_callsite_id",
    "RESOLVED",
    "UNRESOLVED",
    "AMBIGUOUS",
    "UNRESOLVED_PATH",
]

RESOLVED = "resolved"
UNRESOLVED = "unresolved"
AMBIGUOUS = "ambiguous"

#: Sentinel for an entry -> callsite path we cannot yet resolve (indirect
#: call through a wrapper, function pointer, or an entry that does not name
#: the dangerous operation directly). Empty means "unknown", never "no
#: path exists".
UNRESOLVED_PATH: tuple[str, ...] = ()


def stable_callsite_id(
    *,
    source_snapshot_id: str,
    file_path: str,
    file_hash: str,
    enclosing_function: str,
    callee_name: str,
    line_start: int,
    line_end: int,
    column: int = -1,
    occurrence: int = 0,
) -> str:
    """Derive a stable call-site ID from source facts.

    The ID is a sha256 over the canonical tuple::

        (source_snapshot_id, file_path, file_hash, enclosing_function,
         callee_name, line_start, line_end, column, occurrence)

    Only the first seven fields are part of the §4.B identity. ``column``
    and ``occurrence`` are tie-breakers:

    * ``column`` distinguishes sibling statements the parser could locate
      precisely (defaults to -1 when unknown);
    * ``occurrence`` is used *only* for the unresolved call-graph fallback,
      where no line exists to anchor the site, and is scoped per
      ``(caller, callee)`` edge so it does not move with the filter set.

    The function never reads list state, so the same physical call site
    yields the same ID regardless of filter order or rebuild path.
    """
    key = (
        source_snapshot_id,
        file_path,
        file_hash,
        enclosing_function,
        callee_name,
        int(line_start),
        int(line_end),
        int(column),
        int(occurrence),
    )
    digest = sha256("\x1f".join(str(x) for x in key).encode("utf-8")).hexdigest()
    return f"cs-{digest[:12]}"


@dataclass(frozen=True, slots=True)
class TargetRef:
    """Unified reference to one physical call site.

    Separates the raw source location (``file:line``) from the stable
    identity (``stable_callsite_id``), the enclosing business function, the
    harness entry that reaches the site, and the (possibly unresolved)
    entry -> callsite path.
    """

    #: Raw source locator, e.g. ``"src/parse.c:42"`` or ``"...:42:8"``.
    source_location: str
    #: Stable, order-independent identity (see :func:`stable_callsite_id`).
    stable_callsite_id: str
    #: Business function that makes the call.
    enclosing_function: str
    #: Callee name (e.g. ``"memcpy"``).
    callee_name: str
    #: Repo-relative file path.
    file: str
    #: 1-based line of the call, None when unresolved.
    line: int | None
    #: Column of the call, None when unknown.
    column: int | None
    #: sha256 (prefix) of the containing file.
    file_hash: str
    #: Identity of the source snapshot this site was extracted from.
    source_snapshot_id: str
    #: Harness / entry API that reaches this site ("" when unknown).
    entry_api: str = ""
    #: Entry -> callsite path; :data:`UNRESOLVED_PATH` when indirect/unknown.
    entry_to_callsite_path: tuple[str, ...] = ()
    #: resolved | unresolved | ambiguous.
    resolution_status: str = RESOLVED

    @property
    def path_resolved(self) -> bool:
        """True only when an explicit entry->callsite path is known."""
        return bool(self.entry_to_callsite_path)


class CallSiteRegistry:
    """Process-local registry of known call sites.

    ``register`` is idempotent: the same physical call site registered again
    yields the same ``stable_callsite_id``. ``resolve(file, line)`` returns
    the unique :class:`TargetRef` at that location, ``None`` when there is no
    match, and reports ``ambiguous`` via :meth:`resolve_status` when more
    than one site shares the line (the caller must disambiguate rather than
    guessing).
    """

    def __init__(self) -> None:
        self._by_id: dict[str, TargetRef] = {}
        self._by_file_line: dict[tuple[str, int], list[str]] = {}

    def register(self, ref: TargetRef) -> str:
        """Idempotently register a target; returns its stable id."""
        self._by_id.setdefault(ref.stable_callsite_id, ref)
        if ref.line is not None:
            bucket = self._by_file_line.setdefault(
                (ref.file, int(ref.line)), []
            )
            if ref.stable_callsite_id not in bucket:
                bucket.append(ref.stable_callsite_id)
        return ref.stable_callsite_id

    def resolve_status(self, file_path: str, line: int) -> str:
        """``resolved`` / ``unresolved`` / ``ambiguous`` for a file:line."""
        ids = self._by_file_line.get((file_path, int(line)), [])
        if not ids:
            return UNRESOLVED
        if len(ids) == 1:
            return RESOLVED
        return AMBIGUOUS

    def resolve(self, file_path: str, line: int) -> TargetRef | None:
        """Return the unique TargetRef at ``file:line``.

        Returns ``None`` when nothing is registered there or when the line
        is ambiguous (more than one site shares it). Callers must check
        :meth:`resolve_status` to distinguish the two.
        """
        ids = self._by_file_line.get((file_path, int(line)), [])
        if len(ids) == 1:
            return self._by_id[ids[0]]
        return None

    def lookup_by_id(self, callsite_id: str) -> TargetRef | None:
        return self._by_id.get(callsite_id)

    def all_refs(self) -> tuple[TargetRef, ...]:
        """Every registered reference (insertion order, idempotent)."""
        return tuple(self._by_id.values())

    def __len__(self) -> int:
        return len(self._by_id)
