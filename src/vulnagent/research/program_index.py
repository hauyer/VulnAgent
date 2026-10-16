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

from dataclasses import dataclass, replace
from typing import Iterable

from vulnagent.research.target_ref import (
    AMBIGUOUS,
    RESOLVED,
    UNRESOLVED,
    CallSiteRegistry,
    TargetRef,
    stable_callsite_id,
)

__all__ = ["ProgramIndex", "build_program_index", "index_from_ingest_and_map"]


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


def build_program_index(
    *,
    source_snapshot_id: str,
    declared_entries: Iterable[TargetRef] = (),
    call_sites: Iterable[TargetRef] = (),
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
    )


def index_from_ingest_and_map(
    ingest_result: object | None = None,
    program_map: object | None = None,
    *,
    dangerous_names: set[str] | None = None,
    source_snapshot_id: str | None = None,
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

    The declared-entry refs are re-derived under the unified snapshot id so
    both populations share one identity. Indirect entry->callsite paths stay
    :data:`~vulnagent.research.target_ref.UNRESOLVED_PATH`.
    """
    from vulnagent.research.call_site import extract_call_sites
    from vulnagent.research.hypothesis_generator import DANGEROUS

    dangerous = dangerous_names or DANGEROUS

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

    # 3. Real AST call sites from the ProgramMap.
    sites: list[TargetRef] = []
    if program_map is not None:
        for cs in extract_call_sites(program_map, dangerous):
            sites.append(cs.to_target_ref())

    return build_program_index(
        source_snapshot_id=unified_id,
        declared_entries=declared,
        call_sites=sites,
    )
