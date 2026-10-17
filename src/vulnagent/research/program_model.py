"""WP1: Code-aware ProgramModel — private research records + read-only facade.

Builds a versioned, verifiable map of the authorized target source so the
research driver proposes hypotheses against REAL code instead of bare
target labels (dev doc `VulnAgent_能力与推理升级开发文档_2026-10-13.md`
section 6.1 / WP1).

Design rules:

* These records are PRIVATE to the research track. They never modify the
  frozen public contracts (Task / AgentMessage / VulnerabilityCandidate /
  Evidence).
* Every symbol binds file + sha256 + 1-based line range; a name alone is
  never enough (dev doc section 15.3: "Function name 或行号不唯一 ->
  SymbolRef 绑定文件/hash/qualified name/范围").
* Completeness is tracked explicitly: a truncated or unparsed map is
  reported as such and the model must output ``blocked/uncertain`` rather
  than invent a function path.
* The facade is read-only: building the map never writes into the target
  source directory.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from vulnagent.contracts.source import ProjectInput, SourceAnalysisResult
from vulnagent.analyzers.source.audit.context_slice import (
    ContextSlice,
    ContextSliceProvider,
    read_lines_range,
)
from vulnagent.analyzers.source.lifecycle.lifecycle_facts import (
    LifecycleFact,
    extract_facts_from_dicts,
    lifecycle_chains,
)
from vulnagent.analyzers.source.parser.source_project_parser import (
    SourceProjectParser,
)
from vulnagent.research.bounded_propagation import extract_bounded_propagation

#: Inference levels for a recorded fact (dev doc section 6.1). The model's
#: own suggestions must never be promoted to source facts silently.
EVIDENCE_LEVEL_OBSERVED = "observed_in_source"
EVIDENCE_LEVEL_PARSED = "derived_by_parser"
EVIDENCE_LEVEL_MODEL = "model_suggested"
EVIDENCE_LEVEL_UNKNOWN = "unknown"

COMPLETE = "complete"
PARTIAL = "partial"
UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class SymbolRef:
    """One symbol located in one hashed file at an exact line range."""

    name: str
    qualified_name: str
    kind: str  # function | method | class | global
    file: str  # repo-relative POSIX path
    line_start: int  # 1-based
    line_end: int  # 1-based, inclusive (== line_start when unknown)
    file_hash: str  # sha256 of the containing file
    completeness: str = COMPLETE  # complete | partial | unknown
    evidence_level: str = EVIDENCE_LEVEL_PARSED

    def locate(self) -> str:
        return f"{self.file}:{self.line_start}-{self.line_end}"


@dataclass(frozen=True, slots=True)
class RepoSnapshot:
    """Versioned identity of the authorized source snapshot."""

    snapshot_id: str
    project_identity: str
    commit: str
    target_dir: str
    files: tuple[str, ...] = ()
    file_hashes: dict[str, str] = field(default_factory=dict)
    parse_errors: tuple[str, ...] = ()
    skipped_oversized: int = 0
    scanned: bool = False


@dataclass(frozen=True, slots=True)
class ProgramMap:
    """The model-facing map: symbols + call graph + honest coverage notes."""

    snapshot: RepoSnapshot
    symbols: tuple[SymbolRef, ...] = ()
    call_graph: dict[str, tuple[str, ...]] = field(default_factory=dict)
    entry_points: tuple[dict[str, Any], ...] = ()
    parser_version: str = "tree_sitter"
    token_budget: int = 0
    truncated_paths: tuple[str, ...] = ()  # seen but not fully analyzed
    unresolved_paths: tuple[str, ...] = ()  # recognized language, parse failed
    lifecycle_facts: tuple[LifecycleFact, ...] = ()  # WP2 memory lifecycle
    call_facts: tuple[dict, ...] = ()  # precise call-expression facts from AST
    propagation_facts: tuple[Any, ...] = ()  # Stage 3 bounded propagation leads
    #: P1-D: completeness of the propagation digest -- when the fact budget is
    #: hit, this tells the LLM the digest is partial, not the whole truth.
    propagation_completeness: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------
    # exact lookup (no name guessing)
    # ------------------------------------------------------------------
    def symbol(self, name: str) -> SymbolRef | None:
        """Exact match on qualified_name first, then bare name."""
        for ref in self.symbols:
            if ref.qualified_name == name:
                return ref
        for ref in self.symbols:
            if ref.name == name:
                return ref
        return None

    def symbols_in_file(self, file: str) -> list[SymbolRef]:
        return [ref for ref in self.symbols if ref.file == file]

    def callees(self, qualified_name: str) -> tuple[str, ...]:
        return self.call_graph.get(qualified_name, ())

    # ------------------------------------------------------------------
    # WP2: lifecycle chain lookup (create/free/access per object variable)
    # ------------------------------------------------------------------
    def lifecycle_for(self, target: str) -> tuple[LifecycleFact, ...]:
        """Per-object lifecycle chain; empty tuple when not resolvable."""
        return tuple(
            fact for fact in self.lifecycle_facts if fact.target == target
        )

    # ------------------------------------------------------------------
    # Stage 3: bounded propagation digest (leads only, never taint paths)
    # ------------------------------------------------------------------
    def propagation_summary(self, max_items: int = 10) -> str:
        """Bounded digest of intraprocedural propagation leads.

        Empty when no facts were extracted — never invented. Each fact is a
        clue (assignment origin, call argument, length relation, lifecycle
        adjacency), explicitly not a data-flow verdict.
        """
        if not self.propagation_facts:
            return "propagation: no bounded propagation facts extracted"
        heads: list[str] = []
        for f in self.propagation_facts[:max_items]:
            try:
                heads.append(
                    f"{f.kind}:{f.source}->{f.target}@{f.file}:{f.line}"
                    f"({f.classification})"
                )
            except AttributeError:  # pragma: no cover - defensive
                continue
        text = "propagation(leads only, not taint paths): " + "; ".join(heads)
        comp = self.propagation_completeness or {}
        if comp.get("truncated"):
            text += (
                f" [TRUNCATED: kept {comp.get('kept_facts', '?')}/"
                f"{comp.get('total_facts', '?')} at limit "
                f"{comp.get('limit', '?')}]"
            )
        return text[:1200]

    def lifecycle_summary(self, max_items: int = 12) -> str:
        """Bounded digest of resolvable chains (ALLOC+FREE+ACCESS in one
        function) and open tails (FREE/ACCESS without a visible ALLOC).

        Stays honest: unresolved ownership is reported as ``unknown``, never
        invented (WP2 completion standard).
        """
        chains = lifecycle_chains(list(self.lifecycle_facts))
        resolvable: list[str] = []
        open_tails: list[str] = []
        for target, items in chains.items():
            kinds = {item.kind.value for item in items}
            if {"alloc", "free", "access"} <= kinds:
                resolvable.append(
                    f"{target}: "
                    + " -> ".join(
                        f"{item.kind.value}@{item.line}" for item in items
                    )
                )
            else:
                open_tails.append(
                    f"{target}: "
                    + ", ".join(
                        f"{item.kind.value}@{item.line}" for item in items
                    )
                )
        parts: list[str] = []
        if resolvable:
            parts.append("resolvable_chains: " + "; ".join(resolvable))
        if open_tails:
            parts.append(
                "open_tails(unknown): " + "; ".join(open_tails[:5])
                + (" ..." if len(open_tails) > 5 else "")
            )
        if not parts:
            return "lifecycle: no memory lifecycle facts extracted"
        return "\n".join(parts)[: max_items * 80]

    # ------------------------------------------------------------------
    # bounded digest for prompts
    # ------------------------------------------------------------------
    def summary_text(self, max_tokens: int = 800) -> str:
        """Compact digest of the map; never the full symbol dump."""
        parts: list[str] = [
            f"snapshot={self.snapshot.snapshot_id} "
            f"project={self.snapshot.project_identity} "
            f"commit={self.snapshot.commit or 'unknown'}",
            f"files={len(self.snapshot.files)} "
            f"symbols={len(self.symbols)} "
            f"call_edges={sum(len(v) for v in self.call_graph.values())} "
            f"entry_points={len(self.entry_points)}",
        ]
        if self.truncated_paths:
            parts.append(
                "TRUNCATED: " + ", ".join(self.truncated_paths[:5])
                + (" ..." if len(self.truncated_paths) > 5 else "")
            )
        if self.unresolved_paths:
            parts.append(
                "UNRESOLVED: " + ", ".join(self.unresolved_paths[:5])
                + (" ..." if len(self.unresolved_paths) > 5 else "")
            )
        if self.snapshot.parse_errors:
            parts.append(
                f"parse_errors={len(self.snapshot.parse_errors)} "
                "(symbols from failed files are absent; treat them unknown)"
            )
        if self.entry_points:
            heads = [
                f"{p.get('file', '?')}:{p.get('line', '?')}"
                for p in self.entry_points[:8]
            ]
            parts.append("entry_points: " + "; ".join(heads))
        # rough token estimate: 4 chars / token for mixed CJK+ASCII.
        budget = max(64, int(max_tokens * 4))
        text = "\n".join(parts)
        return text[:budget]


class _SourceParserProto(Protocol):
    async def analyze(self, request: ProjectInput) -> SourceAnalysisResult: ...


class ProgramModelProvider:
    """Read-only facade: build / resolve / slice against the target source.

    ``build()`` runs the project parser once and materializes the map.
    ``resolve()`` returns exact SymbolRefs; ``slice_symbol()`` reads only
    the bounded window around the located definition (never whole files).
    """

    def __init__(
        self,
        *,
        parser: _SourceParserProto | None = None,
        slicer: ContextSliceProvider | None = None,
        token_budget: int = 8000,
    ) -> None:
        self._parser = parser or SourceProjectParser()
        self._slicer = slicer or ContextSliceProvider()
        self._token_budget = token_budget

    # ------------------------------------------------------------------
    # build
    # ------------------------------------------------------------------
    async def build(
        self,
        root: Path | str,
        *,
        project_identity: str = "",
        commit: str = "",
        task_id: str = "research",
        target_id: str = "target",
    ) -> ProgramMap:
        root_path = Path(root).expanduser().resolve()
        if not root_path.is_dir():
            snapshot = RepoSnapshot(
                snapshot_id=f"snap-{target_id}-missing",
                project_identity=project_identity or root_path.name,
                commit=commit,
                target_dir=str(root_path),
                scanned=False,
            )
            return ProgramMap(snapshot=snapshot, token_budget=self._token_budget)

        request = ProjectInput(
            task_id=task_id,
            target_id=target_id,
            project_path=str(root_path),
            metadata={
                "max_file_bytes": 4 * 1024 * 1024,
                "slice_max_total_bytes": self._token_budget * 4,
            },
        )
        result = await self._parser.analyze(request)
        pm = self._map_from_result(result, root_path, project_identity, commit)
        self._map = pm  # subsequent resolve()/slice_symbol() hit this map
        return pm

    def _map_from_result(
        self,
        result: SourceAnalysisResult,
        root: Path,
        project_identity: str,
        commit: str,
    ) -> ProgramMap:
        snapshot_id = f"snap-{result.target_id}-{len(result.files)}f"
        file_hashes: dict[str, str] = {}
        truncated: list[str] = []
        unresolved: list[str] = []
        for rel in result.files:
            path = root / rel
            if not path.is_file():
                unresolved.append(rel)
                continue
            try:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()[:16]
            except OSError:
                digest = "unreadable"
                unresolved.append(rel)
                continue
            file_hashes[rel] = digest

        symbols: list[SymbolRef] = []
        for sym in result.symbols:
            rel = str(sym.get("file", ""))
            line_start = int(sym.get("line") or 0)
            line_end = int(sym.get("end_line") or line_start or 0)
            if line_start <= 0:
                unresolved.append(rel)
                continue
            symbols.append(
                SymbolRef(
                    name=str(sym.get("name", "")),
                    qualified_name=str(sym.get("qualified_name", "") or sym.get("name", "")),
                    kind=str(sym.get("kind", "function")),
                    file=rel,
                    line_start=line_start,
                    line_end=max(line_start, line_end),
                    file_hash=file_hashes.get(rel, "unhashed"),
                )
            )

        native_files = (result.metadata.get("native_analysis") or {}).get("files", {})
        for rel, meta in native_files.items():
            if meta.get("has_syntax_error"):
                truncated.append(rel)

        parse_errors = [
            f"{e.get('file', '?')}: {e.get('message', '')[:120]}"
            for e in (result.metadata.get("parse_errors") or [])
        ]

        snapshot = RepoSnapshot(
            snapshot_id=snapshot_id,
            project_identity=project_identity or root.name,
            commit=commit,
            target_dir=str(root),
            files=tuple(result.files),
            file_hashes=file_hashes,
            parse_errors=tuple(parse_errors),
            skipped_oversized=int(result.metadata.get("skipped_oversized_files", 0)),
            scanned=True,
        )
        lifecycle: list[LifecycleFact] = []
        call_facts: list[dict] = []
        for rel, meta in native_files.items():
            for fn in meta.get("functions", []):
                qname = str(fn.get("qualified_name", ""))
                lifecycle.extend(
                    extract_facts_from_dicts(
                        fn.get("facts", []),
                        rel,
                        qname,
                    )
                )
                # Extract precise call-expression facts for exact call-site
                # location. The FULL native fact is kept for every kind (call,
                # assignment, condition, index, pointer_dereference,
                # array_declaration) so bounded propagation (Stage 3) can
                # consume assignment flows / length relations / argument
                # origins; downstream code that only reads the call fields
                # (callee/arguments/file/line) still works.
                #
                # P0-A: bind source identity at this conversion boundary. The
                # raw native fact knows line/column/enclosing-short-name but
                # NOT which file it lives in; the outer loop knows ``rel``.
                # Without backfilling here, extract_call_sites reads
                # fact["file"] -> "unknown" yet still marks every site
                # "resolved", collapsing distinct call sites.
                rel_hash = file_hashes.get(rel, "")
                for fact in fn.get("facts", []):
                    enriched = dict(fact)
                    enriched.setdefault("file", rel)
                    enriched.setdefault("file_hash", rel_hash)
                    if qname:
                        enriched.setdefault("qualified_function", qname)
                    call_facts.append(enriched)
        _prop_digest = extract_bounded_propagation(
            ProgramMap(
                snapshot=snapshot,
                symbols=tuple(symbols),
                call_graph={
                    k: tuple(v) for k, v in result.call_graph.items()
                },
                entry_points=tuple(result.metadata.get("entry_points") or []),
                lifecycle_facts=tuple(lifecycle),
                call_facts=tuple(call_facts),
            )
        )
        return ProgramMap(
            snapshot=snapshot,
            symbols=tuple(symbols),
            call_graph={
                k: tuple(v) for k, v in result.call_graph.items()
            },
            entry_points=tuple(result.metadata.get("entry_points") or []),
            parser_version="tree_sitter",
            token_budget=self._token_budget,
            truncated_paths=tuple(sorted(set(truncated))),
            unresolved_paths=tuple(sorted(set(unresolved))),
            lifecycle_facts=tuple(lifecycle),
            call_facts=tuple(call_facts),
            propagation_facts=_prop_digest.facts,
            propagation_completeness={
                "truncated": _prop_digest.truncated,
                "total_facts": _prop_digest.total_facts,
                "kept_facts": _prop_digest.kept_facts,
                "limit": _prop_digest.limit,
            },
        )

    # ------------------------------------------------------------------
    # read-only queries
    # ------------------------------------------------------------------
    def resolve(self, name: str) -> SymbolRef | None:
        return self._map.symbol(name) if self._map else None

    def slice_symbol(
        self, ref: SymbolRef, *, window_before: int = 5, window_after: int = 15
    ) -> ContextSlice | None:
        """Bounded window around the located symbol (hash-verified file).

        WP1: the SymbolRef already carries the parser-located line range, so
        the window is read directly (``read_lines_range``) — no regex re-scan,
        no whole-file materialization, works for symbols anywhere in large
        files (including C/C++ definitions the slice regex does not match).
        """
        map_ = self._ensure_map()
        path = Path(map_.snapshot.target_dir) / ref.file
        if not path.is_file():
            return None
        start = max(1, ref.line_start - window_before)
        end = ref.line_start + window_after
        lines = read_lines_range(path, start, end)
        if lines is None:
            return None
        return ContextSlice(
            file_path=path,
            start_line=start,
            end_line=ref.line_start + window_after,
            text="\n".join(lines),
            source_kind="symbol_definition",
            matched_symbol=ref.qualified_name or ref.name,
        )

    def attach(self, program_map: ProgramMap) -> None:
        """Attach a pre-built map (e.g. loaded from a research checkpoint)."""
        self._map = program_map

    def _ensure_map(self) -> ProgramMap:
        if not hasattr(self, "_map") or self._map is None:
            raise RuntimeError("ProgramModelProvider: build()/attach() first")
        return self._map

    @property
    def map(self) -> ProgramMap | None:
        return getattr(self, "_map", None)


__all__ = [
    "EVIDENCE_LEVEL_OBSERVED",
    "EVIDENCE_LEVEL_PARSED",
    "EVIDENCE_LEVEL_MODEL",
    "EVIDENCE_LEVEL_UNKNOWN",
    "COMPLETE",
    "PARTIAL",
    "UNKNOWN",
    "SymbolRef",
    "RepoSnapshot",
    "ProgramMap",
    "ProgramModelProvider",
]
