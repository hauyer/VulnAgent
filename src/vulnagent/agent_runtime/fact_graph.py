"""Three-layer Fact-Intent Graph projection over shared VulnAgent context.

Inspired by layered agent memory architectures (Title -> Summary -> Evidence),
this module projects ``AnalysisContext`` facts and interactive worker findings
into a deterministic, serialisable three-layer DAG:

- **Layer 1 (Titles / Index)**: compact ``(fact_id, kind, title, status)``
  records suitable for Commander routing and fresh worker bootstrapping.
- **Layer 2 (Summaries & Intent Edges)**: bounded factual summaries and typed
  relationships (``targets``, ``derived_from``, ``supported_by``,
  ``verified_by``, ``controls``) without embedding raw logs or source files.
- **Layer 3 (Evidence Pointers)**: exact ``evidence_id`` pointers back into
  the shared ``EvidenceRepository`` / ``AnalysisContext.evidence`` for
  on-demand drill-down.

Boundary guarantees:
- Pure projection over public contracts only; never creates a second storage
  engine, never writes final vulnerability verdicts, and never stores private
  chain-of-thought.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
import re
from typing import Any, Mapping, Sequence

from vulnagent.contracts import AnalysisContext

FACT_GRAPH_SCHEMA = "layered-fact-graph/1"
_MAX_TITLE_CHARS = 140
_MAX_SUMMARY_CHARS = 480


def _norm_entity_path(relpath: str) -> str:
    cleaned = str(relpath or "").strip().replace("\\", "/")
    cleaned = re.sub(r"^(?:\./)+", "", cleaned).lstrip("/")
    return cleaned


def canonical_file_id(relpath: str) -> str:
    """Return canonical FactGraph node ID for a source file."""
    return f"file:{_norm_entity_path(relpath)}"


def canonical_symbol_id(relpath: str, symbol: str) -> str:
    """Return canonical FactGraph node ID for a file-scoped symbol."""
    norm = _norm_entity_path(relpath)
    sym = str(symbol or "").strip()
    return f"sym:{norm}:{sym}" if sym else canonical_file_id(norm)


def canonical_entry_id(relpath: str, line: int) -> str:
    """Return canonical FactGraph node ID for an external entrypoint line."""
    return f"entry:{_norm_entity_path(relpath)}:{max(1, int(line))}"


class FactKind(str, Enum):
    """Typed fact classes in the layered fact-intent graph."""

    TARGET = "target"
    HYPOTHESIS = "hypothesis"
    CODE_LOCATION = "code_location"
    CONTROL_GAP = "control_gap"
    OBSERVATION = "observation"
    CANDIDATE = "candidate"
    VERIFICATION = "verification"
    ARTIFACT = "artifact"


#: Hard ceiling on retained nodes.  A long campaign used to grow the graph
#: without bound, and every prompt paid for it; eviction keeps the graph a
#: bounded projection instead of a second evidence database.
MAX_FACT_NODES = 2000

#: A node untouched for this many graph revisions is "stale": still stored
#: (and still traceable) but no longer injected into prompts.
STALE_AFTER_REVISIONS = 12

#: Kinds that are never evicted and never go stale: verdict anchors.
_PROTECTED_KINDS = frozenset({
    FactKind.TARGET.value,
    FactKind.CANDIDATE.value,
    FactKind.VERIFICATION.value,
})

#: Ceiling on nodes serialized into a checkpoint payload.
_SERIALIZED_NODE_LIMIT = 256


@dataclass(frozen=True, slots=True)
class FactNode:
    """One bounded fact entry spanning Layer-1 title, Layer-2 summary, Layer-3 refs."""

    fact_id: str
    kind: str
    title: str
    summary: str = ""
    status: str = "observed"
    evidence_ids: tuple[str, ...] = ()
    source_agent: str = "runtime"
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.fact_id or not self.fact_id.strip():
            raise ValueError("fact_id must be non-empty")
        object.__setattr__(self, "fact_id", self.fact_id.strip())
        object.__setattr__(
            self,
            "title",
            " ".join(str(self.title or "").split())[:_MAX_TITLE_CHARS],
        )
        object.__setattr__(
            self,
            "summary",
            " ".join(str(self.summary or "").split())[:_MAX_SUMMARY_CHARS],
        )
        object.__setattr__(
            self,
            "evidence_ids",
            tuple(dict.fromkeys(str(eid) for eid in self.evidence_ids if str(eid).strip())),
        )
        object.__setattr__(
            self,
            "metadata",
            _sanitize_scalar_metadata(self.metadata),
        )

    def to_layer1(self) -> dict[str, Any]:
        return {
            "fact_id": self.fact_id,
            "kind": self.kind,
            "title": self.title,
            "status": self.status,
            "evidence_count": len(self.evidence_ids),
        }

    def to_layer2(self) -> dict[str, Any]:
        return {
            "fact_id": self.fact_id,
            "kind": self.kind,
            "title": self.title,
            "status": self.status,
            "summary": self.summary,
            "source_agent": self.source_agent,
            "evidence_ids": list(self.evidence_ids),
            "metadata": dict(self.metadata),
        }

    def to_dict(self) -> dict[str, Any]:
        return self.to_layer2()

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "FactNode":
        return cls(
            fact_id=str(raw.get("fact_id") or ""),
            kind=str(raw.get("kind") or FactKind.OBSERVATION.value),
            title=str(raw.get("title") or ""),
            summary=str(raw.get("summary") or ""),
            status=str(raw.get("status") or "observed"),
            evidence_ids=tuple(
                str(item) for item in (raw.get("evidence_ids") or ())
                if isinstance(item, str)
            ),
            source_agent=str(raw.get("source_agent") or "runtime"),
            metadata=dict(raw.get("metadata") or {})
            if isinstance(raw.get("metadata"), Mapping)
            else {},
        )


@dataclass(frozen=True, slots=True)
class FactEdge:
    """Directed relationship between two fact nodes."""

    source_id: str
    target_id: str
    relation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "from": self.source_id,
            "to": self.target_id,
            "relation": self.relation,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "FactEdge":
        return cls(
            source_id=str(raw.get("from") or raw.get("source_id") or ""),
            target_id=str(raw.get("to") or raw.get("target_id") or ""),
            relation=str(raw.get("relation") or "related_to"),
        )


class LayeredFactGraph:
    """Mutable in-memory builder/query view for the three-layer fact DAG."""

    def __init__(self) -> None:
        self._nodes: dict[str, FactNode] = {}
        self._edges: dict[tuple[str, str, str], FactEdge] = {}
        self._revision = 0
        self._touched: dict[str, int] = {}
        self._evicted_count = 0

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return len(self._edges)

    @property
    def evicted_count(self) -> int:
        return self._evicted_count

    def stats(self) -> dict[str, int]:
        """Bounded-graph health: size, evictions, stale nodes."""
        stale = sum(
            1 for node in self._nodes.values()
            if (node.metadata or {}).get("stale"))
        return {
            "nodes": len(self._nodes),
            "edges": len(self._edges),
            "revision": self._revision,
            "evicted": self._evicted_count,
            "stale": stale,
            "max_nodes": MAX_FACT_NODES,
        }

    def mark_stale(self, *, min_age_revisions: int = STALE_AFTER_REVISIONS) -> int:
        """Flag long-untouched observational nodes as stale (never deletes).

        Stale nodes stay queryable for traceability but are skipped when the
        graph is rendered into a prompt, so a long campaign stops paying for
        observations from twenty revisions ago.
        """
        age_floor = max(1, int(min_age_revisions))
        marked = 0
        for fact_id, node in list(self._nodes.items()):
            if node.kind in _PROTECTED_KINDS:
                continue
            if (node.metadata or {}).get("stale"):
                continue
            if self._revision - self._touched.get(fact_id, 0) < age_floor:
                continue
            meta = dict(node.metadata or {})
            meta["stale"] = True
            meta["stale_at_revision"] = self._revision
            self._nodes[fact_id] = replace(node, metadata=meta)
            marked += 1
        return marked

    def _evict_one(self) -> str | None:
        """Drop the least-recently-touched unprotected node (deterministic)."""
        candidates = [
            node for node in self._nodes.values()
            if node.kind not in _PROTECTED_KINDS
            and not (node.metadata or {}).get("stale")
        ]
        if not candidates:
            candidates = [
                node for node in self._nodes.values()
                if node.kind not in _PROTECTED_KINDS
            ]
        if not candidates:
            return None
        victim = min(
            candidates, key=lambda n: self._touched.get(n.fact_id, 0))
        self._nodes.pop(victim.fact_id, None)
        self._touched.pop(victim.fact_id, None)
        for key in [k for k in self._edges
                    if victim.fact_id in (k[0], k[1])]:
            self._edges.pop(key, None)
        self._evicted_count += 1
        return victim.fact_id

    def get(self, fact_id: str) -> FactNode | None:
        return self._nodes.get(fact_id)

    def iter_nodes(self) -> tuple[FactNode, ...]:
        """Return a stable snapshot of all nodes (insertion order)."""
        return tuple(self._nodes.values())

    def upsert_node(self, node: FactNode) -> FactNode:
        existing = self._nodes.get(node.fact_id)
        if existing is not None:
            merged_evidence = tuple(dict.fromkeys((*existing.evidence_ids, *node.evidence_ids)))
            merged_meta = {**existing.metadata, **node.metadata}
            # Preserve all distinct observing agents across turns or parallel branches.
            obs: list[str] = []
            for src in (
                existing.metadata.get("observed_by"),
                [existing.source_agent],
                node.metadata.get("observed_by"),
                [node.source_agent],
            ):
                if isinstance(src, (list, tuple)):
                    for item in src:
                        s = str(item or "").strip()
                        if s and s not in obs:
                            obs.append(s)
            if obs:
                merged_meta["observed_by"] = obs[:12]
            node = FactNode(
                fact_id=node.fact_id,
                kind=node.kind or existing.kind,
                title=node.title or existing.title,
                summary=node.summary or existing.summary,
                status=node.status or existing.status,
                evidence_ids=merged_evidence,
                source_agent=node.source_agent or existing.source_agent,
                metadata=merged_meta,
            )
        else:
            if node.source_agent and "observed_by" not in node.metadata:
                meta_with_obs = dict(node.metadata)
                meta_with_obs["observed_by"] = [node.source_agent]
                node = FactNode(
                    fact_id=node.fact_id,
                    kind=node.kind,
                    title=node.title,
                    summary=node.summary,
                    status=node.status,
                    evidence_ids=node.evidence_ids,
                    source_agent=node.source_agent,
                    metadata=meta_with_obs,
                )
        # Re-touching a stale node makes it live again.
        if (node.metadata or {}).get("stale"):
            live_meta = dict(node.metadata)
            live_meta.pop("stale", None)
            live_meta.pop("stale_at_revision", None)
            node = replace(node, metadata=live_meta)
        if node.fact_id not in self._nodes and len(self._nodes) >= MAX_FACT_NODES:
            self._evict_one()
        self._nodes[node.fact_id] = node
        self._revision += 1
        self._touched[node.fact_id] = self._revision
        return node

    def merge_from(self, other: "LayeredFactGraph") -> dict[str, int]:
        """Merge another FactGraph by canonical node IDs, combining provenance and edges."""
        shared_nodes = 0
        added_nodes = 0
        for fid, node in other._nodes.items():
            if fid in self._nodes:
                shared_nodes += 1
            else:
                added_nodes += 1
            self.upsert_node(node)
        added_edges = 0
        for edge in other._edges.values():
            key = (edge.source_id, edge.target_id, edge.relation)
            if key not in self._edges:
                added_edges += 1
            self.add_edge(edge.source_id, edge.target_id, edge.relation)
        return {
            "added_nodes": added_nodes,
            "shared_nodes": shared_nodes,
            "added_edges": added_edges,
        }

    def find_call_paths(
        self,
        *,
        max_hops: int = 3,
        limit: int = 12,
    ) -> list[list[str]]:
        """Return bounded multi-hop ``calls`` chains recorded in this graph."""
        adj: dict[str, list[str]] = {}
        incoming: set[str] = set()
        for edge in self._edges.values():
            if edge.relation != "calls":
                continue
            adj.setdefault(edge.source_id, []).append(edge.target_id)
            incoming.add(edge.target_id)
        if not adj:
            return []
        roots = [src for src in adj if src not in incoming] or list(adj.keys())
        paths: list[list[str]] = []
        hops = max(1, min(int(max_hops), 5))
        cap = max(1, int(limit))

        def _dfs(curr: str, trail: list[str]) -> None:
            if len(paths) >= cap:
                return
            nxts = adj.get(curr, [])
            if not nxts or len(trail) - 1 >= hops:
                if len(trail) >= 2:
                    paths.append(list(trail))
                return
            progressed = False
            for nxt in nxts:
                if nxt in trail:
                    continue
                progressed = True
                trail.append(nxt)
                _dfs(nxt, trail)
                trail.pop()
            if not progressed and len(trail) >= 2:
                paths.append(list(trail))

        for root in roots:
            if len(paths) >= cap:
                break
            _dfs(root, [root])
        return paths

    def add_edge(self, source_id: str, target_id: str, relation: str) -> None:
        if not source_id or not target_id or not relation:
            return
        key = (source_id, target_id, relation)
        self._edges[key] = FactEdge(source_id=source_id, target_id=target_id, relation=relation)

    def layer1_index(
        self,
        *,
        kinds: Sequence[str] | None = None,
        limit: int = 64,
        include_stale: bool = False,
    ) -> list[dict[str, Any]]:
        """Layer 1: compact titles and statuses for cheap global orientation."""
        allowed = set(kinds) if kinds else None
        rows = [
            node.to_layer1()
            for node in self._nodes.values()
            if (allowed is None or node.kind in allowed)
            and (include_stale or not (node.metadata or {}).get("stale"))
        ]
        return rows[: max(1, limit)]

    def layer2_summaries(
        self,
        fact_ids: Sequence[str] | None = None,
        *,
        kinds: Sequence[str] | None = None,
        limit: int = 24,
        include_stale: bool = False,
    ) -> list[dict[str, Any]]:
        """Layer 2: structured summaries and incident edges for selected facts."""
        allowed = set(kinds) if kinds else None
        if fact_ids is not None:
            selected = [
                self._nodes[fid] for fid in fact_ids
                if fid in self._nodes
                and (allowed is None or self._nodes[fid].kind in allowed)
            ]
        else:
            selected = [
                node for node in self._nodes.values()
                if (allowed is None or node.kind in allowed)
                and (include_stale or not (node.metadata or {}).get("stale"))
            ]
        return self._summaries_for_nodes(selected[: max(1, limit)])

    def _summaries_for_nodes(
        self, nodes: Sequence[FactNode],
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for node in nodes:
            entry = node.to_layer2()
            entry["edges"] = [
                edge.to_dict()
                for edge in self._edges.values()
                if edge.source_id == node.fact_id or edge.target_id == node.fact_id
            ][:16]
            out.append(entry)
        return out

    def _brief_order(self) -> list[FactNode]:
        """Order nodes for prompts: target, model facts, other facts, control gaps."""
        nodes = [
            n for n in self._nodes.values()
            if not (n.metadata or {}).get("stale")
        ]
        target = [n for n in nodes if n.kind == FactKind.TARGET.value]
        model_facts = [
            n for n in nodes
            if n.kind in {
                FactKind.CODE_LOCATION.value,
                FactKind.HYPOTHESIS.value,
                FactKind.OBSERVATION.value,
            }
        ]
        other = [
            n for n in nodes
            if n.kind not in {
                FactKind.TARGET.value,
                FactKind.CODE_LOCATION.value,
                FactKind.HYPOTHESIS.value,
                FactKind.OBSERVATION.value,
                FactKind.CONTROL_GAP.value,
            }
        ]
        gaps = [n for n in nodes if n.kind == FactKind.CONTROL_GAP.value]

        def _recent(items: list[FactNode]) -> list[FactNode]:
            return sorted(
                items,
                key=lambda item: self._touched.get(item.fact_id, 0),
                reverse=True,
            )

        return _recent(target) + _recent(model_facts) + other + _recent(gaps)

    def layer3_evidence_ids(self, fact_id: str) -> tuple[str, ...]:
        """Layer 3: exact evidence pointers for on-demand raw evidence retrieval."""
        node = self._nodes.get(fact_id)
        return node.evidence_ids if node is not None else ()

    def _insertion_order(self) -> list[FactNode]:
        """Stable insertion order (TARGET first, then remaining nodes as added).

        Preserves existing line positions as new facts arrive so prompt-prefix
        caching is not invalidated by recency re-sorting.
        """
        nodes = [
            n for n in self._nodes.values()
            if not (n.metadata or {}).get("stale")
        ]
        targets = [n for n in nodes if n.kind == FactKind.TARGET.value]
        rest = [n for n in nodes if n.kind != FactKind.TARGET.value]
        return targets + rest

    def render_compact_brief(
        self,
        *,
        focus_fact_ids: Sequence[str] | None = None,
        max_chars: int = 2400,
        append_only: bool = False,
    ) -> str:
        """Render a bounded Layer-1 + Layer-2 brief suitable for agent prompts."""
        # Rendering is the moment the graph becomes prompt cost, so it is also
        # the moment aging observations are demoted out of the prompt.
        self.mark_stale()
        ordered_nodes = self._insertion_order() if append_only else self._brief_order()
        lines: list[str] = ["[LAYER-1 FACT INDEX]"]
        for node in ordered_nodes[:40]:
            item = node.to_layer1()
            lines.append(
                f"- {item['fact_id']} ({item['kind']}, status={item['status']}, "
                f"ev={item['evidence_count']}): {item['title']}"
            )
        if focus_fact_ids is not None:
            summaries = self.layer2_summaries(focus_fact_ids, limit=14)
        else:
            targets = [
                node for node in ordered_nodes
                if node.kind == FactKind.TARGET.value
            ][:1]
            rest = [
                node for node in ordered_nodes
                if node.kind != FactKind.TARGET.value
            ]
            summaries = self._summaries_for_nodes(
                targets + rest[: max(0, 14 - len(targets))]
            )
        if summaries:
            lines.append("[LAYER-2 FACT SUMMARIES]")
            for item in summaries:
                summary = item.get("summary") or "(no summary)"
                ev_refs = ",".join(item.get("evidence_ids") or [])[:120]
                lines.append(
                    f"* {item['fact_id']}: {summary}"
                    + (f" [ev:{ev_refs}]" if ev_refs else "")
                )
        rendered = "\n".join(lines)
        return rendered[:max_chars]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the graph.

        ``layer2_nodes`` is capped at the most recent non-stale nodes plus the
        protected verdict anchors, so a long-running checkpoint payload stays
        bounded; ``counts`` keeps the true totals for auditing.
        """
        live = [n for n in self._nodes.values()
                if not (n.metadata or {}).get("stale")]
        live.sort(key=lambda n: self._touched.get(n.fact_id, 0), reverse=True)
        anchors = [n for n in live if n.kind in _PROTECTED_KINDS]
        recent = [n for n in live if n.kind not in _PROTECTED_KINDS]
        keep_ids = {n.fact_id for n in anchors}
        for node in recent:
            if len(keep_ids) >= _SERIALIZED_NODE_LIMIT:
                break
            keep_ids.add(node.fact_id)
        return {
            "schema": FACT_GRAPH_SCHEMA,
            "counts": {
                "nodes": len(self._nodes),
                "live_nodes": len(live),
                "stale_nodes": len(self._nodes) - len(live),
                "serialized_nodes": len(keep_ids),
                "evicted": self._evicted_count,
                "edges": len(self._edges),
                "by_kind": _count_by_kind(self._nodes.values()),
            },
            "layer1_titles": self.layer1_index(limit=128),
            "layer2_nodes": [
                node.to_dict() for node in self._nodes.values()
                if node.fact_id in keep_ids
            ],
            "edges": [edge.to_dict() for edge in self._edges.values()],
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any] | None) -> "LayeredFactGraph":
        graph = cls()
        if not isinstance(payload, Mapping):
            return graph
        raw_nodes = payload.get("layer2_nodes") or payload.get("nodes") or ()
        if isinstance(raw_nodes, Sequence):
            for item in raw_nodes:
                if isinstance(item, Mapping) and item.get("fact_id"):
                    graph.upsert_node(FactNode.from_dict(item))
        raw_edges = payload.get("edges") or ()
        if isinstance(raw_edges, Sequence):
            for item in raw_edges:
                if isinstance(item, Mapping):
                    edge = FactEdge.from_dict(item)
                    if edge.source_id and edge.target_id:
                        graph.add_edge(edge.source_id, edge.target_id, edge.relation)
        return graph

    @classmethod
    def project_from_context(cls, context: AnalysisContext) -> "LayeredFactGraph":
        """Project the canonical AnalysisContext into a three-layer fact DAG.

        Preserves any previously recorded interactive facts stored under
        ``context.metadata["fact_graph"]`` while refreshing canonical target,
        candidate, and verification nodes from authoritative context collections.
        """
        graph = cls.from_dict(
            context.metadata.get("fact_graph")
            if isinstance(context.metadata, Mapping)
            else None
        )
        target = context.task.target
        target_node_id = f"target:{target.target_id}"
        target_label = (
            getattr(target, "name", None)
            or (target.metadata.get("name") if isinstance(target.metadata, Mapping) else None)
            or target.target_id
        )
        graph.upsert_node(
            FactNode(
                fact_id=target_node_id,
                kind=FactKind.TARGET.value,
                title=f"{target_label} ({target.target_type.value})",
                summary=(
                    f"path={target.path}; language={target.language or 'unknown'}; "
                    f"format={target.file_format or 'unknown'}"
                ),
                status="admitted",
                source_agent="orchestrator",
                metadata={
                    "target_id": target.target_id,
                    "target_type": target.target_type.value,
                    "language": target.language or "",
                },
            )
        )

        for finding in context.findings:
            loc_str = ""
            if finding.location is not None:
                file_path = getattr(finding.location, "file_path", "") or ""
                line = getattr(finding.location, "line_start", None)
                func = getattr(finding.location, "function_name", "") or ""
                loc_str = f"{file_path}:{line}" if file_path and line else (file_path or func)
            finding_node_id = f"candidate:{finding.vulnerability_id}"
            graph.upsert_node(
                FactNode(
                    fact_id=finding_node_id,
                    kind=FactKind.CANDIDATE.value,
                    title=finding.title or finding.vulnerability_type,
                    summary=(
                        f"type={finding.vulnerability_type}; cwe={finding.cwe_id or 'unknown'}; "
                        f"severity={finding.severity}; loc={loc_str or 'unknown'}; "
                        f"{(finding.description or '')[:220]}"
                    ),
                    status=finding.status.value,
                    evidence_ids=tuple(finding.evidence_ids),
                    source_agent=finding.source_agent or "discovery",
                    metadata={
                        "vulnerability_id": finding.vulnerability_id,
                        "cwe_id": finding.cwe_id or "",
                        "severity": finding.severity or "unknown",
                        "confidence": round(float(finding.confidence), 3),
                        "location": loc_str,
                    },
                )
            )
            graph.add_edge(finding_node_id, target_node_id, "targets")

        # When verification drops or replaces candidates, the corresponding
        # candidate:* nodes must not linger as if they were still live.
        live_candidates = {
            f"candidate:{finding.vulnerability_id}" for finding in context.findings}
        for fact_id, node in list(graph._nodes.items()):
            if node.kind != FactKind.CANDIDATE.value:
                continue
            if fact_id in live_candidates:
                continue
            meta = dict(node.metadata or {})
            meta["stale"] = True
            meta["stale_reason"] = "absent_from_context_findings"
            graph._nodes[fact_id] = replace(node, status="stale", metadata=meta)

        for verification in context.verifications:
            ver_node_id = f"verification:{verification.vulnerability_id}"
            ver_meta = (
                verification.metadata
                if isinstance(verification.metadata, Mapping)
                else {}
            )
            method = str(ver_meta.get("method") or ver_meta.get("verifier") or "independent_verification")
            graph.upsert_node(
                FactNode(
                    fact_id=ver_node_id,
                    kind=FactKind.VERIFICATION.value,
                    title=f"Verification {verification.status.value} ({verification.vulnerability_id})",
                    summary=(
                        f"status={verification.status.value}; "
                        f"confidence={round(float(verification.confidence), 3)}; "
                        f"method={method}; {(verification.rationale or '')[:220]}"
                    ),
                    status=verification.status.value,
                    evidence_ids=tuple(verification.evidence_ids),
                    source_agent="verification",
                    metadata={
                        "vulnerability_id": verification.vulnerability_id,
                        "method": method,
                        "confidence": round(float(verification.confidence), 3),
                    },
                )
            )
            graph.add_edge(f"candidate:{verification.vulnerability_id}", ver_node_id, "verified_by")

        return graph


def _count_by_kind(nodes: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    for node in nodes:
        counts[node.kind] = counts.get(node.kind, 0) + 1
    return dict(sorted(counts.items()))


def _sanitize_scalar_metadata(raw: Mapping[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key, value in list(raw.items())[:24]:
        k = str(key)[:64]
        if isinstance(value, (bool, int, float)) or value is None:
            clean[k] = value
        elif isinstance(value, str):
            clean[k] = value[:240]
        elif isinstance(value, (list, tuple)):
            clean[k] = [
                item[:120] if isinstance(item, str) else item
                for item in value[:12]
                if isinstance(item, (str, int, float, bool))
            ]
    return clean


__all__ = [
    "FACT_GRAPH_SCHEMA",
    "FactEdge",
    "FactKind",
    "FactNode",
    "LayeredFactGraph",
    "canonical_entry_id",
    "canonical_file_id",
    "canonical_symbol_id",
]
