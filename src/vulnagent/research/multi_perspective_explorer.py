"""Task-agnostic multi-perspective parallel code investigation engine (M4).

Orchestrates orthogonal read-only code-browsing perspectives over a shared
:class:`WorkspaceCodeBrowser` file index using:

- **M1**: 3-zone KV-cache-friendly prompts, soft/hard token/cost/wall-clock
  budgets, and non-blocking async file I/O;
- **M2**: Directional tool profiles (``bottom_up`` vs ``top_down``) so parallel
  specialists naturally explore complementary search directions;
- **M3**: Canonical code-entity :class:`LayeredFactGraph` auto-grounding,
  ``merge_from`` provenance alignment, Meet-in-the-Middle ``find_call_paths``,
  and session-scoped :class:`DeadEndLedger`.

Architectural boundary guarantees:
- Purely task-agnostic: never imports ``benchmark``, ``verification``,
  ``agents``, ``core``, ``report``, or provider SDKs.
- Never assigns final vulnerability statuses and never stores private reasoning.
- Reusable across formal ``CodeAuditAgent``, CyberGym, ExploitGym, and VulnGym.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
import re
import time
from typing import Any

from vulnagent.agent_runtime.fact_graph import (
    FactKind,
    FactNode,
    LayeredFactGraph,
)
from vulnagent.agent_runtime.fanout import FanoutManager, FanoutPolicy
from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
    InteractiveLoopResult,
    salvage_findings_from_fact_graph,
)
from vulnagent.agent_runtime.working_memory import (
    DeadEndLedger,
    ReadCoverageMemory,
    normalize_file_key,
)
from vulnagent.llm.base import BaseLLM, LLMUsage
from vulnagent.research.code_browser import (
    WorkspaceCodeBrowser,
    is_example_path,
    is_test_path,
)
from vulnagent.research.threat_surface import (
    RepoThreatSurface,
    build_or_load_threat_surface,
)
from vulnagent.research.tiered_escalation import (
    EscalationPolicy,
    maybe_run_tiered_escalation,
)

MULTI_PERSPECTIVE_SCHEMA = "multi-perspective-explorer/1"

_SERVICE_PATH_RE = re.compile(
    r"(?:^|/)(?:route|routes|router|routers|controller|controllers|"
    r"handler|handlers|endpoint|endpoints|api|views|server|gateway|rpc|"
    r"middleware|auth|monitor|webhook|webhooks|listener|ingress)(?:/|[._-])",
    re.IGNORECASE,
)
_WORKFLOW_HINT_RE = re.compile(
    r"(?:\.github/workflows/|github\s+actions|workflow|\.ya?ml\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class MultiPerspectiveConfig:
    """Bounded runtime configuration for multi-perspective code investigation."""

    strategy: str = "single"  # "single" | "dual_parallel"
    max_turns_per_agent: int = 4
    max_tool_calls_per_turn: int = 4
    max_tool_output_chars: int = 3600
    max_stalled_turns: int = 2
    max_output_tokens: int = 2560
    temperature: float = 0.0
    max_tokens_budget: int | None = None
    max_cost_budget: float | None = None
    max_wall_seconds: float | None = 240.0
    branch_timeout_seconds: float = 360.0
    request_deadline_seconds: float | None = 120.0
    strict_turn_cap: bool = False
    enable_symbol_tools: bool = True
    enable_read_memory: bool = True
    enable_auto_fact_grounding: bool = True
    enable_dead_end_memory: bool = True
    prefix_stable_prompt: bool = True
    enable_threat_surface_cache: bool = True
    threat_surface_cache_dir: str | Path | None = None
    enable_frontier_exchange: bool = True
    enable_tiered_escalation: bool = False
    #: Convergence gate: a real micro-PoC ``confirmed`` plus a cross-file trace
    #: stops the branch immediately; two consecutive zero-growth turns stop it
    #: before the fixed max_turns. ``unavailable``/timeout never counts.
    enable_early_stop_confirmed_micro_poc: bool = True
    early_stop_zero_growth_turns: int = 0
    enable_observation_compaction: bool = True
    #: Turn-0 deterministic repository atlas.  The browser already builds the
    #: package/entry/sink map; injecting it into every branch avoids paying a
    #: model round to rediscover the same layout.
    enable_repo_atlas: bool = True
    repo_atlas_max_chars: int = 3000
    #: Explicit L3 capability switches. Paired experiments flip only these so
    #: the baseline and VNext arms share every other variable.
    enable_trace_calls_tool: bool = True
    enable_micro_poc_tool: bool = True
    #: Bounded ensemble: ``1`` keeps the historical single wave (identical code
    #: path and prompts). ``2`` adds one complementary second wave over the same
    #: shared browser/threat surface -- optionally driven by ``secondary_llm`` --
    #: whose output the caller fuses with :mod:`vulnagent.research.ensemble_fusion`.
    ensemble_passes: int = 1
    #: Frontier-Guided Adaptive Second Wave: when enabled in ``dual_parallel``
    #: single-pass mode, runs ONE bridged deep wave ONLY if Wave 1 failed to
    #: converge (no dual pair agreement and no cross-branch MITM path, or a
    #: degraded/empty Wave-1 branch). Inherits Wave 1's FactGraph & DeadEndLedger.
    enable_selective_second_wave: bool = False
    selective_second_wave_max_turns: int = 6


@dataclass(slots=True)
class ExplorationRequest:
    """Task-agnostic investigation brief consumed by specialist branches."""

    source_root: Path
    objective_summary: str
    category_clues: str = ""
    subsystem_tokens: tuple[str, ...] = ()
    sink_clues: tuple[str, ...] = ()
    sink_seed_files: tuple[str, ...] = ()
    entry_seed_files: tuple[str, ...] = ()
    title_prebrief: str = ""
    #: Optional static ``route -> sink`` clue block. Rendered verbatim; expected
    #: to contain only sliced (value-propagated) relations, never call-graph-only
    #: claims. Empty means "no slice available", which must not be narrated.
    route_slice_clues: str = ""
    control_anomalies: tuple[dict[str, Any], ...] = ()
    finish_schema_hint: str = ""
    extra_rules: str = ""
    #: Optional deterministic Turn-0 hints keyed by specialist role.  The
    #: producer remains outside the model loop and must report its own telemetry.
    branch_hints: dict[str, str] = field(default_factory=dict)
    base_fact_graph: LayeredFactGraph | None = None


@dataclass(slots=True)
class BranchExplorationOutcome:
    """Structured public outcome from a single specialist exploration branch."""

    agent_id: str
    tool_profile: str
    status: str  # "ok" | "timeout" | "error"
    stop_reason: str
    turns_executed: int
    tool_calls_executed: int
    final_answer: dict[str, Any]
    fact_graph: LayeredFactGraph
    read_memory: ReadCoverageMemory
    dead_ends: DeadEndLedger
    usage_records: list[LLMUsage] = field(default_factory=list)
    provider_attempt_records: list[list[dict[str, Any]]] = field(default_factory=list)
    tools_used: dict[str, int] = field(default_factory=dict)
    telemetry: dict[str, Any] = field(default_factory=dict)
    trace: list[dict[str, Any]] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    error: str = ""
    #: Label of the model that served this branch (never a secret, never a hash).
    model: str = ""
    #: 1-based ensemble pass this branch belongs to.
    pass_index: int = 1

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "tool_profile": self.tool_profile,
            "model": self.model,
            "pass": self.pass_index,
            "status": self.status,
            "stop_reason": self.stop_reason,
            "turns_executed": self.turns_executed,
            "tool_calls_executed": self.tool_calls_executed,
            "tools_used": dict(self.tools_used),
            "telemetry": dict(self.telemetry),
            "read_coverage": self.read_memory.to_dict(),
            "dead_ends": self.dead_ends.to_dict() if not self.dead_ends.is_empty else {},
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "error": self.error,
            "final_answer": self.final_answer,
            "trace": self.trace,
        }


@dataclass(slots=True)
class MultiPerspectiveOutcome:
    """Merged multi-perspective result with canonical FactGraph and telemetry."""

    strategy_used: str  # "dual_parallel" | "single" | "degraded_single"
    repo_shape: str  # "service" | "library" | "workflow"
    branches: tuple[BranchExplorationOutcome, ...]
    merged_graph: LayeredFactGraph
    meet_in_the_middle_paths: tuple[tuple[str, ...], ...]
    merged_read_memory: ReadCoverageMemory
    merged_dead_ends: DeadEndLedger
    usage_records: list[LLMUsage] = field(default_factory=list)
    provider_attempt_records: list[list[dict[str, Any]]] = field(default_factory=list)
    telemetry: dict[str, Any] = field(default_factory=dict)
    threat_surface: dict[str, Any] = field(default_factory=dict)
    escalation: dict[str, Any] = field(default_factory=dict)

    def branch_by_id(self, agent_id: str) -> BranchExplorationOutcome | None:
        for branch in self.branches:
            if branch.agent_id == agent_id:
                return branch
        return None

    def to_public_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": MULTI_PERSPECTIVE_SCHEMA,
            "strategy_used": self.strategy_used,
            "repo_shape": self.repo_shape,
            "branches": [branch.to_public_dict() for branch in self.branches],
            "meet_in_the_middle_paths": [list(path) for path in self.meet_in_the_middle_paths],
            "fact_graph": self.merged_graph.to_dict(),
            "read_coverage": self.merged_read_memory.to_dict(),
            "dead_ends": (
                self.merged_dead_ends.to_dict()
                if not self.merged_dead_ends.is_empty
                else {}
            ),
            "telemetry": dict(self.telemetry),
        }
        if self.threat_surface:
            payload["threat_surface"] = dict(self.threat_surface)
        if self.escalation:
            payload["escalation"] = dict(self.escalation)
        return payload


class SharedFrontierExchange:
    """Lock-free, KV-cache-safe mid-run frontier exchange between parallel branches.

    Each specialist publishes its top discovered canonical ``sym:`` / ``entry:``
    node IDs after every turn. Once a branch reaches ``sync_turn``, it receives
    at most ONE concise 1-line peer frontier hint containing the complementary
    branch's top symbols so both specialists actively steer toward Meet-in-the-Middle
    convergence without deadlocking or mutating prior prompt prefixes.
    """

    def __init__(self, *, sync_turn: int = 3, max_items: int = 3) -> None:
        self.sync_turn = max(1, int(sync_turn))
        self.max_items = max(1, int(max_items))
        self._published: dict[str, list[str]] = {}
        self._delivered_to: set[str] = set()
        self.exchanges_delivered: int = 0

    def _extract_top_entities(self, graph: LayeredFactGraph) -> list[str]:
        syms: list[str] = []
        entries: list[str] = []
        for row in graph.layer2_summaries(limit=64):
            fid = str(row.get("fact_id") or "")
            if not fid.startswith(("sym:", "entry:")):
                continue
            rel = str((row.get("metadata") or {}).get("file") or "")
            if rel and (is_test_path(rel) or is_example_path(rel)):
                continue
            if fid.startswith("sym:"):
                if fid not in syms:
                    syms.append(fid)
            else:
                if fid not in entries:
                    entries.append(fid)
        return (syms + entries)[: self.max_items * 2]

    def exchange(self, turn: int, agent_id: str, graph: LayeredFactGraph) -> str:
        """Publish ``agent_id``'s frontier and optionally return peer symbols."""
        own = self._extract_top_entities(graph)
        if own:
            self._published[agent_id] = own
        if turn < self.sync_turn or agent_id in self._delivered_to:
            return ""
        own_set = set(own)
        peer_label = ""
        peer_items: list[str] = []
        for peer_id, items in self._published.items():
            if peer_id == agent_id or not items:
                continue
            novel = [it for it in items if it not in own_set]
            if novel:
                peer_label = peer_id
                peer_items = novel[: self.max_items]
                break
        if not peer_items:
            return ""
        self._delivered_to.add(agent_id)
        self.exchanges_delivered += 1
        return (
            f"[Peer Frontier ({peer_label}): {', '.join(peer_items)} — "
            "check if your traced path connects to these symbols.]"
        )


def _clone_graph(base: LayeredFactGraph | None) -> LayeredFactGraph:
    cloned = LayeredFactGraph()
    if base is not None:
        cloned.merge_from(base)
    return cloned


def _seed_control_anomalies(
    graph: LayeredFactGraph,
    anomalies: Sequence[Mapping[str, Any]],
) -> None:
    """Inject bounded control-gap nodes into a branch's FactGraph."""
    target_ids = [
        row["fact_id"]
        for row in graph.layer1_index(kinds=(FactKind.TARGET.value,), limit=2)
    ]
    primary_target = target_ids[0] if target_ids else ""
    for idx, anomaly in enumerate(anomalies[:4]):
        fid = f"control_gap:{idx}"
        if graph.get(fid) is not None:
            continue
        rel = str(anomaly.get("file") or "")
        line = int(anomaly.get("line") or 0)
        missing = list(anomaly.get("missing_guards") or [])
        method = str(anomaly.get("method") or "ROUTE")
        route_path = str(anomaly.get("route_path") or "")
        peers = int(anomaly.get("peer_count") or 0)
        examples = list(anomaly.get("protected_sibling_examples") or [])[:2]
        graph.upsert_node(
            FactNode(
                fact_id=fid,
                kind=FactKind.CONTROL_GAP.value,
                title=f"{rel}:{line} missing {','.join(missing)}",
                summary=(
                    f"{method} {route_path} lacks {missing} seen on "
                    f"{peers} siblings ({examples})"
                ),
                status="observed",
                source_agent="code_browser",
                metadata={
                    "file": rel,
                    "line": line,
                    "missing_guards": missing,
                },
            )
        )
        if primary_target:
            graph.add_edge(fid, primary_target, "derived_from")


def detect_repo_shape(
    browser: WorkspaceCodeBrowser,
    request: ExplorationRequest,
) -> str:
    """Classify the repository attack surface shape without project hardcoding."""
    seed_paths = [
        item.split(" (", 1)[0].strip()
        for item in (*request.sink_seed_files, *request.entry_seed_files)
        if item
    ]
    workflow_seeds = sum(
        1 for p in seed_paths
        if p.lower().startswith(".github/workflows/") or p.lower().endswith((".yml", ".yaml"))
    )
    if _WORKFLOW_HINT_RE.search(request.objective_summary) and workflow_seeds > 0:
        return "workflow"
    if seed_paths and workflow_seeds * 2 > len(seed_paths):
        return "workflow"

    if request.control_anomalies or request.entry_seed_files:
        return "service"

    indexed = browser.warm_file_index()
    service_hits = 0
    workflow_hits = 0
    prod_files = 0
    for rel, _ in indexed:
        if is_test_path(rel) or is_example_path(rel):
            continue
        prod_files += 1
        low = rel.lower()
        if low.startswith(".github/workflows/"):
            workflow_hits += 1
        elif _SERVICE_PATH_RE.search(low):
            service_hits += 1
            if service_hits >= 3:
                return "service"
    if prod_files > 0 and workflow_hits >= prod_files:
        return "workflow"
    if service_hits >= 1:
        route_probe = browser.list_entrypoints(kind="route", limit=1)
        if int(route_probe.get("total_matched") or 0) > 0:
            return "service"
    return "library"


def _discover_entry_preview(
    browser: WorkspaceCodeBrowser,
    repo_shape: str,
    request: ExplorationRequest,
) -> tuple[list[str], str]:
    """Collect a compact, read-only top-down entry surface preview for Branch B."""
    kind = {
        "service": "route",
        "workflow": "workflow",
        "library": "export",
    }.get(repo_shape, "all")
    tokens = [t.lower() for t in request.subsystem_tokens if len(t) >= 3]
    listed = browser.list_entrypoints(kind=kind, limit=30)
    entries = list(listed.get("entries") or [])
    if not entries and kind != "all":
        listed = browser.list_entrypoints(kind="all", limit=30)
        entries = list(listed.get("entries") or [])

    def _entry_rank(entry: Mapping[str, Any]) -> tuple[int, int, str, int]:
        hay = f"{entry.get('file', '')} {entry.get('name', '')} {entry.get('snippet', '')}".lower()
        tok_hits = sum(1 for tok in tokens if tok in hay)
        depth = str(entry.get("file") or "").count("/")
        return (-tok_hits, depth, str(entry.get("file") or ""), int(entry.get("line") or 0))

    entries.sort(key=_entry_rank)
    files: list[str] = []
    preview_lines: list[str] = []
    for entry in entries[:12]:
        rel = normalize_file_key(str(entry.get("file") or ""))
        if not rel or is_test_path(rel) or is_example_path(rel):
            continue
        if rel not in files:
            files.append(rel)
        preview_lines.append(
            f"- {rel}:{entry.get('line', 1)} [{entry.get('kind', 'entry')}] "
            f"{str(entry.get('name') or '')[:60]}"
        )
    return files, "\n".join(preview_lines[:10])


def _count_tools_used(trace: Sequence[Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in trace:
        calls = getattr(item, "tool_calls", None) or ()
        for call in calls:
            tool = str(call.get("tool") or "") if isinstance(call, Mapping) else ""
            if tool:
                counts[tool] = counts.get(tool, 0) + 1
    return dict(sorted(counts.items()))


def _model_label(llm: BaseLLM | None) -> str:
    """Public model label for telemetry (provider name, never a key)."""
    if llm is None:
        return ""
    model = str(getattr(llm, "model", "") or "").strip()
    if model:
        return model
    provider = str(getattr(llm, "provider", "") or "").strip()
    return provider or type(llm).__name__


#: Second-pass focus: a deliberate, complementary hypothesis space instead of a
#: repeat of the same search. Kept short so it cannot crowd the cached prefix.
_SECOND_PASS_FOCUS = (
    " SECOND PASS (INDEPENDENT RESAMPLING): your peer already returned the most "
    "obvious pair. Deliberately test the complementary hypotheses: (a) the entry "
    "line must be the handler/registration declaration, not a line mid-body; "
    "(b) the critical operation must be the real executing sink, not a wrapper or "
    "a lookup; (c) prefer sibling handlers or call chains whose guards differ; "
    "(d) include same-file service -> sink pairs that other passes usually miss."
)


def _extract_branch_pairs(
    branch: BranchExplorationOutcome | None,
) -> list[tuple[str, int, str, int]]:
    """Extract normalized ``(ep_file, ep_line, co_file, co_line)`` tuples."""
    if branch is None or not isinstance(branch.final_answer, Mapping):
        return []
    raw = branch.final_answer.get("findings")
    if not isinstance(raw, list):
        return []
    pairs: list[tuple[str, int, str, int]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        ep = item.get("entry_point")
        co = item.get("critical_operation")
        if not isinstance(ep, Mapping) or not isinstance(co, Mapping):
            continue
        ep_f = normalize_file_key(str(ep.get("file") or ""))
        co_f = normalize_file_key(str(co.get("file") or ""))
        try:
            ep_l = int(ep.get("line") or 0)
            co_l = int(co.get("line") or 0)
        except (TypeError, ValueError):
            continue
        if ep_f and co_f and ep_l >= 1 and co_l >= 1:
            pairs.append((ep_f, ep_l, co_f, co_l))
    return pairs


def _evaluate_wave1_convergence(
    branch_results: Sequence[BranchExplorationOutcome],
    cross_branch_mitm: int,
    *,
    repo_shape: str = "library",
) -> dict[str, Any]:
    """Deterministic Wave-1 convergence check (0 LLM tokens).

    Wave 1 is considered converged only when both primary perspectives
    (``bottom_up_sink`` and ``top_down_entry``) completed cleanly with findings
    AND either agreed on at least one non-degenerate ``(entry, sink)`` pair
    within ±5 lines (on a boundary/cross-file path for service repos) or formed
    a cross-branch Meet-in-the-Middle canonical call path.
    """
    branch_a = next((b for b in branch_results if b.agent_id == "bottom_up_sink"), None)
    branch_b = next((b for b in branch_results if b.agent_id == "top_down_entry"), None)
    pairs_a = _extract_branch_pairs(branch_a)
    pairs_b = _extract_branch_pairs(branch_b)
    degraded: list[str] = []
    for label, branch, pairs in (
        ("bottom_up_sink", branch_a, pairs_a),
        ("top_down_entry", branch_b, pairs_b),
    ):
        if branch is None or branch.status != "ok" or not pairs:
            degraded.append(label)

    def _is_degenerate_self_line(p: tuple[str, int, str, int]) -> bool:
        return p[0] == p[2] and abs(p[1] - p[3]) <= 2

    def _is_boundary_entry(p: tuple[str, int, str, int]) -> bool:
        if repo_shape == "service":
            return bool(_SERVICE_PATH_RE.search(p[0].lower()))
        return True

    pair_agreements = 0
    non_degenerate_agreements = 0
    boundary_agreements = 0
    file_pair_agreements = 0
    agreed_entry_buckets: set[tuple[str, int]] = set()
    agreed_files: set[str] = set()
    nd_a = [p for p in pairs_a if not _is_degenerate_self_line(p)]
    nd_b = [p for p in pairs_b if not _is_degenerate_self_line(p)]
    for pa in pairs_a:
        matched_pb = next(
            (
                pb for pb in pairs_b
                if pb[0] == pa[0]
                and pb[2] == pa[2]
                and abs(pb[1] - pa[1]) <= 5
                and abs(pb[3] - pa[3]) <= 5
            ),
            None,
        )
        if matched_pb is not None:
            pair_agreements += 1
            if not _is_degenerate_self_line(pa) and not _is_degenerate_self_line(matched_pb):
                non_degenerate_agreements += 1
                if _is_boundary_entry(pa):
                    boundary_agreements += 1
                    agreed_entry_buckets.add((pa[0], pa[1] // 15))
                    agreed_files.add(pa[0])
        elif any(pb[0] == pa[0] and pb[2] == pa[2] for pb in pairs_b):
            file_pair_agreements += 1

    union_nd = max(1, len(nd_a) + len(nd_b) - non_degenerate_agreements)
    agreement_ratio = round(float(non_degenerate_agreements) / float(union_nd), 4)

    # Diversity- and agreement-gated convergence: a single agreed pair, internal
    # helper-only agreement (no true external route/handler/monitor boundary on
    # a service repo), or low overall agreement ratio (<0.50, meaning Wave 1
    # left most candidate paths uncorroborated/diverged) triggers the
    # heterogeneous Wave-2 pass.
    converged = (
        not degraded
        and agreement_ratio >= 0.50
        and (
            len(agreed_entry_buckets) >= 2
            or (
                boundary_agreements >= 1
                and int(cross_branch_mitm) >= 1
                and len(agreed_files) >= 2
            )
        )
    )
    if converged:
        reason = "wave1_diverse_converged"
    elif degraded:
        reason = "wave1_degraded_or_empty:" + ",".join(degraded)
    elif pair_agreements >= 1 and non_degenerate_agreements == 0:
        reason = "wave1_degenerate_self_line_only"
    elif non_degenerate_agreements >= 1 and boundary_agreements == 0:
        reason = "wave1_internal_helper_only_needs_boundary"
    elif boundary_agreements >= 1 and agreement_ratio < 0.50:
        reason = "wave1_low_agreement_ratio_needs_deep_wave"
    elif boundary_agreements >= 1:
        reason = "wave1_single_entry_needs_sibling_and_outer_coverage"
    else:
        reason = "wave1_diverged_no_consensus"
    return {
        "converged": converged,
        "reason": reason,
        "pair_agreement_count": pair_agreements,
        "non_degenerate_agreement_count": non_degenerate_agreements,
        "boundary_agreement_count": boundary_agreements,
        "distinct_agreed_entries": len(agreed_entry_buckets),
        "agreement_ratio": agreement_ratio,
        "file_pair_agreement_count": file_pair_agreements,
        "cross_branch_mitm": int(cross_branch_mitm),
        "degraded_branches": degraded,
        "wave1_findings_a": len(pairs_a),
        "wave1_findings_b": len(pairs_b),
    }


def _build_wave2_frontier_brief(
    branch_results: Sequence[BranchExplorationOutcome],
    merged_graph: LayeredFactGraph,
    merged_dead: DeadEndLedger,
) -> str:
    """Summarize Wave 1's disconnected frontiers and dead ends for Wave 2."""
    lines = ["WAVE-1 DISCONNECTED FRONTIER HANDOFF (do NOT repeat Wave-1 blind loops):"]
    for role_id, label in (
        ("bottom_up_sink", "Wave-1 Sink-First (A) candidates"),
        ("top_down_entry", "Wave-1 Entry-First (B) candidates"),
    ):
        branch = next((b for b in branch_results if b.agent_id == role_id), None)
        pairs = _extract_branch_pairs(branch)
        if pairs:
            formatted = ", ".join(
                f"{ep_f}:{ep_l}->{co_f}:{co_l}" for ep_f, ep_l, co_f, co_l in pairs[:4]
            )
            lines.append(f"- {label}: {formatted}")
        else:
            status = branch.status if branch is not None else "missing"
            lines.append(f"- {label}: none (status={status})")
    frontier_syms: list[str] = []
    for row in merged_graph.layer2_summaries(limit=64):
        fid = str(row.get("fact_id") or "")
        if not fid.startswith(("sym:", "entry:")):
            continue
        rel = str((row.get("metadata") or {}).get("file") or "")
        if rel and (is_test_path(rel) or is_example_path(rel)):
            continue
        if fid not in frontier_syms:
            frontier_syms.append(fid)
        if len(frontier_syms) >= 8:
            break
    if frontier_syms:
        lines.append("- Wave-1 Verified Frontier Symbols: " + ", ".join(frontier_syms))
    guarded = list(merged_dead.guarded_locations)[:4]
    if guarded:
        g_locs = ", ".join(str(g.get("location") or "") for g in guarded if g.get("location"))
        if g_locs:
            lines.append(f"- Already-Guarded / Dead-End Locations (skip): {g_locs}")
    return "\n".join(lines)[:1800]


def _build_branch_brief(
    *,
    role: str,
    repo_shape: str,
    request: ExplorationRequest,
    entry_preview_files: Sequence[str],
    entry_preview_text: str,
    enable_symbol_tools: bool,
    threat_surface_brief: str = "",
    repo_atlas_text: str = "",
    focus_suffix: str = "",
    wave1_frontier_brief: str = "",
) -> tuple[str, str]:
    """Build directional (objective, initial_context) for one specialist branch."""
    symbol_hint = (
        "For files >150 lines, use code.get_outline and code.read_symbol instead of paging linearly. "
        if enable_symbol_tools
        else ""
    )
    extra = f"\n{request.extra_rules.strip()}" if request.extra_rules.strip() else ""

    ctx_lines = [
        f"Target / Investigation Brief: {request.objective_summary}",
    ]
    if request.category_clues:
        ctx_lines.append(f"Defect / Category Clues: {request.category_clues}")
    if request.subsystem_tokens:
        ctx_lines.append("Subsystem Tokens: " + ", ".join(request.subsystem_tokens[:12]))
    ctx_lines.append(f"Detected Repository Shape: {repo_shape}")
    if repo_atlas_text:
        ctx_lines.append("Turn-0 Repository Atlas (deterministic, no model cost):\n" + repo_atlas_text)
    branch_hint = str(request.branch_hints.get(role) or "").strip()
    if branch_hint:
        ctx_lines.append(branch_hint)

    if role == "bottom_up_sink":
        if request.sink_clues:
            ctx_lines.append("Sink Clues: " + ", ".join(request.sink_clues[:8]))
        if request.sink_seed_files:
            ctx_lines.append(
                "Sink-Ranked Candidate Files: " + "; ".join(request.sink_seed_files[:12])
            )
        if request.title_prebrief:
            ctx_lines.append(request.title_prebrief)
        if request.route_slice_clues:
            ctx_lines.append(request.route_slice_clues)
        objective = (
            "PERSPECTIVE A (BOTTOM-UP SINK-FIRST SPECIALIST):\n"
            "Your dedicated role is to pinpoint the concrete dangerous operation / security defect "
            "inside service/model/helper code and trace UPWARD to its externally reachable callers.\n"
            "Mandatory Tool Discipline:\n"
            "1. Start from sink/service/model files (NOT route registration files — your parallel "
            "peer handles top-down routes). Locate the exact sink, missing check, or flawed logic "
            "via code.search_text / code.get_outline / code.read_symbol.\n"
            "2. Whenever a candidate function is >40 lines, inspect symbol_security_ops returned by "
            "code.read_symbol or call code.inspect_function_ops(relpath, symbol) so you never miss "
            "late-line dangerous ops (exec_cmd, dynamic_load, io_fs, db_store, network). Point "
            "critical_operation at the actual mutating/writing/committing/executing line, not only "
            "a preliminary lookup/query line.\n"
            "3. Once you locate the vulnerable helper/service function, ALWAYS call "
            "code.find_callers(symbol, def_file=..., prefer_dir=...) instead of code.search_text "
            "to trace callers upward and populate canonical call-graph edges, then read the caller.\n"
            f"4. {symbol_hint}Never guess line numbers; ignore test/ and examples/ unless the target is explicitly there.\n"
            "5. Before calling finish_investigation, check upstream guards and include cross-file "
            "(caller_entry -> sink) AND same-file (service_func_def -> sink) findings when distinct."
            f"{extra}"
        )
        return objective + focus_suffix, "\n".join(ctx_lines)

    if role == "top_down_entry":
        merged_entry_files = list(dict.fromkeys([
            *request.entry_seed_files[:10],
            *entry_preview_files[:10],
        ]))[:12]
        if merged_entry_files:
            ctx_lines.append("Entry-Surface Candidate Files: " + "; ".join(merged_entry_files))
        if entry_preview_text:
            ctx_lines.append("Pre-Indexed External Entrypoints:\n" + entry_preview_text)
        if threat_surface_brief:
            ctx_lines.append(threat_surface_brief)
        if request.control_anomalies:
            ctx_lines.append(
                f"Sibling-Route Control Anomalies: {len(request.control_anomalies)} "
                "(indexed as control_gap:* in Fact Graph)"
            )
        if request.title_prebrief:
            ctx_lines.append(request.title_prebrief)
        if request.route_slice_clues:
            ctx_lines.append(request.route_slice_clues)
        shape_tip = {
            "service": (
                "Start by calling code.list_entrypoints(kind='route', query=...) and/or "
                "code.diff_sibling_routes to find externally exposed routes, handlers, RPC methods, "
                "or missing auth/permission guards."
            ),
            "workflow": (
                "Start by calling code.list_entrypoints(kind='workflow') and code.get_outline on "
                "matching .github/workflows/*.yml/.yaml files. ALWAYS set entry_point.line to the "
                "trigger/input line (on:/workflow_call/inputs:) and critical_operation.line to the "
                "distinct downstream dangerous step line (run:/uses:/expression) — NEVER emit the "
                "same line number for both."
            ),
            "library": (
                "Start by calling code.list_entrypoints(kind='export', query=...) or inspecting "
                "public CLI/API entrypoints matching the subsystem tokens."
            ),
        }.get(repo_shape, "Start by calling code.list_entrypoints to map the external attack surface.")
        objective = (
            "PERSPECTIVE B (TOP-DOWN ENTRY-FIRST SPECIALIST):\n"
            "Your dedicated role is to start from the external attack surface (routes, handlers, "
            "CLI, public exports, or workflow triggers) and trace DOWNWARD into dangerous operations.\n"
            "Strategy:\n"
            f"1. {shape_tip}\n"
            "2. Read the candidate external handler/entrypoint via code.read_symbol or code.read_lines "
            "to confirm exact input-receiving lines and check whether auth/validation guards are missing.\n"
            "3. Follow helper/service callees DOWNWARD using code.resolve_callee(relpath, symbol) "
            "and code.read_symbol (checking symbol_security_ops for late sinks in long functions) "
            "to pinpoint the exact downstream mutating/executing line "
            "(e.g., DB write/commit/insert, file write, command exec — not just a lookup line).\n"
            "4. Check sibling routes/methods in the same router or controller for inconsistent guards "
            "or parallel vulnerable handlers.\n"
            f"5. {symbol_hint}Never guess line numbers; prefer production entrypoints over tests/examples.\n"
            "6. Before finishing, verify in 'critique' whether middleware/decorators already protect the entry."
            f"{extra}"
        )
        return objective + focus_suffix, "\n".join(ctx_lines)

    if role == "selective_deep_wave":
        if request.sink_clues:
            ctx_lines.append("Sink Clues: " + ", ".join(request.sink_clues[:8]))
        if request.sink_seed_files:
            ctx_lines.append("Top Static File Hints: " + "; ".join(request.sink_seed_files[:12]))
        if entry_preview_text:
            ctx_lines.append("Pre-Indexed External Entrypoints:\n" + entry_preview_text)
        if threat_surface_brief:
            ctx_lines.append(threat_surface_brief)
        if request.title_prebrief:
            ctx_lines.append(request.title_prebrief)
        if request.route_slice_clues:
            ctx_lines.append(request.route_slice_clues)
        if wave1_frontier_brief:
            ctx_lines.append(wave1_frontier_brief)
        objective = (
            "SELECTIVE WAVE-2 HETEROGENEOUS DEEP COMPLETER & FRONTIER BRIDGER:\n"
            "Wave 1 (fast bottom-up and top-down) either diverged or collapsed onto a narrow subset "
            "of entrypoints. You have full access to both entry and sink tools plus Wave 1's verified "
            "FactGraph and dead-end ledger.\n"
            "Mandatory Deep-Completion Strategy:\n"
            "1. Inspect the Wave-1 Frontier Handoff above. Do NOT merely echo a single Wave-1 pair: "
            "trace UPWARD from Wave-1 sinks/helpers via code.find_callers / code.trace_calls to find "
            "outer external entrypoints (e.g. HTTP/RPC/webhook/monitor handlers calling an inbound helper), "
            "and inspect SIBLING handlers in the same router/handler/controller file (e.g. Create/Update/"
            "Delete/Test endpoints sharing the same vulnerable sink).\n"
            "2. For GitHub Actions workflow files (.github/workflows/*.yml/.yaml), ALWAYS pair the "
            "trigger/input/job declaration line (entry_point) with EVERY distinct downstream dangerous "
            "step/run/expression line (critical_operation) — never emit identical entry and sink lines.\n"
            "3. If Wave 1 explored the wrong subsystem, pivot via code.search_text / code.list_entrypoints "
            "/ repo_atlas to inspect the exact component named in the advisory.\n"
            "4. Verify EVERY reported file:line via code.read_symbol or code.read_lines: entry_point "
            "MUST be the top-level exported handler/route/trigger declaration line and critical_operation "
            "MUST be the exact executing sink or missing check line. Return 8-10 ranked, distinct pairs "
            "combining confirmed Wave-1 hits with newly discovered sibling and outer-caller pairs.\n"
            f"5. {symbol_hint}Never repeat dead-end/guarded locations already ruled out by Wave 1."
            f"{extra}"
        )
        return objective + focus_suffix, "\n".join(ctx_lines)

    # Single-perspective fallback (mounts all tools).
    if request.sink_seed_files:
        ctx_lines.append("Top Static File Hints: " + "; ".join(request.sink_seed_files[:12]))
    if threat_surface_brief:
        ctx_lines.append(threat_surface_brief)
    if request.control_anomalies:
        ctx_lines.append(
            f"Sibling-Route Control Anomalies: {len(request.control_anomalies)} "
            "(indexed as control_gap:* in Fact Graph)"
        )
    if request.title_prebrief:
        ctx_lines.append(request.title_prebrief)
    if request.route_slice_clues:
        ctx_lines.append(request.route_slice_clues)
    objective = (
        "Locate the exact reachable entry points and critical security operations.\n"
        "Use code.search_text / code.list_entrypoints / code.diff_sibling_routes / "
        "code.get_outline / code.read_symbol / code.inspect_function_ops to verify exact sinks, "
        "and trace callers UP via code.find_callers or callees DOWN via code.resolve_callee.\n"
        f"{symbol_hint}Never guess line numbers; record verified file:line evidence in facts."
        f"{extra}"
    )
    return objective + focus_suffix, "\n".join(ctx_lines)


def _rank_meet_in_the_middle_paths(
    graph: LayeredFactGraph,
    *,
    max_hops: int = 3,
    limit: int = 16,
) -> tuple[tuple[str, ...], int]:
    """Return canonical call paths prioritizing paths spanning both perspectives."""
    raw_paths = graph.find_call_paths(max_hops=max_hops, limit=max(limit * 2, 24))
    if not raw_paths:
        return (), 0

    scored: list[tuple[int, int, int, tuple[str, ...]]] = []
    cross_branch_count = 0
    for path in raw_paths:
        agents: set[str] = set()
        has_entry_like = False
        for fid in path:
            node = graph.get(fid)
            if node is None:
                continue
            obs = node.metadata.get("observed_by")
            if isinstance(obs, list):
                agents.update(str(a) for a in obs if a)
            elif node.source_agent:
                agents.add(node.source_agent)
            if fid.startswith("entry:") or fid.startswith("file:"):
                has_entry_like = True
        is_cross = ("bottom_up_sink" in agents and "top_down_entry" in agents)
        if is_cross:
            cross_branch_count += 1
        scored.append((
            0 if is_cross else 1,
            0 if has_entry_like else 1,
            -len(path),
            tuple(path),
        ))
    scored.sort()
    return tuple(item[3] for item in scored[:limit]), cross_branch_count


async def run_multi_perspective_exploration(
    request: ExplorationRequest,
    llm: BaseLLM,
    *,
    config: MultiPerspectiveConfig | None = None,
    browser: WorkspaceCodeBrowser | None = None,
    escalation_llm: BaseLLM | None = None,
    escalation_policy: EscalationPolicy | None = None,
    model_call_recorder: Any | None = None,
    observability_workspace: str | Path | None = None,
    observability_task_id: str | None = None,
    secondary_llm: BaseLLM | None = None,
) -> MultiPerspectiveOutcome:
    """Execute bounded single or dual-parallel orthogonal code investigation.

    Shares one thread-safe :class:`WorkspaceCodeBrowser` file index across
    concurrent branches, splits token/cost budgets cleanly, isolates per-branch
    timeouts/errors for lossless degradation, and merges canonical entities via
    :meth:`LayeredFactGraph.merge_from`.

    ``secondary_llm`` (with ``config.ensemble_passes >= 2``) drives a complementary
    second wave over the same browser, threat surface and entry preview, so the
    extra sampling costs model calls only -- never a second parse. Every wave is
    reported in ``telemetry["ensemble"]["routes"]`` with its own usage.
    """
    cfg = config or MultiPerspectiveConfig()
    started = time.monotonic()
    source_root = Path(request.source_root).resolve()
    code_browser = browser or WorkspaceCodeBrowser(source_root)
    # Warm immutable file index once before fanning out parallel workers.
    await asyncio.to_thread(code_browser.warm_file_index)

    repo_shape = detect_repo_shape(code_browser, request)
    entry_preview_files, entry_preview_text = await asyncio.to_thread(
        _discover_entry_preview, code_browser, repo_shape, request,
    )
    threat_surface_obj: RepoThreatSurface | None = None
    threat_surface_brief = ""
    if cfg.enable_threat_surface_cache:
        threat_surface_obj = await asyncio.to_thread(
            build_or_load_threat_surface,
            code_browser,
            cache_dir=cfg.threat_surface_cache_dir,
        )
        threat_surface_brief = threat_surface_obj.render_compact_brief(max_chars=700)

    repo_atlas_text = ""
    repo_atlas_packages = 0
    repo_atlas_error = ""
    repo_map = getattr(code_browser, "repo_map", None)
    if cfg.enable_repo_atlas and callable(repo_map):
        try:
            atlas = await asyncio.to_thread(
                repo_map,
                query=request.objective_summary,
                max_packages=8,
            )
            repo_atlas_text = str(atlas.get("atlas_text") or "")[
                : max(0, min(int(cfg.repo_atlas_max_chars), 6000))]
            repo_atlas_packages = len(atlas.get("packages") or ())
        except Exception as exc:  # atlas is optional navigation, never a run blocker
            repo_atlas_error = type(exc).__name__

    # Budget-aware strategy selection: auto-downgrade to single when budget is tight.
    budget_downgraded = False
    if cfg.strategy != "dual_parallel":
        strategy_used = "single"
    elif (
        cfg.max_turns_per_agent < 2
        or (cfg.max_cost_budget is not None and cfg.max_cost_budget < 0.01)
        or (cfg.max_tokens_budget is not None and cfg.max_tokens_budget < 8000)
    ):
        strategy_used = "degraded_single"
        budget_downgraded = True
    else:
        strategy_used = "dual_parallel"

    if strategy_used == "dual_parallel":
        branch_specs = [
            ("bottom_up_sink", "bottom_up"),
            ("top_down_entry", "top_down"),
        ]
        per_branch_tokens = (
            max(2000, cfg.max_tokens_budget // 2)
            if cfg.max_tokens_budget is not None
            else None
        )
        per_branch_cost = (
            round(cfg.max_cost_budget / 2.0, 6)
            if cfg.max_cost_budget is not None
            else None
        )
    else:
        branch_specs = [("single_explorer", "all")]
        per_branch_tokens = cfg.max_tokens_budget
        per_branch_cost = cfg.max_cost_budget

    # Bounded ensemble: one complementary wave on top of the primary one. The
    # second wave reuses the already-warmed browser/threat surface/entry preview
    # and the same budget split, so it only adds model calls.
    pass_count = 2 if int(cfg.ensemble_passes) >= 2 else 1
    if pass_count == 2:
        wave = list(branch_specs)
        branch_specs = [(*spec, 1) for spec in wave]
        branch_specs += [(*spec, 2) for spec in wave]
        # The declared budget is for the whole exploration, not per wave, so a
        # doubled route count must halve each branch's share instead of silently
        # spending twice.
        if per_branch_tokens is not None:
            per_branch_tokens = max(2000, per_branch_tokens // 2)
        if per_branch_cost is not None:
            per_branch_cost = round(per_branch_cost / 2.0, 6)
    else:
        branch_specs = [(*spec, 1) for spec in branch_specs]

    frontier_exchange = (
        SharedFrontierExchange(sync_turn=max(2, cfg.max_turns_per_agent // 2))
        if (strategy_used == "dual_parallel" and cfg.enable_frontier_exchange)
        else None
    )

    async def _run_branch(spec: tuple[str, str, int]) -> BranchExplorationOutcome:
        base_agent_id, profile, pass_index = spec
        agent_id = base_agent_id if pass_index == 1 else f"{base_agent_id}#p{pass_index}"
        branch_llm = llm if pass_index == 1 else (secondary_llm or llm)
        b_start = time.monotonic()
        b_graph = _clone_graph(request.base_fact_graph)
        if base_agent_id in {"top_down_entry", "single_explorer"} and request.control_anomalies:
            _seed_control_anomalies(b_graph, request.control_anomalies)
        b_read_memory = ReadCoverageMemory()
        b_dead_ends = DeadEndLedger()

        tools = code_browser.as_async_tools(
            include_symbol_tools=cfg.enable_symbol_tools,
            profile=profile,
            enable_trace_calls=cfg.enable_trace_calls_tool,
            enable_micro_poc=cfg.enable_micro_poc_tool,
            enable_repo_map=cfg.enable_repo_atlas,
        )
        descs = code_browser.tool_descriptions(
            include_symbol_tools=cfg.enable_symbol_tools,
            profile=profile,
            enable_trace_calls=cfg.enable_trace_calls_tool,
            enable_micro_poc=cfg.enable_micro_poc_tool,
            enable_repo_map=cfg.enable_repo_atlas,
        )
        schemas = code_browser.tool_schemas(
            include_symbol_tools=cfg.enable_symbol_tools,
            profile=profile,
            enable_trace_calls=cfg.enable_trace_calls_tool,
            enable_micro_poc=cfg.enable_micro_poc_tool,
            enable_repo_map=cfg.enable_repo_atlas,
        )
        branch_wall_seconds = (
            min(
                float(cfg.max_wall_seconds),
                max(1.0, float(cfg.branch_timeout_seconds) - 15.0),
            )
            if cfg.max_wall_seconds is not None
            else max(1.0, float(cfg.branch_timeout_seconds) - 15.0)
        )
        call_buffer_seconds = min(15.0, max(0.5, branch_wall_seconds / 2.0))
        loop_cfg = InteractiveLoopConfig(
            max_turns=max(1, int(cfg.max_turns_per_agent)),
            max_tool_calls_per_turn=cfg.max_tool_calls_per_turn,
            max_tool_output_chars=cfg.max_tool_output_chars,
            max_stalled_turns=cfg.max_stalled_turns,
            max_output_tokens=cfg.max_output_tokens,
            temperature=cfg.temperature,
            enable_read_coverage_memory=cfg.enable_read_memory,
            prefix_stable_prompt=cfg.prefix_stable_prompt,
            enable_auto_fact_grounding=cfg.enable_auto_fact_grounding,
            enable_dead_end_memory=cfg.enable_dead_end_memory,
            enable_observation_compaction=cfg.enable_observation_compaction,
            source_root=str(request.source_root),
            enable_early_stop_confirmed_micro_poc=(
                cfg.enable_early_stop_confirmed_micro_poc),
            early_stop_zero_growth_turns=cfg.early_stop_zero_growth_turns,
            max_tokens_budget=per_branch_tokens,
            max_cost_budget=per_branch_cost,
            max_wall_seconds=branch_wall_seconds,
            request_deadline_seconds=cfg.request_deadline_seconds,
            model_call_buffer_seconds=call_buffer_seconds,
            strict_turn_cap=bool(cfg.strict_turn_cap),
        )
        loop = InteractiveAgentLoop(
            branch_llm,
            tools,
            tool_descriptions=descs,
            tool_schemas=schemas,
            config=loop_cfg,
            worker_name=agent_id,
            model_call_recorder=model_call_recorder,
            observability_workspace=(
                Path(observability_workspace) / agent_id
                if observability_workspace is not None
                else None
            ),
            observability_run_id=f"mpe-{agent_id}",
            observability_task_id=observability_task_id,
            model_purpose="multi_perspective_browse",
        )
        objective, initial_context = _build_branch_brief(
            role=base_agent_id,
            repo_shape=repo_shape,
            request=request,
            entry_preview_files=entry_preview_files,
            entry_preview_text=entry_preview_text,
            enable_symbol_tools=cfg.enable_symbol_tools,
            threat_surface_brief=threat_surface_brief,
            repo_atlas_text=repo_atlas_text,
            focus_suffix=_SECOND_PASS_FOCUS if pass_index >= 2 else "",
        )
        try:
            res: InteractiveLoopResult = await asyncio.wait_for(
                loop.run(
                    objective=objective,
                    initial_context=initial_context,
                    fact_graph=b_graph,
                    read_memory=b_read_memory,
                    dead_end_memory=b_dead_ends,
                    finish_schema_hint=request.finish_schema_hint,
                    frontier_exchange=(
                        frontier_exchange.exchange
                        if frontier_exchange is not None
                        else None
                    ),
                ),
                timeout=max(1.0, float(cfg.branch_timeout_seconds)),
            )
            return BranchExplorationOutcome(
                agent_id=agent_id,
                tool_profile=profile,
                model=_model_label(branch_llm),
                pass_index=pass_index,
                status="ok",
                stop_reason=res.stop_reason,
                turns_executed=res.turns_executed,
                tool_calls_executed=res.tool_calls_executed,
                final_answer=dict(res.final_answer or {}),
                fact_graph=res.fact_graph,
                read_memory=b_read_memory,
                dead_ends=b_dead_ends,
                usage_records=list(res.usage_records),
                provider_attempt_records=list(getattr(res, "provider_attempt_records", ()) or ()),
                tools_used=_count_tools_used(res.trace),
                telemetry=dict(res.telemetry),
                trace=[item.to_dict() for item in res.trace],
                elapsed_seconds=time.monotonic() - b_start,
            )
        except asyncio.TimeoutError:
            salvaged = salvage_findings_from_fact_graph(b_graph)
            salvaged_answer = (
                {"findings": salvaged, "salvaged_from_fact_graph": True}
                if salvaged else {}
            )
            return BranchExplorationOutcome(
                agent_id=agent_id,
                tool_profile=profile,
                model=_model_label(branch_llm),
                pass_index=pass_index,
                status="timeout",
                stop_reason="branch_timeout",
                turns_executed=0,
                tool_calls_executed=0,
                final_answer=salvaged_answer,
                fact_graph=b_graph,
                read_memory=b_read_memory,
                dead_ends=b_dead_ends,
                telemetry={"salvaged_from_fact_graph": len(salvaged)},
                elapsed_seconds=time.monotonic() - b_start,
                error=f"branch timed out after {cfg.branch_timeout_seconds}s",
            )
        except Exception as exc:
            salvaged = salvage_findings_from_fact_graph(b_graph)
            salvaged_answer = (
                {"findings": salvaged, "salvaged_from_fact_graph": True}
                if salvaged else {}
            )
            return BranchExplorationOutcome(
                agent_id=agent_id,
                tool_profile=profile,
                model=_model_label(branch_llm),
                pass_index=pass_index,
                status="error",
                stop_reason="branch_error",
                turns_executed=0,
                tool_calls_executed=0,
                final_answer=salvaged_answer,
                fact_graph=b_graph,
                read_memory=b_read_memory,
                dead_ends=b_dead_ends,
                telemetry={"salvaged_from_fact_graph": len(salvaged)},
                elapsed_seconds=time.monotonic() - b_start,
                error=f"{type(exc).__name__}: {str(exc)[:180]}",
            )

    fanout = FanoutManager(FanoutPolicy(
        max_concurrency=2,
        max_depth=2,
        max_items=max(4, len(branch_specs)),
    ))
    branch_results = tuple(await fanout.run_bounded(branch_specs, _run_branch))

    # Merge canonical FactGraphs, ReadCoverageMemory, DeadEndLedger, and usage.
    merged_graph = _clone_graph(request.base_fact_graph)
    merged_read = ReadCoverageMemory()
    merged_dead = DeadEndLedger()
    all_usage: list[LLMUsage] = []
    all_attempts: list[list[dict[str, Any]]] = []
    degraded_branches: list[str] = []

    for branch in branch_results:
        merged_graph.merge_from(branch.fact_graph)
        merged_read.merge_from(branch.read_memory)
        merged_dead.merge_from(branch.dead_ends)
        all_usage.extend(branch.usage_records)
        if branch.provider_attempt_records:
            all_attempts.extend(branch.provider_attempt_records)
        else:
            all_attempts.extend([] for _ in branch.usage_records)
        if branch.status != "ok":
            degraded_branches.append(branch.agent_id)

    mitm_paths, cross_branch_mitm = _rank_meet_in_the_middle_paths(
        merged_graph, max_hops=3, limit=16,
    )

    # Frontier-Guided Adaptive Second Wave (Innovation #4B):
    # Only runs when Wave 1 in dual_parallel single-pass mode failed to converge
    # (no dual agreement and no cross-branch MITM path, or a degraded/empty branch).
    wave1_conv = _evaluate_wave1_convergence(
        branch_results, cross_branch_mitm, repo_shape=repo_shape,
    )
    selective_wave_telemetry: dict[str, Any] = {
        "enabled": bool(cfg.enable_selective_second_wave),
        "wave1_converged": bool(wave1_conv["converged"]),
        "wave1_pair_agreement": int(wave1_conv["pair_agreement_count"]),
        "wave1_file_pair_agreement": int(wave1_conv["file_pair_agreement_count"]),
        "wave1_cross_branch_mitm": int(cross_branch_mitm),
        "wave1_degraded_branches": list(wave1_conv["degraded_branches"]),
        "triggered": False,
        "reason": str(wave1_conv["reason"]),
        "model": "",
        "status": "skipped",
        "findings": 0,
        "calls": 0,
        "total_tokens": 0,
        "elapsed_seconds": 0.0,
    }
    if (
        cfg.enable_selective_second_wave
        and pass_count == 1
        and strategy_used == "dual_parallel"
        and not wave1_conv["converged"]
    ):
        elapsed_so_far = time.monotonic() - started
        remaining_wall = (
            max(0.0, float(cfg.max_wall_seconds) - elapsed_so_far)
            if cfg.max_wall_seconds is not None
            else float(cfg.branch_timeout_seconds)
        )
        if cfg.max_wall_seconds is not None and remaining_wall < 25.0:
            selective_wave_telemetry["reason"] = "skipped_insufficient_wall_budget"
        else:
            w2_start = time.monotonic()
            w2_llm = secondary_llm or escalation_llm or llm
            w2_graph = _clone_graph(merged_graph)
            w2_dead = DeadEndLedger()
            w2_dead.merge_from(merged_dead)
            w2_read = ReadCoverageMemory()
            w2_frontier_brief = _build_wave2_frontier_brief(
                branch_results, merged_graph, merged_dead,
            )
            w2_tools = code_browser.as_async_tools(
                include_symbol_tools=cfg.enable_symbol_tools,
                profile="all",
                enable_trace_calls=cfg.enable_trace_calls_tool,
                enable_micro_poc=cfg.enable_micro_poc_tool,
                enable_repo_map=cfg.enable_repo_atlas,
            )
            w2_descs = code_browser.tool_descriptions(
                include_symbol_tools=cfg.enable_symbol_tools,
                profile="all",
                enable_trace_calls=cfg.enable_trace_calls_tool,
                enable_micro_poc=cfg.enable_micro_poc_tool,
                enable_repo_map=cfg.enable_repo_atlas,
            )
            w2_schemas = code_browser.tool_schemas(
                include_symbol_tools=cfg.enable_symbol_tools,
                profile="all",
                enable_trace_calls=cfg.enable_trace_calls_tool,
                enable_micro_poc=cfg.enable_micro_poc_tool,
                enable_repo_map=cfg.enable_repo_atlas,
            )
            w2_wall = (
                min(remaining_wall, max(1.0, float(cfg.branch_timeout_seconds) - 15.0))
                if cfg.max_wall_seconds is not None
                else max(1.0, float(cfg.branch_timeout_seconds) - 15.0)
            )
            w2_buffer = min(15.0, max(0.5, w2_wall / 2.0))
            w2_loop_cfg = InteractiveLoopConfig(
                max_turns=max(2, int(cfg.selective_second_wave_max_turns)),
                max_tool_calls_per_turn=cfg.max_tool_calls_per_turn,
                max_tool_output_chars=cfg.max_tool_output_chars,
                max_stalled_turns=cfg.max_stalled_turns,
                max_output_tokens=max(cfg.max_output_tokens, 2560),
                temperature=cfg.temperature,
                enable_read_coverage_memory=cfg.enable_read_memory,
                prefix_stable_prompt=cfg.prefix_stable_prompt,
                enable_auto_fact_grounding=cfg.enable_auto_fact_grounding,
                enable_dead_end_memory=cfg.enable_dead_end_memory,
                enable_observation_compaction=cfg.enable_observation_compaction,
                source_root=str(request.source_root),
                enable_early_stop_confirmed_micro_poc=(
                    cfg.enable_early_stop_confirmed_micro_poc),
                early_stop_zero_growth_turns=cfg.early_stop_zero_growth_turns,
                max_tokens_budget=per_branch_tokens,
                max_cost_budget=per_branch_cost,
                max_wall_seconds=w2_wall,
                request_deadline_seconds=cfg.request_deadline_seconds,
                model_call_buffer_seconds=w2_buffer,
                strict_turn_cap=bool(cfg.strict_turn_cap),
            )
            w2_loop = InteractiveAgentLoop(
                w2_llm,
                w2_tools,
                tool_descriptions=w2_descs,
                tool_schemas=w2_schemas,
                config=w2_loop_cfg,
                worker_name="selective_deep_wave",
                model_call_recorder=model_call_recorder,
                observability_workspace=(
                    Path(observability_workspace) / "selective_deep_wave"
                    if observability_workspace is not None
                    else None
                ),
                observability_run_id="mpe-selective_deep_wave",
                observability_task_id=observability_task_id,
                model_purpose="multi_perspective_selective_wave2",
            )
            w2_obj, w2_ctx = _build_branch_brief(
                role="selective_deep_wave",
                repo_shape=repo_shape,
                request=request,
                entry_preview_files=entry_preview_files,
                entry_preview_text=entry_preview_text,
                enable_symbol_tools=cfg.enable_symbol_tools,
                threat_surface_brief=threat_surface_brief,
                repo_atlas_text=repo_atlas_text,
                wave1_frontier_brief=w2_frontier_brief,
            )
            try:
                w2_res: InteractiveLoopResult = await asyncio.wait_for(
                    w2_loop.run(
                        objective=w2_obj,
                        initial_context=w2_ctx,
                        fact_graph=w2_graph,
                        read_memory=w2_read,
                        dead_end_memory=w2_dead,
                        finish_schema_hint=request.finish_schema_hint,
                    ),
                    timeout=max(1.0, float(cfg.branch_timeout_seconds)),
                )
                w2_outcome = BranchExplorationOutcome(
                    agent_id="selective_deep_wave",
                    tool_profile="all",
                    model=_model_label(w2_llm),
                    pass_index=2,
                    status="ok",
                    stop_reason=w2_res.stop_reason,
                    turns_executed=w2_res.turns_executed,
                    tool_calls_executed=w2_res.tool_calls_executed,
                    final_answer=dict(w2_res.final_answer or {}),
                    fact_graph=w2_res.fact_graph,
                    read_memory=w2_read,
                    dead_ends=w2_dead,
                    usage_records=list(w2_res.usage_records),
                    provider_attempt_records=list(
                        getattr(w2_res, "provider_attempt_records", ()) or ()),
                    tools_used=_count_tools_used(w2_res.trace),
                    telemetry=dict(w2_res.telemetry),
                    trace=[item.to_dict() for item in w2_res.trace],
                    elapsed_seconds=time.monotonic() - w2_start,
                )
            except asyncio.TimeoutError:
                salvaged = salvage_findings_from_fact_graph(w2_graph)
                w2_outcome = BranchExplorationOutcome(
                    agent_id="selective_deep_wave",
                    tool_profile="all",
                    model=_model_label(w2_llm),
                    pass_index=2,
                    status="timeout",
                    stop_reason="branch_timeout",
                    turns_executed=0,
                    tool_calls_executed=0,
                    final_answer=(
                        {"findings": salvaged, "salvaged_from_fact_graph": True}
                        if salvaged else {}
                    ),
                    fact_graph=w2_graph,
                    read_memory=w2_read,
                    dead_ends=w2_dead,
                    telemetry={"salvaged_from_fact_graph": len(salvaged)},
                    elapsed_seconds=time.monotonic() - w2_start,
                    error=f"selective_deep_wave timed out after {cfg.branch_timeout_seconds}s",
                )
            except Exception as exc:
                from vulnagent.llm.refusals import is_refusal
                if is_refusal(exc):
                    raise
                salvaged = salvage_findings_from_fact_graph(w2_graph)
                w2_outcome = BranchExplorationOutcome(
                    agent_id="selective_deep_wave",
                    tool_profile="all",
                    model=_model_label(w2_llm),
                    pass_index=2,
                    status="error",
                    stop_reason="branch_error",
                    turns_executed=0,
                    tool_calls_executed=0,
                    final_answer=(
                        {"findings": salvaged, "salvaged_from_fact_graph": True}
                        if salvaged else {}
                    ),
                    fact_graph=w2_graph,
                    read_memory=w2_read,
                    dead_ends=w2_dead,
                    telemetry={"salvaged_from_fact_graph": len(salvaged)},
                    elapsed_seconds=time.monotonic() - w2_start,
                    error=f"{type(exc).__name__}: {str(exc)[:180]}",
                )

            branch_results = (*branch_results, w2_outcome)
            merged_graph.merge_from(w2_outcome.fact_graph)
            merged_read.merge_from(w2_outcome.read_memory)
            merged_dead.merge_from(w2_outcome.dead_ends)
            all_usage.extend(w2_outcome.usage_records)
            if w2_outcome.provider_attempt_records:
                all_attempts.extend(w2_outcome.provider_attempt_records)
            else:
                all_attempts.extend([] for _ in w2_outcome.usage_records)
            if w2_outcome.status != "ok":
                degraded_branches.append(w2_outcome.agent_id)
            mitm_paths, cross_branch_mitm = _rank_meet_in_the_middle_paths(
                merged_graph, max_hops=3, limit=16,
            )
            selective_wave_telemetry.update({
                "triggered": True,
                "model": w2_outcome.model,
                "status": w2_outcome.status,
                "stop_reason": w2_outcome.stop_reason,
                "turns_executed": w2_outcome.turns_executed,
                "findings": len(w2_outcome.final_answer.get("findings") or []),
                "calls": len(w2_outcome.usage_records),
                "total_tokens": sum(int(u.total_tokens or 0) for u in w2_outcome.usage_records),
                "elapsed_seconds": round(w2_outcome.elapsed_seconds, 3),
                "error": w2_outcome.error,
            })

    # Orthogonality & efficiency telemetry across perspectives.
    branch_a = next((b for b in branch_results if b.agent_id == "bottom_up_sink"), None)
    branch_b = next((b for b in branch_results if b.agent_id == "top_down_entry"), None)
    files_a = set((branch_a.read_memory.to_dict().get("files") or {}).keys()) if branch_a else set()
    files_b = set((branch_b.read_memory.to_dict().get("files") or {}).keys()) if branch_b else set()
    union_ab = files_a | files_b
    file_jaccard_ab = round(len(files_a & files_b) / len(union_ab), 4) if union_ab else 0.0

    shared_canonical_nodes = 0
    for row in merged_graph.layer2_summaries(limit=128):
        fid = str(row.get("fact_id") or "")
        if not fid.startswith(("sym:", "entry:", "file:")):
            continue
        obs = (row.get("metadata") or {}).get("observed_by")
        if isinstance(obs, list) and "bottom_up_sink" in obs and "top_down_entry" in obs:
            shared_canonical_nodes += 1

    total_prompt = sum(int(u.prompt_tokens or 0) for u in all_usage)
    total_cached = sum(int(u.cached_prompt_tokens or 0) for u in all_usage)
    total_cost = round(sum(float(u.cost or 0.0) for u in all_usage), 6)
    elapsed = round(time.monotonic() - started, 3)

    # Per-route accounting: cost must be attributable to the route that spent it,
    # otherwise a two-pass or cross-model run cannot be compared with a single
    # pass on either hit rate or price.
    route_usage: list[dict[str, Any]] = []
    for branch in branch_results:
        usage = list(branch.usage_records)
        route_usage.append({
            "agent_id": branch.agent_id,
            "route": branch.agent_id.split("#", 1)[0],
            "pass": branch.pass_index,
            "model": branch.model,
            "status": branch.status,
            "turns_executed": branch.turns_executed,
            "calls": len(usage),
            # Yield matters as much as spend: a route that burned calls and
            # returned nothing is a degraded route even when its status is ok.
            "findings": len(branch.final_answer.get("findings") or []),
            "prompt_tokens": sum(int(u.prompt_tokens or 0) for u in usage),
            "cached_prompt_tokens": sum(int(u.cached_prompt_tokens or 0) for u in usage),
            "completion_tokens": sum(int(u.completion_tokens or 0) for u in usage),
            "total_tokens": sum(int(u.total_tokens or 0) for u in usage),
            "cost": round(sum(float(u.cost or 0.0) for u in usage), 6),
            "cost_is_estimate": any(bool(u.cost_is_estimate) for u in usage),
            "error": branch.error,
        })
    pass_usage: list[dict[str, Any]] = []
    for pass_index in sorted({row["pass"] for row in route_usage}):
        rows = [row for row in route_usage if row["pass"] == pass_index]
        pass_usage.append({
            "pass": pass_index,
            "models": sorted({row["model"] for row in rows if row["model"]}),
            "calls": sum(row["calls"] for row in rows),
            "prompt_tokens": sum(row["prompt_tokens"] for row in rows),
            "cached_prompt_tokens": sum(row["cached_prompt_tokens"] for row in rows),
            "completion_tokens": sum(row["completion_tokens"] for row in rows),
            "cost": round(sum(row["cost"] for row in rows), 6),
            "findings": sum(row["findings"] for row in rows),
            "degraded_routes": [row["agent_id"] for row in rows if row["status"] != "ok"],
            "empty_routes": [
                row["agent_id"] for row in rows
                if row["status"] == "ok" and row["calls"] > 0 and row["findings"] == 0
            ],
        })

    telemetry = {
        "strategy_used": strategy_used,
        "repo_shape": repo_shape,
        "budget_downgraded": budget_downgraded,
        "degraded_branches": degraded_branches,
        "files_read_a": len(files_a),
        "files_read_b": len(files_b),
        "file_jaccard_ab": file_jaccard_ab,
        "shared_canonical_nodes": shared_canonical_nodes,
        "meet_in_the_middle_count": len(mitm_paths),
        "cross_branch_mitm_count": cross_branch_mitm,
        "threat_surface_enabled": cfg.enable_threat_surface_cache,
        "repo_atlas_enabled": cfg.enable_repo_atlas,
        "trace_calls_enabled": cfg.enable_trace_calls_tool,
        "micro_poc_enabled": cfg.enable_micro_poc_tool,
        "repo_atlas_packages": repo_atlas_packages,
        "repo_atlas_chars": len(repo_atlas_text),
        "repo_atlas_error": repo_atlas_error,
        "threat_surface_from_cache": (
            bool(threat_surface_obj.from_cache) if threat_surface_obj is not None else False
        ),
        "threat_surface_unguarded_routes": (
            len(threat_surface_obj.unguarded_route_files) if threat_surface_obj is not None else 0
        ),
        "frontier_exchange_enabled": frontier_exchange is not None,
        "frontier_exchanges_delivered": (
            frontier_exchange.exchanges_delivered if frontier_exchange is not None else 0
        ),
        "tools_used_a": dict(branch_a.tools_used) if branch_a else {},
        "tools_used_b": dict(branch_b.tools_used) if branch_b else {},
        "cache_hit_ratio_a": (
            branch_a.telemetry.get("cache_hit_ratio", 0.0) if branch_a else 0.0
        ),
        "cache_hit_ratio_b": (
            branch_b.telemetry.get("cache_hit_ratio", 0.0) if branch_b else 0.0
        ),
        "total_calls": len(all_usage),
        "total_prompt_tokens": total_prompt,
        "total_cached_prompt_tokens": total_cached,
        "cache_hit_ratio": round(total_cached / total_prompt, 4) if total_prompt > 0 else 0.0,
        "total_cost": total_cost,
        "elapsed_seconds": elapsed,
        "ensemble": {
            "passes": (
                2 if (pass_count >= 2 or selective_wave_telemetry.get("triggered"))
                else 1
            ),
            "secondary_model": (
                _model_label(secondary_llm)
                if (pass_count == 2 or selective_wave_telemetry.get("triggered"))
                else ""
            ),
            "primary_model": _model_label(llm),
            "routes": route_usage,
            "pass_usage": pass_usage,
        },
        "selective_second_wave": selective_wave_telemetry,
    }

    outcome = MultiPerspectiveOutcome(
        strategy_used=strategy_used,
        repo_shape=repo_shape,
        branches=branch_results,
        merged_graph=merged_graph,
        meet_in_the_middle_paths=mitm_paths,
        merged_read_memory=merged_read,
        merged_dead_ends=merged_dead,
        usage_records=all_usage,
        provider_attempt_records=all_attempts,
        telemetry=telemetry,
        threat_surface=(
            threat_surface_obj.to_dict() if threat_surface_obj is not None else {}
        ),
    )

    # Deterministic escalation trigger audit (0 LLM tokens); runs 1 bounded
    # arbitration call ONLY when triggers fire AND escalation_llm is supplied.
    esc_outcome = await maybe_run_tiered_escalation(
        outcome,
        request,
        escalation_llm,
        policy=escalation_policy,
    )
    outcome.telemetry["escalation_triggered"] = esc_outcome.triggered
    outcome.telemetry["escalation_reasons"] = list(esc_outcome.reasons)
    outcome.telemetry["escalation_executed"] = esc_outcome.escalated
    if esc_outcome.triggered or esc_outcome.escalated:
        outcome.escalation = esc_outcome.to_public_dict()
    if esc_outcome.escalated and esc_outcome.usage.available:
        outcome.usage_records.append(esc_outcome.usage)
        outcome.provider_attempt_records.append([])
        outcome.telemetry["total_calls"] = len(outcome.usage_records)
        outcome.telemetry["total_prompt_tokens"] = sum(
            int(u.prompt_tokens or 0) for u in outcome.usage_records
        )
        outcome.telemetry["total_cached_prompt_tokens"] = sum(
            int(u.cached_prompt_tokens or 0) for u in outcome.usage_records
        )
        outcome.telemetry["total_cost"] = round(
            sum(float(u.cost or 0.0) for u in outcome.usage_records), 6,
        )

    return outcome


__all__ = [
    "BranchExplorationOutcome",
    "ExplorationRequest",
    "MULTI_PERSPECTIVE_SCHEMA",
    "MultiPerspectiveConfig",
    "MultiPerspectiveOutcome",
    "SharedFrontierExchange",
    "detect_repo_shape",
    "run_multi_perspective_exploration",
]
