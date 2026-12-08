"""FactGraph-grounded Stage-2 localization critic (EndpointGroundingVerifier).

Implements the second stage of VulnAgent's Explorer -> Verifier localization
architecture while strictly respecting repository authority boundaries:

- Lives in ``vulnagent.research`` (zero ``benchmark/`` or ``verification/``
  imports; NEVER mutates formal ``VulnerabilityStatus``).
- Operates on localization candidates + :class:`LayeredFactGraph` +
  :class:`ReadCoverageMemory` + a narrowed read-only subset of
  :class:`WorkspaceCodeBrowser` tools.
- Runs a zero-cost deterministic grounding pre-audit first and skips extra LLM
  turns when Explorer already converged with fully grounded, boundary-anchored
  candidates and counter-evidence.
- Degrades losslessly: any model/JSON/timeout failure preserves Explorer's
  validated candidates untouched and records ``status="degraded"``.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vulnagent.agent_runtime.fact_graph import FactKind, FactNode, LayeredFactGraph
from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
    InteractiveTurnRecord,
)
from vulnagent.agent_runtime.working_memory import (
    ReadCoverageMemory,
    normalize_file_key,
)
from vulnagent.llm.base import BaseLLM, LLMUsage

from .code_browser import WorkspaceCodeBrowser, _ROUTE_DECL_RE, _TEST_PATH_MARKERS
from .symbol_outline import extract_symbol_outline, find_enclosing_symbol

_VERIFIER_ALLOWED_TOOLS = frozenset({
    "code.read_lines",
    "code.read_symbol",
    "code.find_callers",
    "code.get_outline",
    "code.search_text",
})

_BOUNDARY_PATH_RE = re.compile(
    r"(?:^|/)(?:routes?|routers?|controllers?|endpoints?|handlers?|views?|"
    r"api|apis|server|servers|cli|rpc|gateway|mcp|webhooks?|workflows?)(?:/|\.|$)",
    re.IGNORECASE,
)


def is_boundary_location(
    relpath: str,
    lineno: int,
    *,
    symbols: Sequence[dict[str, Any]] | None = None,
    line_text: str = "",
) -> bool:
    """Return True if ``relpath:lineno`` looks like an external entry boundary.

    Language- and framework-generic: checks route symbol spans, route
    registration patterns, and standard external-interface path segments
    (routes, controllers, handlers, servers, CLI, RPC, workflows).
    """
    norm = normalize_file_key(relpath)
    if line_text and _ROUTE_DECL_RE.search(line_text):
        return True
    if symbols:
        route_sym = find_enclosing_symbol(
            symbols, lineno, kinds=("route",), decorator_lookahead=3,
        )
        if route_sym is not None:
            return True
    if norm and _BOUNDARY_PATH_RE.search(norm):
        return True
    return False


@dataclass(frozen=True, slots=True)
class CandidateGroundingAudit:
    """Deterministic grounding & boundary audit for one localization candidate."""

    index: int
    ep_file: str
    ep_line: int
    co_file: str
    co_line: int
    ep_grounded: bool
    co_grounded: bool
    ep_is_boundary: bool
    same_file: bool
    issues: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "entry_point": {"file": self.ep_file, "line": self.ep_line},
            "critical_operation": {"file": self.co_file, "line": self.co_line},
            "ep_grounded": self.ep_grounded,
            "co_grounded": self.co_grounded,
            "ep_is_boundary": self.ep_is_boundary,
            "same_file": self.same_file,
            "issues": list(self.issues),
        }


@dataclass(frozen=True, slots=True)
class VerifierPreAudit:
    """Aggregate deterministic pre-audit governing Stage-2 trigger decisions."""

    total_candidates: int
    ungrounded_count: int
    top5_ungrounded_count: int
    top5_boundary_count: int
    explorer_had_counter_evidence: bool
    explorer_hit_turn_wall: bool
    should_invoke: bool
    trigger_reasons: tuple[str, ...]
    audits: tuple[CandidateGroundingAudit, ...] = ()
    top_sink_concentration: float = 0.0
    orphan_read_files: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_candidates": self.total_candidates,
            "ungrounded_count": self.ungrounded_count,
            "top5_ungrounded_count": self.top5_ungrounded_count,
            "top5_boundary_count": self.top5_boundary_count,
            "top_sink_concentration": round(self.top_sink_concentration, 3),
            "orphan_read_files": list(self.orphan_read_files),
            "explorer_had_counter_evidence": self.explorer_had_counter_evidence,
            "explorer_hit_turn_wall": self.explorer_hit_turn_wall,
            "should_invoke": self.should_invoke,
            "trigger_reasons": list(self.trigger_reasons),
        }


@dataclass(slots=True)
class VerifierOutcome:
    """Structured result returned by :func:`verify_and_rerank_candidates`."""

    candidates: list[dict[str, Any]]
    status: str
    pre_audit: VerifierPreAudit
    trace_payload: dict[str, Any] = field(default_factory=dict)
    usage_records: list[LLMUsage] = field(default_factory=list)
    lifted_count: int = 0
    grounded_repaired_count: int = 0


def audit_candidates_grounding(
    candidates: Sequence[dict[str, Any]],
    read_memory: ReadCoverageMemory,
    source_root: Path,
    *,
    explorer_stop_reason: str = "finished",
    explorer_trace: Sequence[InteractiveTurnRecord] = (),
    grounding_margin: int = 5,
) -> VerifierPreAudit:
    """Deterministically inspect whether Explorer candidates need Stage-2 critique."""
    symbols_cache: dict[str, list[dict[str, Any]]] = {}
    lines_cache: dict[str, list[str]] = {}

    def _file_info(rel: str) -> tuple[list[str], list[dict[str, Any]]]:
        if rel not in lines_cache:
            try:
                raw_lines = (source_root / rel).read_text(
                    encoding="utf-8", errors="replace",
                ).splitlines()
            except OSError:
                raw_lines = []
            lines_cache[rel] = raw_lines
            symbols_cache[rel] = extract_symbol_outline(rel, raw_lines) if raw_lines else []
        return lines_cache[rel], symbols_cache[rel]

    audits: list[CandidateGroundingAudit] = []
    ungrounded_total = 0
    top5_ungrounded = 0
    top5_boundary = 0

    for idx, item in enumerate(candidates):
        ep = item.get("entry_point") or {}
        co = item.get("critical_operation") or {}
        ep_f = normalize_file_key(str(ep.get("file") or ""))
        co_f = normalize_file_key(str(co.get("file") or ""))
        ep_l = int(ep.get("line") or 0)
        co_l = int(co.get("line") or 0)
        ep_grounded = read_memory.is_line_covered(ep_f, ep_l, margin=grounding_margin)
        co_grounded = read_memory.is_line_covered(co_f, co_l, margin=grounding_margin)
        same_file = ep_f == co_f

        ep_lines, ep_syms = _file_info(ep_f)
        line_text = ep_lines[ep_l - 1] if 1 <= ep_l <= len(ep_lines) else ""
        ep_boundary = (not same_file) or is_boundary_location(
            ep_f, ep_l, symbols=ep_syms, line_text=line_text,
        )

        issues: list[str] = []
        if not ep_grounded:
            issues.append("ungrounded_ep")
        if not co_grounded:
            issues.append("ungrounded_co")
        if not ep_boundary:
            issues.append("internal_helper_entry")

        if not (ep_grounded and co_grounded):
            ungrounded_total += 1
            if idx < 5:
                top5_ungrounded += 1
        if idx < 5 and ep_boundary:
            top5_boundary += 1

        audits.append(CandidateGroundingAudit(
            index=idx,
            ep_file=ep_f,
            ep_line=ep_l,
            co_file=co_f,
            co_line=co_l,
            ep_grounded=ep_grounded,
            co_grounded=co_grounded,
            ep_is_boundary=ep_boundary,
            same_file=same_file,
            issues=tuple(issues),
        ))

    had_counter_evidence = any(
        bool(str(rec.counter_evidence or "").strip())
        for rec in explorer_trace
    )
    hit_wall = explorer_stop_reason != "finished"

    # Anti-tunnel-vision check 1: single-sink concentration across Top-8.
    top_window = audits[:8]
    sink_buckets = Counter((a.co_file, a.co_line // 10) for a in top_window)
    top_sink_conc = (
        max(sink_buckets.values()) / len(top_window)
        if top_window
        else 0.0
    )

    # Anti-tunnel-vision check 2: production files heavily read by Explorer
    # (>= 20 lines) that never appeared in any emitted candidate.
    emitted_files = {a.ep_file for a in audits} | {a.co_file for a in audits}
    read_snapshot = read_memory.to_dict().get("files") or {}
    orphan_files: list[str] = []
    for rel, info in sorted(read_snapshot.items()):
        if rel in emitted_files:
            continue
        low = f"/{rel.lower()}"
        if any(m in low for m in _TEST_PATH_MARKERS) or "/examples/" in low:
            continue
        lines_read = sum(
            max(0, int(e) - int(s) + 1)
            for s, e in (info.get("ranges") or [])
        )
        if lines_read >= 20:
            orphan_files.append(rel)

    reasons: list[str] = []
    if not candidates:
        reasons.append("empty_explorer_candidates")
    if top5_ungrounded > 0:
        reasons.append(f"ungrounded_top5:{top5_ungrounded}")
    if candidates and top5_boundary == 0:
        reasons.append("no_boundary_entry_in_top5")
    if hit_wall:
        reasons.append(f"explorer_stop:{explorer_stop_reason}")
    if candidates and not had_counter_evidence:
        reasons.append("missing_counter_evidence")
    if len(top_window) >= 4 and top_sink_conc >= 0.70:
        reasons.append(f"high_sink_concentration:{top_sink_conc:.2f}")
    if len(candidates) >= 2 and orphan_files:
        reasons.append(f"orphan_read_files:{len(orphan_files)}")

    return VerifierPreAudit(
        total_candidates=len(candidates),
        ungrounded_count=ungrounded_total,
        top5_ungrounded_count=top5_ungrounded,
        top5_boundary_count=top5_boundary,
        explorer_had_counter_evidence=had_counter_evidence,
        explorer_hit_turn_wall=hit_wall,
        should_invoke=bool(reasons),
        trigger_reasons=tuple(reasons),
        audits=tuple(audits),
        top_sink_concentration=top_sink_conc,
        orphan_read_files=tuple(orphan_files[:6]),
    )


def _format_audit_table(
    candidates: Sequence[dict[str, Any]],
    audits: Sequence[CandidateGroundingAudit],
    *,
    limit: int = 12,
) -> str:
    rows: list[str] = []
    for cand, audit in zip(candidates[:limit], audits[:limit]):
        tags = ",".join(audit.issues) if audit.issues else "GROUNDED_BOUNDARY"
        note = str(cand.get("note") or "")[:100]
        rows.append(
            f"[{audit.index}] ({tags}) "
            f"entry={audit.ep_file}:{audit.ep_line} -> "
            f"sink={audit.co_file}:{audit.co_line} | {note}"
        )
    return "\n".join(rows)


def _near_pair(
    existing: Sequence[dict[str, Any]],
    ep_f: str,
    ep_l: int,
    co_f: str,
    co_l: int,
    *,
    tolerance: int = 5,
) -> bool:
    for item in existing:
        e_ep = item.get("entry_point") or {}
        e_co = item.get("critical_operation") or {}
        if (
            str(e_ep.get("file") or "") == ep_f
            and str(e_co.get("file") or "") == co_f
            and abs(int(e_ep.get("line") or 0) - ep_l) <= tolerance
            and abs(int(e_co.get("line") or 0) - co_l) <= tolerance
        ):
            return True
    return False


async def verify_and_rerank_candidates(
    *,
    public: dict[str, Any],
    candidates: list[dict[str, Any]],
    browser: WorkspaceCodeBrowser,
    graph: LayeredFactGraph,
    read_memory: ReadCoverageMemory,
    llm: BaseLLM | None,
    explorer_stop_reason: str = "finished",
    explorer_trace: Sequence[InteractiveTurnRecord] = (),
    max_turns: int = 3,
    max_findings: int = 24,
    enable_symbol_tools: bool = True,
) -> VerifierOutcome:
    """Run deterministic pre-audit and adaptive Stage-2 grounding/lifting critic.

    Never writes formal ``VulnerabilityStatus`` and never destroys Explorer's
    validated candidates on error or empty critic output.
    """
    pre_audit = audit_candidates_grounding(
        candidates,
        read_memory,
        browser.root,
        explorer_stop_reason=explorer_stop_reason,
        explorer_trace=explorer_trace,
    )
    if llm is None:
        return VerifierOutcome(
            candidates=list(candidates),
            status="skipped_no_model",
            pre_audit=pre_audit,
            trace_payload={
                "status": "skipped_no_model",
                "pre_audit": pre_audit.to_dict(),
            },
        )
    if not pre_audit.should_invoke:
        return VerifierOutcome(
            candidates=list(candidates),
            status="skipped_already_grounded",
            pre_audit=pre_audit,
            trace_payload={
                "status": "skipped_already_grounded",
                "pre_audit": pre_audit.to_dict(),
            },
        )

    all_tools = browser.as_async_tools(include_symbol_tools=enable_symbol_tools)
    all_descs = browser.tool_descriptions(include_symbol_tools=enable_symbol_tools)
    critic_tools = {k: v for k, v in all_tools.items() if k in _VERIFIER_ALLOWED_TOOLS}
    critic_descs = {k: v for k, v in all_descs.items() if k in _VERIFIER_ALLOWED_TOOLS}

    title = str(public.get("vuln_title") or "")
    cat_l1 = str(public.get("vuln_category_l1") or "")
    cat_l2 = str(public.get("vuln_category_l2") or "")
    audit_table = _format_audit_table(candidates, pre_audit.audits, limit=12)
    context_lines = [
        f"Public advisory: {title}",
        f"Category: {cat_l1} / {cat_l2}",
        f"Verifier trigger reasons: {', '.join(pre_audit.trigger_reasons)}",
    ]
    if pre_audit.orphan_read_files:
        context_lines.append(
            "Orphan production files inspected by Explorer but missing from candidates: "
            + ", ".join(pre_audit.orphan_read_files)
        )
    context_lines.extend([
        "Explorer candidate audit table:",
        audit_table or "(none — inspect FactGraph code_location nodes directly)",
    ])
    initial_context = "\n".join(context_lines)

    critic_turns = max(1, min(int(max_turns), 4))
    # CRITICAL: Stage-2 Verifier starts with its OWN fresh ReadCoverageMemory so
    # it is NEVER blocked by overlap_skipped when independently reading files
    # that Explorer previously inspected.
    critic_read_memory = ReadCoverageMemory()
    loop = InteractiveAgentLoop(
        llm,
        critic_tools,
        tool_descriptions=critic_descs,
        config=InteractiveLoopConfig(
            max_turns=critic_turns,
            max_tool_calls_per_turn=3,
            max_tool_output_chars=3600,
            max_stalled_turns=2,
            max_output_tokens=2200,
            temperature=0.0,
            enable_read_coverage_memory=True,
        ),
        worker_name="endpoint_verifier",
    )

    try:
        result = await loop.run(
            objective=(
                "You are the Stage-2 Endpoint Grounding Verifier & Anti-Tunnel-Vision Critic. "
                "You start with an empty code view—independently read files as needed using the "
                "read-only tools:\n"
                "1. GROUNDING REPAIR: For any candidate tagged ungrounded_ep or ungrounded_co, "
                "call code.read_symbol or code.read_lines to verify exact lines on disk and fix "
                "shifted line numbers or drop hallucinated locations.\n"
                "2. BOUNDARY LIFTING: For any candidate tagged internal_helper_entry, call "
                "code.find_callers (with def_file and prefer_dir) to trace UP to the externally "
                "reachable route, RPC/WebSocket/CLI handler, or exported API entrypoint, and read "
                "that caller file to confirm its exact 1-based line.\n"
                "3. ANTI-TUNNEL-VISION EXPANSION: If triggered by high_sink_concentration or "
                "orphan_read_files, DO NOT merely parrot Explorer's identical pairs. Actively "
                "inspect sibling implementations, alternative entry paths, or upstream "
                "missing-guard / data-loading lines on the chain and include complementary pairs "
                "(cap any single critical_operation line to at most 3-4 slots in your Top-10).\n"
                "4. COUNTER-EVIDENCE & RE-RANKING: Check upstream auth/permission/bounds guards, "
                "demote guarded false positives, and emit the final ranked 8-14 distinct pairs."
            ),
            initial_context=initial_context,
            fact_graph=graph,
            read_memory=critic_read_memory,
            finish_schema_hint=(
                '{"findings":[{"entry_point":{"file":"repo/rel/path","line":42},'
                '"critical_operation":{"file":"repo/rel/path","line":87},'
                '"rationale":"<=160 chars"}],'
                '"dropped_indices":[0]}'
            ),
        )
    except Exception as exc:
        return VerifierOutcome(
            candidates=list(candidates),
            status="degraded",
            pre_audit=pre_audit,
            trace_payload={
                "status": "degraded",
                "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                "pre_audit": pre_audit.to_dict(),
            },
        )

    # Merge Verifier's independent reads back into the session coverage ledger.
    read_memory.merge_from(critic_read_memory)

    raw_critic = result.final_answer.get("findings")
    dropped_raw = result.final_answer.get("dropped_indices")
    dropped_indices: set[int] = set()
    if isinstance(dropped_raw, list):
        for val in dropped_raw:
            try:
                dropped_indices.add(int(val))
            except (TypeError, ValueError):
                continue

    explorer_keys = {
        (
            normalize_file_key(str((c.get("entry_point") or {}).get("file") or "")),
            int((c.get("entry_point") or {}).get("line") or 0),
            normalize_file_key(str((c.get("critical_operation") or {}).get("file") or "")),
            int((c.get("critical_operation") or {}).get("line") or 0),
        )
        for c in candidates
    }
    explorer_ungrounded_files = {
        a.ep_file for a in pre_audit.audits if not a.ep_grounded
    } | {
        a.co_file for a in pre_audit.audits if not a.co_grounded
    }

    verified_critic: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()
    lifted_count = 0
    repaired_count = 0

    if isinstance(raw_critic, list):
        for item in raw_critic:
            if len(verified_critic) >= max_findings or not isinstance(item, dict):
                continue
            ep = item.get("entry_point")
            co = item.get("critical_operation")
            if not isinstance(ep, dict) or not isinstance(co, dict):
                continue
            ep_file = normalize_file_key(str(ep.get("file") or ""))
            co_file = normalize_file_key(str(co.get("file") or ""))
            try:
                ep_line = int(ep.get("line", 0))
                co_line = int(co.get("line", 0))
            except (TypeError, ValueError):
                continue
            if not ep_file or not co_file or ep_line < 1 or co_line < 1:
                continue
            ep_read = browser.read_lines(ep_file, start_line=ep_line, end_line=ep_line)
            co_read = browser.read_lines(co_file, start_line=co_line, end_line=co_line)
            if ep_read.get("error") or co_read.get("error"):
                continue
            if ep_line > int(ep_read.get("total_lines") or 0):
                continue
            if co_line > int(co_read.get("total_lines") or 0):
                continue
            key = (ep_file, ep_line, co_file, co_line)
            if key in seen:
                continue
            seen.add(key)
            is_new_pair = key not in explorer_keys
            is_lifted = is_new_pair and ep_file != co_file
            if is_lifted:
                lifted_count += 1
            if ep_file in explorer_ungrounded_files or co_file in explorer_ungrounded_files:
                if (
                    read_memory.is_line_covered(ep_file, ep_line, margin=5)
                    and read_memory.is_line_covered(co_file, co_line, margin=5)
                ):
                    repaired_count += 1

            origin = (
                "interactive_code_browser:verifier_lifted"
                if is_lifted
                else "interactive_code_browser:verifier"
            )
            verified_critic.append({
                "repo_url": public.get("repo_url", ""),
                "commit": public.get("commit", ""),
                "origin": origin,
                "note": str(item.get("rationale") or "")[:160],
                "entry_point": {"file": ep_file, "line": ep_line},
                "critical_operation": {"file": co_file, "line": co_line},
            })
            cand_id = f"cand:verifier:{len(verified_critic)}"
            graph.upsert_node(FactNode(
                fact_id=cand_id,
                kind=FactKind.CANDIDATE.value,
                title=f"{ep_file}:{ep_line} -> {co_file}:{co_line}",
                summary=str(item.get("rationale") or "")[:240],
                status="lifted" if is_lifted else "grounded",
                source_agent="endpoint_verifier",
                metadata={
                    "entry_file": ep_file,
                    "entry_line": ep_line,
                    "sink_file": co_file,
                    "sink_line": co_line,
                    "lifted": is_lifted,
                },
            ))
            graph.add_edge(cand_id, "advisory:public", "targets")
            graph.add_edge(
                cand_id,
                "advisory:public",
                "lifted_to" if is_lifted else "verified_by",
            )

    if not verified_critic:
        return VerifierOutcome(
            candidates=list(candidates),
            status="degraded",
            pre_audit=pre_audit,
            trace_payload={
                "status": "degraded",
                "reason": "verifier_emitted_no_valid_findings",
                "pre_audit": pre_audit.to_dict(),
                "loop": result.to_public_dict(),
            },
            usage_records=list(result.usage_records),
        )

    # Non-destructive merge: Verifier's grounded/lifted pairs lead, followed by
    # non-duplicate Explorer candidates that were not explicitly dropped.
    merged: list[dict[str, Any]] = list(verified_critic)
    for idx, exp_item in enumerate(candidates):
        if len(merged) >= max_findings:
            break
        if idx in dropped_indices:
            continue
        e_ep = exp_item.get("entry_point") or {}
        e_co = exp_item.get("critical_operation") or {}
        ep_f = normalize_file_key(str(e_ep.get("file") or ""))
        co_f = normalize_file_key(str(e_co.get("file") or ""))
        ep_l = int(e_ep.get("line") or 0)
        co_l = int(e_co.get("line") or 0)
        if not ep_f or not co_f or ep_l < 1 or co_l < 1:
            continue
        if _near_pair(merged, ep_f, ep_l, co_f, co_l, tolerance=5):
            continue
        merged.append(exp_item)

    return VerifierOutcome(
        candidates=merged[:max_findings],
        status="verified",
        pre_audit=pre_audit,
        trace_payload={
            "status": "verified",
            "pre_audit": pre_audit.to_dict(),
            "verifier_findings_count": len(verified_critic),
            "lifted_count": lifted_count,
            "grounded_repaired_count": repaired_count,
            "dropped_indices": sorted(dropped_indices),
            "loop": result.to_public_dict(),
        },
        usage_records=list(result.usage_records),
        lifted_count=lifted_count,
        grounded_repaired_count=repaired_count,
    )


__all__ = [
    "CandidateGroundingAudit",
    "VerifierOutcome",
    "VerifierPreAudit",
    "audit_candidates_grounding",
    "is_boundary_location",
    "verify_and_rerank_candidates",
]
