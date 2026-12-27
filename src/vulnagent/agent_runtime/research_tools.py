"""Stage I-4: register research capabilities as logical tools.

Per AGENTS.md §21, cross-module access goes through the ToolRegistry, never
by importing a concrete implementation from a script. This adapter registers
the research capabilities built during the roadmap (coverage profile,
reachability classification, crash clustering, root-cause, variant query) as
stable logical tools an Agent can invoke through the runtime.

The adapters are thin async wrappers over the pure functions; they do no I/O
themselves, so they stay unit-testable without a live fuzz run.
"""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from typing import Any

from ..harness.images import DEFAULT_RESEARCH_IMAGE
from ..research.call_site import extract_call_sites
from ..research.code_browser import WorkspaceCodeBrowser
from ..research.container_policy import DEFAULT_POLICY, validate_mounts
from ..research.crash_cluster import cluster
from ..research.coverage_profile import build_profile
from ..research.experiment_spec import build_experiment_spec
from ..research.entry_map import build_entry_map
from ..research.hypothesis_generator import (
    generate_hypotheses,
    localize_ranked_candidates,
)
from ..research.loop_executor import run_auto_loop
from ..research.localized_candidates import build_function_frontier
from ..research.patch_contrast import PatchContrastRunner
from ..research.readiness_gate import assess_readiness
from ..research.reachability import classify_reachable
from ..research.report_builder import build_report
from ..research.root_cause import analyze_root_cause
from ..research.run_identity import build_run_identity, verify_identity
from ..research.variant_query import build_variant_query
from ..research.verifier_checker import verify_evidence_refs, EvidenceRef
from .tool_registry import ToolRegistry, ToolSpec

__all__ = ["register_research_tools"]


async def _coverage_profile(program_map: Any, top_n: int = 10, covered: list | None = None) -> dict:
    profile = build_profile(program_map, top_n=top_n, covered=set(covered or []))
    return {
        "complex_functions": [c.name for c in profile.complex_functions],
        "reachable_count": len(profile.reachable_functions),
        "unreachable_count": len(profile.unreachable_functions),
        "reachable_uncalled_sinks": list(profile.reachable_uncalled_sinks),
        "focus_targets": [c.name for c in profile.focus_targets],
        "dictionary_tokens": list(profile.suggested_dictionary),
        "summary": profile.summary_text(),
    }


async def _reachability_classify(program_map: Any, sinks: list[str], covered: list | None = None) -> dict:
    return classify_reachable(program_map, set(sinks), covered=set(covered or []))


async def _cluster_crashes(stacks: list[list[str]], threshold: float = 0.8) -> list[list[int]]:
    return cluster(stacks, threshold=threshold)


async def _analyze_root_cause(stack: list[str], nearby_source: str = "") -> dict:
    rc = analyze_root_cause(stack, nearby_source)
    return {
        "fault_api": rc.fault_api,
        "location": rc.location,
        "suspected_cwe": rc.suspected_cwe,
        "candidate_patch_hint": rc.candidate_patch_hint,
        "confidence": rc.confidence,
        "description": rc.description,
    }


async def _build_variant_query(family: str) -> dict:
    vq = build_variant_query(family)
    return {
        "family": vq.family,
        "ripgrep": vq.ripgrep,
        "semgrep_rule": vq.semgrep_rule,
    }


async def _extract_call_sites(program_map: Any, dangerous: list[str]) -> list:
    sites = extract_call_sites(program_map, set(dangerous))
    return [
        {"site_id": s.site_id, "file": s.file, "line": s.line,
         "enclosing": s.enclosing_symbol, "callee": s.resolved_callee,
         "status": s.resolution_status}
        for s in sites
    ]


async def _build_entry_map(harness_file: str, harness_hash: str, apis: list[str]) -> dict:
    em = build_entry_map(harness_file=harness_file, harness_hash=harness_hash, public_api_names=apis)
    return {"entries": list(em.entry_names()), "harness_file": em.harness_file}


async def _build_experiment_spec(
    hypothesis: Any,
    callsite_id: str,
    calls_target: bool,
    callsite_resolved: bool = True,
) -> dict:
    # ``callsite_resolved`` must be set explicitly by the caller (or upstream
    # resolver).  When it is False the spec is forced to ``unknown`` and can
    # never reach a runner -- no silent promotion of an unlocated call site.
    spec = build_experiment_spec(
        hypothesis,
        target_callsite_id=callsite_id,
        harness_calls_target=calls_target,
        target_located=callsite_resolved,
    )
    return {
        "status": spec.status,
        "is_testable": spec.is_testable,
        "target_located": callsite_resolved,
    }


async def _build_run_identity(**kw) -> dict:
    ident = build_run_identity(**kw)
    return {"run_id": ident.run_id, "episode_id": ident.episode_id}


async def _verify_identity(expected: Any, actual: Any) -> dict:
    return {"drift": verify_identity(expected, actual)}


async def _validate_mounts(mounts: dict) -> dict:
    return {"violations": validate_mounts(DEFAULT_POLICY, mounts)}


async def _assess_readiness(**kw) -> dict:
    rpt = assess_readiness(**kw)
    return {"passed": rpt.passed, "checks": [{"name": n, "ok": ok} for n, ok, _ in rpt.checks]}


async def _verify_evidence_refs(refs: list[dict], root: str) -> dict:
    result = verify_evidence_refs([EvidenceRef(**r) for r in refs], root)
    return {"ok": result.ok, "failures": list(result.failures)}


async def _generate_hypotheses(
    program_map: Any,
    covered: list | None = None,
    llm_picks: list | None = None,
    top_k: int = 10,
) -> dict:
    # Legacy per-call-site hypothesis queue (old key retained for consumers).
    hyps = generate_hypotheses(program_map, covered=set(covered or []))
    legacy = [{"id": h.hypothesis_id, "cwe": h.cwe, "sink": h.target_sink}
              for h in hyps]

    # R8 convergent layer: reachability-filtered, Top-K-capped, evidence-bound
    # candidates. Optional model picks are cross-validated against program facts.
    kept, report = localize_ranked_candidates(
        program_map, covered=set(covered or []),
        llm_picks=llm_picks,
    )
    frontier = build_function_frontier(
        kept,
        covered=None if covered is None else set(covered),
        top_n=top_k,
    )
    return {
        # old key / shape preserved
        "hypotheses": legacy,
        # new: convergent, causally-grounded candidate set
        "localized_candidates": [
            {
                "candidate_id": c.candidate_id,
                "entry": c.entry.name,
                "sink": c.sink.callee,
                "enclosing": c.sink.enclosing,
                "location": (
                    f"{c.sink.file}:{c.sink.line}" if c.sink.file else c.sink.enclosing
                ),
                "propagation_path": list(c.propagation_path),
                "reachability": c.reachability,
                "control_conditions": list(c.control_conditions),
                "ranking_score": c.ranking_score,
                "components": dict(c.components),
                "origin": c.origin,
                "rationale": c.rationale,
            }
            for c in kept
        ],
        "selection_report": {
            "total_generated": report.total_generated,
            "dropped_unreachable": report.dropped_unreachable,
            "rejected_invalid": report.rejected_invalid,
            "kept": report.kept,
            "top_k": report.top_k,
            "review_effort": report.review_effort,
            "truncated_to_quota": report.truncated_to_quota,
        },
        # R1: read-only function-level projection over the kept candidates.
        # Counts remain vulnerability-centric; this is a planning view only.
        "function_frontier": frontier.to_dict(),
    }


async def _run_auto_loop(program_map: Any, fuzz_runner: Any = None, **kw) -> dict:
    """End-to-end auto loop. NEVER runs with a placeholder runner.

    A real profile must inject a real ``fuzz_runner``; without one the
    capability is reported as ``unavailable`` instead of pretending the loop
    executed against real fuzz output.
    """
    if fuzz_runner is None:
        return {
            "status": "unavailable",
            "reason": (
                "no real fuzz_runner injected; research.run_auto_loop never "
                "runs with a placeholder runner. Wire a real runner via the "
                "research profile before invoking."
            ),
            "candidates": [],
            "evidence_count": 0,
            "unresolved": [],
        }
    out = run_auto_loop(program_map, fuzz_runner, **kw)
    return {
        "candidates": [c.model_dump() for c in out.candidates],
        "evidence_count": len(out.evidence),
        "unresolved": list(out.unresolved),
        "insufficient_evidence": list(out.insufficient_evidence),
        "localization": out.localization,
    }


async def _patch_contrast(
    source_vuln: str, source_fixed: str, *,
    input_path: str = "", input_data_b64: str = "",
    docker_image: str | None = None,
) -> dict:
    """Independent before/after contrast: one fixed input, two builds.

    Returns the bounded verdict for THIS input and THESE builds only —
    never a general 'formally fixed' claim.

    The tool adapter owns the image default: ``PatchContrastRunner`` requires
    ``docker_image``, so the fallback to ``DEFAULT_RESEARCH_IMAGE`` lives here
    at the explicit call site instead of in a research module default.
    """
    if input_data_b64:
        input_data = base64.b64decode(input_data_b64)
    elif input_path:
        input_data = Path(input_path).read_bytes()
    else:
        return {"error": "no input provided; pass input_path or input_data_b64"}
    image = docker_image or DEFAULT_RESEARCH_IMAGE
    runner = PatchContrastRunner(docker_image=image)
    report = runner.run(Path(source_vuln), Path(source_fixed), input_data=input_data)
    return {
        "input_sha256": report.input_sha256,
        "build_vuln_sha": report.build_vuln_sha,
        "build_fixed_sha": report.build_fixed_sha,
        "bounded_verdict": report.bounded_verdict,
        "observed_difference": list(report.observed_difference),
        "vuln_exit_code": report.vuln_exit_code,
        "fixed_exit_code": report.fixed_exit_code,
    }


async def _code_list_files(
    source_root: str, glob_pattern: str = "*", directory: str = "", limit: int = 60,
) -> dict:
    return WorkspaceCodeBrowser(source_root).list_files(
        glob_pattern=glob_pattern, directory=directory, limit=limit,
    )


async def _code_search_text(
    source_root: str,
    query: str,
    glob_pattern: str = "",
    max_hits: int = 30,
    regex: bool = False,
) -> dict:
    return WorkspaceCodeBrowser(source_root).search_text(
        query, glob_pattern=glob_pattern, max_hits=max_hits, regex=regex,
    )


async def _code_read_lines(
    source_root: str, relpath: str, start_line: int = 1, end_line: int = 120,
) -> dict:
    return WorkspaceCodeBrowser(source_root).read_lines(
        relpath, start_line=start_line, end_line=end_line,
    )


async def _code_find_callers(
    source_root: str,
    symbol: str,
    max_hits: int = 30,
    prefer_dir: str = "",
    def_file: str = "",
) -> dict:
    return WorkspaceCodeBrowser(source_root).find_callers(
        symbol, max_hits=max_hits, prefer_dir=prefer_dir, def_file=def_file,
    )


async def _code_get_outline(
    source_root: str,
    relpath: str,
    max_symbols: int = 80,
    kind_filter: str = "",
) -> dict:
    return WorkspaceCodeBrowser(source_root).get_outline(
        relpath, max_symbols=max_symbols, kind_filter=kind_filter,
    )


async def _code_read_symbol(
    source_root: str,
    relpath: str,
    symbol: str,
    occurrence: int = 1,
    max_lines: int = 160,
) -> dict:
    return WorkspaceCodeBrowser(source_root).read_symbol(
        relpath, symbol, occurrence=occurrence, max_lines=max_lines,
    )


async def _code_diff_sibling_routes(
    source_root: str, directory: str = "", max_anomalies: int = 20,
) -> dict:
    return await asyncio.to_thread(
        WorkspaceCodeBrowser(source_root).diff_sibling_routes,
        directory=directory,
        max_anomalies=max_anomalies,
    )


async def _code_list_entrypoints(
    source_root: str,
    directory: str = "",
    kind: str = "all",
    query: str = "",
    limit: int = 40,
) -> dict:
    return await asyncio.to_thread(
        WorkspaceCodeBrowser(source_root).list_entrypoints,
        directory=directory,
        kind=kind,
        query=query,
        limit=limit,
    )


async def _code_resolve_callee(
    source_root: str,
    relpath: str,
    symbol: str,
    max_hits: int = 6,
) -> dict:
    return await asyncio.to_thread(
        WorkspaceCodeBrowser(source_root).resolve_callee,
        relpath,
        symbol,
        max_hits=max_hits,
    )


async def _code_inspect_function_ops(
    source_root: str,
    relpath: str,
    symbol: str,
    occurrence: int = 1,
    max_ops: int = 25,
) -> dict:
    return await asyncio.to_thread(
        WorkspaceCodeBrowser(source_root).inspect_function_ops,
        relpath,
        symbol,
        occurrence=occurrence,
        max_ops=max_ops,
    )


async def _build_report(loop_output: Any, **kw) -> dict:
    rpt = build_report(loop_output, **kw)
    return {
        "target_id": rpt.target_id,
        "candidate_count": rpt.candidate_count,
        "findings": list(rpt.findings),
        "audit_notes": list(rpt.audit_notes),
    }


def _default_runner(seed: str):
    """Placeholder kept for tests only — NEVER used by a registered tool.

    Production invocations of ``research.run_auto_loop`` report
    ``unavailable`` when no real runner is injected.
    """
    from ..research.reflexion_loop import FuzzOutcome

    return FuzzOutcome(False, False, source="unavailable")


def register_research_tools(registry: ToolRegistry) -> list[str]:
    """Register all research logical tools into the registry. Returns names."""
    tools = [
        ToolSpec(
            name="research.coverage_profile",
            description="Build a B1 coverage profile from a ProgramMap: complex "
                        "functions, reachable/unreachable counts, uncalled sinks, "
                        "focus targets and suggested dictionary.",
            adapter=_coverage_profile,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.reachability_classify",
            description="Classify sinks into reachable / reachable-uncalled / "
                        "statically-unreachable over the call graph.",
            adapter=_reachability_classify,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.cluster_crashes",
            description="Normalize crash stacks and LCS-cluster same-root-cause crashes.",
            adapter=_cluster_crashes,
            owner="research",
            capability_type="verification",
        ),
        ToolSpec(
            name="research.analyze_root_cause",
            description="Rule-based root cause: dangerous call -> suspected CWE + patch hint.",
            adapter=_analyze_root_cause,
            owner="research",
            capability_type="verification",
        ),
        ToolSpec(
            name="research.build_variant_query",
            description="Generate ripgrep + Semgrep queries to sweep for sibling bugs.",
            adapter=_build_variant_query,
            owner="research",
            capability_type="discovery",
        ),
        ToolSpec(
            name="research.extract_call_sites",
            description="Build CallSiteRef instances from call-graph edges; repeated calls kept distinct.",
            adapter=_extract_call_sites,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.build_entry_map",
            description="Build a harness->public-API entry map with provenance.",
            adapter=_build_entry_map,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.build_experiment_spec",
            description="Derive ExperimentSpec; harness not calling target API -> untestable.",
            adapter=_build_experiment_spec,
            owner="research",
            capability_type="planning",
        ),
        ToolSpec(
            name="research.build_run_identity",
            description="Build run identity fingerprint for isolation and resume checks.",
            adapter=_build_run_identity,
            owner="research",
            capability_type="verification",
        ),
        ToolSpec(
            name="research.verify_identity",
            description="Check whether two run identities match (drift -> refuse resume).",
            adapter=_verify_identity,
            owner="research",
            capability_type="verification",
        ),
        ToolSpec(
            name="research.validate_container_mounts",
            description="Reject mounts that touch .env/answers/GT/credentials/home.",
            adapter=_validate_mounts,
            owner="research",
            capability_type="verification",
        ),
        ToolSpec(
            name="research.assess_readiness",
            description="Evaluate the six A6 internal readiness thresholds.",
            adapter=_assess_readiness,
            owner="research",
            capability_type="verification",
        ),
        ToolSpec(
            name="research.verify_evidence_refs",
            description="Fail-closed: re-check evidence file exists/hash/line range on disk.",
            adapter=_verify_evidence_refs,
            owner="research",
            capability_type="verification",
        ),
        ToolSpec(
            name="research.generate_hypotheses",
            description="Auto-generate prioritized hypothesis queue from a ProgramMap call graph.",
            adapter=_generate_hypotheses,
            owner="research",
            capability_type="discovery",
        ),
        ToolSpec(
            name="research.run_auto_loop",
            description="End-to-end 0day closed loop: ProgramMap -> auto hypotheses -> reflexion -> candidates.",
            adapter=_run_auto_loop,
            owner="research",
            capability_type="discovery",
        ),
        ToolSpec(
            name="research.patch_contrast",
            description="Independent before/after contrast: one fixed input, vulnerable vs fixed build; bounded verdict only.",
            adapter=_patch_contrast,
            owner="research",
            capability_type="verification",
        ),
        ToolSpec(
            name="research.code_list_files",
            description="List admitted source files matching a glob inside source_root.",
            adapter=_code_list_files,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.code_search_text",
            description="Search admitted source files for a literal or regex query.",
            adapter=_code_search_text,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.code_read_lines",
            description="Read a bounded, line-numbered, SHA-256-tagged slice from an admitted source file.",
            adapter=_code_read_lines,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.code_get_outline",
            description="Extract bounded symbol spans (classes, functions, methods, routes) for an admitted source file.",
            adapter=_code_get_outline,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.code_read_symbol",
            description="Read a named function/method/class (including preceding decorators) from an admitted source file.",
            adapter=_code_read_symbol,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.code_find_callers",
            description="Locate definitions and cross-file call sites for a symbol in an admitted source tree.",
            adapter=_code_find_callers,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.code_diff_sibling_routes",
            description="Compare sibling routes in the same file/dir to expose missing auth/guard controls.",
            adapter=_code_diff_sibling_routes,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.code_list_entrypoints",
            description="Enumerate external attack-surface entrypoints (routes, CLI, public exports, workflow triggers).",
            adapter=_code_list_entrypoints,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.code_resolve_callee",
            description="Resolve where a callee symbol referenced in caller relpath is defined via imports and symbol spans.",
            adapter=_code_resolve_callee,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.code_inspect_function_ops",
            description="List security-relevant operations, I/O/DB/exec sinks, and guards inside one symbol with exact lines.",
            adapter=_code_inspect_function_ops,
            owner="research",
            capability_type="analysis",
        ),
        ToolSpec(
            name="research.build_report",
            description="Build a course-grade finding report from a loop output.",
            adapter=_build_report,
            owner="research",
            capability_type="report",
        ),
    ]
    registry.register_many(tools)
    return [t.name for t in tools]
