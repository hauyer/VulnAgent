"""Transcendence tools: wire the V1.0 frontier modules into the ToolRegistry.

Every new module from the 14_transcendence_dev_blueprint is exposed as a
stable logical tool an Agent can invoke through the runtime. Adapters are thin
async wrappers over the pure functions; they do no I/O themselves.
"""

from __future__ import annotations

from typing import Any

from ..analyzers.source.api_knowledge_base import APIKnowledgeBase
from ..analyzers.source.semantic_query import SemanticQuery, SemanticQueryEngine
from ..analyzers.source.taint_tracker import TaintTracker
from ..fuzz.adaptive_strategy import AdaptiveStrategy
from ..fuzz.coverage_reporter import CoverageReporter
from ..fuzz.feedback_loop import FeedbackLoop
from ..fuzz.harness_compiler import HarnessCompiler
from ..fuzz.harness_repair import HarnessRepair
from ..fuzz.harness_smoke import HarnessSmoke
from ..fuzz.harness_tuner import HarnessTuner
from ..fuzz.learned_mutator import LearnedMutator
from ..fuzz.libfuzzer_adapter import LibFuzzerAdapter
from ..fuzz.longhaul_checkpoint import LonghaulCheckpoint
from ..fuzz.multi_engine_scheduler import MultiEngineScheduler
from ..fuzz.stats_report import compare_arms
from ..llm.adapters.deepseek_adapter import DeepSeekAdapter
from ..llm.debate_panel import DebatePanel
from ..research.coverage_feedback import CoverageFeedback
from ..research.cross_project_engine import CrossProjectEngine, CrossProjectTarget
from ..research.entrypoint_coverage import EntryPointCoverageAnalyzer
from ..research.patch_analyzer import PatchAnalyzer
from ..research.precise_call_distance import PreciseCallDistance
from ..research.symbolic_path_explorer import SymbolicPathExplorer
from ..research.threat_intel_feed import ThreatIntelFeed
from ..research.variant_hypothesis import VariantHypothesisGenerator
from ..research.variant_risk_scorer import VariantRiskScorer
from ..research.variant_verification_loop import VariantVerificationLoop
from ..verification.fp_gate import FalsePositiveGate
from ..verification.patch_generator import PatchGenerator
from ..verification.poc_executor import PoCExecutor
from .tool_registry import ToolRegistry, ToolSpec

__all__ = ["register_transcendence_tools"]


# ---------------------------------------------------------------------------
# Stage A: static analysis
# ---------------------------------------------------------------------------

async def _taint_track(call_graph: dict[str, list[str]]) -> dict:
    tracker = TaintTracker()
    flows = tracker.track({k: tuple(v) for k, v in call_graph.items()})
    return {
        "flows": [{"source": f.source, "sink": f.sink, "path": list(f.path), "cwe": f.cwe} for f in flows],
        "count": len(flows),
    }


async def _semantic_query(query: dict, call_graph: dict[str, list[str]]) -> dict:
    engine = SemanticQueryEngine()
    q = SemanticQuery(
        from_clause=query.get("from", "CallSite"),
        where_clause=query.get("where", ""),
        select_clause=query.get("select", "*"),
    )
    cg = {k: tuple(v) for k, v in call_graph.items()}
    result = engine.execute(q, cg)
    return {"rows": list(result.rows)}


async def _api_kb_lookup(api_name: str) -> dict:
    kb = APIKnowledgeBase()
    info = kb.get(api_name)
    if info is None:
        return {"known": False}
    return {"known": True, "risk": info.risk.value, "cwe": info.cwe, "description": info.description}


# ---------------------------------------------------------------------------
# Stage B: reachability
# ---------------------------------------------------------------------------

async def _entrypoint_coverage(call_graph: dict[str, list[str]], entry_points: list[str]) -> dict:
    analyzer = EntryPointCoverageAnalyzer()
    cg = {k: tuple(v) for k, v in call_graph.items()}
    result = analyzer.compute(cg, set(entry_points))
    return {
        "total_sinks": result.total_dangerous_sinks,
        "covered_sinks": result.covered_sinks,
        "coverage_pct": result.coverage_pct,
        "missing_entries": list(result.missing_entries),
    }


async def _symbolic_explore(function_name: str, max_depth: int = 3) -> dict:
    explorer = SymbolicPathExplorer()
    constraints = explorer.explore(function_name, max_depth=max_depth)
    return {
        "constraints": [
            {"function": c.function, "constraint": c.constraint, "depth": c.depth}
            for c in constraints
        ]
    }


async def _precise_distance(call_graph: dict[str, list[str]], from_func: str, to_func: str) -> dict:
    pcd = PreciseCallDistance()
    cg = {k: tuple(v) for k, v in call_graph.items()}
    distance = pcd.compute_distance(cg, from_func, to_func)
    return {"distance": distance}


# ---------------------------------------------------------------------------
# Stage C: fuzzing depth
# ---------------------------------------------------------------------------

async def _libfuzzer_run(binary_path: str, corpus_dir: str, max_time: int = 60) -> dict:
    adapter = LibFuzzerAdapter(mock=True)
    result = adapter.run(binary_path, corpus_dir, max_time=max_time)
    return {
        "crashes": list(result.crashes),
        "corpus_size": result.corpus_size,
        "coverage_pct": result.coverage_pct,
        "execs_per_sec": result.execs_per_sec,
        "simulated": True,
        "note": "SIMULATED: no fuzz process was spawned.",
    }


async def _learned_mutate(input_text: str) -> dict:
    mutator = LearnedMutator()
    best = mutator.best_mutation(input_text)
    score = mutator.score(best, input_text)
    return {"best_mutation": best, "predicted_gain": score.predicted_gain}


async def _multi_engine_allocate(efficiencies: dict[str, float]) -> dict:
    scheduler = MultiEngineScheduler()
    alloc = scheduler.allocate(efficiencies)
    return {
        "allocations": [
            {"engine": a.engine, "cpu_share": a.cpu_share, "efficiency": a.efficiency}
            for a in alloc
        ]
    }


# ---------------------------------------------------------------------------
# Stage D: LLM
# ---------------------------------------------------------------------------

async def _llm_generate(prompt: str, system: str = "") -> dict:
    adapter = DeepSeekAdapter(mock=True)
    resp = adapter.generate(prompt, system=system)
    return {
        "content": resp.content,
        "tokens": resp.tokens_used,
        "latency_ms": resp.latency_ms,
        "simulated": True,
        "note": "SIMULATED: mock LLM, no API call made.",
    }


async def _debate(candidate_desc: str, evidence: list[str]) -> dict:
    panel = DebatePanel()
    result = panel.debate(candidate_desc, evidence)
    return {
        "consensus": result.consensus,
        "confidence": result.final_confidence,
        "attacker": result.attacker_view,
        "defender": result.defender_view,
    }


async def _threat_intel(product: str) -> dict:
    feed = ThreatIntelFeed()
    feed.load_sample()
    indicators = feed.indicators_for_product(product)
    return {
        "indicators": [
            {"cve": i.cve_id, "pattern": i.indicator_pattern, "severity": i.severity}
            for i in indicators
        ]
    }


# ---------------------------------------------------------------------------
# Stage E: variant analysis
# ---------------------------------------------------------------------------

async def _patch_extract(diff_text: str, commit_hash: str) -> dict:
    analyzer = PatchAnalyzer()
    diff = analyzer.parse_diff(diff_text, commit_hash)
    pattern = analyzer.extract_pattern(diff)
    return {
        "pattern_id": pattern.pattern_id,
        "cwe": pattern.cwe,
        "added_checks": list(pattern.added_checks),
        "removed_calls": list(pattern.removed_calls),
        "description": pattern.description,
    }


async def _variant_generate(pattern: dict, call_graph: dict[str, list[str]]) -> dict:
    from ..research.patch_analyzer import PatchPattern
    gen = VariantHypothesisGenerator(_as_program_map(call_graph))
    p = PatchPattern(
        pattern_id=pattern.get("pattern_id", "pat-unknown"),
        cwe=pattern.get("cwe", "unknown"),
        changed_functions=tuple(pattern.get("changed_functions", ())),
        added_checks=tuple(pattern.get("added_checks", ())),
        removed_calls=tuple(pattern.get("removed_calls", ())),
        description=pattern.get("description", ""),
    )
    hyps = gen.generate(p)
    return {
        "hypotheses": [
            {"id": h.hypothesis_id, "sink": h.target_sink, "caller": h.caller_function}
            for h in hyps
        ]
    }


async def _variant_verify(hypotheses: list[dict], crash_results: dict | None = None) -> dict:
    loop = VariantVerificationLoop()
    from ..research.variant_hypothesis import VariantHypothesis
    hyps = [
        VariantHypothesis(
            hypothesis_id=h["id"], derived_from_commit=h.get("derived", ""),
            target_sink=h["sink"], caller_function=h["caller"],
            missing_check=h.get("missing_check", ""), reach_chain=(h["caller"], h["sink"]),
            confidence=h.get("confidence", 0.5),
        )
        for h in hypotheses
    ]
    results = loop.verify_all(hyps, crash_results=crash_results or {})
    return {
        "results": [
            {"id": r.hypothesis_id, "confirmed": r.confirmed, "evidence_id": r.evidence_id}
            for r in results
        ]
    }


def _as_program_map(call_graph: dict[str, list[str]]):
    from ..research.program_model import ProgramMap, RepoSnapshot, SymbolRef
    snapshot = RepoSnapshot(snapshot_id="runtime", project_identity="runtime", commit="", target_dir=".")
    symbols = (
        SymbolRef(name=name, qualified_name=name, kind="function", file="", line_start=0, line_end=0, file_hash="")
        for name in call_graph
    )
    return ProgramMap(
        snapshot=snapshot, symbols=tuple(symbols),
        call_graph={k: tuple(v) for k, v in call_graph.items()},
        entry_points=(),
    )


# ---------------------------------------------------------------------------
# Stage F: harness
# ---------------------------------------------------------------------------

async def _harness_compile(source: str, output_path: str, target_sources: list[str]) -> dict:
    compiler = HarnessCompiler(mock=True)
    result = compiler.compile(source, output_path, target_sources)
    return {
        "success": result.success,
        "binary": result.binary_path,
        "errors": list(result.errors),
        "simulated": True,
        "note": "SIMULATED: no compiler invoked.",
    }


async def _harness_smoke(binary_path: str, target_api: str, **kw) -> dict:
    smoke = HarnessSmoke()
    result = smoke.run_smoke(binary_path, target_api, **kw)
    return {"verdict": result.verdict, "edges": result.coverage_edges}


async def _harness_repair(source: str, errors: list[str]) -> dict:
    repair = HarnessRepair(max_attempts=3)
    fixed, attempts = repair.repair(source, errors)
    return {"fixed_source": fixed, "attempts": len(attempts)}


# ---------------------------------------------------------------------------
# Stage G: verification
# ---------------------------------------------------------------------------

async def _poc_execute(binary_path: str, poc_input: str, crashes: bool = False) -> dict:
    executor = PoCExecutor()
    result = executor.execute(binary_path, poc_input.encode(), crashes=crashes)
    return {
        "crashed": result.crashed,
        "exit_code": result.exit_code,
        "evidence_ids": list(result.evidence_ids),
        "simulated": result.simulated,
        "note": result.note,
    }


async def _fp_gate(reproducible: bool = True, self_crash: bool = False, root_match: bool = True) -> dict:
    gate = FalsePositiveGate()
    result = gate.evaluate(reproducible=reproducible, harness_self_crash=self_crash, root_cause_matches=root_match)
    return {"passed": result.passed, "reason": result.reason, "gates": result.gates}


async def _patch_generate(root_cause: str, target_function: str) -> dict:
    gen = PatchGenerator()
    result = gen.generate(root_cause, target_function)
    return {
        "diff": result.diff_text,
        "applies_cleanly": result.applies_cleanly,
        "fixes_crash": result.fixes_crash,
        "verified": result.verified,
        "simulated": result.simulated,
        "note": result.note,
    }


# ---------------------------------------------------------------------------
# Stage H: scale
# ---------------------------------------------------------------------------

async def _distributed_dispatch(targets: list[str], num_workers: int = 10) -> dict:
    from ..runtime.distributed_scheduler import DistributedScheduler
    scheduler = DistributedScheduler(num_workers=num_workers)
    tasks = scheduler.dispatch(targets)
    return {
        "tasks": [
            {"task_id": t.task_id, "worker": t.worker_id, "target": t.target, "status": t.status.value}
            for t in tasks
        ]
    }


async def _stats_compare(control: list[float], treatment: list[float]) -> dict:
    report = compare_arms(control, treatment)
    # a12 / u / p are null below the per-arm trial floor (computable=False);
    # callers must treat them as "exploratory", never as a measured 0.0 effect.
    return {
        "a12": report.a12,
        "u": report.mann_whitney_u,
        "p": report.p_value_approx,
        "significant": report.significant,
        "n": report.n_per_arm,
        "computable": report.computable,
        "direction": report.direction,
    }


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_transcendence_tools(registry: ToolRegistry) -> list[str]:
    """Register all transcendence logical tools. Returns names."""
    tools = [
        # Stage A
        ToolSpec(name="analysis.taint_track", description="Cross-procedural taint tracking from sources to sinks.",
                 adapter=_taint_track, owner="analyzers", capability_type="analysis"),
        ToolSpec(name="analysis.semantic_query", description="CodeQL-style declarative query over call graph.",
                 adapter=_semantic_query, owner="analyzers", capability_type="analysis"),
        ToolSpec(name="analysis.api_kb_lookup", description="Look up dangerous API risk level and CWE.",
                 adapter=_api_kb_lookup, owner="analyzers", capability_type="analysis"),
        # Stage B
        ToolSpec(name="research.entrypoint_coverage", description="Compute what fraction of dangerous sinks entry points cover.",
                 adapter=_entrypoint_coverage, owner="research", capability_type="analysis"),
        ToolSpec(name="research.symbolic_explore", description="Generate path constraints for key functions.",
                 adapter=_symbolic_explore, owner="research", capability_type="discovery"),
        ToolSpec(name="research.precise_distance", description="BFS shortest call distance between two functions.",
                 adapter=_precise_distance, owner="research", capability_type="analysis"),
        # Stage C
        ToolSpec(name="fuzz.libfuzzer_run", description="Run libFuzzer on a compiled harness and collect stats.",
                 adapter=_libfuzzer_run, owner="fuzz", capability_type="discovery"),
        ToolSpec(name="fuzz.learned_mutate", description="Score and pick the best mutation op for an input.",
                 adapter=_learned_mutate, owner="fuzz", capability_type="discovery"),
        ToolSpec(name="fuzz.multi_engine_allocate", description="Allocate CPU across fuzzing engines by efficiency.",
                 adapter=_multi_engine_allocate, owner="fuzz", capability_type="discovery"),
        # Stage D
        ToolSpec(name="llm.generate", description="Generate a completion via the LLM adapter.",
                 adapter=_llm_generate, owner="llm", capability_type="reasoning"),
        ToolSpec(name="llm.debate", description="Three-perspective debate over a vulnerability candidate.",
                 adapter=_debate, owner="llm", capability_type="verification"),
        ToolSpec(name="llm.threat_intel", description="Pull threat intel indicators for a product.",
                 adapter=_threat_intel, owner="research", capability_type="discovery"),
        # Stage E
        ToolSpec(name="research.patch_extract", description="Parse a git diff and extract the fix pattern.",
                 adapter=_patch_extract, owner="research", capability_type="discovery"),
        ToolSpec(name="research.variant_generate", description="Generate variant hypotheses from a fix pattern.",
                 adapter=_variant_generate, owner="research", capability_type="discovery"),
        ToolSpec(name="research.variant_verify", description="Automatically verify variant hypotheses via fuzzing.",
                 adapter=_variant_verify, owner="research", capability_type="verification"),
        # Stage F
        ToolSpec(name="fuzz.harness_compile", description="Compile a harness source into a fuzzable binary.",
                 adapter=_harness_compile, owner="fuzz", capability_type="discovery"),
        ToolSpec(name="fuzz.harness_smoke", description="Smoke-test a compiled harness for self-crashes.",
                 adapter=_harness_smoke, owner="fuzz", capability_type="verification"),
        ToolSpec(name="fuzz.harness_repair", description="Iteratively repair a failing harness via LLM feedback.",
                 adapter=_harness_repair, owner="fuzz", capability_type="discovery"),
        # Stage G
        ToolSpec(name="verification.poc_execute", description="Execute a PoC input deterministically in a sandbox.",
                 adapter=_poc_execute, owner="verification", capability_type="verification"),
        ToolSpec(name="verification.fp_gate", description="Three-gate false positive elimination.",
                 adapter=_fp_gate, owner="verification", capability_type="verification"),
        ToolSpec(name="verification.patch_generate", description="Generate a fix patch from RCA findings.",
                 adapter=_patch_generate, owner="verification", capability_type="verification"),
        # Stage H
        ToolSpec(name="runtime.distributed_dispatch", description="Dispatch fuzzing tasks across distributed workers.",
                 adapter=_distributed_dispatch, owner="runtime", capability_type="scale"),
        ToolSpec(name="runtime.stats_compare", description="Compute A12 + Mann-Whitney U between two arms.",
                 adapter=_stats_compare, owner="runtime", capability_type="report"),
    ]
    registry.register_many(tools)
    return [t.name for t in tools]
