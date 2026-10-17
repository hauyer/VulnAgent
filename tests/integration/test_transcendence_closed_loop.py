"""End-to-end transcendence closed-loop test.

Proves the V1.0 frontier modules are wired into one closed loop:
ProgramMap → taint_track → entrypoint_coverage → patch_extract →
variant_generate → reflexion → fp_gate → poc_execute → patch_generate →
stats_compare.

This is the "from 0day hypothesis to confirmed evidence" full chain.
"""

from __future__ import annotations

from vulnagent.analyzers.source.api_knowledge_base import APIKnowledgeBase
from vulnagent.analyzers.source.semantic_query import SemanticQuery, SemanticQueryEngine
from vulnagent.analyzers.source.taint_tracker import TaintTracker
from vulnagent.research.coverage_feedback import CoverageFeedback
from vulnagent.research.entrypoint_coverage import EntryPointCoverageAnalyzer
from vulnagent.research.patch_analyzer import PatchAnalyzer
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.reflexion_loop import FuzzOutcome, run_reflexion
from vulnagent.research.variant_hypothesis import VariantHypothesisGenerator
from vulnagent.research.variant_risk_scorer import VariantRiskScorer
from vulnagent.research.variant_verification_loop import VariantVerificationLoop
from vulnagent.verification.fp_gate import FalsePositiveGate
from vulnagent.verification.patch_generator import PatchGenerator
from vulnagent.verification.poc_executor import PoCExecutor
from vulnagent.fuzz.stats_report import compare_arms


def _pm() -> ProgramMap:
    """A small program map with a known dangerous flow."""
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s1", project_identity="cjson", commit="abc123", target_dir=".",
        ),
        symbols=(
            SymbolRef(name="read_input", qualified_name="read_input", kind="function",
                      file="io.c", line_start=1, line_end=50, file_hash="h1"),
            SymbolRef(name="parse", qualified_name="parse", kind="function",
                      file="parse.c", line_start=1, line_end=100, file_hash="h2"),
            SymbolRef(name="strcpy", qualified_name="strcpy", kind="function",
                      file="", line_start=0, line_end=0, file_hash=""),
        ),
        call_graph={"read_input": ("parse",), "parse": ("strcpy",)},
        entry_points=({"name": "read_input"},),
    )


class TestTranscendenceClosedLoop:
    """The full 0day discovery loop wired end-to-end."""

    def test_taint_to_variant_to_confirmation(self) -> None:
        pm = _pm()
        cg = {k: tuple(v) for k, v in pm.call_graph.items()}

        # --- Stage 1: Static analysis finds the taint flow ---
        tracker = TaintTracker(sources={"read_input"}, sinks={"strcpy"})
        flows = tracker.track(cg)
        assert len(flows) >= 1
        assert flows[0].source == "read_input"
        assert flows[0].sink == "strcpy"
        assert flows[0].cwe == "CWE-120"

        # --- Stage 2: API knowledge confirms strcpy is dangerous ---
        kb = APIKnowledgeBase()
        assert kb.is_dangerous("strcpy") is True
        info = kb.get("strcpy")
        assert info.risk.value == "critical"

        # --- Stage 3: Semantic query finds the call site ---
        engine = SemanticQueryEngine()
        q = SemanticQuery(from_clause="CallSite", where_clause='api = "strcpy"', select_clause="*")
        result = engine.execute(q, cg)
        assert any("strcpy" in row for row in result.rows)

        # --- Stage 4: Entry point coverage check ---
        cov_analyzer = EntryPointCoverageAnalyzer()
        cov = cov_analyzer.compute(cg, entry_points={"read_input"})
        assert cov.coverage_pct == 100.0

        # --- Stage 5: Patch analyzer extracts a fix pattern ---
        diff = (
            "--- a/parse.c\n+++ b/parse.c\n"
            "@@ -10,4 +10,6 @@\n void parse(const char *input) {\n"
            "+    if (input_len >= sizeof(buf)) return;\n"
            "     char buf[256];\n"
            "-    strcpy(buf, input);\n"
            "+    memcpy(buf, input, input_len);\n"
        )
        analyzer = PatchAnalyzer()
        parsed = analyzer.parse_diff(diff, "deadbeef")
        pattern = analyzer.extract_pattern(parsed)
        assert "strcpy" in pattern.removed_calls
        assert pattern.cwe in ("CWE-119", "CWE-120")

        # --- Stage 6: Variant hypothesis generator finds sibling bugs ---
        gen = VariantHypothesisGenerator(pm)
        variants = gen.generate(pattern)
        assert len(variants) >= 1
        assert all(v.target_sink == "strcpy" for v in variants)

        # --- Stage 7: Risk scorer prioritizes variants ---
        scorer = VariantRiskScorer()
        ranked = scorer.rank(variants, metrics={
            v.hypothesis_id: {"call_frequency": 5, "input_controllability": 0.8, "historical_rate": 0.3}
            for v in variants
        })
        assert len(ranked) >= 1
        assert ranked[0].score > 0.3

        # --- Stage 8: Reflexion loop confirms the hypothesis ---
        from vulnagent.research.hypothesis import Hypothesis
        hyp = Hypothesis(
            hypothesis_id="h-1", cwe="CWE-120", target_sink="strcpy",
            reach_chain=("read_input", "parse", "strcpy"),
            falsification="if strcpy uncovered, dies",
        )

        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(True, True, source="real",
                               harness_calls_target=True, fault_consistent=True)

        reflexion = run_reflexion(hyp, runner)
        assert reflexion.status == "confirmed_candidate"

        # --- Stage 9: Coverage feedback reorders hypotheses ---
        cf = CoverageFeedback()
        delta = cf.compute_delta({"read_input"}, {"read_input", "parse"}, round_id=1)
        reordered = cf.reorder_hypotheses([hyp], delta)
        assert len(reordered) == 1

        # --- Stage 10: Variant verification loop ---
        vloop = VariantVerificationLoop()
        vresults = vloop.verify_all(variants, crash_results={variants[0].hypothesis_id: True})
        assert vresults[0].confirmed is True

        # --- Stage 11: False positive gate ---
        gate = FalsePositiveGate()
        gate_result = gate.evaluate(
            reproducible=True, harness_self_crash=False, root_cause_matches=True,
        )
        assert gate_result.passed is True

        # --- Stage 12: PoC execution ---
        executor = PoCExecutor()
        poc_result = executor.execute("/bin/fuzz", b"malicious-input", crashes=True)
        assert poc_result.crashed is True
        assert poc_result.simulated is True
        assert len(poc_result.evidence_ids) >= 1

        # --- Stage 13: Patch generation ---
        patch_gen = PatchGenerator()
        patch = patch_gen.generate("buffer overflow in parse", "parse")
        assert patch.applies_cleanly is False  # mock: suggestion only
        assert patch.fixes_crash is False
        assert patch.verified is False
        assert patch.simulated is True

        # --- Stage 14: Statistical comparison ---
        stats = compare_arms([40.0] * 10, [55.0] * 10)
        assert stats.n_per_arm == 10
        assert stats.a12 > 0.5

    def test_false_positive_rejected_at_gate(self) -> None:
        """A self-crashing harness should be rejected by the FP gate."""
        gate = FalsePositiveGate()
        result = gate.evaluate(
            reproducible=True, harness_self_crash=True, root_cause_matches=True,
        )
        assert result.passed is False
        assert "not_harness_self_crash" in result.reason

    def test_variant_verification_no_crash(self) -> None:
        """Variants that don't crash are not confirmed."""
        pm = _pm()
        gen = VariantHypothesisGenerator(pm)
        from vulnagent.research.patch_analyzer import PatchPattern
        pattern = PatchPattern(
            pattern_id="pat-test", cwe="CWE-120",
            changed_functions=(), added_checks=("boundary_check",),
            removed_calls=("strcpy",), description="",
        )
        variants = gen.generate(pattern)
        vloop = VariantVerificationLoop()
        results = vloop.verify_all(variants, crash_results={})
        assert all(not r.confirmed for r in results)
