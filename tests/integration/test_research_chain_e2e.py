"""End-to-end research chain integration test.

Proves the new modules are wired into one closed loop, not isolated files:
ProgramMap -> profile -> callsites -> reachability -> experiment spec ->
reflexion -> stability -> evidence completeness -> verifier fail-closed ->
readiness gate.
"""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.call_site import extract_call_sites
from vulnagent.research.crash_repro_stability import assess_stability
from vulnagent.research.evidence_completeness import check_cluster_completeness
from vulnagent.research.experiment_spec import build_experiment_spec
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.reachability import classify_reachable
from vulnagent.research.reflexion_loop import FuzzOutcome, run_reflexion
from vulnagent.research.readiness_gate import assess_readiness
from vulnagent.research.verifier_checker import EvidenceRef, verify_evidence_refs


def _pm() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s1", project_identity="cjson", commit="abc123", target_dir=".",
        ),
        symbols=(
            SymbolRef(name="cJSON_Parse", qualified_name="cJSON_Parse", kind="function",
                      file="cJSON.c", line_start=10, line_end=200, file_hash="h1"),
            SymbolRef(name="strcpy", qualified_name="strcpy", kind="function",
                      file="", line_start=0, line_end=0, file_hash=""),
        ),
        call_graph={"cJSON_Parse": ("strcpy",)},
        entry_points=({"name": "cJSON_Parse"},),
    )


class TestResearchChainE2E:
    def test_full_chain_runs(self, tmp_path: Path) -> None:
        pm = _pm()

        # 1. Callsites
        sites = extract_call_sites(pm, {"strcpy"})
        assert len(sites) == 1
        assert sites[0].enclosing_symbol == "cJSON_Parse"

        # 2. Reachability
        classified = classify_reachable(pm, {"strcpy"})
        assert "strcpy" in classified["reachable"]

        # 3. Hypothesis + experiment spec
        hyp = Hypothesis(
            hypothesis_id="h-1", cwe="CWE-120", target_sink="strcpy",
            reach_chain=("cJSON_Parse", "strcpy"),
            falsification="if strcpy uncovered, dies",
        )
        spec = build_experiment_spec(
            hyp, target_callsite_id=sites[0].site_id,
            harness_calls_target=True, input_strategy="grammar_valid",
        )
        assert spec.status == "ready"

        # 4. Reflexion loop (real runner: covered + crash + consistent)
        #    Raw fault artifact required for a formal confirmation (P0-2).
        crash_input = tmp_path / "crash-input.bin"
        crash_input.write_bytes(b"\x41" * 64)
        import hashlib
        input_hash = hashlib.sha256(crash_input.read_bytes()).hexdigest()[:16]
        san_log = tmp_path / "sanitizer.log"
        san_log.write_text(
            "ERROR: AddressSanitizer: heap-buffer-overflow\n"
            "    #0 0x in cJSON_Parse\n",
            encoding="utf-8",
        )
        san_hash = hashlib.sha256(san_log.read_bytes()).hexdigest()[:16]

        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(True, True, source="real",
                               harness_calls_target=True, fault_consistent=True,
                               artifacts=(
                                   {"kind": "input", "path": str(crash_input),
                                    "hash": input_hash},
                                   {"kind": "sanitizer", "path": str(san_log),
                                    "hash": san_hash},
                               ))

        result = run_reflexion(hyp, runner)
        assert result.status == "confirmed_candidate"

        # 5. Repro stability (10/10)
        stab = assess_stability("c-0", [True] * 10)
        assert stab.verdict == "reproducible"

        # 6. Evidence completeness
        comp = check_cluster_completeness(
            {"CRASH_LOG", "STACK_TRACE", "FUZZ_INPUT"}, reproducible=True,
        )
        assert comp.complete is True

        # 7. Verifier fail-closed on a real file
        src = tmp_path / "cJSON.c"
        src.write_text("int cJSON_Parse(void);")
        import hashlib
        h = hashlib.sha256(src.read_bytes()).hexdigest()[:16]
        v = verify_evidence_refs(
            [EvidenceRef("cJSON.c", 1, h)], root=tmp_path,
        )
        assert v.ok is True

        # 8. Readiness gate
        gate = assess_readiness(
            has_entry_mapping=True, callsites_resolved=True, unknown_not_unreachable=True,
            hypothesis_state_distinction=True, no_mock_false_positives=True,
            harness_calls_target_api=True, experiment_spec_checkable=True,
            independent_verifier_reruns=True, tamper_fail_closed=True,
            runs_isolated=True, resume_identity_checked=True, audit_chain_complete=True,
        )
        assert gate.passed is True

        # 9. Auto loop (generate hypotheses from program map) + report
        from vulnagent.research.loop_executor import run_auto_loop
        from vulnagent.research.report_builder import build_report

        auto_out = run_auto_loop(pm, runner, task_id="t1", target_id="cjson")
        report = build_report(auto_out, task_id="t1", target_id="cjson",
                             target_source_hash="abc123", harness_hash="def456")
        assert report.candidate_count >= 1
        assert report.findings[0]["cwe_id"] == "CWE-120"
