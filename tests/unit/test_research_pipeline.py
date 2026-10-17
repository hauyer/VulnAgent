"""Stage P0: end-to-end research pipeline tests."""

from __future__ import annotations

from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.research_pipeline import run_research_pipeline
from vulnagent.research.reflexion_loop import FuzzOutcome


def _pm() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="t", commit="", target_dir=".",
        ),
        symbols=(
            SymbolRef(name="strcpy", qualified_name="strcpy", kind="function",
                      file="f.c", line_start=1, line_end=1, file_hash="h"),
            SymbolRef(name="cJSON_Parse", qualified_name="cJSON_Parse", kind="function",
                      file="f.c", line_start=2, line_end=120, file_hash="h"),
        ),
        call_graph={"cJSON_Parse": ("strcpy",)},
        entry_points=({"name": "cJSON_Parse"},),
    )


class TestResearchPipeline:
    def test_pipeline_produces_report(self) -> None:
        # An EMPTY coverage snapshot is real information: the campaign ran and
        # covered nothing, so the strcpy sink is reachable-but-uncalled.
        report = run_research_pipeline(_pm(), covered=set())
        assert report.profile_summary
        assert any(h.target_sink == "strcpy" for h in report.hypotheses)
        assert report.suggested_dictionary

    def test_unknown_coverage_never_claims_uncalled(self) -> None:
        # covered=None means the coverage state is unknown. The pipeline must
        # NOT rewrite it into "nothing was called": no reachable_uncalled
        # claim and no hypothesis.
        report = run_research_pipeline(_pm())
        assert report.reachable_uncalled_sinks == ()
        assert report.hypotheses == ()
        assert "coverage=unknown" in report.profile_summary

    def test_hypothesis_reach_chain_is_a_real_path(self) -> None:
        # The chain must be entry->...->sink (a genuine call path), not the
        # flat list of all reachable sink names.
        report = run_research_pipeline(_pm(), covered=set())
        hyp = next(h for h in report.hypotheses if h.target_sink == "strcpy")
        assert hyp.reach_chain == ("cJSON_Parse", "strcpy")

    def test_default_runner_is_simulated_no_verdict(self) -> None:
        report = run_research_pipeline(_pm(), covered=set())
        # With no runner injected, the default is a Mock -> simulated, NOT falsified.
        assert all(r["status"] == "simulated" for r in report.reflexion_results)

    def test_injected_runner_can_confirm(self) -> None:
        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(sink_covered=True, crashed=True, source="real")

        report = run_research_pipeline(_pm(), covered=set(), fuzz_runner=runner)
        assert any(r["status"] == "confirmed_candidate" for r in report.reflexion_results)

    def test_report_serializes(self) -> None:
        report = run_research_pipeline(_pm(), covered=set())
        d = report.to_dict()
        assert "profile_summary" in d
        assert "hypotheses" in d
