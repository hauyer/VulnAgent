"""0day: coverage-feedback hypothesis generator tests."""

from __future__ import annotations

from vulnagent.research.hypothesis_generator import (
    generate_hypotheses,
    reorder_by_feedback,
)
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef


def _pm() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="t", commit="", target_dir=".",
        ),
        symbols=(
            SymbolRef(name="parse", qualified_name="parse", kind="function",
                      file="p.c", line_start=1, line_end=100, file_hash="h"),
            SymbolRef(name="strcpy", qualified_name="strcpy", kind="function",
                      file="", line_start=0, line_end=0, file_hash=""),
        ),
        call_graph={"parse": ("strcpy",)},
        entry_points=({"name": "parse"},),
    )


class TestHypothesisGenerator:
    def test_generates_hypothesis_for_dangerous_call(self) -> None:
        hyps = generate_hypotheses(_pm())
        assert any(h.target_sink == "strcpy" for h in hyps)

    def test_reached_caller_prioritized(self) -> None:
        hyps = generate_hypotheses(_pm(), covered={"parse"})
        # The strcpy hypothesis (caller=parse, reached) should be first.
        assert hyps[0].target_sink == "strcpy"

    def test_feedback_reorders(self) -> None:
        hyps = generate_hypotheses(_pm())
        reordered = reorder_by_feedback(hyps, newly_covered={"parse"})
        assert reordered[0].target_sink == "strcpy"

    def test_no_dangerous_call_gives_empty(self) -> None:
        pm = ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="s", project_identity="t", commit="", target_dir=".",
            ),
            symbols=(),
            call_graph={"main": ("helper",)},
            entry_points=({"name": "main"},),
        )
        assert generate_hypotheses(pm) == []

    def test_exec_sink_enters_the_lead_surface(self) -> None:
        pm = ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="s", project_identity="t", commit="", target_dir=".",
            ),
            symbols=(),
            call_graph={"parse": ("system",)},
            entry_points=({"name": "parse"},),
        )
        hyps = generate_hypotheses(pm)
        exec_hyp = next(h for h in hyps if h.target_sink == "system")
        # cwe comes from the sink catalog (exec tier), not a name table.
        assert exec_hyp.cwe == "CWE-78"
