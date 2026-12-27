"""Stage 3 (dev doc §6.1/§6.2): bounded propagation + executable hypotheses."""

from __future__ import annotations

from vulnagent.analyzers.source.lifecycle.lifecycle_facts import (
    LifecycleFact,
    LifecycleFactKind,
)
from vulnagent.research.bounded_propagation import (
    PropagationDigest,
    extract_bounded_propagation,
)
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.research_pipeline import run_research_pipeline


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
        call_facts=(
            {
                "kind": "assignment", "file": "f.c", "line": 10,
                "assigned_to": "buf", "identifiers": ["src"],
                "expression": "buf = src",
            },
            {
                "kind": "call", "file": "f.c", "line": 20,
                "callee": "strcpy", "arguments": ["buf", "src"],
                "argument_identifiers": ["buf", "src"],
                "expression": "strcpy(buf, src)",
            },
            {
                "kind": "condition", "file": "f.c", "line": 15,
                "identifiers": ["len", "buf"],
                "expression": "len > sizeof(buf)",
            },
        ),
        lifecycle_facts=(
            LifecycleFact(kind=LifecycleFactKind.ALLOC, target="buf",
                          file="f.c", line=5, generator="rule:allocator_call",
                          detail="buf = malloc(64)"),
        ),
    )


class TestBoundedPropagation:
    def test_extracts_assignment_flow(self) -> None:
        digest = extract_bounded_propagation(_pm())
        kinds = {f.kind for f in digest.facts}
        assert "assignment_flow" in kinds
        flow = next(f for f in digest.facts if f.kind == "assignment_flow")
        assert flow.source == "src" and flow.target == "buf"
        assert flow.classification == "fact"
        assert "not taint paths" in digest.summary_text()

    def test_extracts_call_argument_to_sink(self) -> None:
        digest = extract_bounded_propagation(_pm())
        args = {f.source: f for f in digest.facts if f.kind == "call_argument"}
        assert args["src"].target == "strcpy"
        assert args["buf"].target == "strcpy"
        # Honesty note: data flow beyond the boundary is NOT claimed.
        assert "NOT claimed" in args["src"].note

    def test_extracts_length_relation(self) -> None:
        digest = extract_bounded_propagation(_pm())
        rel = next(f for f in digest.facts if f.kind == "length_relation")
        assert rel.source == "len"
        assert rel.classification == "fact"
        assert "path-sensitivity" in rel.note

    def test_extracts_lifecycle_adjacency(self) -> None:
        digest = extract_bounded_propagation(_pm())
        adj = next(f for f in digest.facts if f.kind == "lifecycle_adjacent")
        assert adj.source == "buf"  # lifecycle-tracked object
        assert "not proven" in adj.note

    def test_empty_map_gives_empty_digest(self) -> None:
        pm = ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="s", project_identity="t", commit="",
                target_dir=".", scanned=True,
            )
        )
        digest = extract_bounded_propagation(pm)
        assert digest.facts == ()
        assert "no bounded propagation facts" in digest.summary_text()
        # ProgramMap digest stays honest on an empty map too.
        assert "no bounded propagation facts" in pm.propagation_summary()


class TestExecutableHypothesis:
    def test_hypothesis_roundtrip_keeps_stage3_fields(self) -> None:
        h = Hypothesis(
            hypothesis_id="h-1", cwe="CWE-119", target_sink="strcpy",
            falsification="x",
            target_object="buf", callsite="f.c:20",
            required_conditions="len <= capacity",
            harness_executes="harness calls strcpy after strncpy",
            expected_observation="ASan heap-buffer-overflow",
            kept_unknown="no crash keeps hypothesis open",
        )
        d = h.to_dict()
        assert d["callsite"] == "f.c:20"
        assert d["target_object"] == "buf"
        assert d["kept_unknown"]
        restored = Hypothesis.from_dict(d)
        assert restored == h

    def test_pipeline_hypothesis_carries_callsite_and_conditions(self) -> None:
        # The sink strcpy has a call_argument fact (buf, src) -> callsite and
        # target_object are filled; the harness/observation/unknown answers
        # are explicit, never silently omitted.
        report = run_research_pipeline(_pm(), covered=set())
        hyp = next(h for h in report.hypotheses if h.target_sink == "strcpy")
        assert hyp.callsite == "f.c:20"
        assert hyp.target_object in ("buf", "src")
        assert hyp.required_conditions
        assert hyp.harness_executes
        assert hyp.expected_observation
        assert "closed_unresolved" in hyp.kept_unknown

    def test_pipeline_without_propagation_stays_honest(self) -> None:
        pm = ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="s", project_identity="t", commit="",
                target_dir=".", scanned=True,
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
        report = run_research_pipeline(pm, covered=set())
        hyp = next(h for h in report.hypotheses if h.target_sink == "strcpy")
        assert hyp.callsite == ""          # no fact -> unknown, not invented
        assert hyp.target_object == ""
        assert "unknown" in hyp.required_conditions
