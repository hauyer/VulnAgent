"""AUD-15 T6: hypothesis contract consumes taint as an annotation only.

Hard points: taint never expresses a verdict (no confirmed/rejected/uncertain
mapping, no type_origin / harness_validity bypass in this layer), and
``no_path`` vs ``budget_exhausted`` stay distinguishable at every consumer.
"""

from __future__ import annotations

from dataclasses import fields, replace
from pathlib import Path

import pytest

from vulnagent.research.hypothesis import (
    TAINT_STATUSES,
    Hypothesis,
    HypothesisError,
)
from vulnagent.research.hypothesis_generator import (
    PreExecutionHypothesisSet,
    build_pre_execution_hypothesis_set,
)
from vulnagent.research.program_index import (
    build_program_index,
    index_from_ingest_and_map,
)
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.target_ref import TargetRef, stable_callsite_id
from vulnagent.research.taint import TaintCaps

_VERDICTS = {"confirmed", "rejected", "uncertain", "candidate", "verified"}

_FLOW = """\
#include <string.h>
#include <stdint.h>
void copy(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
void parse(uint8_t *out, const uint8_t *in, size_t n) {
  copy(out, in, n);
}
void entry(uint8_t *out, const uint8_t *in, size_t n) {
  parse(out, in, n);
}
"""

_NO_FLOW = """\
#include <string.h>
#include <stdint.h>
void sink_only(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
void entry(uint8_t *out, size_t n) {
  sink_only(0, 0, n);
}
"""


async def _index(tmp_path: Path, source: str, *, taint_caps=None):
    root = tmp_path / "src"
    root.mkdir(parents=True)
    (root / "lib.c").write_text(source, encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(root)
    entry = pm.symbol("entry")
    assert entry is not None
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    return index_from_ingest_and_map(None, pm, taint_caps=taint_caps)


class TestContractValidation:
    def test_taint_vocabulary_is_the_only_authority(self) -> None:
        assert TAINT_STATUSES == {
            "path_found", "no_path", "unknown", "budget_exhausted", "unavailable",
        }
        assert TAINT_STATUSES.isdisjoint(_VERDICTS)

    @pytest.mark.parametrize("bad", sorted(_VERDICTS))
    def test_verdict_cannot_be_smuggled_as_taint_status(self, bad: str) -> None:
        with pytest.raises(HypothesisError):
            Hypothesis(
                hypothesis_id="h", cwe="CWE-1", target_sink="memcpy",
                falsification="run seed", taint_status=bad,
            )

    def test_path_found_requires_a_path(self) -> None:
        with pytest.raises(HypothesisError):
            Hypothesis(
                hypothesis_id="h", cwe="CWE-1", target_sink="memcpy",
                falsification="run seed", taint_status="path_found",
            )

    def test_non_path_status_requires_an_empty_path(self) -> None:
        with pytest.raises(HypothesisError):
            Hypothesis(
                hypothesis_id="h", cwe="CWE-1", target_sink="memcpy",
                falsification="run seed", taint_status="no_path",
                taint_path=("f@lib.c:1",),
            )

    def test_unknown_confidence_is_rejected(self) -> None:
        with pytest.raises(HypothesisError):
            Hypothesis(
                hypothesis_id="h", cwe="CWE-1", target_sink="memcpy",
                falsification="run seed", taint_confidence="certain",
            )

    def test_old_json_from_dict_keeps_defaults(self) -> None:
        old = {
            "hypothesis_id": "h-old", "cwe": "CWE-787",
            "target_sink": "memcpy", "falsification": "run seed",
            "reachability_status": "reachable",
        }
        restored = Hypothesis.from_dict(old)

        assert restored.taint_status == "unknown"
        assert restored.taint_path == ()
        assert restored.source_kind == ""
        assert restored.sink_tier == ""
        assert restored.sink_subtype == ""
        assert restored.taint_confidence == "unknown"
        assert restored.taint_reason == ""
        assert restored.reachability_status == "reachable"

    def test_budget_reason_survives_round_trip(self) -> None:
        original = Hypothesis(
            hypothesis_id="h", cwe="CWE-787", target_sink="memcpy",
            falsification="run seed", taint_status="budget_exhausted",
            sink_tier="write", taint_reason="taint_budget_exhausted:max_total_paths",
        )
        restored = Hypothesis.from_dict(original.to_dict())

        assert restored.taint_status == "budget_exhausted"
        assert restored.taint_reason == "taint_budget_exhausted:max_total_paths"
        assert restored.taint_path == ()


class TestOnlyCandidates:
    async def test_layer_has_no_place_to_store_a_verdict(self, tmp_path: Path) -> None:
        index = await _index(tmp_path, _FLOW)
        result = build_pre_execution_hypothesis_set(
            index, run_id="t6", taint=index.taint,
        )

        names = {field.name for field in fields(Hypothesis)}
        assert not names & {"status", "verdict", "confirmed", "rejected", "uncertain"}
        assert not {field.name for field in fields(PreExecutionHypothesisSet)} & {
            "status", "verdict", "confirmed", "rejected", "uncertain",
        }
        payload = result.hypotheses[0].to_dict()
        assert not {key.casefold() for key in payload} & _VERDICTS
        assert "type_origin" not in payload
        assert "harness_validity" not in payload
        # taint only re-labels the lead; the reachability gate keeps its own
        # two-value vocabulary and is never overridden by a taint path.
        assert result.hypotheses[0].reachability_status in {"reachable", "unknown"}


class TestGeneratorAnnotation:
    async def test_path_found_writes_full_annotation_and_evidence_ref(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _FLOW)
        assert index.taint is not None
        result = build_pre_execution_hypothesis_set(
            index, run_id="t6-flow", taint=index.taint,
        )

        hypothesis = result.hypotheses[0]
        write_paths = [
            path for path in index.taint.paths
            if path.sink.callsite_id == hypothesis.callsite_id
            and path.sink.tier == "write"
        ]
        assert len(write_paths) == 1
        path = write_paths[0]
        assert hypothesis.taint_status == "path_found"
        assert hypothesis.taint_path == tuple(
            f"{step.function}@{step.file}:{step.line}" for step in path.steps
        )
        assert hypothesis.source_kind == "entry_param_buffer"
        assert hypothesis.sink_tier == "write"
        assert hypothesis.sink_subtype == "memcpy_dst"
        assert hypothesis.taint_confidence == "medium"
        assert hypothesis.taint_reason == ""

        ref = result.evidence_refs[0]["taint"]
        assert ref["taint_status"] == "path_found"
        assert ref["path_id"] == path.path_id
        assert ref["sink_tier"] == "write"

    async def test_no_path_and_budget_exhausted_are_distinct_and_keep_every_lead(
        self, tmp_path: Path,
    ) -> None:
        flow_index = await _index(tmp_path / "flow", _FLOW)
        no_path_index = await _index(tmp_path / "no-path", _NO_FLOW)
        budget_index = await _index(
            tmp_path / "budget", _FLOW, taint_caps=TaintCaps(max_functions=1),
        )
        assert no_path_index.taint is not None
        assert budget_index.taint is not None

        results = [
            build_pre_execution_hypothesis_set(
                index, run_id=tag, taint=index.taint,
            )
            for index, tag in (
                (flow_index, "flow"), (no_path_index, "no-path"),
                (budget_index, "budget"),
            )
        ]
        # No filtering: every dangerous callsite stays a hypothesis in all three.
        assert [len(result.hypotheses) for result in results] == [
            len(index.call_sites)
            for index in (flow_index, no_path_index, budget_index)
        ]
        statuses = [results[0].hypotheses[0].taint_status,
                    results[1].hypotheses[0].taint_status,
                    results[2].hypotheses[0].taint_status]
        assert statuses == ["path_found", "no_path", "budget_exhausted"]
        assert results[1].hypotheses[0].taint_reason == ""
        assert results[2].hypotheses[0].taint_reason == (
            "taint_budget_exhausted:max_functions"
        )
        # Budget is not collapsed into no_path at the evidence-ref consumer.
        assert results[1].evidence_refs[0]["taint"]["taint_status"] == "no_path"
        assert results[2].evidence_refs[0]["taint"]["taint_status"] == (
            "budget_exhausted"
        )

    async def test_taint_status_never_changes_which_leads_exist(
        self, tmp_path: Path,
    ) -> None:
        index = await _index(tmp_path, _FLOW)
        without = build_pre_execution_hypothesis_set(index, run_id="plain")
        with_taint = build_pre_execution_hypothesis_set(
            index, run_id="annotated", taint=index.taint,
        )

        assert [h.callsite_id for h in without.hypotheses] == [
            h.callsite_id for h in with_taint.hypotheses
        ]


class TestTierPriorityRanking:
    def _site(self, *, callee: str, file: str, line: int,
              enclosing: str, path: tuple[str, ...] = ()) -> TargetRef:
        return TargetRef(
            source_location=f"{file}:{line}",
            stable_callsite_id=stable_callsite_id(
                source_snapshot_id="snap-t6", file_path=file,
                file_hash="h-" + file, enclosing_function=enclosing,
                callee_name=callee, line_start=line, line_end=line,
            ),
            enclosing_function=enclosing, callee_name=callee, file=file,
            line=line, column=None, file_hash="h-" + file,
            source_snapshot_id="snap-t6",
            entry_to_callsite_path=path,
            resolution_status="resolved" if path else "unresolved",
        )

    def test_write_tier_precedes_exec_but_both_survive(self) -> None:
        index = build_program_index(
            source_snapshot_id="snap-t6",
            call_sites=(
                # exec has the better old rank (resolved path) ...
                self._site(callee="system", file="src/shell.c", line=50,
                           enclosing="other", path=("entry", "other")),
                # ... but write tier still outranks it.
                self._site(callee="strcpy", file="src/read.c", line=10,
                           enclosing="read"),
            ),
            parser="regex",
        )

        result = build_pre_execution_hypothesis_set(index, run_id="tier")

        # The catalog says write > exec; tier outranks the old rank order and
        # neither lead is dropped.
        assert [item.target_sink for item in result.hypotheses] == [
            "strcpy", "system",
        ]
        assert [item.sink_tier for item in result.hypotheses] == ["write", "exec"]
