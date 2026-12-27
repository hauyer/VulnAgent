"""W4: three-layer coverage separation, target-vs-harness split, honest states,
and reproducibility.

Acceptance:
* instrumented universe / static reachable / dynamic observed are three distinct
  layers (the old "reachable" was really the instrumented universe);
* observed coverage that is purely the harness wrapper means the target was NOT
  effectively tested;
* measured-zero / tool-error / missing are three different states -- unknown is
  never filled in as 0;
* layers recompute identically from the saved cov_sets blob + static reach set.
"""
from __future__ import annotations

from vulnagent.research.coverage_layers import (
    CoverageState,
    classify_layers,
    recompute_layers,
)


def _ok_blob():
    return {
        "status": "ok",
        "instrumented": ["LLVMFuzzerTestOneInput", "mujs_parse", "jsA_dump", "printf"],
        "observed": ["LLVMFuzzerTestOneInput", "mujs_parse"],
        "observed_detail": [
            {"name": "LLVMFuzzerTestOneInput", "filename": "/workspace/src/mujs_fuzzer.c"},
            {"name": "muijs_parse", "filename": "/workspace/src/parse.c"},
        ],
    }


class TestThreeLayerSeparation:
    def test_universe_static_observed_are_distinct(self) -> None:
        blob = _ok_blob()
        layers = recompute_layers(
            blob,
            static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=frozenset({"mujs_fuzzer.c"}),
            target_file_roots=frozenset({"src/"}),
        )
        assert layers.status == CoverageState.OK
        assert len(layers.instrumented_universe) == 4
        assert layers.static_reachable == {"muijs_parse", "jsA_dump"}
        # dynamic observed = the count>0 set from llvm-cov.
        assert "LLVMFuzzerTestOneInput" in layers.dynamic_observed
        # reachable-not-observed gap is computable.
        assert layers.reachable_but_not_observed == {"jsA_dump"}

    def test_harness_only_coverage_means_target_not_tested(self) -> None:
        blob = {
            "status": "ok",
            "instrumented": ["LLVMFuzzerTestOneInput", "muijs_parse"],
            "observed": ["LLVMFuzzerTestOneInput"],
            "observed_detail": [
                {"name": "LLVMFuzzerTestOneInput", "filename": "/workspace/src/mujs_fuzzer.c"},
            ],
        }
        layers = recompute_layers(
            blob,
            static_reachable={"muijs_parse"},
            harness_file_names=frozenset({"mujs_fuzzer.c"}),
            target_file_roots=frozenset({"src/"}),
        )
        assert not layers.target_effectively_tested
        assert "LLVMFuzzerTestOneInput" in layers.harness_observed
        assert layers.target_observed == frozenset()

    def test_target_hit_counts_as_tested(self) -> None:
        blob = _ok_blob()
        layers = recompute_layers(
            blob,
            static_reachable={"muijs_parse"},
            harness_file_names=frozenset({"mujs_fuzzer.c"}),
            target_file_roots=frozenset({"src/"}),
        )
        assert layers.target_effectively_tested
        assert "muijs_parse" in layers.target_observed


class TestHonestStates:
    def test_unavailable_is_not_zero(self) -> None:
        layers = recompute_layers(
            {"status": "unavailable"},
            static_reachable={"a"},
            harness_file_names=frozenset({"f.c"}),
            target_file_roots=frozenset({"src/"}),
        )
        assert layers.status == CoverageState.UNAVAILABLE
        assert layers.dynamic_observed == frozenset()
        assert not layers.is_known_zero  # unknown, NOT a measured 0

    def test_error_state_is_empty_not_zero(self) -> None:
        layers = recompute_layers("not-json", static_reachable=set(),
                                  harness_file_names=frozenset(), target_file_roots=frozenset())
        assert layers.status == CoverageState.ERROR
        assert not layers.is_known_zero

    def test_measured_zero_is_distinguished(self) -> None:
        blob = {"status": "ok", "instrumented": ["a"], "observed": [], "observed_detail": []}
        layers = recompute_layers(blob, static_reachable={"a"},
                                  harness_file_names=frozenset({"f.c"}), target_file_roots=frozenset({"src/"}))
        assert layers.status == CoverageState.OK
        assert layers.dynamic_observed == frozenset()
        assert layers.is_known_zero  # a real, honest zero


class TestReproducible:
    def test_recompute_is_stable(self) -> None:
        blob = _ok_blob()
        kw = dict(static_reachable={"muijs_parse"}, harness_file_names=frozenset({"mujs_fuzzer.c"}),
                  target_file_roots=frozenset({"src/"}))
        a = recompute_layers(blob, **kw).to_dict()
        b = recompute_layers(blob, **kw).to_dict()
        assert a == b
