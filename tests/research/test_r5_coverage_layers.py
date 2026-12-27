"""R5.2-R5.5: three-layer coverage, identity gating, honest empty states, and
target-only gain (harness/runtime growth excluded).
"""
from __future__ import annotations

from vulnagent.research.coverage_layers import (
    CoverageIdentity,
    CoverageState,
    recompute_layers,
    recompute_round_layers,
    target_coverage_gain,
)

HARNESS = frozenset({"mujs_fuzzer.c"})
ROOTS = frozenset({"src/"})


def _ok_blob(*, build="b1", observed=("muijs_parse",)):
    detail = [
        {"name": "LLVMFuzzerTestOneInput", "filename": "/workspace/src/mujs_fuzzer.c"},
    ]
    for name in observed:
        detail.append({"name": name, "filename": f"/workspace/src/{name}.c"})
    return {
        "status": "ok",
        "instrumented": ["LLVMFuzzerTestOneInput", "muijs_parse", "jsA_dump", "printf"],
        "observed": list(observed) + ["LLVMFuzzerTestOneInput"],
        "observed_detail": detail,
        "identity": {
            "build_hash": build,
            "source_hash": "src1",
            "binary_hash": f"bin-{build}",
            "harness_hash": "h1",
            "corpus_id": "c1",
        },
    }


class TestThreeLayers:
    def test_layers_split(self) -> None:
        layers = recompute_layers(
            _ok_blob(observed=("muijs_parse",)),
            static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        assert layers.status == CoverageState.OK
        assert len(layers.instrumented_universe) == 4
        assert layers.static_reachable == {"muijs_parse", "jsA_dump"}
        # target denominator is the static-reachable set only.
        assert layers.target_coverage_rate == 0.5
        assert layers.target_reachable_hit == {"muijs_parse"}
        # harness wrapper is not counted as target.
        assert "LLVMFuzzerTestOneInput" in layers.harness_observed
        assert layers.target_effectively_tested

    def test_unjoined_static_symbol_is_unknown_not_zero_coverage(self) -> None:
        layers = recompute_layers(
            _ok_blob(observed=("muijs_parse",)),
            static_reachable={"program_index.muijs_parse"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )

        assert layers.target_effectively_tested is True
        assert layers.target_observed == {"muijs_parse"}
        assert layers.target_coverage_rate is None
        assert layers.reachable_but_not_observed is None

    def test_rate_uses_only_static_functions_in_current_binary(self) -> None:
        layers = recompute_layers(
            _ok_blob(observed=("muijs_parse",)),
            static_reachable={"muijs_parse", "jsA_dump", "not_in_binary"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )

        assert layers.target_coverage_rate == 0.5
        assert layers.reachable_but_not_observed == {"jsA_dump"}

    def test_missing_layer_is_unavailable_not_zero(self) -> None:
        layers = recompute_layers(
            {"status": "unavailable"}, static_reachable={"muijs_parse"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        assert layers.status == CoverageState.UNAVAILABLE
        assert layers.dynamic_observed == frozenset()
        assert not layers.is_known_zero
        assert layers.target_effectively_tested is None
        unavailable = layers.to_dict()
        assert unavailable["target_effectively_tested"] is None
        assert unavailable["counts"]["dynamic_observed"] is None
        assert unavailable["reachable_not_observed"] is None
        # unknown is never reported as a coverage rate.
        assert layers.target_coverage_rate is None


class TestEmptyAndCorrupt:
    def test_empty_blob_not_ok(self) -> None:
        layers = recompute_layers(
            {}, static_reachable={"a"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        assert layers.status == CoverageState.UNAVAILABLE
        assert layers.reason

    def test_non_dict_is_error(self) -> None:
        layers = recompute_layers(
            "not json", static_reachable={"a"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        assert layers.status == CoverageState.ERROR

    def test_ok_but_malformed_instrumented_is_error(self) -> None:
        layers = recompute_layers(
            {"status": "ok", "instrumented": "oops"},
            static_reachable={"a"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        assert layers.status == CoverageState.ERROR

    def test_measured_zero_is_ok(self) -> None:
        layers = recompute_layers(
            {"status": "ok", "instrumented": ["a"], "observed": [], "observed_detail": []},
            static_reachable={"a"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        assert layers.status == CoverageState.OK
        assert layers.is_known_zero


class TestIdentityGating:
    def test_same_build_comparable(self) -> None:
        ident = CoverageIdentity(build_hash="b1", source_hash="src1", binary_hash="bin-b1")
        layers = recompute_round_layers(
            _ok_blob(build="b1"), static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
            expected_identity=ident,
        )
        assert layers.status == CoverageState.OK

    def test_cross_build_rejected(self) -> None:
        ident = CoverageIdentity(build_hash="b2", source_hash="src1", binary_hash="bin-b2")
        layers = recompute_round_layers(
            _ok_blob(build="b1"), static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
            expected_identity=ident,
        )
        assert layers.status == CoverageState.ERROR
        assert "identity" in layers.reason or "build" in layers.reason

    def test_missing_identity_refused_when_expected(self) -> None:
        blob = _ok_blob()
        blob["identity"] = {"build_hash": "", "source_hash": "", "binary_hash": ""}
        layers = recompute_round_layers(
            blob, static_reachable={"muijs_parse"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
            expected_identity=CoverageIdentity(build_hash="b1", source_hash="s1", binary_hash="bin"),
        )
        assert layers.status == CoverageState.ERROR


class TestTargetGain:
    def test_harness_growth_not_credited(self) -> None:
        before = recompute_layers(
            _ok_blob(observed=("muijs_parse",)),
            static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        # after round: jsA_dump (target) newly hit, plus the harness wrapper.
        after = recompute_layers(
            _ok_blob(observed=("muijs_parse", "jsA_dump")),
            static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        gain = target_coverage_gain(before, after)
        assert gain == {"jsA_dump"}  # only the new target function

    def test_runtime_function_not_credited(self) -> None:
        # A runtime function file outside target roots is routed to harness bucket.
        blob_before = _ok_blob(observed=("muijs_parse",))
        blob_after = _ok_blob(observed=("muijs_parse",))
        # Add a sanitizer-runtime symbol living outside src/ to the after blob.
        blob_after["observed_detail"].append(
            {"name": "__asan_memcpy", "filename": "/usr/lib/clang/asan/rt.c"}
        )
        blob_after["instrumented"].append("__asan_memcpy")
        blob_after["observed"].append("__asan_memcpy")
        before = recompute_layers(
            blob_before, static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        after = recompute_layers(
            blob_after, static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        # runtime growth must not appear in target_observed.
        assert "__asan_memcpy" not in after.target_observed
        gain = target_coverage_gain(before, after)
        assert gain == frozenset()

    def test_gain_empty_when_not_ok(self) -> None:
        before = recompute_layers(
            {"status": "unavailable"}, static_reachable={"a"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        after = recompute_layers(
            _ok_blob(observed=("muijs_parse",)),
            static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
        )
        assert target_coverage_gain(before, after) == frozenset()
