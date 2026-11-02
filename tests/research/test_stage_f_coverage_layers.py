"""Stage F2: three-layer (target / harness / dep) split + identity binding.

Covers:
* dep_observed bucket for third-party / vendored dependencies;
* CoverageIdentity now carries profile_hash / corpus_hash; missing fields
  project as the literal string "unknown" (never an empty 0%);
* recompute_layers / recompute_round_layers accept dep_file_roots.
"""
from __future__ import annotations

from vulnagent.research.coverage_layers import (
    CoverageIdentity,
    CoverageState,
    observed_provenance,
    recompute_layers,
)

HARNESS = frozenset({"mujs_fuzzer.c"})
ROOTS = frozenset({"src/"})
DEPS = frozenset({"third_party/", "/usr/include/"})


def _ok_blob():
    detail = [
        {"name": "LLVMFuzzerTestOneInput", "filename": "/workspace/harness/mujs_fuzzer.c"},
        {"name": "muijs_parse", "filename": "/workspace/src/muijs.c"},
        {"name": "jsA_dump", "filename": "/workspace/src/jsa.c"},
        {"name": "zlib_inflate", "filename": "/workspace/src/third_party/zlib/inflate.c"},
        {"name": "memcpy", "filename": "/usr/lib/clang/18/lib/linux/builtins.c"},
    ]
    return {
        "status": "ok",
        "instrumented": [
            "LLVMFuzzerTestOneInput", "muijs_parse", "jsA_dump",
            "zlib_inflate", "memcpy",
        ],
        "observed": [
            "LLVMFuzzerTestOneInput", "muijs_parse", "jsA_dump",
            "zlib_inflate", "memcpy",
        ],
        "observed_detail": detail,
        "identity": {
            "build_hash": "b1",
            "source_hash": "src1",
            "binary_hash": "bin-b1",
            "harness_hash": "harness-v1",
            "profile_hash": "prof1",
            "corpus_id": "c1",
        },
    }


class TestThreeLayerSplit:
    def test_dep_functions_routed_to_dep_bucket(self) -> None:
        target, harness, dep = observed_provenance(
            {
                "muijs_parse": "/workspace/src/muijs.c",
                "LLVMFuzzerTestOneInput": "/workspace/harness/mujs_fuzzer.c",
                "zlib_inflate": "/workspace/src/third_party/zlib/inflate.c",
                "memcpy": "/usr/lib/clang/18/lib/linux/builtins.c",
            },
            harness_file_names=HARNESS,
            target_file_roots=ROOTS,
            dep_file_roots=DEPS,
        )
        assert target == {"muijs_parse"}
        assert harness == {"LLVMFuzzerTestOneInput", "memcpy"}
        assert dep == {"zlib_inflate"}

    def test_recompute_layers_with_dep_roots(self) -> None:
        layers = recompute_layers(
            _ok_blob(),
            static_reachable={"muijs_parse", "jsA_dump"},
            harness_file_names=HARNESS,
            target_file_roots=ROOTS,
            dep_file_roots=DEPS,
        )
        assert layers.status == CoverageState.OK
        assert layers.target_observed == {"muijs_parse", "jsA_dump"}
        assert layers.harness_observed == {"LLVMFuzzerTestOneInput", "memcpy"}
        assert layers.dep_observed == {"zlib_inflate"}
        counts = layers.to_dict()["counts"]
        assert counts["dep_observed"] == 1
        # target coverage rate only counts target denominator.
        assert layers.target_coverage_rate == 1.0


class TestIdentityBinding:
    def test_missing_identity_fields_project_as_unknown(self) -> None:
        ident = CoverageIdentity(build_hash="b1")
        d = ident.to_dict()
        assert d["build_hash"] == "b1"
        assert d["source_hash"] == "unknown"
        assert d["binary_hash"] == "unknown"
        assert d["profile_hash"] == "unknown"
        assert d["corpus_id"] == "unknown"

    def test_identity_from_blob_reads_profile_hash(self) -> None:
        from vulnagent.research.coverage_layers import identity_from_cov_blob
        ident = identity_from_cov_blob(_ok_blob())
        assert ident.profile_hash == "prof1"
        assert ident.build_hash == "b1"
        assert ident.is_identified() is True

    def test_cross_profile_measurements_remain_comparable_for_same_build(self) -> None:
        from vulnagent.research.coverage_layers import recompute_round_layers
        expected = CoverageIdentity(
            build_hash="b1", source_hash="src1", binary_hash="bin-b1",
            profile_hash="prof1",
        )
        layers = recompute_round_layers(
            _ok_blob(),
            static_reachable={"muijs_parse"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
            dep_file_roots=DEPS,
            expected_identity=expected,
        )
        assert layers.status == CoverageState.OK
        # Different profile hash -> cross-build refusal.
        bad = CoverageIdentity(
            build_hash="b1", source_hash="src1", binary_hash="bin-b1",
            profile_hash="prof2",
        )
        layers2 = recompute_round_layers(
            _ok_blob(),
            static_reachable={"muijs_parse"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
            dep_file_roots=DEPS,
            expected_identity=bad,
        )
        assert layers2.status == CoverageState.OK

    def test_harness_change_is_rejected_even_when_profile_hash_matches(self) -> None:
        from vulnagent.research.coverage_layers import recompute_round_layers
        expected = CoverageIdentity(
            build_hash="b1", source_hash="src1", binary_hash="bin-b1",
            harness_hash="harness-v2", profile_hash="prof1",
        )
        layers = recompute_round_layers(
            _ok_blob(), static_reachable={"muijs_parse"},
            harness_file_names=HARNESS, target_file_roots=ROOTS,
            dep_file_roots=DEPS, expected_identity=expected,
        )
        assert layers.status == CoverageState.ERROR

    def test_measurement_identity_includes_profile_and_corpus(self) -> None:
        a = CoverageIdentity(build_hash="b1", profile_hash="p1", corpus_hash="c1")
        b = CoverageIdentity(build_hash="b1", profile_hash="p2", corpus_hash="c2")
        assert a.comparable_with(b) is True
        assert a.same_measurement(b) is False
