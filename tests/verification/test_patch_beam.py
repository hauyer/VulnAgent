from __future__ import annotations

from pathlib import Path

from vulnagent.verification.patch_beam import (
    PatchBeamCandidate,
    PatchBeamEngine,
    PatchBeamEvaluation,
    classify_root_cause_scope,
    orthogonal_strategies,
)


def test_root_cause_scope_prefers_upstream_location() -> None:
    scope = classify_root_cause_scope(
        Path("."),
        fault_location="harness",
        harness_files=("fuzz/target.c",),
    )
    assert scope.scope == "harness"
    assert scope.fault_in_harness is True


def test_root_cause_scope_identifies_harness_stack_frame() -> None:
    log = (
        "==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "    #0 0x501234 in fuzz_target /src/fuzz/fuzz_target.c:12:5\n"
        "    #1 0x501999 in parse_packet /src/lib/parser.c:44:3\n"
    )
    scope = classify_root_cause_scope(Path("."), crash_log=log)
    assert scope.scope == "harness"
    assert scope.fault_symbol == "fuzz_target"
    assert scope.fault_file == "/src/fuzz/fuzz_target.c"


def test_root_cause_scope_identifies_library_symbol_with_graph(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "parser.c").write_text(
        "int parse_packet(const char *s) {\n  char buf[4];\n  return s[0];\n}\n",
        encoding="utf-8",
    )
    log = (
        "==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "    #0 0x501234 in parse_packet /opt/build/src/parser.c:12:5\n"
    )
    scope = classify_root_cause_scope(tmp_path, crash_log=log)
    assert scope.scope == "library"
    assert scope.fault_symbol == "parse_packet"


def test_root_cause_scope_unknown_without_evidence(tmp_path: Path) -> None:
    scope = classify_root_cause_scope(tmp_path)
    assert scope.scope == "unknown"


def test_orthogonal_strategies_have_two_distinct_branches() -> None:
    leak = orthogonal_strategies(failure_kind="leak")
    assert [branch.name for branch in leak] == [
        "lsan_ownership_lifetime",
        "entry_boundary_validation",
    ]
    collapsed = orthogonal_strategies(failure_kind="coverage_collapsed")
    assert len(collapsed) == 2
    assert collapsed[0].name != collapsed[1].name


def test_beam_engine_finds_strict_verified_and_dedupes() -> None:
    initial = PatchBeamCandidate(diff_text="diff --git a/x b/x\n", strategy="initial")
    calls: list[str] = []

    def generate(parent, branch, round_idx):
        calls.append(f"{round_idx}:{branch.name}")
        if branch.name == "lsan_ownership_lifetime":
            return [PatchBeamCandidate(
                diff_text=f"{parent.diff_text}# ownership\n".replace("\\n", "\n"),
                strategy=branch.name,
            )]
        return [
            PatchBeamCandidate(
                diff_text=f"{parent.diff_text}# boundary\n".replace("\\n", "\n"),
                strategy=branch.name,
            ),
            PatchBeamCandidate(diff_text=initial.diff_text, strategy=branch.name),
        ]

    def evaluate(candidate):
        first = "ownership" in candidate.diff_text
        return PatchBeamEvaluation(
            applied=True,
            verified=True,
            strict_verified=first,
            poc_cleared=first,
            leak_clean=first,
            stress_clean=first,
            variant_crashes=0 if first else 2,
            build_sha256="b" * 64 if first else "a" * 64,
        )

    engine = PatchBeamEngine(beam_width=2, max_rounds=2)
    result = engine.search(
        initial_candidates=[initial],
        generate=generate,
        evaluate=evaluate,
        strategies=orthogonal_strategies(failure_kind="leak"),
    )
    assert result.strict_verified is True
    assert result.best is not None
    assert "ownership" in result.best.diff_text
    assert result.duplicate_patches >= 1
    assert result.seen_patches == 3
    assert result.best_evaluation is not None
    assert result.best_evaluation.strict_verified is True
    assert any(entry["strategy"] == "lsan_ownership_lifetime" for entry in result.trace)


def test_beam_engine_accepts_mapping_evaluation_and_ranks_conservatively() -> None:
    initial = PatchBeamCandidate(diff_text="patch-a\n")

    def evaluate(candidate):
        return {
            "applied": True,
            "verified": True,
            "strict_verified": False,
            "poc_cleared": True,
            "stress_clean": True,
            "ft_collapsed": False,
            "variant_crashes": 0,
            "patched_build_sha256": "c" * 64,
        }

    result = PatchBeamEngine(beam_width=2, max_rounds=1).search(
        initial_candidates=[initial],
        generate=lambda parent, branch, idx: [],
        evaluate=evaluate,
    )
    assert result.best_evaluation is not None
    assert result.best_evaluation.verified is True
    assert result.strict_verified is False
    assert result.trace and result.trace[0]["poc_cleared"] is True