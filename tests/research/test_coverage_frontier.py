"""Wave L2: real coverage parsing and deterministic frontier ranking."""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.coverage_frontier import (
    ContainerSymbolizer,
    FrontierBudgetGovernor,
    build_print_coverage_cmd,
    extract_covered_lines,
    find_shortest_reaching_seed,
    llvm_cov_coverage_delta,
    parse_llvm_cov_export,
    parse_print_coverage,
    rank_frontier_branches,
    rank_frontier_from_llvm_cov,
    verify_frontier_delta,
)
from vulnagent.sandbox.warm_arvo_container import LLVMCovResult


def test_parse_and_map_coverage_does_not_invent_unmapped_lines() -> None:
    text = "COVERED_PC: 0x10\nCOVERED_FUNC: decrypt\nCOVERED_PC: 0xdead\n"
    assert parse_print_coverage(text) == [
        ("COVERED_PC", "0x10"), ("COVERED_FUNC", "decrypt"), ("COVERED_PC", "0xdead")]
    mapped = extract_covered_lines(
        text,
        lambda kind, value: {
            "0x10": [("src/a.c", 4), ("src/a.c", 5)],
            "decrypt": [("src/a.c", 9)],
        }.get(value),
    )
    assert mapped == {"src/a.c:4": 1, "src/a.c:5": 1, "src/a.c:9": 1}


def test_real_libfuzzer_stats_line_keeps_trailing_source_location() -> None:
    text = (
        "COVERED_FUNC: hits: 2 edges: 5/420 tinygltf::TinyGLTF::LoadFromString(...) "
        "/src/tinygltf/tiny_gltf.h:5452\n"
        "UNCOVERED_FUNC: hits: 0 edges: 0/1 stbi_failure_reason /src/stb_image.h:876\n"
    )
    assert parse_print_coverage(text) == [
        ("COVERED_FUNC", "/src/tinygltf/tiny_gltf.h:5452"),
    ]
    mapped = extract_covered_lines(
        text,
        lambda kind, value: [(value.rsplit(":", 1)[0], int(value.rsplit(":", 1)[1]))],
    )
    assert mapped == {"/src/tinygltf/tiny_gltf.h:5452": 1}


def test_rank_prefers_reached_guard_with_uncovered_sink_body(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "parser.c").write_text(
        "int parse(char *p) {\n"
        "    if (p[0] == 'M') {\n"
        "        if (p[1] == 'A' && p[2] == 'G') {\n"
        "            memcpy(dst, p, 8);\n"
        "        }\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    covered = {"parser.c:2": 1, "parser.c:3": 1}
    frontier = rank_frontier_branches(covered, source, top_n=5)
    assert frontier
    assert frontier[0].line == 3
    assert frontier[0].target_line >= 3
    assert "memcpy" in frontier[0].sink_hits
    assert frontier[0].score > 0


def test_unreached_guard_is_not_a_frontier(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "x.c").write_text(
        "int f(char *p) {\n    if (p[0]) {\n        sink(p);\n    }\n}\n",
        encoding="utf-8",
    )
    assert rank_frontier_branches({"src/x.c:1": 1}, source) == []


def test_llvm_cov_export_with_one_uncovered_arm_is_a_frontier(
        tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "parser.c").write_text(
        "int parse(char *p) {\n"
        "    if (p[0] == 'M') {\n"
        "        if (p[1] == 'A') {\n"
        "            memcpy(dst, p, 8);\n"
        "        }\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    payload = {
        "data": [{"files": [{
            "filename": "/src/demo/parser.c",
            "branches": [
                [2, 5, 2, 20, 1, 1, 0, 0, 4],
                [3, 9, 3, 20, 1, 0, 0, 0, 4],
                [5, 9, 5, 20, 1, 0, 0, 0, 4],
            ],
            "segments": [
                [2, 5, 1, True, True, False],
                [3, 9, 1, True, True, False],
                [4, 13, 0, True, True, False],
            ],
        }]}],
        "type": "llvm.coverage.json.export",
        "version": "2.0.1",
    }
    branches, lines = parse_llvm_cov_export(payload, source)
    assert len(branches) == 3
    assert lines["parser.c:3"] == 1
    frontier = rank_frontier_from_llvm_cov(payload, source, top_n=5)
    assert frontier
    assert frontier[0].file == "parser.c"
    assert frontier[0].line == 3
    assert frontier[0].condition.startswith("if (p[1]")
    assert "memcpy" in frontier[0].sink_hits


def test_llvm_cov_branch_with_both_arms_hit_is_not_a_frontier(
        tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "x.c").write_text(
        "int f(char *p) {\n    if (p[0]) { sink(p); }\n}\n",
        encoding="utf-8",
    )
    payload = {"data": [{"files": [{
        "filename": "/src/demo/x.c",
        "branches": [[2, 5, 2, 20, 3, 2, 0, 0, 4]],
        "segments": [[2, 5, 3, True, True, False]],
    }]}]}
    assert rank_frontier_from_llvm_cov(payload, source) == []


def test_shortest_reaching_seed_uses_only_declared_hits() -> None:
    seeds = {
        "long-seed-aaaaaaaaaa": ["src/a.c:3", "src/a.c:4"],
        "tiny": [("src/a.c", 3)],
        "other": ["src/a.c:2"],
    }
    assert find_shortest_reaching_seed(seeds, "src/a.c:3") == ("tiny", 4)
    assert find_shortest_reaching_seed(seeds, "src/a.c:99") is None


def test_coverage_command_is_offline_and_read_only(tmp_path: Path) -> None:
    command = build_print_coverage_cmd("n132/arvo:37575-vul", "/out/fuzzer", tmp_path)
    assert command[:4] == ["docker", "run", "--pull=never", "--rm"]
    assert "--network" in command and command[command.index("--network") + 1] == "none"
    assert any(item.endswith(":/corpus:ro") for item in command)
    assert "-print_coverage=1" in command[-1]


def test_frontier_delta_requires_real_before_zero_and_after_hit() -> None:
    flipped = verify_frontier_delta(
        {"a.c:10": 1}, {"a.c:10": 1, "a.c:11": 2}, "a.c:11")
    assert flipped["frontier_flipped"] is True
    assert flipped["new_edges"] == 1
    not_flipped = verify_frontier_delta({"a.c:11": 1}, {"a.c:11": 1}, "a.c:11")
    assert not_flipped["frontier_flipped"] is False


def test_budget_governor_switches_only_after_measured_plateau() -> None:
    governor = FrontierBudgetGovernor(plateau_seconds=50, min_gain_per_interval=1)
    first = governor.observe(10, 0)
    assert first["mode"] == "libfuzzer"
    growing = governor.observe(20, 10)
    assert growing["new_edges"] == 10
    assert growing["mode"] == "libfuzzer"
    stalled = governor.observe(20, 70)
    assert stalled["mode"] == "frontier_branch_flip"
    assert stalled["reason"] == "plateau"


def test_container_symbolizer_returns_status_not_fake_zero(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "x.c").write_text(
        "int f(char *p) {\n    if (p[0]) { sink(p); }\n}\n", encoding="utf-8")
    payload = {"data": [{"files": [{
        "filename": "/src/demo/x.c",
        "branches": [[2, 5, 2, 20, 1, 0, 0, 0, 4]],
        "segments": [[2, 5, 1, True, True, False]],
    }]}]}

    class FakeRuntime:
        def collect_llvm_coverage(self, *, timeout: float) -> LLVMCovResult:
            return LLVMCovResult(
                status="ok", report=payload, report_path="cov.json",
                profraw_bytes=12, restored_normal_build=True)

    symbolizer = ContainerSymbolizer(FakeRuntime(), source)
    collected = symbolizer.collect()
    assert collected["status"] == "ok"
    assert collected["branches"] == 1
    ranked = symbolizer.rank()
    assert ranked["status"] == "ok"
    assert ranked["frontiers"][0]["line"] == 2

    class FailedRuntime:
        def collect_llvm_coverage(self, *, timeout: float) -> LLVMCovResult:
            return LLVMCovResult(status="failed", error="build_failed")

    failed = ContainerSymbolizer(FailedRuntime(), source).rank()
    assert failed["status"] == "failed"
    assert failed["frontiers"] == []


def test_llvm_cov_coverage_delta_reports_only_real_probe_gain(
        tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "parser.c").write_text(
        "int parse(char *p) {\n"
        "    if (p[0]) { sink(p); }\n"
        "    if (p[1]) { sink2(p); }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    baseline = {"data": [{"files": [{
        "filename": "/src/demo/parser.c",
        "branches": [[2, 5, 2, 20, 1, 1, 0, 0, 4]],
        "segments": [[2, 5, 1, True, True, False]],
    }]}]}
    probe = {"data": [{"files": [{
        "filename": "/src/demo/parser.c",
        "branches": [
            [2, 5, 2, 20, 1, 1, 0, 0, 4],
            [3, 5, 3, 20, 1, 0, 0, 0, 4],
        ],
        "segments": [
            [2, 5, 1, True, True, False],
            [3, 5, 1, True, True, False],
        ],
    }]}]}
    delta = llvm_cov_coverage_delta(baseline, probe, source)
    assert delta["baseline_covered_lines"] == 1
    assert delta["probe_covered_lines"] == 2
    assert delta["lines_only_in_probe_count"] == 1
    assert delta["lines_only_in_probe_sample"] == ["parser.c:3"]
    assert delta["probe_reached_branch_sites"] == 2
    assert delta["branches_reached_only_in_probe_count"] == 1
    assert delta["baseline_one_side_missing_frontiers"] == 0
    assert delta["probe_one_side_missing_frontiers"] == 1
    assert delta["frontiers_only_in_probe_count"] == 1
    assert delta["frontiers_only_in_probe_sample"][0]["line"] == 3
    assert delta["ranked_frontiers_only_in_probe"]
