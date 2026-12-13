"""Wave L2: real coverage parsing and deterministic frontier ranking."""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.coverage_frontier import (
    extract_covered_lines,
    find_shortest_reaching_seed,
    parse_print_coverage,
    rank_frontier_branches,
)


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


def test_shortest_reaching_seed_uses_only_declared_hits() -> None:
    seeds = {
        "long-seed-aaaaaaaaaa": ["src/a.c:3", "src/a.c:4"],
        "tiny": [("src/a.c", 3)],
        "other": ["src/a.c:2"],
    }
    assert find_shortest_reaching_seed(seeds, "src/a.c:3") == ("tiny", 4)
    assert find_shortest_reaching_seed(seeds, "src/a.c:99") is None
