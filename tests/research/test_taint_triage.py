"""AUD-21 read-tier triage: fixed rules, read-only, fail-closed.

These tests pin the properties that decide whether the lead set can be trusted:

* the projection is untouched (triage only classifies);
* ``redundant_fanout`` folds by (source identity, sink location) and every
  folded path names its representative;
* ``deep_global_chain`` demotes only read-tier low-confidence paths at >=8
  edges, and a location is demoted only when *every* its path is demoted;
* a same-function short read (the C case shape) stays a lead;
* a non-``path_found`` summary yields ``not_applicable``, never "0 lead";
* the review sample is bounded and recomputable from the digest.
"""

from __future__ import annotations

from vulnagent.research.taint import (
    SinkRef,
    TaintPath,
    TaintSource,
    TaintSummary,
    TaintStep,
)
from vulnagent.research.taint_triage import (
    DEEP_CHAIN_MIN_EDGES,
    MAX_TRIAGE_SUPPRESSED_PER_REASON,
    REASON_DEEP_GLOBAL_CHAIN,
    REASON_REDUNDANT_FANOUT,
    STATUS_NOT_APPLICABLE,
    STATUS_TRIAGED,
    STATUS_TRIAGED_PARTIAL,
    triage_taint_paths,
)


def _path(
    path_id: str,
    *,
    source_name: str = "a",
    source_function: str = "format.parse",
    tier: str = "read",
    subtype: str = "array_index_read",
    line: int = 40,
    function: str = "format.decode",
    path_len: int = 2,
    confidence: str = "medium",
    field: str = "data[i]",
    source_kind: str = "entry_param_buffer",
) -> TaintPath:
    return TaintPath(
        path_id=path_id,
        source=TaintSource(
            kind=source_kind, name=source_name,
            function=source_function, file="format.c", line=10,
            callsite_id="cs-entry", trust_level="low",
        ),
        sink=SinkRef(
            callsite_id=f"index:format.c:{line}:{function}:7",
            sink_name="array_index_read", tier=tier, subtype=subtype,
            cwe="CWE-125", file="format.c", line=line, function=function,
            driven_by="indexed_load", field=field,
        ),
        steps=(
            TaintStep(
                kind="source", function=source_function, file="format.c",
                line=10, expression="a", via_global=False,
            ),
            TaintStep(
                kind="index_read", function=function, file="format.c",
                line=line, expression=field, via_global=False,
            ),
        ),
        path_len=path_len, confidence=confidence, control_status="unknown",
    )


def _summary(*paths: TaintPath, status: str = "path_found", truncated: bool = False) -> TaintSummary:
    return TaintSummary(
        status=status,
        taint_digest="d" * 64,
        index_digest="i" * 64,
        paths=tuple(paths),
        truncated=truncated,
    )


def test_triage_is_read_only() -> None:
    summary = _summary(_path("p1"), _path("p2", line=41))
    report = triage_taint_paths(summary)

    assert summary.paths == (_path("p1"), _path("p2", line=41))
    assert report.total_paths == 2
    assert report.total_paths == len(summary.paths)
    assert report.lead_path_count + report.suppressed_path_count == report.total_paths


def test_redundant_fanout_folds_and_names_the_representative() -> None:
    summary = _summary(
        _path("p3", path_len=4),
        _path("p1", path_len=2),
        _path("p2", path_len=3),
    )
    report = triage_taint_paths(summary)

    assert report.status == STATUS_TRIAGED
    assert report.by_reason == {REASON_REDUNDANT_FANOUT: 2, REASON_DEEP_GLOBAL_CHAIN: 0}
    assert report.location_count == 1
    assert report.lead_location_count == 1
    lead = report.leads[0]
    # Deterministic representative: lowest path_len, then path_id.
    assert lead.representative_path_id == "p1"
    assert lead.path_count == 3
    assert lead.suppressed_path_count == 2
    assert lead.source_count == 1
    # Every folded path keeps its id, and that id is not the representative.
    folded = [row for row in report.suppressed if row.reason == REASON_REDUNDANT_FANOUT]
    assert {row.path_id for row in folded} <= {"p2", "p3"}


def test_distinct_sources_are_distinct_leads() -> None:
    summary = _summary(
        _path("p1", source_name="a"),
        _path("p2", source_name="b"),
    )
    report = triage_taint_paths(summary)

    lead = report.leads[0]
    assert lead.source_count == 2
    assert lead.suppressed_path_count == 0
    assert report.by_reason[REASON_REDUNDANT_FANOUT] == 0


def test_same_function_short_read_stays_a_lead() -> None:
    """C-shape regression: path_len=0 / same function must never be suppressed."""

    summary = _summary(
        _path(
            "679fcba9bdeab8ad",
            source_function="impl.convert",
            function="impl.convert",
            path_len=0,
            field="it_write[-1]",
        )
    )
    report = triage_taint_paths(summary)

    assert report.status == STATUS_TRIAGED
    assert report.lead_location_count == 1
    assert report.leads[0].representative_path_id == "679fcba9bdeab8ad"
    assert report.by_reason == {REASON_REDUNDANT_FANOUT: 0, REASON_DEEP_GLOBAL_CHAIN: 0}


def test_deep_global_chain_needs_read_low_and_eight_edges() -> None:
    deep = _path("deep", path_len=DEEP_CHAIN_MIN_EDGES, confidence="low")
    seven = _path("seven", path_len=DEEP_CHAIN_MIN_EDGES - 1, confidence="low", line=41)
    medium = _path("medium", path_len=DEEP_CHAIN_MIN_EDGES, confidence="medium", line=42)
    write = _path(
        "write", tier="write", subtype="array_index_write",
        path_len=DEEP_CHAIN_MIN_EDGES, confidence="low", line=43,
    )
    report = triage_taint_paths(_summary(deep, seven, medium, write))

    assert report.status == STATUS_TRIAGED
    assert report.by_reason == {REASON_REDUNDANT_FANOUT: 0, REASON_DEEP_GLOBAL_CHAIN: 1}
    assert {row.path_id for row in report.suppressed} == {"deep"}
    assert all(row.reason == REASON_DEEP_GLOBAL_CHAIN for row in report.suppressed)
    # Four different locations: three leads (seven/medium/write), one demoted.
    assert report.lead_location_count == 3
    assert report.demoted_location_count == 1


def test_location_is_demoted_only_when_every_path_is() -> None:
    summary = _summary(
        _path("d1", path_len=DEEP_CHAIN_MIN_EDGES, confidence="low"),
        _path("d2", path_len=DEEP_CHAIN_MIN_EDGES + 1, confidence="low", source_name="b"),
        _path("d3", path_len=2, line=41),
    )
    report = triage_taint_paths(summary)

    assert report.demoted_location_count == 1
    assert report.lead_location_count == 1
    assert report.demoted_locations[0].line == 40
    assert report.demoted_locations[0].reason == REASON_DEEP_GLOBAL_CHAIN
    # The shallow path at the other location is still visible.
    assert report.leads[0].line == 41


def test_non_path_found_summary_is_not_applicable() -> None:
    report = triage_taint_paths(_summary(status="budget_exhausted"))

    assert report.status == STATUS_NOT_APPLICABLE
    assert report.reason == "budget_exhausted"
    assert report.leads == ()
    assert report.lead_location_count == 0
    assert report.by_reason == {REASON_REDUNDANT_FANOUT: 0, REASON_DEEP_GLOBAL_CHAIN: 0}


def test_truncated_summary_is_marked_partial() -> None:
    report = triage_taint_paths(_summary(_path("p1"), truncated=True))

    assert report.status == STATUS_TRIAGED_PARTIAL
    assert report.total_paths == 1


def test_review_sample_is_bounded_and_recomputable() -> None:
    paths = tuple(
        _path(f"p{index:03d}", path_len=index % 5) for index in range(60)
    )
    report = triage_taint_paths(_summary(*paths))

    assert len(report.suppressed) == MAX_TRIAGE_SUPPRESSED_PER_REASON
    assert all(row.reason == REASON_REDUNDANT_FANOUT for row in report.suppressed)
    assert report.by_reason[REASON_REDUNDANT_FANOUT] == 59
    again = triage_taint_paths(_summary(*paths))
    assert [row.path_id for row in report.suppressed] == [
        row.path_id for row in again.suppressed
    ]


def test_every_folded_row_names_a_visible_representative() -> None:
    """Mechanical false-suppression check: no folded path loses its source."""

    paths = tuple(
        _path(f"p{index:02d}", source_name=f"s{index % 3}", path_len=index % 4)
        for index in range(12)
    )
    report = triage_taint_paths(_summary(*paths))
    leads = {
        (lead.file, lead.line, lead.function, lead.subtype): lead
        for lead in report.leads
    }

    folded = [row for row in report.suppressed if row.reason == REASON_REDUNDANT_FANOUT]
    assert len(folded) == 9
    for row in folded:
        lead = leads[(row.file, row.line, row.function, row.subtype)]
        assert f"{row.source_function}:{row.source_name}" in lead.sources


def test_leads_sort_write_first_then_source_count() -> None:
    summary = _summary(
        _path("r1", tier="read", line=50),
        _path("w1", tier="write", subtype="array_index_write", line=51),
    )
    report = triage_taint_paths(summary)

    assert [lead.tier for lead in report.leads] == ["write", "read"]
    assert report.total_paths == 2
    assert report.lead_path_count == 2


# --------------------------------------------------------------------------- #
# AUD-22: reproducible ordering (no suppression changes)
# --------------------------------------------------------------------------- #


def _path_with_steps(path_id: str, functions: tuple[str, ...], **kwargs: object) -> TaintPath:
    base = _path(path_id, **kwargs)
    steps = tuple(
        TaintStep(
            kind="source" if index == 0 else "index_read",
            function=function,
            file="format.c",
            line=10 + index,
            expression="a",
            via_global=False,
        )
        for index, function in enumerate(functions)
    )
    return TaintPath(
        path_id=base.path_id,
        source=base.source,
        sink=base.sink,
        steps=steps,
        path_len=base.path_len,
        confidence=base.confidence,
        control_status=base.control_status,
    )


def test_cross_function_edges_counts_transitions_only() -> None:
    from vulnagent.research.taint_triage import cross_function_edges

    same = _path_with_steps("same", ("format.decode", "format.decode"))
    one_hop = _path_with_steps("hop1", ("format.read", "format.decode", "format.decode"))
    two_hops = _path_with_steps(
        "hop2", ("format.header", "format.read", "format.decode", "format.decode")
    )

    assert cross_function_edges(same) == 0
    assert cross_function_edges(one_hop) == 1
    assert cross_function_edges(two_hops) == 2


def test_ranking_key_is_complete_and_reproducible() -> None:
    from vulnagent.research.taint_triage import (
        DANGER_RANK,
        RANKING_KEY_FIELDS,
        SOURCE_RANK,
    )

    assert RANKING_KEY_FIELDS == (
        "tier_rank",
        "danger_rank",
        "source_rank",
        "min_cross_function_edges",
        "-source_count",
        "min_path_len",
        "file",
        "line",
        "function",
        "subtype",
        "tier",
    )
    assert DANGER_RANK["read"] == {
        "array_index_read": 0, "macro_read": 1, "lib_read": 2,
    }
    assert SOURCE_RANK == {"entry_param_length": 0, "entry_param_buffer": 1}

    paths = (
        _path("p1", line=44),
        _path("p2", line=41),
        _path("p3", line=43, tier="write", subtype="array_index_write"),
        _path("p4", line=42),
    )
    first = triage_taint_paths(_summary(*paths))
    second = triage_taint_paths(_summary(*reversed(paths)))

    assert [lead.rank for lead in first.leads] == [1, 2, 3, 4]
    # Same digest + same set -> same order regardless of input order.
    assert [(lead.rank, lead.line) for lead in first.leads] == [
        (lead.rank, lead.line) for lead in second.leads
    ]
    # The documented key really is non-decreasing over the emitted order.
    keys = [
        (
            0 if lead.tier == "write" else 3,
            lead.danger_rank,
            lead.source_rank,
            lead.min_cross_function_edges,
            -lead.source_count,
            lead.min_path_len,
            lead.file,
            lead.line,
            lead.function,
            lead.subtype,
            lead.tier,
        )
        for lead in first.leads
    ]
    assert keys == sorted(keys)


def test_ranking_does_not_change_the_location_set() -> None:
    paths = (
        _path("p1", line=40, source_name="a"),
        _path("p2", line=40, source_name="b"),
        _path("p3", line=41),
        _path("p4", line=42, tier="write", subtype="array_index_write"),
    )
    report = triage_taint_paths(_summary(*paths))

    locations = {
        (lead.file, lead.line, lead.function, lead.subtype, lead.tier)
        for lead in report.leads
    }
    assert len(locations) == report.lead_location_count == 3
    assert report.lead_path_count + report.suppressed_path_count == report.total_paths


def test_ranking_prefers_index_reads_over_lib_reads() -> None:
    index_read = _path("idx", line=51, subtype="array_index_read")
    lib_read = _path("lib", line=40, subtype="lib_read")
    report = triage_taint_paths(_summary(lib_read, index_read))

    assert report.leads[0].subtype == "array_index_read"
    assert [lead.rank for lead in report.leads] == [1, 2]


def test_ranking_prefers_length_source_over_buffer_source() -> None:
    length_source = _path(
        "len", line=41, source_name="n", source_kind="entry_param_length",
    )
    buffer_source = _path("buf", line=40, source_name="b")
    report = triage_taint_paths(_summary(buffer_source, length_source))

    assert [lead.line for lead in report.leads] == [41, 40]
    assert report.leads[0].source_rank == 0
    assert report.leads[1].source_rank == 1
    assert report.leads[0].source_kinds == ("entry_param_length",)


