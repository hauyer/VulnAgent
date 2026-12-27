"""AUD-15 T3: taint summary core (parameter -> direct sink / return).

Scoped to the skeleton: DTOs, ``taint_digest`` and the per-function direct
summary built from ``ProgramIndex.source_facts``. No cross-procedure
substitution, paths, stage or candidate projection yet.
"""

from __future__ import annotations

from vulnagent.research.program_index import (
    ProgramIndex,
    SourceFunctionRange,
    index_digest,
)
from vulnagent.research.target_ref import CallSiteRegistry, TargetRef
from vulnagent.research.taint import (
    REASON_FUNCTION_IDENTITY_MISSING,
    REASON_NATIVE_FACTS_UNAVAILABLE,
    TaintCaps,
    build_taint_summary,
)

_FILE = "parser.c"
_FUNCTION = "parse"


def _target_ref(*, line: int = 4, callee: str = "memcpy", sid: str = "cs-memcpy") -> TargetRef:
    return TargetRef(
        source_location=f"{_FILE}:{line}:5",
        stable_callsite_id=sid,
        enclosing_function=_FUNCTION,
        callee_name=callee,
        file=_FILE,
        line=line,
        column=5,
        file_hash="hash-1",
        source_snapshot_id="snap-1",
    )


def _parameter(name: str, position: int, *, file_hash: str = "hash-1") -> dict:
    return {
        "kind": "parameter",
        "name": name,
        "parameter_position": position,
        "line": 1,
        "column": 0,
        "function": _FUNCTION,
        "qualified_function": _FUNCTION,
        "file": _FILE,
        "file_hash": file_hash,
        "language": "c",
    }


def _parse_facts(*, file_hash: str = "hash-1") -> tuple[dict, ...]:
    """``parse(uint8_t *out, size_t n, const uint8_t *in, size_t off)``."""

    base = {
        "function": _FUNCTION,
        "qualified_function": _FUNCTION,
        "file": _FILE,
        "file_hash": file_hash,
        "language": "c",
    }
    return (
        _parameter("out", 0, file_hash=file_hash),
        _parameter("n", 1, file_hash=file_hash),
        _parameter("in", 2, file_hash=file_hash),
        _parameter("off", 3, file_hash=file_hash),
        {
            **base,
            "kind": "call",
            "callee": "memcpy",
            "arguments": ["out", "in", "n"],
            "argument_identifiers": [["out"], ["in"], ["n"]],
            "assigned_to": [],
            "line": 4,
            "end_line": 4,
            "column": 4,
            "text": "memcpy(out, in, n)",
        },
        {
            **base,
            "kind": "return",
            "expression": "in + off",
            "expression_identifiers": ["in", "off"],
            "line": 5,
            "end_line": 5,
            "column": 4,
            "text": "return in + off",
        },
    )


def _index(
    facts: tuple[dict, ...],
    *,
    parser: str = "tree_sitter",
    call_sites: tuple[TargetRef, ...] | None = None,
    function_ranges: tuple[SourceFunctionRange, ...] | None = None,
) -> ProgramIndex:
    return ProgramIndex(
        source_snapshot_id="snap-1",
        registry=CallSiteRegistry(),
        declared_entries=(),
        call_sites=(_target_ref(),) if call_sites is None else call_sites,
        parser=parser,
        function_ranges=(
            (
                SourceFunctionRange(
                    name=_FUNCTION,
                    qualified_name=_FUNCTION,
                    kind="function",
                    file=_FILE,
                    line_start=1,
                    line_end=6,
                    file_hash="hash-1",
                ),
            )
            if function_ranges is None
            else function_ranges
        ),
        source_facts=facts,
    )


class TestDirectSummary:
    def test_parameter_to_sink_uses_danger_indices_and_tier_buckets(self) -> None:
        summary = build_taint_summary(_index(_parse_facts()))

        fs = summary.summary_table[_FUNCTION]
        # memcpy dst (arg 0) is parameter 0 and belongs to the write bucket.
        assert (0, "cs-memcpy", "write") in fs.param_to_sinks
        # memcpy src (arg 1) is parameter 2 and is only a read lead.
        assert (2, "cs-memcpy", "read") in fs.param_to_sinks
        # The length argument (arg 2 -> parameter 1) is not a danger index here.
        assert not any(entry[0] == 1 for entry in fs.param_to_sinks)
        assert fs.direct_sinks == ("cs-memcpy",)

    def test_parameter_to_return(self) -> None:
        summary = build_taint_summary(_index(_parse_facts()))

        fs = summary.summary_table[_FUNCTION]
        assert (2, "value") in fs.param_to_return
        assert (3, "value") in fs.param_to_return
        assert fs.file == _FILE
        assert fs.file_hash == "hash-1"
        assert fs.completeness == "complete"
        assert fs.reasons == ()

    def test_open_ended_sink_extends_to_all_output_arguments(self) -> None:
        facts = (
            _parameter("buf", 0),
            {
                "kind": "call",
                "callee": "scanf",
                "function": _FUNCTION,
                "qualified_function": _FUNCTION,
                "file": _FILE,
                "file_hash": "hash-1",
                "arguments": ["%s", "buf"],
                "argument_identifiers": [[], ["buf"]],
                "assigned_to": [],
                "line": 4,
                "column": 4,
            },
        )
        index = _index(
            facts,
            call_sites=(_target_ref(callee="scanf", sid="cs-scanf"),),
        )

        fs = build_taint_summary(index).summary_table[_FUNCTION]
        assert (0, "cs-scanf", "write") in fs.param_to_sinks

    def test_unmatched_call_does_not_invent_a_callsite(self) -> None:
        index = _index(_parse_facts(), call_sites=())

        fs = build_taint_summary(index).summary_table[_FUNCTION]
        assert fs.param_to_sinks == ()
        assert fs.direct_sinks == ()


class TestDigest:
    def test_digest_is_stable_for_identical_input(self) -> None:
        first = build_taint_summary(_index(_parse_facts()))
        second = build_taint_summary(_index(_parse_facts()))

        assert first.taint_digest == second.taint_digest
        assert first.index_digest == index_digest(_index(_parse_facts()))

    def test_digest_changes_with_caps_and_identity(self) -> None:
        base = build_taint_summary(_index(_parse_facts())).taint_digest
        other_caps = build_taint_summary(
            _index(_parse_facts()), caps=TaintCaps(max_total_paths=1)
        ).taint_digest
        other_hash = build_taint_summary(
            _index(
                _parse_facts(file_hash="hash-2"),
                function_ranges=(
                    SourceFunctionRange(
                        name=_FUNCTION,
                        qualified_name=_FUNCTION,
                        kind="function",
                        file=_FILE,
                        line_start=1,
                        line_end=6,
                        file_hash="hash-2",
                    ),
                ),
            )
        ).taint_digest

        assert base != other_caps
        assert base != other_hash


class TestFailureModes:
    def test_missing_file_hash_marks_partial(self) -> None:
        summary = build_taint_summary(_index(_parse_facts(file_hash="")))

        fs = summary.summary_table[_FUNCTION]
        assert fs.completeness == "partial"
        assert REASON_FUNCTION_IDENTITY_MISSING in fs.reasons
        assert summary.reason == REASON_FUNCTION_IDENTITY_MISSING

    def test_regex_parser_is_unavailable(self) -> None:
        summary = build_taint_summary(_index(_parse_facts(), parser="regex-static-v2"))

        assert summary.status == "unavailable"
        assert summary.reason == REASON_NATIVE_FACTS_UNAVAILABLE
        assert summary.summary_table == {}

    def test_no_facts_is_unavailable(self) -> None:
        summary = build_taint_summary(_index(()))

        assert summary.status == "unavailable"
        assert summary.reason == REASON_NATIVE_FACTS_UNAVAILABLE
        assert summary.paths == ()
