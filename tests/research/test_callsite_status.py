"""Coverage attribution must resolve declaration aliases without guessing collisions."""

from types import SimpleNamespace

from vulnagent.research.callsite_status import build_callsite_facts


def _index(*, entries, sites):
    return SimpleNamespace(entry_api_names=tuple(entries), call_sites=tuple(sites))


def _site(*, function, file="src/libx.c", line=6, callsite_id="cs-a"):
    return SimpleNamespace(
        enclosing_function=function,
        file=file,
        line=line,
        callee_name="memcpy",
        stable_callsite_id=callsite_id,
        path_resolved=True,
    )


def test_header_short_name_is_an_alias_of_a_unique_qualified_implementation():
    index = _index(
        entries=("x_parse_a",),
        sites=(_site(function="src.libx.x_parse_a"),),
    )

    fact = build_callsite_facts(
        index,
        static_reachable={"src.libx.x_parse_a"},
        observed={"x_parse_a"},
        coverage_state="ok",
    )[0]

    assert fact.declared is True
    assert fact.static_reachable is True
    assert fact.dynamic_hit is True
    assert fact.dynamic_precision == "function_hit"


def test_same_short_name_in_two_source_files_stays_ambiguous():
    index = _index(
        entries=("parse",),
        sites=(
            _site(function="parse", file="src/a.c", callsite_id="cs-a"),
            _site(function="parse", file="src/b.c", line=10, callsite_id="cs-b"),
        ),
    )

    facts = build_callsite_facts(
        index,
        static_reachable={"parse"},
        observed={"parse"},
        coverage_state="ok",
    )

    assert len(facts) == 2
    assert all(fact.declared is None for fact in facts)
    assert all(fact.dynamic_hit is None for fact in facts)
    assert all(fact.dynamic_precision == "ambiguous_symbol" for fact in facts)


def test_llvm_filename_disambiguates_same_short_name_across_source_files():
    index = _index(
        entries=("parse",),
        sites=(
            _site(function="parse", file="src/a.c", callsite_id="cs-a"),
            _site(function="parse", file="src/b.c", line=10, callsite_id="cs-b"),
        ),
    )

    facts = build_callsite_facts(
        index,
        static_reachable={"parse"},
        observed={"parse"},
        observed_detail=[{"name": "parse", "filename": "src/b.c"}],
        coverage_state="ok",
    )

    assert facts[0].dynamic_hit is False
    assert facts[1].dynamic_hit is True
    assert facts[1].dynamic_precision == "file_attributed_function_hit"


def test_llvm_basename_that_matches_multiple_files_stays_unknown():
    index = _index(
        entries=("parse",),
        sites=(
            _site(function="parse", file="src/a/parse.c", callsite_id="cs-a"),
            _site(function="parse", file="src/b/parse.c", line=10, callsite_id="cs-b"),
        ),
    )

    facts = build_callsite_facts(
        index,
        static_reachable={"parse"},
        observed={"parse"},
        observed_detail=[{"name": "parse", "filename": "parse.c"}],
        coverage_state="ok",
    )

    assert all(fact.dynamic_hit is None for fact in facts)
    assert all(fact.dynamic_precision == "ambiguous_symbol" for fact in facts)


def test_unavailable_coverage_remains_unknown_with_declaration_alias():
    index = _index(
        entries=("x_parse_a",),
        sites=(_site(function="src.libx.x_parse_a"),),
    )

    fact = build_callsite_facts(
        index,
        static_reachable={"src.libx.x_parse_a"},
        observed={"x_parse_a"},
        coverage_state="unavailable",
    )[0]

    assert fact.declared is True
    assert fact.dynamic_hit is None
    assert fact.dynamic_precision == "unknown"
