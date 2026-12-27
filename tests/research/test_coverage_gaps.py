"""5a: coverage-gap feedback + multi-generation evolution tests.

No Docker, no Ollama, no real fuzz. The LLM is a recording fake; the fuzz
report is a synthetic dict. Function names in fixtures are generic synthetic
labels — they never encode a known answer.
"""

from __future__ import annotations

import asyncio

from vulnagent.llm.base import LLMResponse
from vulnagent.llm.input_script_generator import InputScriptGenerator
from vulnagent.research.coverage_gaps import (
    CoverageGapSummary,
    EvolutionContext,
    GenerationRecord,
    demangle,
    extract_uncovered_functions,
    filter_uncovered_for_llm,
    summarize_gap,
)


class RecordingLLM:
    """Fake async LLM that stashes every prompt it was asked to write."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    async def generate_with_usage(self, prompt: str, **kwargs) -> LLMResponse:
        self.prompts.append(prompt)
        return LLMResponse(
            text="```python\nimport json\ndef generate():\n    return [b'{}']\n```"
        )


# ---------------------------------------------------------------------------
# gap extraction
# ---------------------------------------------------------------------------


def test_extract_uncovered_functions_picks_only_uncovered() -> None:
    report = {
        "fuzz": {"ft": 1200},
        "function_coverage": [
            {"name": "branch_handler_alpha", "covered": True},
            {"name": "lexer_escape_edge", "covered": False},
            {"name": "container_tail_path", "covered": False},
        ],
    }
    uncovered = extract_uncovered_functions(report)
    assert uncovered == ["lexer_escape_edge", "container_tail_path"]


def test_extract_uncovered_functions_empty_when_no_function_data() -> None:
    # The honest default: current pipeline only emits aggregate ft/cov.
    # No placeholder names must be invented.
    assert extract_uncovered_functions({"fuzz": {"ft": 1200}}) == []
    assert extract_uncovered_functions({}) == []


def test_extract_uncovered_functions_foo_bar_shape() -> None:
    # llvm-cov wired manifest: covered=true entries are dropped, only the
    # uncovered (covered=False) name surfaces.
    report = {
        "function_coverage": [
            {"name": "foo", "covered": True},
            {"name": "bar", "covered": False},
        ]
    }
    assert extract_uncovered_functions(report) == ["bar"]


def test_extract_uncovered_functions_llvm_cov_block() -> None:
    # Already-resolved llvm_cov.uncovered list is consumed verbatim.
    report = {"llvm_cov": {"uncovered": ["baz", "qux"]}}
    assert extract_uncovered_functions(report) == ["baz", "qux"]


def test_extract_uncovered_functions_still_empty_without_blocks() -> None:
    # Neither function_coverage nor llvm_cov block -> honest empty, no fabricate.
    assert extract_uncovered_functions({"fuzz": {"ft": 900, "cov": 120}}) == []


def test_render_feedback_writes_uncovered_names_from_function_coverage() -> None:
    # A manifest carrying real function_coverage feeds uncovered names into the
    # LLM context string; covered names must NOT be flagged as targets.
    manifest = {
        "fuzz": {"ft": 1300},
        "function_coverage": [
            {"name": "region_one", "covered": True},
            {"name": "region_two", "covered": False},
        ],
    }
    gap = summarize_gap(manifest, [1200, 1250, 1300])
    ctx = EvolutionContext()
    text = ctx.render_feedback(gap)
    assert "region_two" in text
    assert "region_one" not in text


def test_summarize_gap_uses_ft_proxy_without_fabricating_functions() -> None:
    report = {"fuzz": {"ft": 1240}}
    gap = summarize_gap(report, [1200, 1240, 1240], corpus_dirs=["/work/seeds1"])
    assert gap.current_ft == 1240
    assert gap.running_max_ft == 1240  # from prior series
    assert gap.recent_growth_pct is not None
    # current (1240) vs running max of prior series (1240) -> flat -> saturated
    assert gap.saturated is True
    assert gap.uncovered_functions == ()  # honest: no function-level data
    assert len(gap.corpus_dirs) == 1
    assert gap.corpus_dirs[0].endswith("seeds1")


def test_summarize_gap_growing_not_saturated() -> None:
    gap = summarize_gap({"fuzz": {"ft": 1320}}, [1200, 1240, 1240])
    assert gap.saturated is False
    assert gap.recent_growth_pct == (1320 - 1240) / 1240


# ---------------------------------------------------------------------------
# evolution memory rendering
# ---------------------------------------------------------------------------


def test_evolution_render_contains_uncovered_and_history() -> None:
    ctx = EvolutionContext()
    ctx.add(GenerationRecord(
        generation=1, generator_label="llm-seed-batch", n_seeds=12,
        survived=True, baseline_ft=1180, probe_ft=1240,
        uncovered_functions=("lexer_escape_edge",),
    ))
    ctx.add(GenerationRecord(
        generation=2, generator_label="llm-seed-batch", n_seeds=10,
        survived=False, baseline_ft=1240, probe_ft=1240,
        uncovered_functions=("container_tail_path",),
    ))
    gap = summarize_gap({"fuzz": {"ft": 1240}}, [1180, 1240, 1240])
    text = ctx.render_feedback(gap)

    # uncovered function names from BOTH gap and history surface
    assert "lexer_escape_edge" in text
    assert "container_tail_path" in text
    # prior survived / rejected records are present
    assert "SURVIVED" in text
    assert "REJECTED" in text
    assert "ft 1180 -> 1240" in text
    assert "GENERATION HISTORY" in text
    assert "COVERAGE STATUS" in text


def test_evolution_empty_render_is_empty_string() -> None:
    assert EvolutionContext().render_feedback() == ""


# ---------------------------------------------------------------------------
# prompt injection through the generator
# ---------------------------------------------------------------------------


def test_feedback_context_changes_prompt() -> None:
    fake = RecordingLLM()
    gen = InputScriptGenerator(llm=fake)
    ctx = EvolutionContext()
    ctx.add(GenerationRecord(
        generation=1, generator_label="llm-seed-batch", n_seeds=8,
        survived=False, baseline_ft=1000, probe_ft=1000,
        uncovered_functions=("deep_nesting_edge",),
    ))
    gap = summarize_gap({"fuzz": {"ft": 1000}}, [1000, 1000])
    feedback = ctx.render_feedback(gap)

    asyncio.run(gen.generate("hyp", "api_hint", fmt="json",
                             feedback_context=feedback))
    asyncio.run(gen.generate("hyp", "api_hint", fmt="json"))

    with_fb, without_fb = fake.prompts
    assert with_fb != without_fb  # feedback really entered the prompt
    assert "EVOLUTION FEEDBACK" in with_fb
    assert "deep_nesting_edge" in with_fb
    assert "EVOLUTION FEEDBACK" not in without_fb


def test_generate_without_feedback_is_backward_compatible() -> None:
    # llm=None deterministic mock path must still work with the old signature.
    code, meta = asyncio.run(
        InputScriptGenerator(llm=None).generate("hyp", "api", fmt="json")
    )
    assert "def generate" in code
    assert meta["source"] == "mock"


# ---------------------------------------------------------------------------
# reachable-surface (name-based coarse) filter
# ---------------------------------------------------------------------------


def test_filter_uncovered_drops_harness_only_accessors() -> None:
    # The canonical cJSON case: Parse is the harness entry and stays;
    # GetObjectItem / Print / Delete are accessors / printers / destructors
    # that newly synthesized parser inputs can never reach.
    names = ["cJSON_Parse", "cJSON_GetObjectItem", "cJSON_Print", "cJSON_Delete"]
    assert filter_uncovered_for_llm(names) == ["cJSON_Parse"]


def test_filter_keeps_parser_and_lexer_paths() -> None:
    names = [
        "pugi::xml_parser::parse",
        "pugi::xmlLexer::next_token",
        "pugi::xml_tree_walker::for_each",
        "pugi::xml_document::load_string",
    ]
    out = filter_uncovered_for_llm(names)
    assert "pugi::xml_parser::parse" in out
    assert "pugi::xmlLexer::next_token" in out
    assert "pugi::xml_document::load_string" in out
    assert "pugi::xml_tree_walker::for_each" not in out


def test_filter_degrades_to_full_list_when_everything_dropped() -> None:
    # If the heuristic would empty the list, return the original rather than
    # handing the LLM an empty target set.
    names = ["cJSON_Print", "cJSON_Delete", "cJSON_GetObjectItem"]
    out = filter_uncovered_for_llm(names)
    assert out == names


def test_filter_empty_input_is_empty() -> None:
    assert filter_uncovered_for_llm([]) == []
    assert filter_uncovered_for_llm(()) == []


# ---------------------------------------------------------------------------
# mangled C++ symbol demangling (pugixml llvm-cov reality)
# ---------------------------------------------------------------------------


def test_demangle_mangled_cpp_symbol() -> None:
    # Real pugixml mangled symbol observed in llvm-cov export. The accessor
    # filter cannot see "as_int" through the mangled blob, so we must demangle
    # first.
    out = demangle("_ZNK4pugi13xml_attribute6as_intEi")
    assert "xml_attribute" in out
    assert "as_int" in out
    # Not the raw mangled blob.
    assert not out.startswith("_Z")


def test_demangle_passes_through_non_mangled() -> None:
    # Already-demangled names, C symbols, or empty strings must not be touched.
    assert demangle("cJSON_Parse") == "cJSON_Parse"
    assert demangle("pugi::xml_parser::parse") == "pugi::xml_parser::parse"
    assert demangle("") == ""


def test_filter_removes_accessors_after_demangle() -> None:
    # The bug: pre-fix, "_ZNK4pugi13xml_attribute6as_intEi" matched none of
    # Get/Set/Print/Delete and leaked into the prompt. Post-fix, demangling
    # exposes "as_int" which hits the "as_" accessor rule.
    mangled_accessor = "_ZNK4pugi13xml_attribute6as_intEi"
    kept = filter_uncovered_for_llm([mangled_accessor])
    # Every name kept must be demangled, and the accessor must be filtered out.
    assert mangled_accessor not in kept
    assert all(not n.startswith("_Z") for n in kept)


def test_filter_returns_demangled_readable_name() -> None:
    # Parser entry survives demangling+filter and is handed to the LLM as a
    # readable "Class::method" spelling, not as a mangled blob.
    mangled_parser = "_ZN4pugi10xml_parser5parseEv"
    kept = filter_uncovered_for_llm([mangled_parser])
    assert kept == ["pugi::xml_parser::parse"]


# ---------------------------------------------------------------------------
# top-N feedback truncation (7B context window guard)
# ---------------------------------------------------------------------------


def test_top_n_feedback_truncates() -> None:
    # 50 uncovered parser-path names must collapse to <= 15 "- " bullet lines
    # in the rendered feedback. Pre-fix, 547 symbols blew up a 7B model's
    # context and produced unterminated-string output (0/7 AST pass).
    names = [f"parser_path_fn_{i:03d}" for i in range(50)]
    gap = summarize_gap({"fuzz": {"ft": 1000}}, [1000, 1000])
    # Inject the 50 names directly as a CoverageGapSummary would carry them.
    gap_dummy = CoverageGapSummary(
        current_ft=gap.current_ft,
        running_max_ft=gap.running_max_ft,
        recent_growth_pct=gap.recent_growth_pct,
        saturated=gap.saturated,
        uncovered_functions=tuple(names),
        corpus_dirs=(),
    )
    ctx = EvolutionContext()
    text = ctx.render_feedback(gap_dummy)
    bullet_lines = [ln for ln in text.splitlines() if ln.startswith("  - ")]
    assert len(bullet_lines) <= 15
    assert len(bullet_lines) >= 1


def test_no_mangled_names_in_prompt() -> None:
    # Feed a list of mangled parser/lexer names; the rendered feedback must
    # surface them as readable "Class::method" spellings and never leak a
    # "_Z..." blob to the LLM.
    mangled = [
        "_ZN4pugi10xml_parser5parseEv",
        "_ZN4pugi8xmlLexer10next_tokenEv",
        "_ZN4pugi12xml_document11load_stringEPKc",
    ]
    gap_dummy = CoverageGapSummary(
        current_ft=1000,
        running_max_ft=1000,
        recent_growth_pct=0.0,
        saturated=True,
        uncovered_functions=tuple(mangled),
        corpus_dirs=(),
    )
    ctx = EvolutionContext()
    text = ctx.render_feedback(gap_dummy)
    # No line should contain a mangled "_Z..." symbol.
    for ln in text.splitlines():
        assert "_Z" not in ln, f"mangled symbol leaked into prompt: {ln!r}"
    # And readable names DO show up.
    assert "pugi::xml_parser::parse" in text
    assert "pugi::xmlLexer::next_token" in text
