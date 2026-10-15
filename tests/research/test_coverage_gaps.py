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
    EvolutionContext,
    GenerationRecord,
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
