"""Focused model decisions stay structured, retryable and budget bounded."""

import hashlib

import pytest

from vulnagent.automation.discovery import (
    _parse_focus_action_response,
    _read_lead_source_context,
    _request_focus_action_decision,
    _safe_provider_failure_category,
    _validate_research_context_sources,
)
from vulnagent.llm.openai_compatible import LLMProviderError
from vulnagent.llm.base import BaseLLM, LLMCapabilities
from vulnagent.llm.policy import ModelPolicy, ModelPurpose, ModelRequest
from vulnagent.settings import Settings
from vulnagent.research.target_ref import RESOLVED, TargetRef


def test_parse_focus_action_accepts_fenced_json_and_legacy_exact_choice() -> None:
    choice, rationale = _parse_focus_action_response(
        '```json\n{"choice":"run_bounded_same_build_experiment",'
        '"rationale":"The function was reached."}\n```'
    )

    assert choice == "run_bounded_same_build_experiment"
    assert rationale == "The function was reached."


def test_parse_focus_action_accepts_seed_probe_only_when_available() -> None:
    raw = '{"choice":"probe_seeds","rationale":"Seed constraints can be tested."}'
    choice, _ = _parse_focus_action_response(
        raw, allowed_choices=("probe_seed", "stop_unknown"),
    )

    assert choice == "probe_seed"
    with pytest.raises(ValueError, match="invalid_choice"):
        _parse_focus_action_response(
            raw, allowed_choices=("run_bounded_same_build_experiment", "stop_unknown"),
        )


def test_source_context_requires_snapshot_path_and_file_hash(tmp_path) -> None:
    source_root = tmp_path / "src"
    source_root.mkdir()
    source = source_root / "parser.c"
    content = b"int main(void) {\n  int n = 0;\n  return n;\n}\n"
    source.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    ref = TargetRef(
        source_location="parser.c:3",
        stable_callsite_id="cs-parser-test",
        enclosing_function="main",
        callee_name="return",
        file="parser.c",
        line=3,
        column=3,
        file_hash=digest,
        source_snapshot_id="snap-parser-test",
        resolution_status=RESOLVED,
    )

    context = _read_lead_source_context(source_root, ref)

    assert context["status"] == "verified"
    assert context["sha256"] == digest
    assert "3:   return n;" in context["excerpt"]
    assert context["source_snapshot_id"] == "snap-parser-test"

    stale = _read_lead_source_context(
        source_root, TargetRef(
            source_location=ref.source_location,
            stable_callsite_id=ref.stable_callsite_id,
            enclosing_function=ref.enclosing_function,
            callee_name=ref.callee_name,
            file=ref.file,
            line=ref.line,
            column=ref.column,
            file_hash="0" * 64,
            source_snapshot_id=ref.source_snapshot_id,
            resolution_status=RESOLVED,
        ),
    )
    traversal = _read_lead_source_context(
        source_root, TargetRef(
            source_location="../outside.c:1",
            stable_callsite_id="cs-outside",
            enclosing_function="main",
            callee_name="memcpy",
            file="../outside.c",
            line=1,
            column=1,
            file_hash=digest,
            source_snapshot_id="snap-parser-test",
            resolution_status=RESOLVED,
        ),
    )
    assert stale["status"] == "source_identity_mismatch"
    assert "excerpt" not in stale
    assert traversal["status"] == "invalid_relative_path"
    assert "excerpt" not in traversal


def test_source_context_adds_hash_bound_enclosing_function_range(tmp_path) -> None:
    from vulnagent.research.program_index import SourceFunctionRange

    source_root = tmp_path / "src"
    source_root.mkdir()
    source = source_root / "parser.c"
    content = (
        "int parse(const char *data, unsigned size) {\n"
        "    if (size == 0) return 0;\n"
        "    if (size > 4096) return -1;\n"
        "    unsigned remaining = size;\n"
        "    unsigned offset = 0;\n"
        "    if (offset > remaining) return -1;\n"
        "    char dst[8];\n"
        "    memcpy(dst, data, size);\n"
        "    return 0;\n"
        "}\n"
    ).encode("utf-8")
    source.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    ref = TargetRef(
        source_location="parser.c:8", stable_callsite_id="cs-function-context",
        enclosing_function="parse", callee_name="memcpy", file="parser.c",
        line=8, column=5, file_hash=digest, source_snapshot_id="snap-context",
        resolution_status=RESOLVED,
    )
    symbol = SourceFunctionRange(
        name="parse", qualified_name="parse", kind="function",
        file="parser.c", line_start=1, line_end=10,
        file_hash=digest[:16],
    )

    context = _read_lead_source_context(
        source_root, ref, function_ranges=(symbol,),
    )

    function_context = context["function_context"]
    assert function_context["status"] == "verified"
    assert function_context["function_line_start"] == 1
    assert "if (size == 0)" in function_context["excerpt"]
    assert "memcpy(dst, data, size)" in function_context["excerpt"]

    stale_symbol = SourceFunctionRange(
        name="parse", qualified_name="parse", kind="function",
        file="parser.c", line_start=1, line_end=10,
        file_hash="0" * 16,
    )
    stale_context = _read_lead_source_context(
        source_root, ref, function_ranges=(stale_symbol,),
    )
    assert stale_context["function_context"]["status"] == (
        "function_source_identity_mismatch"
    )


def test_source_context_bounds_large_function_and_keeps_callsite(tmp_path) -> None:
    from vulnagent.research.program_index import SourceFunctionRange

    source_root = tmp_path / "src"
    source_root.mkdir()
    source = source_root / "large.c"
    source_lines = ["int parse(const char *data) {"]
    source_lines.extend(f"    int field_{index} = {index};" for index in range(1, 108))
    source_lines.extend(["    memcpy(dst, data, 8);", "    return 0;", "}"])
    source.write_text("\n".join(source_lines) + "\n", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    call_line = 109
    ref = TargetRef(
        source_location=f"large.c:{call_line}",
        stable_callsite_id="cs-large-function-context",
        enclosing_function="parse", callee_name="memcpy", file="large.c",
        line=call_line, column=5, file_hash=digest,
        source_snapshot_id="snap-large-context", resolution_status=RESOLVED,
    )
    symbol = SourceFunctionRange(
        name="parse", qualified_name="parse", kind="function",
        file="large.c", line_start=1, line_end=len(source_lines),
        file_hash=digest[:16],
    )

    context = _read_lead_source_context(
        source_root, ref, function_ranges=(symbol,),
    )["function_context"]

    assert context["status"] == "verified_truncated"
    assert context["truncated"] is True
    assert len(context["excerpt"].splitlines()) == 64
    assert f"{call_line}:     memcpy(dst, data, 8);" in context["excerpt"]


def test_research_context_source_hash_is_rechecked_before_acceptance(tmp_path) -> None:
    source_root = tmp_path / "src"
    source_root.mkdir()
    source = source_root / "parser.c"
    source.write_text("int parse(void) { return 0; }\n", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    manifest_sources = [{
        "file": "parser.c", "status": "verified", "sha256": digest,
    }]

    assert _validate_research_context_sources(source_root, manifest_sources) == (
        True, [],
    )
    source.write_text("int parse(void) { return 1; }\n", encoding="utf-8")
    valid, issues = _validate_research_context_sources(
        source_root, manifest_sources,
    )
    assert valid is False
    assert issues == ["source_hash_mismatch"]


def test_reasoning_profile_is_purpose_configured_not_provider_named() -> None:
    class DeepSeek(BaseLLM):
        provider = "deepseek"
        model = "test-model"
        timeout_seconds = 300.0

        @property
        def capabilities(self) -> LLMCapabilities:
            return LLMCapabilities(
                structured_json=True,
                reasoning_efforts=frozenset({"off", "low", "medium", "high"}),
                local_only=False,
            )

        async def generate(self, prompt: str, **kwargs) -> str:
            return prompt

    model = DeepSeek()
    policy = ModelPolicy(Settings(
        research_action_effort="high",
        research_action_max_tokens=2_048,
    ))
    _, route = policy.resolve(
        ModelRequest(
            purpose=ModelPurpose.ACTION_SELECT,
            prompt="bounded action request",
            required_capabilities=("structured_json",),
            remaining_budget_seconds=20.0,
            max_output_tokens=1_024,
        ),
        primary=model,
        assistant=None,
    )

    assert route.provider == "deepseek"
    assert route.reasoning_effort == "high"
    assert route.max_output_tokens == 1_024
    assert route.timeout_seconds == 20.0
    assert route.degradation == "none"


def test_max_effort_is_rejected_until_paired_evaluation_exists() -> None:
    with pytest.raises(ValueError, match="max requires paired evaluation"):
        Settings(research_action_effort="max")


def test_focus_action_retries_invalid_choice_with_schema_only_feedback() -> None:
    prompts: list[str] = []
    responses = iter((
        '{"choice":"fuzz","rationale":"The signal is useful."}',
        '{"choice":"probe_seeds","rationale":"Seed constraints remain useful."}',
    ))

    def generate(prompt: str) -> str:
        prompts.append(prompt)
        return next(responses)

    choice, rationale, retry_count, retry_reason, failure = (
        _request_focus_action_decision(
            generate, "structured evidence",
            allowed_choices=("probe_seed", "stop_unknown"),
        )
    )

    assert choice == "probe_seed"
    assert rationale == "Seed constraints remain useful."
    assert retry_count == 1
    assert retry_reason == "invalid_choice"
    assert failure == ""
    assert len(prompts) == 2
    assert "invalid_choice" in prompts[1]
    assert '"choice":"fuzz"' not in prompts[1]
    assert '"probe_seeds"' in prompts[1]


def test_focus_action_failed_retry_reports_only_safe_error_categories() -> None:
    calls = 0

    def generate(_prompt: str) -> str:
        nonlocal calls
        calls += 1
        raise RuntimeError("sensitive provider body")

    choice, rationale, retry_count, retry_reason, failure = (
        _request_focus_action_decision(generate, "structured evidence")
    )

    assert choice is None
    assert rationale == ""
    assert retry_count == 1
    assert retry_reason == "provider_RuntimeError"
    assert failure == "provider_RuntimeError"
    assert calls == 2
    assert "sensitive provider body" not in failure


def test_provider_failure_keeps_only_safe_status_or_class() -> None:
    assert _safe_provider_failure_category(
        LLMProviderError(
            "deepseek request failed with HTTP 413",
            category="request_too_large", status_code=413,
        )
    ) == "provider_request_too_large"
    assert _safe_provider_failure_category(
        LLMProviderError(
            "deepseek request failed: ReadTimeout", category="timeout",
        )
    ) == "provider_timeout"
    assert _safe_provider_failure_category(
        LLMProviderError("provider returned token=secret")
    ) == "provider_provider_error"


def test_focus_action_preserves_safe_wrapped_provider_category() -> None:
    def generate(_prompt: str) -> str:
        raise ValueError("configured model failed: provider_http_413")

    choice, rationale, retry_count, retry_reason, failure = (
        _request_focus_action_decision(generate, "structured evidence")
    )

    assert choice is None
    assert rationale == ""
    assert retry_count == 1
    assert retry_reason == "provider_http_413"
    assert failure == "provider_http_413"


def test_focus_action_tracks_multiple_helper_roles_independently() -> None:
    prompts: list[str] = []

    def generate(prompt: str) -> str:
        prompts.append(prompt)
        return (
            '{"choice":"continue_one",'
            '"rationale":"The lead still has a bounded experiment.",'
            '"helper_dispositions":{'
            '"fact_extraction":{"disposition":"used",'
            '"reason":"The selected source fact narrowed this lead."},'
            '"critic_review":{"disposition":"rejected",'
            '"reason":"The advisory did not add supported evidence."}}}'
        )

    result = _request_focus_action_decision(
        generate,
        "structured evidence; helper roles: fact_extraction, critic_review",
        allowed_choices=("run_bounded_same_build_experiment", "stop_unknown"),
        expected_helper_roles=("fact_extraction", "critic_review"),
    )

    assert result[:5] == (
        "run_bounded_same_build_experiment",
        "The lead still has a bounded experiment.", 0, "", "",
    )
    assert result[5] == "mixed"
    assert result[6] == "Role-specific helper dispositions were recorded."
    assert result[7] == (
        ("fact_extraction", "used", "The selected source fact narrowed this lead."),
        ("critic_review", "rejected", "The advisory did not add supported evidence."),
    )
    assert "helper roles: fact_extraction, critic_review" in prompts[0]
    assert "fact_extraction, critic_review" in prompts[0]


def test_focus_action_retries_when_multi_role_disposition_is_incomplete() -> None:
    prompts: list[str] = []
    responses = iter((
        '{"choice":"continue_one","rationale":"Keep the lead open.",'
        '"helper_dispositions":{"fact_extraction":{"disposition":"used",'
        '"reason":"The fact narrowed the lead."}}}',
        '{"choice":"continue_one","rationale":"Keep the lead open.",'
        '"helper_dispositions":{'
        '"fact_extraction":{"disposition":"used","reason":"The fact narrowed the lead."},'
        '"critic_review":{"disposition":"rejected","reason":"The advisory was unsupported."}}}',
    ))

    def generate(prompt: str) -> str:
        prompts.append(prompt)
        return next(responses)

    result = _request_focus_action_decision(
        generate,
        "structured evidence",
        allowed_choices=("run_bounded_same_build_experiment", "stop_unknown"),
        expected_helper_roles=("fact_extraction", "critic_review"),
    )

    assert result[0] == "run_bounded_same_build_experiment"
    assert result[2] == 1
    assert result[3] == "invalid_role_helper_dispositions"
    assert result[5] == "mixed"
    assert len(prompts) == 2
    assert "fact_extraction, critic_review" in prompts[1]


def test_focus_action_keeps_single_role_legacy_disposition_compatible() -> None:
    result = _request_focus_action_decision(
        lambda _prompt: (
            '{"choice":"continue_one","rationale":"Keep the lead open.",'
            '"helper_disposition":"used",'
            '"helper_disposition_reason":"The compacted facts informed the action."}'
        ),
        "structured evidence",
        allowed_choices=("run_bounded_same_build_experiment", "stop_unknown"),
        expected_helper_roles=("fact_extraction",),
    )

    assert result[0] == "run_bounded_same_build_experiment"
    assert result[5] == "used"
    assert result[7] == ((
        "fact_extraction", "used", "The compacted facts informed the action."
    ),)
