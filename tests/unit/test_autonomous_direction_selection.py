from __future__ import annotations

import pytest

from vulnagent.research.direction_selection import (
    DirectionProbeObservation,
    build_direction_probe_command,
    parse_direction_probe,
    select_direction,
)


def test_probe_command_is_bounded_and_uses_isolated_format_paths():
    command = build_direction_probe_command(
        "libarchive_fuzzer", "rar5", runs=128,
        max_total_time_seconds=8, max_len=65536,
    )

    assert "/workspace/seed_corpus/by_format/rar5/" in command
    assert "/workspace/direction_probe/rar5/working/" in command
    assert "/workspace/direction_probe/rar5/crashes/" in command
    assert "-runs=128" in command
    assert "-max_total_time=8" in command
    assert "-max_len=65536" in command
    assert "/workspace/seed_corpus/by_format/zip/" not in command


@pytest.mark.parametrize("fmt", ["zip", "../rar5", "rar5;touch /tmp/x"])
def test_probe_command_rejects_out_of_scope_formats(fmt: str):
    with pytest.raises(ValueError):
        build_direction_probe_command("libarchive_fuzzer", fmt)


def test_probe_parser_keeps_unmeasured_coverage_unknown_and_reads_crash_signal():
    observation = parse_direction_probe(
        "7z", seed_count=4,
        log=("#128 DONE cov: 31 ft: 46 exec/s: 22\n"
             "stat::number_of_executed_units: 128\n"
             "ERROR: AddressSanitizer: heap-buffer-overflow\n"),
        exit_code=77,
    )

    assert observation.status == "crash_signal"
    assert observation.executed_units == 128
    assert observation.coverage_edges == 31
    assert observation.coverage_features == 46
    assert observation.crash_count == 1


def test_probe_parser_measures_coverage_gain_and_time_normalized_rate():
    observation = parse_direction_probe(
        "rar5", seed_count=6,
        log=("#0 INITED cov: 10 ft: 20 time: 0s\n"
             "#256 DONE cov: 17 ft: 31 exec/s: 32 time: 8s\n"
             "stat::number_of_executed_units: 256\n"),
        exit_code=0,
        elapsed_seconds=10,
    )

    assert observation.coverage_edges_gain == 7
    assert observation.coverage_features_gain == 11
    assert observation.fuzzer_elapsed_seconds == 8
    assert observation.coverage_features_gain_per_second == 1.375
    assert observation.executed_units_per_second == 32


def test_probe_parser_keeps_gain_unknown_without_a_baseline_observation():
    observation = parse_direction_probe(
        "xz", seed_count=2, log="#256 DONE cov: 31 ft: 46\n",
        exit_code=0, elapsed_seconds=12,
    )

    assert observation.coverage_features == 46
    assert observation.coverage_features_gain is None
    assert observation.coverage_features_gain_per_second is None


def test_probe_parser_does_not_turn_missing_metrics_into_zero():
    observation = parse_direction_probe(
        "xz", seed_count=2, log="", exit_code=0,
    )

    assert observation.status == "unavailable"
    assert observation.executed_units is None
    assert observation.coverage_edges is None
    assert observation.coverage_features is None


def test_crash_bearing_direction_is_forced_ahead_of_other_model_choices():
    observations = (
        DirectionProbeObservation("rar5", 9, "completed", 100, 55, 80),
        DirectionProbeObservation("7z", 3, "crash_signal", 8, 5, 7, crash_count=1),
        DirectionProbeObservation("xz", 5, "completed", 200, 70, 120),
    )

    seen_prompt: list[str] = []

    def model(prompt: str) -> str:
        seen_prompt.append(prompt)
        return '{"selected_format":"7z","rationale":"A sanitizer signal was observed."}'

    decision = select_direction(observations, model_generate=model)

    assert decision.selected_format == "7z"
    assert decision.source == "deterministic_fallback"
    assert decision.eligible_formats == ("7z",)
    assert seen_prompt == []  # one crash-bearing option requires no model call


def test_model_selection_chooses_only_from_measured_eligible_directions():
    observations = (
        DirectionProbeObservation("rar5", 9, "completed", 100, 55, 80),
        DirectionProbeObservation("7z", 0, "unavailable"),
        DirectionProbeObservation("xz", 5, "completed", 200, 70, 120),
    )

    decision = select_direction(
        observations,
        model_generate=lambda _prompt: '{"selected_format":"rar5","rationale":"RAR5 had measured coverage."}',
    )

    assert decision.selected_format == "rar5"
    assert decision.source == "configured_model"
    assert decision.eligible_formats == ("rar5", "xz")


def test_invalid_model_output_falls_back_to_measured_highest_signal():
    observations = (
        DirectionProbeObservation("rar5", 9, "completed", 100, 55, 80),
        DirectionProbeObservation("7z", 3, "completed", 80, 25, 40),
        DirectionProbeObservation("xz", 5, "completed", 200, 70, 120),
    )

    decision = select_direction(
        observations,
        model_generate=lambda _prompt: '{"selected_format":"zip","rationale":"bad scope"}',
    )

    assert decision.selected_format == "xz"
    assert decision.source == "deterministic_fallback"
    assert decision.model_error
    assert "coverage_features=120" in decision.rationale


def test_fallback_prefers_new_coverage_rate_over_seed_corpus_total_coverage():
    observations = (
        DirectionProbeObservation(
            "rar5", 9, "completed", 100, 200, 500,
            coverage_features_gain=2,
            coverage_features_gain_per_second=0.2,
            executed_units_per_second=10,
        ),
        DirectionProbeObservation(
            "7z", 5, "completed", 80, 100, 200,
            coverage_features_gain=10,
            coverage_features_gain_per_second=1.25,
            executed_units_per_second=8,
        ),
    )

    decision = select_direction(observations)

    assert decision.selected_format == "7z"
    assert "coverage_feature_gain=10" in decision.rationale


def test_pre_execution_model_order_only_breaks_measured_ties():
    tied = (
        DirectionProbeObservation("rar5", 4, "completed", 10, 5, 8),
        DirectionProbeObservation("7z", 4, "completed", 10, 5, 8),
    )

    decision = select_direction(tied, preferred_order=("7z", "rar5", "xz"))

    assert decision.selected_format == "7z"
    assert decision.source == "deterministic_fallback"


def test_model_prompt_receives_pre_execution_order_as_weak_context():
    observations = (
        DirectionProbeObservation("rar5", 4, "completed", 10, 5, 8),
        DirectionProbeObservation("7z", 4, "completed", 11, 5, 8),
    )
    prompts: list[str] = []

    decision = select_direction(
        observations,
        model_generate=lambda prompt: (
            prompts.append(prompt)
            or '{"selected_format":"rar5","rationale":"Pilot measurements support it."}'
        ),
        preferred_order=("7z", "rar5", "xz"),
    )

    assert decision.source == "configured_model"
    assert '"pre_execution_order": ["7z", "rar5", "xz"]' in prompts[0]
    assert "weak tie-break context only" in prompts[0]
