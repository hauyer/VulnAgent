from __future__ import annotations

from vulnagent.automation.discovery import _parse_libfuzzer_units


def test_libfuzzer_units_prefers_final_stats_counter() -> None:
    log = "Done 2 runs in 0 second(s)\nstat::number_of_executed_units: 1\n"

    assert _parse_libfuzzer_units(log) == 1


def test_libfuzzer_units_uses_explicit_completion_footer_when_stats_are_missing() -> None:
    log = (
        "#2\tINITED cov: 1179 ft: 1180\n"
        "#2\tDONE cov: 1179 ft: 1180\n"
        "Done 2 runs in 0 second(s)\n"
    )

    assert _parse_libfuzzer_units(log) == 2


def test_libfuzzer_units_stays_unknown_when_run_did_not_complete() -> None:
    log = "#0\tINITED cov: 100 ft: 100\nERROR: libFuzzer: deadly signal\n"

    assert _parse_libfuzzer_units(log) is None
