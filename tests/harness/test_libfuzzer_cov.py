"""WP7: libFuzzer coverage-snapshot parser tests."""

from __future__ import annotations

from vulnagent.harness.libfuzzer_cov import parse_libfuzzer_cov

_LOG = """\
INFO: Loaded 1 modules   (3160 inline 8-bit counters)
#4\tpulse  cov: 141 ft: 194 corp: 2/2b exec/s: 1 rss: 35Mb
#2152\tINITED cov: 862 ft: 5947 corp: 525/90Kb exec/s: 239 rss: 81Mb
#65536\tpulse  cov: 862 ft: 5947 corp: 525/90Kb exec/s: 3449 rss: 335Mb
stat::number_of_executed_units: 2088579
stat::average_exec_per_sec:     6915
stat::new_units_added:          902
stat::peak_rss_mb:              525
"""


def test_parse_libfuzzer_cov_last_pulse() -> None:
    data = parse_libfuzzer_cov(_LOG)
    assert data["cov"] == 862  # last pulse wins
    assert data["ft"] == 5947
    assert data["executed_units"] == 2088579
    assert data["new_units_added"] == 902
    assert data["exec_per_sec"] == 6915.0
    assert data["saturated"] is True


def test_parse_libfuzzer_cov_empty_log() -> None:
    data = parse_libfuzzer_cov("")
    assert data["cov"] is None
    assert data["saturated"] is False
    assert data["executed_units"] == 0
