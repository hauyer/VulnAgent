"""Unit tests for the smoke-output quota and round-log truncation guards."""
from __future__ import annotations

import json

from vulnagent.automation.discovery import (
    _ROUND_LOG_TRUNCATE_BYTES,
    _SMOKE_OUTPUT_QUOTA_BYTES,
    _SMOKE_OUTPUT_SAMPLE_BYTES,
    _episode_file_inventory,
    _smoke_output_assessment,
    _smoke_output_diagnostic,
    _truncate_round_logs,
)


def test_smoke_output_within_quota() -> None:
    assessment = _smoke_output_assessment(
        "#2 INITED cov: 195 ft: 196 corp: 1/64b\n",
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }",
    )
    assert assessment["status"] == "within_quota"
    assert assessment["quota_bytes"] == _SMOKE_OUTPUT_QUOTA_BYTES
    assert "attribution" not in assessment


def test_smoke_output_quota_attributed_to_harness() -> None:
    harness = (
        "#include <stdio.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {"
        " printf(\"run %zu\\n\", s); return 0; }"
    )
    assessment = _smoke_output_assessment("x" * (_SMOKE_OUTPUT_QUOTA_BYTES + 1), harness)
    assert assessment["status"] == "quota_exceeded"
    assert assessment["attribution"] == "harness"
    assert "stdout write site" in str(assessment["attribution_basis"])
    assert len(str(assessment["sample"])) <= _SMOKE_OUTPUT_SAMPLE_BYTES
    diagnostic = _smoke_output_diagnostic(assessment)
    assert "the harness writes output on every execution" in diagnostic


def test_smoke_output_quota_attributed_to_target() -> None:
    harness = (
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {"
        " x_parse(d, s); return 0; }"
    )
    assessment = _smoke_output_assessment("y" * (_SMOKE_OUTPUT_QUOTA_BYTES + 1), harness)
    assert assessment["status"] == "quota_exceeded"
    assert assessment["attribution"] == "target"
    assert "the target itself writes" in str(assessment["attribution_basis"])
    assert "the target writes output on every execution" in _smoke_output_diagnostic(
        assessment)


def test_round_log_truncation_records_original_bytes(tmp_path) -> None:
    episode = tmp_path / "ep-test"
    rounds = episode / "rounds"
    rounds.mkdir(parents=True)
    big = rounds / "round_0.log"
    original = _ROUND_LOG_TRUNCATE_BYTES + 1234
    big.write_bytes(b"L" * original)
    small = rounds / "round_1.log"
    small.write_bytes(b"small\n")

    rows = _truncate_round_logs(episode)

    assert len(rows) == 1
    row = rows[0]
    assert row["truncated"] is True
    assert row["original_bytes"] == original
    assert row["kept_bytes"] == _ROUND_LOG_TRUNCATE_BYTES
    assert big.stat().st_size == _ROUND_LOG_TRUNCATE_BYTES
    assert small.read_bytes() == b"small\n"

    sidecar = rounds / "round_0.log.truncation.json"
    assert sidecar.is_file()
    payload = json.loads(sidecar.read_text(encoding="utf-8"))
    assert payload["truncated"] is True
    assert payload["original_bytes"] == original
    assert payload["kept_bytes"] == _ROUND_LOG_TRUNCATE_BYTES

    # The flag lands on disk AND in the sealed inventory, so downstream sees it.
    inventory_paths = {str(item["path"]) for item in _episode_file_inventory(episode)}
    assert "rounds/round_0.log" in inventory_paths
    assert "rounds/round_0.log.truncation.json" in inventory_paths


def test_small_round_log_is_not_touched(tmp_path) -> None:
    episode = tmp_path / "ep-small"
    rounds = episode / "rounds"
    rounds.mkdir(parents=True)
    log = rounds / "round_0.log"
    log.write_bytes(b"#2 INITED cov: 195\n")

    assert _truncate_round_logs(episode) == []
    assert not (rounds / "round_0.log.truncation.json").exists()
    assert log.read_bytes() == b"#2 INITED cov: 195\n"
