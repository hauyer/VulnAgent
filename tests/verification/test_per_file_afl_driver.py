from __future__ import annotations

from vulnagent.sandbox.warm_arvo_container import parse_driver_mode
from vulnagent.verification.behavior_producer import BehaviorProducer
from vulnagent.verification.container_patch_validator import (
    coverage_gate_mode_for_behavior,
)


def test_parse_driver_mode_requires_libfuzzer_proof() -> None:
    assert parse_driver_mode("INFO: Running with entropic -seed=1\n-runs=0") == "libfuzzer"
    assert parse_driver_mode("00000000004012a0 T LLVMFuzzerRunDriver") == "libfuzzer"
    assert parse_driver_mode("usage: fuzz_ndpi_reader [file]") == "per_file_afl"
    assert parse_driver_mode("") == "per_file_afl"


def test_warm_container_driver_probe_fails_closed() -> None:
    from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer

    container = object.__new__(WarmArvoContainer)
    container.fuzzer = "fuzzer"

    def _raise(*args, **kwargs):
        raise RuntimeError("probe failed")

    container.exec = _raise  # type: ignore[method-assign]
    assert container.detect_driver_mode() == "per_file_afl"
    assert container.driver_mode == "per_file_afl"


def test_validator_coverage_gate_projection() -> None:
    assert coverage_gate_mode_for_behavior(
        {"driver_mode": "per_file_afl", "functional_validation": True}
    ) == "per_file_behavior_suite"
    assert coverage_gate_mode_for_behavior(
        {"functional_validation": True}
    ) == "libfuzzer_coverage_suite"
    assert coverage_gate_mode_for_behavior(
        {"driver_mode": "per_file_afl", "functional_validation": False}
    ) == "unavailable"
    assert coverage_gate_mode_for_behavior(None) == "unavailable"


def test_behavior_producer_driver_mode_is_explicit(tmp_path) -> None:
    def runner(path, timeout):  # pragma: no cover - construction only
        raise AssertionError("not executed")

    default = BehaviorProducer(tmp_path, producer_id="p", runner_fn=runner)
    assert default.driver_mode == "libfuzzer"
    per_file = BehaviorProducer(
        tmp_path, producer_id="p", runner_fn=runner,
        driver_mode="per_file_afl")
    assert per_file.driver_mode == "per_file_afl"