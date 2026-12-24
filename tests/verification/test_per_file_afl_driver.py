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


def test_per_file_afl_stress_run_skips_layer_b(tmp_path) -> None:
    from vulnagent.verification.patch_stress_tester import PatchStressTester

    class FakeRuntime:
        driver_mode = "per_file_afl"

        def __init__(self) -> None:
            self.corpus_dir_used = False
            self.executed: list[str] = []

        def snapshot_src(self):
            return None

        def apply_patch(self, text):
            class R:
                ok = True
                output = ""
            return R()

        def incremental_compile(self, timeout):
            class R:
                rc = 0
                ok = True
                output = ""
            return R()

        def reset_src(self):
            return None

        def put_bytes(self, name, data):
            self.executed.append(name)

        def exec(self, cmd, timeout=None):
            if "-runs=" in str(cmd) or "corpus" in str(cmd):
                self.corpus_dir_used = True
            class R:
                rc = 0
                output = ""
                timed_out = False
                ok = True
            return R()

        def run_fuzzer(self, poc_name, timeout=None):
            class R:
                rc = 0
                output = "ok"
                timed_out = False
            return R()

    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"hello world")
    runtime = FakeRuntime()
    tester = PatchStressTester(
        runtime, poc_path=poc, work_dir=tmp_path / "stress", max_variants=4)
    result = tester.run("", apply_patch=True)
    assert result.layer_b["status"] == "skipped_non_libfuzzer_driver"
    assert result.variants_crashed == 0
    assert result.variants_total == 4
    assert result.original_poc_rc == 0
    assert result.status == "clean"
    assert runtime.corpus_dir_used is False


def test_per_file_afl_stress_crashing_variant_bypassed(tmp_path) -> None:
    from vulnagent.verification.patch_stress_tester import PatchStressTester

    class CrashRuntime:
        driver_mode = "per_file_afl"

        def snapshot_src(self):
            return None

        def apply_patch(self, text):
            class R:
                ok = True
                output = ""
            return R()

        def incremental_compile(self, timeout):
            class R:
                rc = 0
                ok = True
                output = ""
            return R()

        def reset_src(self):
            return None

        def put_bytes(self, name, data):
            pass

        def exec(self, cmd, timeout=None):
            class R:
                rc = 0
                output = ""
                timed_out = False
                ok = True
            return R()

        def run_fuzzer(self, poc_name, timeout=None):
            if poc_name == "stress_poc_original.bin":
                class R0:
                    rc = 0
                    output = "ok"
                    timed_out = False
                return R0()
            class R:
                rc = 1
                output = "ERROR: AddressSanitizer: heap-buffer-overflow"
                timed_out = False
            return R()

    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"payload")
    tester = PatchStressTester(
        CrashRuntime(), poc_path=poc, work_dir=tmp_path / "stress", max_variants=3)
    result = tester.run("", apply_patch=True)
    assert result.layer_b["status"] == "skipped_non_libfuzzer_driver"
    assert result.variants_crashed == 3
    assert result.status == "bandaid_patch_bypassed"
    def runner(path, timeout):  # pragma: no cover - construction only
        raise AssertionError("not executed")

    default = BehaviorProducer(tmp_path, producer_id="p", runner_fn=runner)
    assert default.driver_mode == "libfuzzer"
    per_file = BehaviorProducer(
        tmp_path, producer_id="p", runner_fn=runner,
        driver_mode="per_file_afl")
    assert per_file.driver_mode == "per_file_afl"