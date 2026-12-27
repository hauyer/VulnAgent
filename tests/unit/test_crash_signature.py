"""Unit tests for the ClusterFuzz-style crash root-cause signature."""

from __future__ import annotations

from vulnagent.verification.crash_signature import (
    MAX_CRASH_STATE_FRAMES,
    SANITIZER_ASAN,
    SANITIZER_UBSAN,
    count_sanitizer_traces,
    classify_crash_log,
    crash_root_cause_key,
    detect_sanitizer_fault,
    normalize_frame,
)

FAULT = "heap-buffer-overflow"

REPORT_A = """\
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000e000 at pc 0x41b2c0 bp 0x7fffffffe080 sp 0x7fffffffe078
READ of size 8 at 0x60200000e000 thread T0
    #0 0x41b2c0 in cJSON_Parse /work/src/cjson.c:120:3
    #1 0x41b2d8 in cJSON_strdup /work/src/cjson.c:200:5
    #2 0x41c300 in cJSON_Print /work/src/cjson.c:340:1
    #3 0x41d000 in LLVMFuzzerTestOneInput /work/harness/fuzz.c:10:1
    #4 0x7fabcdef1234 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x24082)
SUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/cjson.c:120:3 in cJSON_Parse
"""

# Same root cause: different pid/addresses, slightly different lines.
REPORT_B = """\
==9999==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000f111 at pc 0x41b300 bp 0x7fffffffe090 sp 0x7fffffffe088
READ of size 8 at 0x60200000f111 thread T0
    #0 0x41b300 in cJSON_Parse /work/src/cjson.c:121:7
    #1 0x41b320 in cJSON_strdup /work/src/cjson.c:204:2
    #2 0x41c340 in cJSON_Print /work/src/cjson.c:342:4
    #3 0x41d111 in LLVMFuzzerTestOneInput /work/harness/fuzz.c:11:2
    #4 0x7fdeadbeef00 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x240a0)
SUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/cjson.c:121:7 in cJSON_Parse
"""

# Same fault kind but the top business frame is a different function.
REPORT_C = REPORT_A.replace("cJSON_Parse", "cJSON_Duplicate", 1)


class TestRootCauseKey:
    def test_same_root_cause_collapses_to_one_key(self) -> None:
        key_a = crash_root_cause_key(REPORT_A, fault_kind=FAULT)
        key_b = crash_root_cause_key(REPORT_B, fault_kind=FAULT)
        assert key_a == key_b

    def test_different_top_frame_differs(self) -> None:
        key_a = crash_root_cause_key(REPORT_A, fault_kind=FAULT)
        key_c = crash_root_cause_key(REPORT_C, fault_kind=FAULT)
        assert key_a != key_c

    def test_harness_and_system_frames_excluded(self) -> None:
        key = crash_root_cause_key(REPORT_A, fault_kind=FAULT)
        assert "LLVMFuzzerTestOneInput" not in key
        assert "libc.so" not in key
        assert "__libc_start_main" not in key
        assert key == (
            f"{FAULT} | cJSON_Parse ; cJSON_strdup ; cJSON_Print"
        )

    def test_key_contains_at_most_max_frames(self) -> None:
        assert MAX_CRASH_STATE_FRAMES == 3
        key = crash_root_cause_key(REPORT_A, fault_kind=FAULT)
        assert len(key.split(" | ", 1)[1].split(" ; ")) == MAX_CRASH_STATE_FRAMES

    def test_fault_kind_with_read_size_string(self) -> None:
        key = crash_root_cause_key(REPORT_A, fault_kind="READ of size 8")
        assert key.startswith("READ of size 8 | cJSON_Parse")

    def test_infers_fault_kind_from_header_when_omitted(self) -> None:
        key = crash_root_cause_key(REPORT_A)
        assert key.startswith("heap-buffer-overflow | ")

    def test_classifier_binds_both_ids_to_one_normalized_frame_sequence(self) -> None:
        a = classify_crash_log(REPORT_A)
        b = classify_crash_log(REPORT_B)
        assert a.frames == b.frames == ("cJSON_Parse", "cJSON_strdup", "cJSON_Print")
        assert a.root_cause_key == b.root_cause_key
        assert a.root_cause_fingerprint == b.root_cause_fingerprint
        assert a.event_fingerprint == b.event_fingerprint
        assert a.identity_status == "attributed_frames"

    def test_untrusted_or_unsymbolized_stack_has_no_merge_fingerprint(self) -> None:
        identity = classify_crash_log(
            "ERROR: libFuzzer: timeout in thread", fault_kind="timeout",
        )
        assert identity.root_cause_key == "timeout | unknown-target"
        assert identity.root_cause_fingerprint == ""
        assert identity.event_fingerprint == ""
        assert identity.identity_status == "unattributed_stack"


class TestNormalizeFrame:
    def test_addresses_are_equivalent(self) -> None:
        assert normalize_frame("cJSON_Parse+0x41b2c0") == normalize_frame(
            "cJSON_Parse+0x41b2d8"
        )

    def test_tiny_offset_is_stripped(self) -> None:
        assert normalize_frame("cJSON_Parse+0x40") == "cJSON_Parse"

    def test_gdb_style_frame_keeps_function(self) -> None:
        assert normalize_frame("0x41b2c0 in cJSON_Parse at cjson.c:120") == "cJSON_Parse"

    def test_thunk_and_anonymous_namespace_stripped(self) -> None:
        assert normalize_frame("non-virtual thunk to foo::bar(int)") == "foo::bar"
        assert normalize_frame("(anonymous namespace)::helper(void*)") == "helper"

    def test_module_prefix_before_bang_dropped(self) -> None:
        assert normalize_frame("libc!abort") == "abort"

    def test_line_numbers_and_addresses_do_not_leak(self) -> None:
        a = normalize_frame("cJSON_Parse /work/src/cjson.c:120:3")
        b = normalize_frame("cJSON_Parse /work/src/cjson.c:999:1")
        assert a == b == "cJSON_Parse"


class TestUntrustedStackFallback:
    def test_oom_falls_back_to_target(self) -> None:
        oom = """\
==1234==ERROR: libFuzzer: out-of-memory (rss = 9.49GB)
    #0 0x41b2c0 in cJSON_Parse /work/src/cjson.c:120:3
    #1 0x7fabcdef1234 in __libc_start_main (/work/cjson_fuzz+0x24082)
"""
        key = crash_root_cause_key(oom, fault_kind="out-of-memory")
        assert key == "out-of-memory | cjson_fuzz"
        assert "cJSON_Parse" not in key

    def test_timeout_falls_back_to_target(self) -> None:
        timeout = """\
==1234==ERROR: libFuzzer: timeout in thread Thread-1, running: /work/cjson_fuzz
    #0 0x41b2c0 in cJSON_Parse /work/src/cjson.c:120:3
    #1 0x7fabcdef1234 in __libc_start_main (/work/cjson_fuzz+0x24082)
"""
        key = crash_root_cause_key(timeout, fault_kind="timeout")
        assert key == "timeout | cjson_fuzz"

    def test_empty_input_does_not_crash(self) -> None:
        key = crash_root_cause_key("")
        assert isinstance(key, str) and key


# Pure UBSan report: NO ``ERROR: AddressSanitizer`` prefix.  libFuzzer exits
# 1 (never a signal) and the only evidence is the ``runtime error:`` line plus
# the ``SUMMARY: UndefinedBehaviorSanitizer:`` line.
PURE_UBSAN_LOG = """\
INFO: Running with 16 jobs
#2      pulse 0: cov: 12 ft: 35
/work/src/uavs3d/dec-bitstream.c:412:9: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
    #0 0x41b2c0 in dec_parse_bits /work/src/uavs3d/dec-bitstream.c:412:9
    #1 0x41a000 in dec_decode_one /work/src/uavs3d/dec.c:100:5
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /work/src/uavs3d/dec-bitstream.c:412:9 in dec_parse_bits
==1234== artifact_prefix='/workspace/crashes/'
"""

# A normal nonzero exit WITHOUT any sanitizer marker: must stay an environment
# failure, never a crash.
MARKERLESS_EXIT1_LOG = """\
#2      pulse 0: cov: 12 ft: 35
stat::number_of_executed_units: 1234
unknown option or invalid corpus directory
"""


class TestSanitizerFaultClassification:
    """Shared discovery/verification truth source (issue: pure UBSan exit 1 was
    downgraded to ENV_FAILURE because only ``ERROR: (Address|UndefinedBehavior)
    Sanitizer`` was matched)."""

    def test_pure_ubsan_log_is_a_fault(self) -> None:
        assert detect_sanitizer_fault(PURE_UBSAN_LOG) == SANITIZER_UBSAN

    def test_asan_log_is_a_fault(self) -> None:
        assert detect_sanitizer_fault(REPORT_A) == SANITIZER_ASAN

    def test_markerless_nonzero_exit_is_not_a_fault(self) -> None:
        # Regression guard: no marker -> None, even though the process exited 1.
        assert detect_sanitizer_fault(MARKERLESS_EXIT1_LOG) is None

    def test_clean_log_is_not_a_fault(self) -> None:
        assert detect_sanitizer_fault("DONE cov: 12 ft: 35 exec/s: 205") is None
        assert detect_sanitizer_fault("") is None
        assert detect_sanitizer_fault(None) is None

    def test_count_traces_counts_runtime_error_lines(self) -> None:
        assert count_sanitizer_traces(PURE_UBSAN_LOG) == 1

    def test_count_traces_counts_asan_error_lines(self) -> None:
        assert count_sanitizer_traces(REPORT_A) == 1

    def test_count_traces_zero_without_marker(self) -> None:
        assert count_sanitizer_traces(MARKERLESS_EXIT1_LOG) == 0
        assert count_sanitizer_traces("") == 0
