"""Unit tests for the ClusterFuzz-style crash root-cause signature."""

from __future__ import annotations

from vulnagent.verification.crash_signature import (
    MAX_CRASH_STATE_FRAMES,
    crash_root_cause_key,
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
