"""Unit tests for vulnagent.automation.harness_validity (W1 gates).

Substitution-port tests: invalid harnesses (NULL handle / commented-out target
calls / died on the bootstrap seed) must be classified harness_invalid and NOT
turned into target candidates; a harness that obeys the lifecycle and crashes
inside the target must NOT be dismissed.
"""
from __future__ import annotations

from vulnagent.automation.harness_validity import (
    SMOKE_CRASH_ON_SEED,
    SMOKE_OK,
    SMOKE_UNKNOWN,
    attribute_crash,
    blocking_harness_diagnostics,
    classify_smoke,
    static_harness_validity,
)

# The real oniguruma v2 defect: the regex handle is NULL on the first call.
NULL_HANDLE_HARNESS = """\
#include "oniguruma.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    OnigRegex *onig_search_out0 = (OnigRegex *)0;
    onig_search(onig_search_out0, data, data + size, 0, size, 0, 0);
    return 0;
}
"""

# The real libdeflate v3 defect: every target call commented out, empty run.
EMPTY_HARNESS = """\
#include <stdint.h>
#include <stddef.h>
#include <string.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static uint8_t scratch[65536];
    memcpy(scratch, data, size);
    return 0;
}
"""

VALID_LIFECYCLE_HARNESS = """\
#include "mujs.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    js_State *J = js_newstate(NULL, NULL, 0);
    static char script[4096];
    memcpy(script, data, size);
    js_dostring(J, script);
    js_freestate(J);
    return 0;
}
"""

REAL_TARGET_CRASH_LOG = """\
#1      INITED cov: 12 ft: 35
ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
#0 0x41b2c0 in decode_core /workspace/src/decode.c:42:13
SUMMARY: AddressSanitizer: heap-buffer-overflow decode.c:42:13
"""

UBSAN_CRASH_LOG = """\
/work/src/uavs3d/dec-bitstream.c:412:9: runtime error: signed integer overflow
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior dec-bitstream.c:412
"""


class TestStaticValidity:
    def test_null_handle_to_object_api_is_precondition_violation(self):
        v = static_harness_validity(NULL_HANDLE_HARNESS, known_entries=frozenset({"onig_search"}))
        assert v.preconditions_ok is False
        assert v.harness_invalid

    def test_lifecycle_harness_is_valid(self):
        v = static_harness_validity(
            VALID_LIFECYCLE_HARNESS, known_entries=frozenset({"js_newstate", "js_dostring", "js_freestate"}),
            lifecycle_profile="mujs",
        )
        assert v.preconditions_ok is True
        assert v.input_reached_entry is True
        assert not v.harness_invalid

    def test_empty_harness_fails_input_reach(self):
        v = static_harness_validity(EMPTY_HARNESS, known_entries=frozenset({"deflate_decompress"}))
        assert v.input_reached_entry is False
        assert v.harness_invalid

    def test_missing_fuzzer_entry_is_invalid(self):
        v = static_harness_validity("int main(void){return 0;}", known_entries=frozenset({"x"}))
        assert v.preconditions_ok is False


class TestCompileDiagnosticsGate:
    def test_harness_incompatible_pointer_types_blocked(self):
        log = (
            "/workspace/harness/mujs_fuzzer.c:17:36: warning: incompatible pointer types "
            "passing 'js_State *' to parameter of type 'const char *' [-Wincompatible-pointer-types]\n"
            "/workspace/src/jsrun.c:120:5: warning: unused result [-Wunused-result]\n"
        )
        bad = blocking_harness_diagnostics(log, "mujs_fuzzer.c")
        assert len(bad) == 1
        assert "incompatible pointer" in bad[0]

    def test_target_own_warnings_do_not_block(self):
        log = (
            "/workspace/src/jsrun.c:120:5: warning: unused result [-Wunused-result]\n"
            "/workspace/src/jsparse.c:8:3: warning: shifting by negative amount\n"
        )
        assert blocking_harness_diagnostics(log, "mujs_fuzzer.c") == []


class TestSmokeClassification:
    def test_asan_seed_crash_is_harness_crash_on_seed(self):
        assert classify_smoke(REAL_TARGET_CRASH_LOG, executed_units=1) == SMOKE_CRASH_ON_SEED

    def test_completed_ubsan_report_is_not_a_harness_crash(self):
        # halt_on_error=0: UBSan prints but the seed completed (mujs vartab-1).
        assert classify_smoke(UBSAN_CRASH_LOG, executed_units=1) == SMOKE_OK

    def test_clean_smoke_is_ok(self):
        assert classify_smoke("stat::number_of_executed_units: 1", executed_units=1) == SMOKE_OK

    def test_empty_smoke_is_unknown_never_ok(self):
        assert classify_smoke("", executed_units=None) == SMOKE_UNKNOWN
        assert classify_smoke(UBSAN_CRASH_LOG, executed_units=None) == SMOKE_UNKNOWN


class TestDataFlowGate:
    """The gate is data-flow based, not name-based: a harness that hands the
    fuzz bytes (directly or via a copied buffer) to ANY non-void ingested entry
    passes, however the entry is named; one that never delivers input fails."""

    EVAL_HARNESS = """\
#include "mujs.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    js_State *J = js_newstate(NULL, NULL, 0);
    static char script[4096];
    memcpy(script, data, size);
    script[size] = '\\0';
    js_dostring(J, script);
    js_freestate(J);
    return 0;
}
"""

    def test_data_flow_to_eval_named_entry_passes(self):
        v = static_harness_validity(
            self.EVAL_HARNESS,
            known_entries=frozenset({"js_newstate", "js_dostring", "js_freestate"}),
            non_void_entries=frozenset({"js_newstate", "js_dostring"}),
        )
        assert v.input_reached_entry is True

    def test_renamed_fuzz_params_are_followed(self):
        harness = """\
#include "oniguruma.h"
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
    onig_search((void *)0, d, d + s, 0, s, 0, 0);
    return 0;
}
"""
        v = static_harness_validity(harness, known_entries=frozenset({"onig_search"}))
        assert v.input_reached_entry is True

    def test_strncpy_derived_buffer_counts(self):
        harness = """\
#include "x.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static char buf[1024];
    strncpy(buf, (const char *)data, size);
    x_parse(buf);
    return 0;
}
"""
        v = static_harness_validity(harness, known_entries=frozenset({"x_parse"}))
        assert v.input_reached_entry is True

    def test_teardown_call_without_input_is_rejected(self):
        # js_freestate(J) touches no fuzz bytes; it must not satisfy the gate.
        harness = """\
#include "mujs.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    js_State *J = js_newstate(NULL, NULL, 0);
    js_freestate(J);
    return 0;
}
"""
        v = static_harness_validity(
            harness,
            known_entries=frozenset({"js_newstate", "js_dostring", "js_freestate"}),
            non_void_entries=frozenset({"js_newstate", "js_dostring"}),
        )
        assert v.input_reached_entry is False

    def test_direct_return_zero_template_is_rejected(self):
        harness = "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { return 0; }"
        v = static_harness_validity(harness, known_entries=frozenset({"x_parse"}))
        assert v.input_reached_entry is False


class TestCrashAttribution:
    def test_invalid_harness_crash_stops_at_harness_invalid(self):
        v = static_harness_validity(NULL_HANDLE_HARNESS, known_entries=frozenset({"onig_search"}))
        out = attribute_crash(crash_log=REAL_TARGET_CRASH_LOG, validity=v, smoke=SMOKE_OK)
        assert out == "harness_invalid"

    def test_seed_crash_with_valid_static_harness_is_preserved_uncertain(self):
        # R3 / P0-C: the harness is well-formed (preconditions_ok, reached a
        # legal public entry) but the benign seed crashed.  On a legal public
        # API this can be a REAL target fault on normal input; do NOT drop it as
        # harness_invalid.  Keep it as a pending candidate for independent review.
        v = static_harness_validity(
            VALID_LIFECYCLE_HARNESS, known_entries=frozenset({"js_dostring"}), lifecycle_profile="mujs",
        )
        out = attribute_crash(crash_log=REAL_TARGET_CRASH_LOG, validity=v, smoke=SMOKE_CRASH_ON_SEED)
        assert out == "precondition_unknown"

    def test_valid_harness_target_fault_is_not_dismissed(self):
        v = static_harness_validity(
            VALID_LIFECYCLE_HARNESS, known_entries=frozenset({"js_dostring"}), lifecycle_profile="mujs",
        )
        out = attribute_crash(crash_log=REAL_TARGET_CRASH_LOG, validity=v, smoke=SMOKE_OK)
        assert out == "target_fault"

    def test_valid_harness_ubsan_fault_is_target_fault(self):
        v = static_harness_validity(
            VALID_LIFECYCLE_HARNESS, known_entries=frozenset({"js_dostring"}), lifecycle_profile="mujs",
        )
        out = attribute_crash(crash_log=UBSAN_CRASH_LOG, validity=v, smoke=SMOKE_OK)
        assert out == "target_fault"
