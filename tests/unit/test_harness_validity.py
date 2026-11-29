"""Unit tests for vulnagent.automation.harness_validity (W1 gates).

Substitution-port tests: invalid harnesses (NULL handle / commented-out target
calls / died on the bootstrap seed) must be classified harness_invalid and NOT
turned into target candidates; a harness that obeys the lifecycle and crashes
inside the target must NOT be dismissed.
"""
from __future__ import annotations

from vulnagent.automation.harness_validity import (
    HARNESS_INVALID,
    HARNESS_VALIDITY_UNKNOWN,
    INPUT_REACH_NOT_REACHED_PROVEN,
    INPUT_REACH_UNDETERMINED,
    SMOKE_CRASH_ON_SEED,
    SMOKE_OK,
    SMOKE_UNKNOWN,
    TYPE_ORIGIN_CONFUSED,
    TYPE_ORIGIN_UNDETERMINED,
    attribute_crash,
    blocking_harness_diagnostics,
    classify_smoke,
    normalize_harness_validity,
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


# Real artifact (explicit-cast shape), taken verbatim from
# artifacts/e2e_duktape_2026-10-16/runs/500337b468af44f4a7ad/workspace/harness/duktape_fuzzer.c
# Duktape v6: the fuzz scratch buffer is reinterpreted as internal heap objects.
CAST_CONFUSION_HARNESS = """\
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "duk_hthread.h"

static uint8_t scratch[65536];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    size_t n = size < sizeof(scratch) ? size : sizeof(scratch);
    memcpy(scratch, data, n);

    duk_hthread *thr = (duk_hthread *)scratch;
    duk_debug_read_any_ptr(thr);
    return 0;
}
"""

# Real artifact (no-cast shape), taken verbatim from
# artifacts/e2e_real_uavs3d_2026-10-16_v4/runs/3678a40827cb43c1b8c2/workspace/harness/uavs3d_fuzzer.c
# uavs3d v6: ``data`` is handed straight to entries whose headers declare
# ``com_core_t *`` / ``com_lbac_t *`` / ``com_bs_t *`` -- the real misjudged harness.
UNCAST_SIGNATURE_HARNESS = """\
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "decoder/parser.h"

static uint8_t g_scratch[65536];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    size_t n = size < sizeof(g_scratch) ? size : sizeof(g_scratch);
    memcpy(g_scratch, data, n);

    /* --- decoder / parse path --- */
    dec_parse_cons_pred_mode_child(data);
    dec_parse_cu_header(data);
    dec_parse_cu_header_chroma(data);
    dec_parse_ipcm_start(data);
    dec_parse_patch_end(data);
    return 0;
}
"""

# Real artifact (legal byte-reading shape), taken verbatim from
# artifacts/research/workspaces/f6f7060e39e34fd491ca/workspace/harness/target_fuzzer.c
# The template harness only hands bytes (via an explicit (const uint8_t *) cast).
BYTE_READ_HARNESS = """\
#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern void packet_view_parse(const uint8_t *data, size_t size);

static uint8_t g_scratch[65536];
static char g_text[65536];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    size_t n = size < sizeof(g_scratch) ? size : sizeof(g_scratch);
    memcpy(g_scratch, data, n);
    size_t nt = size < sizeof(g_text) - 1 ? size : sizeof(g_text) - 1;
    memcpy(g_text, data, nt);
    g_text[nt] = '\\0';

    /* --- decoder / parse path --- */
    packet_view_parse((const uint8_t *)data, size);
    return 0;
}
"""

OPAQUE_CAST_HARNESS = """\
#include "internal.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Ctx *ctx = (Ctx *)load_context(data);
    decode_frame(ctx, data, size);
    return 0;
}
"""


class TestTypeOriginGate:
    """AUD-01: fuzz bytes must not be reinterpreted as a non-byte container."""

    def test_fuzz_bytes_cast_to_internal_struct_is_invalid(self):
        v = static_harness_validity(
            CAST_CONFUSION_HARNESS, known_entries=frozenset({"duk_debug_read_any_ptr"}),
        )
        assert v.harness_invalid
        assert v.type_origin == TYPE_ORIGIN_CONFUSED
        assert any(r.startswith("type_confusion:") for r in v.reasons)

    def test_uncast_fuzz_bytes_into_object_parameter_is_invalid(self):
        v = static_harness_validity(
            UNCAST_SIGNATURE_HARNESS,
            known_entries=frozenset({"dec_parse_cu_header"}),
            entry_signatures={
                # Signatures transcribed from the artifact's decoder/parser.h
                # (runs/3678a40827cb43c1b8c2/workspace/src/source/decoder/parser.h).
                "dec_parse_cons_pred_mode_child": "u8 dec_parse_cons_pred_mode_child(com_lbac_t * lbac);",
                "dec_parse_cu_header": "int dec_parse_cu_header(com_core_t * core);",
                "dec_parse_cu_header_chroma": "int dec_parse_cu_header_chroma(com_core_t * core);",
                "dec_parse_ipcm_start": "void dec_parse_ipcm_start(com_lbac_t *lbac);",
                "dec_parse_patch_end": "int dec_parse_patch_end(com_bs_t * bs);",
            },
        )
        assert v.harness_invalid
        assert v.type_origin == TYPE_ORIGIN_CONFUSED
        assert any("type_confusion:com_core_t" in r for r in v.reasons)

    def test_byte_reading_harness_stays_valid(self):
        v = static_harness_validity(
            BYTE_READ_HARNESS,
            known_entries=frozenset({"packet_view_parse"}),
            entry_signatures={
                "packet_view_parse": "void packet_view_parse(const uint8_t *data, size_t size);",
            },
        )
        assert v.type_origin == "clean"
        assert not v.harness_invalid

    def test_empty_and_null_harnesses_stay_blocked(self):
        empty = static_harness_validity(
            EMPTY_HARNESS, known_entries=frozenset({"deflate_decompress"}),
        )
        assert empty.harness_invalid
        null_handle = static_harness_validity(
            NULL_HANDLE_HARNESS, known_entries=frozenset({"onig_search"}),
        )
        assert null_handle.harness_invalid
        assert any(
            r.startswith("null_handle_to_object_api:") for r in null_handle.reasons
        )

    def test_extern_prototype_is_not_treated_as_a_call(self):
        # A declaration written before the fuzzer function uses the same
        # surface syntax as a call; only calls inside LLVMFuzzerTestOneInput
        # may be judged.
        harness = """\
#include <stdint.h>
#include <stddef.h>
extern void parse_ctx(SomeCtx *data);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return 0;
}
"""
        v = static_harness_validity(
            harness, known_entries=frozenset({"parse_ctx"}),
            entry_signatures={"parse_ctx": "void parse_ctx(SomeCtx *ctx);"},
        )
        assert v.type_origin == "clean"

    def test_opaque_constructor_cast_is_undetermined_not_invalid(self):
        v = static_harness_validity(
            OPAQUE_CAST_HARNESS, known_entries=frozenset({"decode_frame"}),
        )
        assert v.type_origin == TYPE_ORIGIN_UNDETERMINED
        assert v.preconditions_ok is True
        assert not v.harness_invalid
        assert attribute_crash(
            crash_log=REAL_TARGET_CRASH_LOG, validity=v, smoke=SMOKE_OK,
        ) == "precondition_unknown"
        norm = normalize_harness_validity({
            "build_valid": True,
            "preconditions_ok": True,
            "input_reached_entry": True,
            "type_origin": v.type_origin,
            "reasons": list(v.reasons),
            "smoke": SMOKE_OK,
        })
        assert norm is not None
        assert norm.state == HARNESS_VALIDITY_UNKNOWN


#: The real uavs3d harness shape: the fuzz bytes are forwarded through a helper
#: (``feed``), so the static pass cannot prove they reach a target entry -- and
#: it equally cannot prove they do not.
FEED_INDIRECT_HARNESS = """\
#include <stdint.h>
#include <stddef.h>
static void feed(const unsigned char *bs, int len) {
    (void)bs;
    (void)len;
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16) {
        return 0;
    }
    feed(data, (int)size);
    return 0;
}
"""

#: Provably non-consuming: the fuzz params are only void-cast markers.
EMPTY_BODY_HARNESS = """\
#include <stdint.h>
#include <stddef.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data;
    (void)size;
    return 0;
}
"""


class TestInputReachTriState:
    """AUD-14 follow-up: "not proven reached" must never be reported as
    "proven invalid", while failure-closed blocking is preserved."""

    def test_helper_indirection_is_undetermined_not_invalid(self):
        v = static_harness_validity(
            FEED_INDIRECT_HARNESS,
            known_entries=frozenset({"uavs3d_create", "uavs3d_decode"}),
        )
        assert v.input_reach_state == INPUT_REACH_UNDETERMINED
        assert v.input_reached_entry is False
        assert not v.harness_invalid
        assert any("input_reach_undetermined" in r for r in v.reasons)
        # Attribution of a crash through an unproven route stays unknown,
        # never "harness_invalid" and never a target finding.
        assert attribute_crash(
            crash_log=REAL_TARGET_CRASH_LOG, validity=v, smoke=SMOKE_OK,
        ) == "precondition_unknown"

        norm = normalize_harness_validity({
            "build_valid": True,
            "preconditions_ok": True,
            "input_reached_entry": False,
            "input_reach_state": v.input_reach_state,
            "reasons": list(v.reasons),
            "smoke": SMOKE_OK,
        })
        assert norm is not None
        assert norm.state == HARNESS_VALIDITY_UNKNOWN
        assert norm.state != HARNESS_INVALID
        assert "input_reach_undetermined" in norm.reasons

    def test_legacy_reached_false_record_is_not_invalid(self):
        # Old producers only wrote the boolean.  Without proof that the input
        # never arrives, the record must not be upgraded to INVALID.
        norm = normalize_harness_validity({
            "build_valid": True,
            "preconditions_ok": True,
            "input_reached_entry": False,
            "reasons": ["input_never_reaches_public_entry"],
            "smoke": SMOKE_OK,
        })
        assert norm is not None
        assert norm.state == HARNESS_VALIDITY_UNKNOWN
        assert "input_reach_undetermined" in norm.reasons

    def test_truly_empty_harness_is_proven_invalid(self):
        v = static_harness_validity(
            EMPTY_BODY_HARNESS, known_entries=frozenset({"deflate_decompress"}),
        )
        assert v.input_reach_state == INPUT_REACH_NOT_REACHED_PROVEN
        assert v.input_reached_entry is False
        assert v.harness_invalid
        assert any(
            "input_never_reaches_public_entry" in r for r in v.reasons
        )
        norm = normalize_harness_validity({
            "build_valid": True,
            "preconditions_ok": True,
            "input_reached_entry": False,
            "input_reach_state": v.input_reach_state,
            "reasons": list(v.reasons),
            "smoke": SMOKE_OK,
        })
        assert norm is not None
        assert norm.state == HARNESS_INVALID

    def test_dead_copy_harness_is_proven_invalid(self):
        # libdeflate v3 shape: input is copied into a buffer used nowhere else.
        v = static_harness_validity(
            EMPTY_HARNESS, known_entries=frozenset({"deflate_decompress"}),
        )
        assert v.input_reach_state == INPUT_REACH_NOT_REACHED_PROVEN
        assert v.harness_invalid
        norm = normalize_harness_validity({
            "build_valid": True,
            "preconditions_ok": True,
            "input_reached_entry": False,
            "input_reach_state": v.input_reach_state,
            "reasons": list(v.reasons),
            "smoke": SMOKE_OK,
        })
        assert norm is not None
        assert norm.state == HARNESS_INVALID

    def test_confused_type_origin_stays_invalid(self):
        v = static_harness_validity(
            CAST_CONFUSION_HARNESS,
            known_entries=frozenset({"duk_peval_string"}),
        )
        assert v.type_origin == TYPE_ORIGIN_CONFUSED
        assert v.harness_invalid
        norm = normalize_harness_validity({
            "build_valid": True,
            "preconditions_ok": True,
            "input_reached_entry": True,
            "type_origin": TYPE_ORIGIN_CONFUSED,
            "smoke": SMOKE_OK,
        })
        assert norm is not None
        assert norm.state == HARNESS_INVALID


# --------------------------------------------------------------------------- #
# Runtime reach observation for path-shaped entries.
#
# A path entry reads behind fopen(); the static pass legitimately cannot prove
# it. The smoke gate may promote ``undetermined`` ONLY when the syscall trace
# shows the target opening the harness-created nonce file read-only.
# --------------------------------------------------------------------------- #

from dataclasses import replace as _replace  # noqa: E402

from vulnagent.automation.harness_validity import (  # noqa: E402
    INPUT_REACH_REACHED,
    HarnessValidity,
    apply_runtime_input_reach,
    runtime_input_read_evidence,
)


def _undetermined_validity() -> HarnessValidity:
    return HarnessValidity(
        build_valid=True,
        preconditions_ok=True,
        input_reached_entry=False,
        input_reach_state=INPUT_REACH_UNDETERMINED,
        reasons=("input_reach_undetermined",),
    )


_P = "/tmp/vulnagent_reach_abc"

#: path channel: the entry reopens the filename read-only, then reads it.
_PATH_TRACE = f"""\
1791  openat(AT_FDCWD, "{_P}", O_RDWR|O_CREAT|O_TRUNC, 0666) = 3
1791  openat(AT_FDCWD, "{_P}", O_RDONLY) = 4
1791  read(4, "\\177ELF", 512) = 512
"""

#: FILE* channel: the entry reads the harness's own FILE* fd (3).
_FILE_TRACE = f"""\
1791  openat(AT_FDCWD, "{_P}", O_RDWR|O_CREAT|O_TRUNC, 0666) = 3
1791  read(3, "\\177ELF", 64) = 64
"""

#: fd channel: the harness opens a second fd (4) on the path for the entry.
_FD_TRACE = f"""\
1791  openat(AT_FDCWD, "{_P}", O_RDWR|O_CREAT|O_TRUNC, 0666) = 3
1791  openat(AT_FDCWD, "{_P}", O_RDWR) = 4
1791  read(4, "\\177ELF", 64) = 64
"""

_HARNESS_ONLY_TRACE = f"""\
1791  openat(AT_FDCWD, "{_P}", O_RDWR|O_CREAT|O_TRUNC, 0666) = 3
1791  close(3) = 0
"""

#: A positive read that is unrelated to our file must not count.
_WRONG_FD_TRACE = f"""\
1791  openat(AT_FDCWD, "{_P}", O_RDWR|O_CREAT|O_TRUNC, 0666) = 3
1791  read(9, "unrelated", 9) = 9
"""

#: The loader reads fd 3 before the harness reuses that number; must not count.
_LOADER_READ_TRACE = f"""\
1791  read(3, "\\177ELF", 832) = 832
1791  openat(AT_FDCWD, "{_P}", O_RDWR|O_CREAT|O_TRUNC, 0666) = 3
1791  close(3) = 0
"""


def test_runtime_evidence_accepts_a_target_read_only_open():
    evidence = runtime_input_read_evidence(_PATH_TRACE, path=_P)
    assert evidence["mode"] == "path_open"
    assert evidence["consumed"] is True
    assert evidence["read_bytes"] == 512


def test_runtime_evidence_accepts_a_file_star_read_on_the_harness_fd():
    evidence = runtime_input_read_evidence(_FILE_TRACE, path=_P)
    assert evidence["mode"] == "fd_read"
    assert evidence["consumed"] is True
    assert evidence["created_fd"] == 3


def test_runtime_evidence_accepts_an_fd_read_on_the_second_open():
    evidence = runtime_input_read_evidence(_FD_TRACE, path=_P)
    assert evidence["mode"] == "fd_read"
    assert evidence["consumed"] is True
    assert 4 in evidence["read_fds"]


def test_runtime_evidence_rejects_a_path_nobody_reopened():
    evidence = runtime_input_read_evidence(_HARNESS_ONLY_TRACE, path=_P)
    assert evidence["consumed"] is False
    assert evidence["read"] is False


def test_runtime_evidence_rejects_a_read_on_an_unrelated_fd():
    evidence = runtime_input_read_evidence(_WRONG_FD_TRACE, path=_P)
    assert evidence["consumed"] is False


def test_runtime_evidence_ignores_a_read_before_the_harness_open():
    """fd numbers are reused: a pre-open read is not evidence of consumption."""
    evidence = runtime_input_read_evidence(_LOADER_READ_TRACE, path=_P)
    assert evidence["consumed"] is False
    assert evidence["read"] is False


def test_runtime_evidence_rejects_a_different_path():
    evidence = runtime_input_read_evidence(_PATH_TRACE, path="/tmp/other")
    assert evidence["consumed"] is False


def test_runtime_evidence_promotes_only_with_observed_read():
    for trace in (_PATH_TRACE, _FILE_TRACE, _FD_TRACE):
        promoted, evidence = apply_runtime_input_reach(
            _undetermined_validity(), trace, path=_P,
        )
        assert evidence["consumed"] is True
        assert promoted.input_reached_entry is True
        assert promoted.input_reach_state == INPUT_REACH_REACHED
        assert "input_reach_runtime_attested" in promoted.reasons


def test_runtime_evidence_keeps_undetermined_fail_closed():
    for trace in (_HARNESS_ONLY_TRACE, _WRONG_FD_TRACE, _LOADER_READ_TRACE):
        unchanged, evidence = apply_runtime_input_reach(
            _undetermined_validity(), trace, path=_P,
        )
        assert evidence["consumed"] is False
        assert unchanged.input_reached_entry is False
        assert unchanged.input_reach_state == INPUT_REACH_UNDETERMINED


def test_runtime_evidence_never_overrides_a_proven_static_verdict():
    proven = _replace(
        _undetermined_validity(),
        input_reach_state=INPUT_REACH_NOT_REACHED_PROVEN,
    )
    verdict, evidence = apply_runtime_input_reach(
        proven, _PATH_TRACE, path=_P,
    )
    assert verdict is proven
    assert evidence is None
