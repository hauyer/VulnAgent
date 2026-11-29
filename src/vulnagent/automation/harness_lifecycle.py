"""W1: official public-lifecycle mining for harness generation.

A fuzz harness is only *valid* when it drives the target through the exact
create/init -> use -> destroy sequence the target's own public examples use.
The old template path arity-guessed calls straight from headers: it passed
``(js_State *)0`` into ``js_newevalerror`` (mujs), ``0`` as the regex handle
into ``onig_search`` (oniguruma), or a scratch cast into ``duk_hthread *``
(duktape). Those crash on the very first seed and the discovery side then
recorded the harness-induced SEGV as a *target* vulnerability candidate.

This module:

1. keeps mined, target-specific official lifecycles (extracted from the target's
   own shipped examples: mujs ``src/main.c``, oniguruma ``sample/simple.c``,
   the duktape amalgamation API);
2. confirms a profile actually applies to THIS source snapshot (the required
   public symbols must have been discovered by ingest, and the source tree
   itself must show the init call being used -- :func:`mine_lifecycle_evidence`);
3. renders a harness whose calls obey the mined preconditions: an invalid
   *input* (bad pattern, malformed script) is a LEGAL REJECT that returns
   normally and must never be mistaken for a harness fault or a target crash.

The LLM may still adapt inputs around this fixed lifecycle; it is never
allowed to invent a new call sequence. This module is pure C/text logic with no
I/O beyond reading the source tree for the evidence probe.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from vulnagent.automation.target_ingest import TargetSpec
from vulnagent.research.taint import MAX_TAINT_ENTRY_NAMES

logger = logging.getLogger(__name__)

__all__ = [
    "FormatEntryNames",
    "ProfileBuildSpec",
    "LifecycleProfile",
    "LIFECYCLE_PROFILES",
    "match_build_profile",
    "match_lifecycle_profile",
    "mine_lifecycle_evidence",
    "build_lifecycle_harness",
    "intake_metadata_with_taint_entries",
    "profile_taint_entry_names",
    "profile_taint_scope_files",
]


@dataclass(frozen=True, slots=True)
class ProfileBuildSpec:
    """Declarative static-library build overrides owned by a target profile."""

    cmake_options: tuple[str, ...] = ()
    cmake_build_target: str = ""
    cmake_parallel: int | None = None
    static_lib_name: str = ""
    pkgconfig_subpath: str = ""


@dataclass(frozen=True, slots=True)
class FormatEntryNames:
    """AUD-18: format knowledge -> the real read-side entry symbols.

    This is profile DATA, not a research fact: it names the entry functions a
    declared archive format actually drives. ``source_files`` keeps every list
    traceable to the target's own source (never a name guessed from the format
    label).
    """

    format: str
    entry_names: tuple[str, ...]
    source_files: tuple[str, ...]



@dataclass(frozen=True, slots=True)
class LifecycleProfile:
    """One mined official lifecycle for a family of targets.

    Attributes:
        profile_id: stable short name, stamped into the generated harness and
        into the HarnessArtifact metadata.
        project_substrings: lowercased substrings of ``spec.name`` that select
        this profile.
        required_symbols: public functions that MUST be present in the ingested
        entry list before the profile is applied -- a profile only renders a
        call sequence this snapshot actually exports.
        public_headers: headers the rendered harness includes (verified against
        the ingest header list by validate_harness).
        harness_c: the complete, compilable C harness using the official
        init/use/destroy sequence.
        source_evidence: where the sequence was mined from, kept for the
        evidence ledger.
    """

    profile_id: str
    project_substrings: tuple[str, ...]
    required_symbols: tuple[str, ...]
    public_headers: tuple[str, ...]
    harness_c: str
    source_evidence: str
    # AUD-18: per declared format, the REAL read-side entry functions.
    format_entry_names: tuple[FormatEntryNames, ...] = ()
    # Declarative profile capability flags (replaces per-product branches in
    # generic harness generation and discovery).
    focused_mode: bool = False
    excluded_symbols: tuple[str, ...] = ()
    omit_default_dict: bool = False
    strict_gate: bool = False
    build_spec: ProfileBuildSpec | None = None


_MUJS_HARNESS = '''\
/* Auto-generated libFuzzer harness for mujs.
 * generator: lifecycle:mujs
 * Official public lifecycle mined from src/main.c:
 *   J = js_newstate(NULL, NULL, 0); ... js_dostring(J, source); ... js_freestate(J);
 * Notes:
 *  - js_dostring requires a NUL-terminated C string; the fuzz bytes are copied
 *    into a bounded buffer and NUL-terminated (never passed raw).
 *  - a malformed script is a LEGAL REJECT: js_dostring returns nonzero and the
 *    state stays usable. That return value is NOT a harness fault and NOT a
 *    target crash; the harness must not abort on it.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "mujs.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    js_State *J = js_newstate(NULL, NULL, 0);
    if (!J) return 0;
    static char script[65536];
    size_t n = size < sizeof(script) - 1 ? size : sizeof(script) - 1;
    memcpy(script, data, n);
    script[n] = '\\0';
    js_dostring(J, script);
    js_gc(J, 0);
    js_freestate(J);
    return 0;
}
'''

_DUKTAPE_HARNESS = '''\
/* Auto-generated libFuzzer harness for duktape.
 * generator: lifecycle:duktape
 * Official public lifecycle from the duktape amalgamation API:
 *   ctx = duk_create_heap_default(); ... duk_peval_lstring(ctx, data, len);
 *   duk_pop(ctx); ... duk_destroy_heap(ctx);
 * Notes:
 *  - duk_peval_lstring takes (string, length): fuzz bytes are NOT NUL-terminated
 *    and must not be truncated to a C string.
 *  - a malformed script is a LEGAL REJECT: duk_peval_lstring returns a nonzero
 *    error code and leaves the error object on the stack; we pop it and keep
 *    the heap usable. That is never a harness fault or a target crash.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "duktape.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    duk_context *ctx = duk_create_heap_default();
    if (!ctx) return 0;
    duk_peval_lstring(ctx, (const char *)data, size);
    duk_pop(ctx);
    duk_destroy_heap(ctx);
    return 0;
}
'''

_ONIGURUMA_HARNESS = '''\
/* Auto-generated libFuzzer harness for oniguruma.
 * generator: lifecycle:oniguruma
 * Official public lifecycle mined from sample/simple.c:
 *   onig_new(&reg, pat, pat_end, OPT, ENCODING, ONIG_SYNTAX_DEFAULT, &einfo);
 *   onig_search(reg, str, str_end, str, str_end, region, OPT);
 *   onig_region_free(region, 1); onig_free(reg);
 * Notes:
 *  - fuzz bytes are split in half: first half = regex pattern, second half =
 *    candidate string. An invalid pattern is a LEGAL REJECT (onig_new returns
 *    != ONIG_NORMAL); it is NOT a harness fault and NOT a target crash.
 *  - the regex handle always comes from onig_new -- it is never NULL.
 *  - syntax MUST be ONIG_SYNTAX_DEFAULT: passing NULL makes onig_reg_init
 *    deref syntax->options (segv at 0xc) -- a harness defect, not a target bug.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "oniguruma.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    size_t plen = size / 2;
    OnigRegex reg;
    OnigErrorInfo einfo;
    int r = onig_new(&reg,
                    (const OnigUChar *)data, (const OnigUChar *)(data + plen),
                    ONIG_OPTION_NONE, ONIG_ENCODING_UTF8,
                    ONIG_SYNTAX_DEFAULT, &einfo);
    if (r != ONIG_NORMAL) return 0;  /* legal rejection of a bad pattern */
    OnigRegion *region = onig_region_new();
    if (region != NULL) {
        onig_search(reg,
                    (const OnigUChar *)(data + plen), (const OnigUChar *)(data + size),
                    (const OnigUChar *)(data + plen), (const OnigUChar *)(data + size),
                    region, ONIG_OPTION_NONE);
        onig_region_free(region, 1);
    }
    onig_free(reg);
    return 0;
}
'''

_MINIAUDIO_HARNESS = '''\
/* Auto-generated libFuzzer harness for miniaudio.
 * generator: lifecycle:miniaudio
 * Official public lifecycle from miniaud.io docs / examples:
 *   cfg = ma_decoder_config_init(ma_format_f32, 2, 48000);
 *   ma_decoder_init_memory(pData, dataSize, &cfg, &decoder);
 *   ma_decoder_read_pcm_frames(&decoder, buf, frames, &framesRead);  (loop)
 *   ma_decoder_uninit(&decoder);
 * Notes:
 *  - fuzz bytes are the whole in-memory audio blob handed to init_memory; the
 *    decoder auto-sniffs RIFF/WAVE, FLAC, MP3. A malformed blob is a LEGAL
 *    REJECT: init_memory returns != MA_SUCCESS and we just uninit. Never a
 *    harness fault or a target crash.
 *  - the decoder handle always comes from ma_decoder_init_memory; we never pass
 *    a stack/NULL pointer to read_pcm_frames.
 */
#include <stdint.h>
#include <stddef.h>
#include "miniaudio.h"

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ma_decoder_config cfg = ma_decoder_config_init(ma_format_f32, 2, 48000);
    ma_decoder decoder;
    if (ma_decoder_init_memory(data, size, &cfg, &decoder) != MA_SUCCESS) {
        return 0;  /* legal rejection of a non-audio / corrupt blob */
    }
    float buf[4096];
    ma_uint64 total = 0;
    for (;;) {
        ma_uint64 framesRead = 0;
        ma_decoder_read_pcm_frames(&decoder, buf, 4096 / 2, &framesRead);
        total += framesRead;
        if (framesRead == 0) break;
    }
    ma_decoder_uninit(&decoder);
    (void)total;
    return 0;
}
'''

_CGLTF_HARNESS = '''\
/* Auto-generated libFuzzer harness for cgltf.
 * generator: lifecycle:cgltf
 * Official public lifecycle from README / cgltf_parse_file example:
 *   cgltf_options opts = {0};
 *   cgltf_data* data = NULL;
 *   cgltf_result r = cgltf_parse(&opts, bytes, size, &data);
 *   if (r == cgltf_result_success) { cgltf_free(data); }
 * Notes:
 *  - fuzz bytes are the raw glTF JSON or GLB binary blob handed to
 *    cgltf_parse(data, size). A malformed document is a LEGAL REJECT: parse
 *    returns != cgltf_result_success and data stays NULL. Never a harness
 *    fault or a target crash.
 *  - cgltf_free MUST be called on a successful parse to keep memory flat; the
 *    harness never calls load_buffers (no file access in a network-isolated
 *    container) -- parse-only exercises jsmn + GLB chunk arithmetic.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "cgltf.h"

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    cgltf_options opts;
    memset(&opts, 0, sizeof(opts));
    cgltf_data* gltf = NULL;
    cgltf_result r = cgltf_parse(&opts, data, size, &gltf);
    if (r == cgltf_result_success && gltf != NULL) {
        cgltf_free(gltf);
    }
    return 0;
}
'''

_STB_IMAGE_HARNESS = '''\
/* Auto-generated libFuzzer harness for stb_image.
 * generator: lifecycle:stb_image
 * Official public lifecycle from stb_image.h / stb examples:
 *   data = stbi_load_from_memory(buffer, len, &x, &y, &comp, 0);
 *   if (data) stbi_image_free(data);
 * Notes:
 *  - fuzz bytes are handed straight to stbi_load_from_memory(buffer, len); the
 *    loader sniffs PNG/JPEG/BMP/TGA/GIF/PSD. A corrupt file is a LEGAL REJECT:
 *    load_from_memory returns NULL and we just skip free. Never a harness fault
 *    or a target crash.
 *  - the pixel buffer always comes from stbi_load_from_memory; we never pass a
 *    stack/NULL pointer to stbi_image_free.
 */
#include <stdint.h>
#include <stddef.h>
#include "stb_image.h"

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    int x = 0, y = 0, comp = 0;
    stbi_uc *img = stbi_load_from_memory(data, (int)size, &x, &y, &comp, 0);
    if (img != NULL) {
        stbi_image_free(img);
    }
    return 0;
}
'''

_LIFECYCLE_PROFILES_TAIL_MARKER = None

_PARSON_HARNESS = '''\
/* Auto-generated libFuzzer harness for parson.
 * generator: lifecycle:parson
 * Official public lifecycle from parson README / parson.h:
 *   value = json_parse_string(string); ... json_value_free(value);
 * Notes:
 *  - json_parse_string needs a NUL-terminated C string; fuzz bytes are copied
 *    into a bounded buffer and NUL-terminated (never passed raw).
 *  - malformed JSON is a LEGAL REJECT: json_parse_string returns NULL; we skip
 *    free. Never a harness fault or a target crash.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "parson.h"

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    static char buf[16384];
    size_t n = size < sizeof(buf) - 1 ? size : sizeof(buf) - 1;
    memcpy(buf, data, n);
    buf[n] = '\\0';
    JSON_Value *v = json_parse_string(buf);
    if (v != NULL) {
        json_value_free(v);
    }
    return 0;
}
'''

_LIBARCHIVE_FOCUSED_HARNESS = '''\
/* Auto-generated focused libFuzzer harness for libarchive.
 * generator: lifecycle:libarchive-focused
 * Scope: RAR5, 7-Zip (including entry/substream traversal), and xz filter.
 * ZIP readers are deliberately not registered.
 * Public lifecycle follows libarchive's archive_read API and shipped tests.
 */
#include <stdint.h>
#include <stddef.h>
#include <archive.h>
#include <archive_entry.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL || size == 0 || size > (16u * 1024u * 1024u)) return 0;

    struct archive *a = archive_read_new();
    if (a == NULL) return 0;

    /* Keep the reader surface restricted to the requested parser/filter set. */
    archive_read_support_filter_none(a);
    archive_read_support_filter_xz(a);
    archive_read_support_format_rar5(a);
    archive_read_support_format_7zip(a);
    archive_read_support_format_raw(a);

    int open_status = archive_read_open_memory(a, data, size);
    if (open_status == ARCHIVE_OK || open_status == ARCHIVE_WARN) {
        struct archive_entry *entry = NULL;
        uint8_t output[4096];
        size_t total_output = 0;
        unsigned int entries = 0;
        int status;

        while (entries < 64 && total_output < (8u * 1024u * 1024u)) {
            status = archive_read_next_header(a, &entry);
            if (status != ARCHIVE_OK && status != ARCHIVE_WARN) break;
            ++entries;

            while (total_output < (8u * 1024u * 1024u)) {
                la_ssize_t count = archive_read_data(a, output, sizeof(output));
                if (count <= 0) break;
                total_output += (size_t)count;
            }
        }
    }

    archive_read_free(a);
    return 0;
}
'''

LIFECYCLE_PROFILES: tuple[LifecycleProfile, ...] = (
    LifecycleProfile(
        profile_id="libarchive-focused",
        project_substrings=("libarchive",),
        required_symbols=(
            "archive_read_new", "archive_read_free",
            "archive_read_support_filter_none", "archive_read_support_filter_xz",
            "archive_read_support_format_rar5", "archive_read_support_format_7zip",
            "archive_read_support_format_raw", "archive_read_open_memory",
            "archive_read_next_header", "archive_read_data",
        ),
        public_headers=("archive.h", "archive_entry.h"),
        harness_c=_LIBARCHIVE_FOCUSED_HARNESS,
        source_evidence="libarchive archive_read public API and shipped read-format tests",
        # AUD-18: every name below is a real symbol in the target's own tree.
        # ``source_files`` are the files the symbol is defined in, so an entry
        # list can always be audited against this snapshot.
        format_entry_names=(
            FormatEntryNames(
                format="rar5",
                entry_names=(
                    "archive_read_support_format_rar5",
                    "rar5_bid",
                    "rar5_read_header",
                    "rar5_read_data",
                    "rar5_read_data_skip",
                    "rar5_cleanup",
                ),
                source_files=("libarchive/archive_read_support_format_rar5.c",),
            ),
            FormatEntryNames(
                format="7z",
                entry_names=(
                    "archive_read_support_format_7zip",
                    "archive_read_format_7zip_bid",
                    "archive_read_format_7zip_read_header",
                    "archive_read_format_7zip_read_data",
                    "archive_read_format_7zip_read_data_skip",
                    "archive_read_format_7zip_cleanup",
                ),
                source_files=("libarchive/archive_read_support_format_7zip.c",),
            ),
            FormatEntryNames(
                format="xz",
                entry_names=(
                    "archive_read_support_filter_xz",
                    "xz_bidder_bid",
                    "xz_bidder_init",
                    "xz_filter_read",
                    "xz_filter_close",
                ),
                source_files=("libarchive/archive_read_support_filter_xz.c",),
            ),
        ),
        focused_mode=True,
        excluded_symbols=("archive_read_support_format_zip",),
        omit_default_dict=True,
        strict_gate=True,
        build_spec=ProfileBuildSpec(
            cmake_options=(
                "-DENABLE_TEST=OFF",
                "-DENABLE_TAR=OFF",
                "-DENABLE_CPIO=OFF",
                "-DENABLE_CAT=OFF",
                "-DENABLE_UNZIP=OFF",
            ),
            cmake_build_target="archive_static",
            cmake_parallel=2,
            static_lib_name="libarchive.a",
            pkgconfig_subpath="build/pkgconfig/libarchive.pc",
        ),
    ),
    LifecycleProfile(
        profile_id="mujs",
        project_substrings=("mujs",),
        required_symbols=("js_newstate", "js_freestate", "js_dostring"),
        public_headers=("mujs.h",),
        harness_c=_MUJS_HARNESS,
        source_evidence="mujs src/main.c official example lifecycle",
    ),
    LifecycleProfile(
        profile_id="duktape",
        project_substrings=("duktape",),
        required_symbols=("duk_create_heap_default", "duk_destroy_heap", "duk_peval_lstring"),
        public_headers=("duktape.h",),
        harness_c=_DUKTAPE_HARNESS,
        source_evidence="duktape amalgamation public API lifecycle",
    ),
    LifecycleProfile(
        profile_id="oniguruma",
        project_substrings=("oniguruma", "onig"),
        required_symbols=("onig_new", "onig_search", "onig_free", "onig_region_new"),
        public_headers=("oniguruma.h",),
        harness_c=_ONIGURUMA_HARNESS,
        source_evidence="oniguruma sample/simple.c official example lifecycle",
    ),
    LifecycleProfile(
        profile_id="miniaudio",
        project_substrings=("miniaudio",),
        required_symbols=("ma_decoder_init_memory", "ma_decoder_read_pcm_frames", "ma_decoder_uninit"),
        public_headers=("miniaudio.h",),
        harness_c=_MINIAUDIO_HARNESS,
        source_evidence="miniaud.io official ma_decoder memory lifecycle",
    ),
    LifecycleProfile(
        profile_id="cgltf",
        project_substrings=("cgltf",),
        required_symbols=("cgltf_parse", "cgltf_free"),
        public_headers=("cgltf.h",),
        harness_c=_CGLTF_HARNESS,
        source_evidence="cgltf README cgltf_parse/cgltf_free memory lifecycle",
    ),
    LifecycleProfile(
        profile_id="stb_image",
        project_substrings=("stb_image", "stb"),
        required_symbols=("stbi_load_from_memory", "stbi_image_free"),
        public_headers=("stb_image.h",),
        harness_c=_STB_IMAGE_HARNESS,
        source_evidence="stb_image.h stbi_load_from_memory/stbi_image_free public API",
    ),
    LifecycleProfile(
        profile_id="parson",
        project_substrings=("parson",),
        required_symbols=("json_parse_string", "json_value_free"),
        public_headers=("parson.h",),
        harness_c=_PARSON_HARNESS,
        source_evidence="parson README json_parse_string/json_value_free lifecycle",
    ),
)


def _format_profile(target_path: str | Path) -> LifecycleProfile | None:
    """Return the mined profile whose format table this target declares."""

    lower = str(target_path).lower()
    for profile in LIFECYCLE_PROFILES:
        if not profile.format_entry_names:
            continue
        if not any(sub in lower for sub in profile.project_substrings):
            continue
        return profile
    return None


def profile_taint_entry_names(target_path: str | Path) -> tuple[str, ...]:
    """AUD-18: the format entry population an intake target declares.

    The profile table is the ONLY source of this knowledge. A path that does
    not select a profile with a format table yields ``()`` -- the request
    producer then never writes the key and the research fallback chain stays
    byte-for-byte unchanged.
    """

    profile = _format_profile(target_path)
    if profile is None:
        return ()
    names: list[str] = []
    seen: set[str] = set()
    for spec in profile.format_entry_names:
        for name in spec.entry_names:
            if name not in seen:
                seen.add(name)
                names.append(name)
    # ``> MAX_TAINT_ENTRY_NAMES`` is NOT truncated here: the request carries
    # the full population and research's existing max_entry_names branch
    # fail-closes it (``budget_exhausted``, ``paths == ()``).
    if len(names) > MAX_TAINT_ENTRY_NAMES:
        logger.warning(
            "taint entry population exceeds %d names for %s; research will "
            "fail closed with budget_exhausted:max_entry_names",
            MAX_TAINT_ENTRY_NAMES,
            profile.profile_id,
        )
    return tuple(names)


def profile_taint_scope_files(target_path: str | Path) -> tuple[str, ...]:
    """AUD-18: the source files the declared format entry population is in.

    Same profile, same producer, same evidence as
    :func:`profile_taint_entry_names`: the union of ``source_files`` from the
    matched format table. ``()`` means "no scope knowledge" and the intake
    producer then never writes the key.
    """

    profile = _format_profile(target_path)
    if profile is None:
        return ()
    files: list[str] = []
    seen: set[str] = set()
    for spec in profile.format_entry_names:
        for path in spec.source_files:
            if path not in seen:
                seen.add(path)
                files.append(path)
    return tuple(files)


def intake_metadata_with_taint_entries(
    target_path: str | Path,
    metadata: dict[str, object],
) -> dict[str, object]:
    """AUD-18 single producer: inject the taint basis keys at intake.

    Writes ``taint_entry_names`` and the companion ``taint_scope_files``
    together (same profile, same source evidence). Returns the SAME mapping
    when the target declares no format table, so both keys stay absent (not
    empty) and Discovery keeps the conservative path.
    """

    names = profile_taint_entry_names(target_path)
    if not names:
        return metadata
    enriched = dict(metadata)
    enriched["taint_entry_names"] = list(names)
    scope = profile_taint_scope_files(target_path)
    if scope:
        enriched["taint_scope_files"] = list(scope)
    return enriched


def match_build_profile(spec: TargetSpec) -> ProfileBuildSpec | None:
    """Return any declarative build specialization registered for this target family."""

    family_text = f"{spec.name} {spec.source_url}".lower()
    for profile in LIFECYCLE_PROFILES:
        if profile.build_spec is None:
            continue
        if any(sub in family_text for sub in profile.project_substrings):
            return profile.build_spec
    return None


def match_lifecycle_profile(spec: TargetSpec) -> LifecycleProfile | None:
    """Pick the mined lifecycle whose project family matches AND whose required
    public symbols all exist in this snapshot's ingested entry list.

    Requiring the symbols to be present means a profile is never applied to a
    snapshot that lacks the public API it calls (e.g. a mujs tarball variant
    without js_dostring), and internal-only headers can no longer hijack the
    call sequence.
    """
    # Local admission names the target after the directory it was pointed at, so a
    # snapshot admitted as ".../libarchive-<rev>/workspace/src" is named "src".
    # Match the project family against the admitted source identity as well, or
    # the curated carve-out never applies to a directory-based target.
    family_text = f"{spec.name} {spec.source_url}".lower()
    entries = {e.name for e in spec.entry_functions}
    for profile in LIFECYCLE_PROFILES:
        if not any(sub in family_text for sub in profile.project_substrings):
            continue
        missing = tuple(s for s in profile.required_symbols if s not in entries)
        if missing:
            logger.info(
                "lifecycle profile %s skipped for %s: missing public symbols %s",
                profile.profile_id, spec.name, missing,
            )
            continue
        return profile
    return None


def mine_lifecycle_evidence(src_root: Path, profile: LifecycleProfile) -> bool:
    """Probe the extracted source tree for the official init call.

    Returns True when some non-harness ``.c`` file in the target's own tree
    actually calls the profile's creation entry (e.g. ``js_newstate(`` in
    ``main.c``) -- evidence that the mined sequence matches this snapshot rather
    than a generic guess. Read failures degrade to False (no evidence) so the
    caller falls back to the generic template instead of claiming a match.
    """
    marker = f"{profile.required_symbols[0]}("
    try:
        candidates = sorted(src_root.rglob("*.c"))
    except OSError:
        return False
    for cfile in candidates:
        try:
            text = cfile.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if marker in text:
            return True
    return False


def build_lifecycle_harness(spec: TargetSpec, profile: LifecycleProfile) -> str:
    """Render the lifecycle-correct harness. The C body is target-family
    fixed; the header includes are already baked into the snippet, and the
    comment names the target so the evidence ledger can trace it."""
    body = profile.harness_c
    # The C++ linkage guard ``#ifdef __cplusplus / extern "C" / #endif`` is only
    # needed when the harness is compiled as C++ (the fuzzer runtime links an
    # unmangled LLVMFuzzerTestOneInput). For plain-C targets the .c harness is
    # built in C mode, where (a) the guard never emits and (b) the W1 validator
    # naively rejects the literal ``extern "C"``. Drop the guard entirely for C
    # targets so it neither trips the validator nor needs it.
    if getattr(spec, "language", "c") != "c++":
        body = body.replace('#ifdef __cplusplus\nextern "C"\n#endif\n', "")
    return body.replace("for mujs.", f"for {spec.name}.").replace(
        "for duktape.", f"for {spec.name}."
    ).replace("for oniguruma.", f"for {spec.name}.").replace(
        "for libarchive.", f"for {spec.name}."
    )
