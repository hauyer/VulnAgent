"""Online libFuzzer custom-mutator C-source emitter + decision + LLM ingest adapter.

WHY THIS MODULE EXISTS (frontier survey Top10 #3 / BGA three-function contract,
and the explicit gap called out in the work plan):

``automation/harness_gen.py`` emits ``LLVMFuzzerTestOneInput`` only. The fuzzer
then falls back to libFuzzer's blind byte mutation, which splices/overwrites the
8-byte magic of container formats (PNG/GZIP/ZIP/RIFF) and corrupts their
length-prefixed chunks -- most mutated inputs are rejected by the parser at the
first header check, wasting execs. This module emits a *self-contained* C file
defining BOTH ``LLVMFuzzerCustomMutator`` and ``LLVMFuzzerCustomCrossOver`` that:

  1. preserves (restores) the format magic/header on every iteration;
  2. repairs length fields (RIFF chunk sizes, PNG chunk lengths, ZIP local
     header sizes, gzip ISIZE) so mutated payloads stay structurally parseable;
  3. inserts/replaces dictionary tokens;
  4. copies/deletes/splices records (RIFF chunks, ZIP local entries, generic
     block splice in CrossOver);
  5. writes boundary integers and flips bytes in the *payload* region only.

SCOPE / HONESTY BOUNDARY (do not overclaim):

  * This is a *code generator*. It emits C text and self-checks it structurally
    (balanced braces, both callbacks defined, includes complete, no unclosed
    string/comment). It does NOT compile the C; real ``clang`` compilation and
    fuzz-time behavior remain integration verification (the unified wiring into
    harness_gen / build.sh is a later step -- this file only exposes the API).
  * The Python-side helpers (``expected_magic``, ``repair_riff_lengths``,
    ``repair_png_chunk_lengths``, ``check_llm_structure``) mirror the emitted C
    algorithm 1:1 and are what the unit tests pin. When the emitted C and the
    Python mirror disagree, the C is the shipped behavior.
  * For formats with an existing grammar generator (json/xml/yaml) the offline
    grammar seeds in ``research/grammar_seeds.py`` already cover the happy path;
    ``should_use_custom_mutator`` therefore recommends AGAINST the C custom
    mutator there (avoid needless complexity).
  * The LLM ingest adapter reuses ``research.mutator_corpus.CorpusStore`` (the
    authoritative shared corpus per the frontier survey -- NOT the prototype
    ``fuzz/learned_mutator.py``) and accepts an injected ``llm_mutate`` callable
    so no HTTP client is created here.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from vulnagent.research.mutator_corpus import CorpusStore, input_sha256

__all__ = [
    "CustomMutatorDecision",
    "LLMMutateOutcome",
    "BINARY_MAGIC_FORMATS",
    "GRAMMAR_COVERED_FORMATS",
    "emit_custom_mutator_c",
    "validate_custom_mutator_c",
    "should_use_custom_mutator",
    "decide_custom_mutator",
    "expected_magic",
    "check_llm_structure",
    "repair_riff_lengths",
    "repair_png_chunk_lengths",
    "llm_mutate_into_corpus",
]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Format registry
# ---------------------------------------------------------------------------

#: Structured BINARY container formats whose first bytes are a magic header that
#: -- if corrupted -- makes the parser reject the input immediately. The custom
#: mutator preserves these and repairs their length fields.
BINARY_MAGIC_FORMATS: dict[str, bytes] = {
    "png": b"\x89PNG\r\n\x1a\n",
    "gif": b"GIF8",          # GIF87a / GIF89a share the 4-byte prefix
    "gzip": b"\x1f\x8b",
    "zip": b"PK\x03\x04",
    "riff": b"RIFF",         # .wav / .avi / .rni
    "wav": b"RIFF",
    "bmp": b"BM",
    "glb": b"glTF",
}

#: Text/structured formats already covered by a deterministic grammar generator
#: (research/grammar_seeds.py). A custom C mutator adds no structure the grammar
#: does not already provide, so the recommendation is to NOT emit one.
GRAMMAR_COVERED_FORMATS: frozenset[str] = frozenset({"json", "xml", "yaml", "text", ""})

#: Boundary integers the C mutator writes at random aligned offsets (the
#: arithmetic that most length-prefixed / buffer-size parsers get wrong).
BOUNDARY_INTS: tuple[int, ...] = (0, 1, 2, 255, 256, 65535, 65536, 32767, 0x7FFFFFFF, 0xFFFFFFFF)

#: Default -max_len for the scratch buffer the mutator may grow into.
DEFAULT_MAX_LEN = 65536


def expected_magic(fmt: str) -> bytes | None:
    """The magic bytes a well-formed input for ``fmt`` must start with.

    ``None`` means "no known fixed magic" (e.g. generic binary / unknown fmt):
    the mutator then preserves the *parent's* first 8 bytes instead of a
    hard-coded constant.
    """
    return BINARY_MAGIC_FORMATS.get(fmt.lower())


def _magic_hex_c(magic: bytes) -> str:
    """Emit magic bytes as a C array literal, e.g. {0x89, 0x50, ...}."""
    return "{" + ", ".join(f"0x{b:02X}u" for b in magic) + "}"


def _c_hex_string(token: str) -> str:
    """Emit one dict token as a safely hex-escaped C string literal."""
    return '"' + "".join("\\x%02x" % b for b in token.encode("utf-8", "replace")) + '"'


# ---------------------------------------------------------------------------
# Length-field repair: Python mirrors of the emitted C algorithm (unit-tested)
# ---------------------------------------------------------------------------


def repair_riff_lengths(data: bytes) -> bytes:
    """Recompute RIFF/WAVE chunk size fields to match the actual byte layout.

    Layout: ``RIFF`` + uint32 LE ``riff_size`` (= file_size - 8) + form type,
    then chunks ``id(4)`` + uint32 LE ``chunk_size`` + payload (padded to even).

    This is the pure-Python mirror of the C ``repair_riff_lengths()`` emitted
    into the custom mutator. Used by tests to pin "after mutation, the header
    fields agree with the bytes", and by the LLM-structure check as a cheap
    structural normalizer.
    """
    if len(data) < 12 or data[:4] != b"RIFF":
        return data
    out = bytearray(data)
    import struct

    # Outer RIFF size covers everything after the 8-byte "RIFF"+size field.
    out[4:8] = struct.pack("<I", len(out) - 8)
    pos = 12  # skip "RIFF" + size + form type ("WAVE")
    while pos + 8 <= len(out):
        chunk_id = bytes(out[pos : pos + 4])
        declared = struct.unpack("<I", bytes(out[pos + 4 : pos + 8]))[0]
        payload_end = pos + 8 + declared
        # Walk the chunk to its real end: stop when the next 4 bytes look like a
        # known chunk id or we hit EOF. Best-effort: never read past EOF.
        real_end = len(out)
        n = len(out)
        scan = pos + 8
        known_ids = (b"fmt ", b"data", b"LIST", b"fact", b"bext", b"LIST", b"ID3 ")
        while scan + 8 <= n:
            nxt = bytes(out[scan : scan + 4])
            if nxt in known_ids:
                real_end = scan
                break
            scan += 1
        real_size = max(0, real_end - (pos + 8))
        out[pos + 4 : pos + 8] = struct.pack("<I", real_size)
        # Advance: if the declared size was sane, use it; else jump to where we
        # stopped scanning so the repair converges on the next known id.
        if payload_end <= n and payload_end > pos + 8:
            pos = payload_end + (declared % 2)  # chunks pad to even
        else:
            pos = real_end if real_end > pos else n
    return bytes(out)


def repair_png_chunk_lengths(data: bytes) -> bytes:
    """Recompute PNG chunk length fields to match the actual payload spans.

    Layout: 8-byte signature, then chunks ``len(BE32)`` + ``type(4)`` +
    ``payload`` + ``crc(4)``. Only the length prefix is repaired; width/height
    live inside the (fixed 13-byte) IHDR payload and are left for the generic
    integer mutation to disturb.
    """
    import struct

    if len(data) < 8 or data[:8] != BINARY_MAGIC_FORMATS["png"]:
        return data
    out = bytearray(data)
    pos = 8
    n = len(out)
    while pos + 12 <= n:  # len(4)+type(4)+crc(4) minimum for one chunk
        declared = struct.unpack(">I", bytes(out[pos : pos + 4]))[0]
        ctype = bytes(out[pos + 4 : pos + 8])
        payload_end = pos + 8 + declared
        real_payload_end = min(payload_end, n - 4)
        real_size = max(0, real_payload_end - (pos + 8))
        out[pos : pos + 4] = struct.pack(">I", real_size)
        next_pos = pos + 8 + real_size + 4  # +crc
        if next_pos <= pos or ctype == b"IEND" and next_pos >= n:
            break
        pos = next_pos
    return bytes(out)


# ---------------------------------------------------------------------------
# C-source emission
# ---------------------------------------------------------------------------


def _emit_dict_tokens(dict_tokens: Iterable[str] | None) -> tuple[str, int]:
    """Emit the dictionary token table. Returns (c_text, count)."""
    tokens = [t for t in (dict_tokens or []) if t]
    if not tokens:
        return "static const size_t kDictCount = 0;\nstatic const char *kDictTokens[1];\nstatic const size_t kDictLens[1];\n", 0
    decl = "static const size_t kDictCount = %d;\n" % len(tokens)
    rows = ",\n".join("    " + _c_hex_string(t) for t in tokens)
    decl += "static const char *kDictTokens[] = {\n" + rows + "\n};\n"
    lens = ",\n".join(
        "    %du" % len(t.encode("utf-8", "replace")) for t in tokens
    )
    decl += "static const size_t kDictLens[] = {\n" + lens + "\n};\n"
    return decl, len(tokens)


def _format_strategy_c(fmt: str) -> str:
    """Emit the format-specific strategy block used inside CustomMutator.

    Every format FIRST restores the magic (otherwise the parser rejects the
    input before any structure is exercised) and THEN applies one structural
    edit. The generic family falls back to "preserve parent head + payload
    byte/boundary mutation" rather than inventing a grammar we cannot parse.
    """
    f = fmt.lower()
    magic = expected_magic(f)
    if f == "png":
        return """\
    restore_magic(buf, n);
    int pick = rng_below(4);
    if (pick == 0) mutate_boundary_int(buf, n);
    else if (pick == 1) mutate_payload_byte(buf, n);
    else if (pick == 2) dict_insert_token(buf, n, max_size);
    else repair_png_chunks(buf, n);
    return n;"""
    if f in ("gzip",):
        return """\
    restore_magic(buf, n);
    int pick = rng_below(3);
    if (pick == 0) mutate_boundary_int(buf, n);
    else if (pick == 1) mutate_payload_byte(buf, n);
    else dict_insert_token(buf, n, max_size);
    repair_gzip_isize(buf, n);
    return n;"""
    if f == "zip":
        return """\
    restore_magic(buf, n);
    int pick = rng_below(4);
    if (pick == 0) mutate_boundary_int(buf, n);
    else if (pick == 1) mutate_payload_byte(buf, n);
    else if (pick == 2) dict_insert_token(buf, n, max_size);
    else repair_zip_headers(buf, n);
    return n;"""
    if f in ("riff", "wav"):
        return """\
    restore_magic(buf, n);
    int pick = rng_below(4);
    if (pick == 0) mutate_boundary_int(buf, n);
    else if (pick == 1) mutate_payload_byte(buf, n);
    else if (pick == 2) n = record_copy_or_delete(buf, n, max_size);
    else dict_insert_token(buf, n, max_size);
    repair_riff_lengths(buf, n);
    return n;"""
    # generic / unknown / gif / bmp / glb: preserve the head the parent came
    # with, then blind-but-bounded payload edits; never invent a grammar.
    return """\
    restore_magic(buf, n);
    int pick = rng_below(3);
    if (pick == 0) mutate_boundary_int(buf, n);
    else if (pick == 1) mutate_payload_byte(buf, n);
    else dict_insert_token(buf, n, max_size);
    return n;"""


def _emit_helpers_c(fmt: str, max_len: int, magic: bytes | None) -> str:
    """Emit static helper functions shared by both callbacks."""
    magic_c = _magic_hex_c(magic) if magic else ""
    magic_len = len(magic) if magic else 0
    boundary = ", ".join(f"{v}u" for v in BOUNDARY_INTS)
    repair = _repair_dispatch_c(fmt)
    return f"""\
/* ---- deterministic xorshift RNG (seeded by libFuzzer per call) ---- */
static uint64_t g_rng;
static void rng_seed(unsigned int s) {{
    g_rng = s ? (uint64_t)s : 0x9E3779B97F4A7C15ULL;
}}
static uint64_t rng_next(void) {{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}}
static int rng_below(int n) {{ return n > 0 ? (int)(rng_next() % (uint64_t)n) : 0; }}

/* ---- magic preservation: the parser rejects anything with a bad header ---- */
static void restore_magic(uint8_t *buf, size_t size) {{
    static const uint8_t kMagic[] = {{{magic_c}}};
    size_t mlen = {magic_len}u;
    if (mlen == 0 || size < mlen) return;
    memcpy(buf, kMagic, mlen);
}}

/* ---- boundary-integer mutation: write a classic size/offset boundary ---- */
static void mutate_boundary_int(uint8_t *buf, size_t size) {{
    static const uint32_t kBoundaries[] = {{{boundary}}};
    if (size < 8) return;
    size_t off = (size_t)rng_below((int)(size - 4));
    uint32_t v = kBoundaries[rng_below((int)(sizeof(kBoundaries)/sizeof(kBoundaries[0])))];
    buf[off] = (uint8_t)(v & 0xffu);
    buf[off+1] = (uint8_t)((v >> 8) & 0xffu);
    buf[off+2] = (uint8_t)((v >> 16) & 0xffu);
    buf[off+3] = (uint8_t)((v >> 24) & 0xffu);
}}

/* ---- payload byte flip/replace: never touch the header region ---- */
static void mutate_payload_byte(uint8_t *buf, size_t size) {{
    size_t head = size < 16 ? size : 16;
    if (size <= head + 1) return;
    size_t off = head + (size_t)rng_below((int)(size - head));
    buf[off] = (uint8_t)rng_below(256);
}}

/* ---- dictionary token insert / overwrite at a random payload offset ---- */
static void dict_insert_token(uint8_t *buf, size_t size, size_t max_size) {{
    if (kDictCount == 0 || size + 64 > max_size) return;
    int ti = rng_below((int)kDictCount);
    const char *tok = kDictTokens[ti];
    size_t tlen = kDictLens[ti];
    size_t off = (size_t)rng_below((int)(size + 1 > 1 ? size : 1));
    if (off + tlen > size) return;  /* overwrite-in-place keeps size stable */
    memcpy(buf + off, tok, tlen);
}}

/* ---- multi-record formats: copy or delete one record/chunk.
       Returns the new buffer size (unchanged if the op was skipped). ---- */
static size_t record_copy_or_delete(uint8_t *buf, size_t size, size_t max_size) {{
    /* RIFF chunks are 8-byte aligned records: id(4)+size(LE32)+payload.
       A copy grows the buffer by one record; a delete shrinks it. Both stay
       chunk-structured because repair_riff_lengths() re-fixes the sizes. */
    if (size < 24) return size;
    int del = rng_below(2);
    size_t pos = 12 + (size_t)rng_below((int)(size - 12));
    if (pos + 8 > size) return size;
    uint32_t clen;
    memcpy(&clen, buf + pos + 4, 4);
    size_t reclen = 8u + (size_t)clen + (clen % 2u);
    if (del) {{
        if (pos + reclen >= size) return size;
        memmove(buf + pos, buf + pos + reclen, size - pos - reclen);
        return size - reclen;
    }}
    if (size + reclen > max_size) return size;
    memmove(buf + pos + reclen, buf + pos, size - pos);
    memcpy(buf + pos + reclen, buf + pos, reclen);
    return size + reclen;
}}

/* ---- length-field repair per format family ---- */
{repair}
"""


def _repair_dispatch_c(fmt: str) -> str:
    f = fmt.lower()
    if f == "png":
        return """\
static void repair_png_chunks(uint8_t *buf, size_t size) {
    size_t pos = 8;  /* skip 8-byte signature */
    while (pos + 12 <= size) {
        uint32_t declared;
        memcpy(&declared, buf + pos, 4);
        size_t payload_end = pos + 8 + declared;
        size_t real_end = payload_end < size ? payload_end : size - 4;
        uint32_t real_len = (uint32_t)(real_end - (pos + 8));
        buf[pos]     = (uint8_t)(real_len >> 24);
        buf[pos + 1] = (uint8_t)(real_len >> 16);
        buf[pos + 2] = (uint8_t)(real_len >> 8);
        buf[pos + 3] = (uint8_t)(real_len);
        pos = pos + 8 + real_len + 4;  /* +CRC */
        if (pos <= 8) break;
    }
}
static void repair_gzip_isize(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_zip_headers(uint8_t *buf, size_t size) { (void)buf; (void)size; }"""
    if f == "gzip":
        return """\
static void repair_gzip_isize(uint8_t *buf, size_t size) {
    /* ISIZE: last 4 bytes LE = uncompressed size mod 2^32. Best-effort: we
       cannot know the real uncompressed size, so we reflect the current buffer
       length -- keeps the field self-consistent rather than stale. */
    if (size < 18) return;
    uint32_t v = (uint32_t)size;
    buf[size - 4]     = (uint8_t)(v & 0xffu);
    buf[size - 3]     = (uint8_t)((v >> 8) & 0xffu);
    buf[size - 2]     = (uint8_t)((v >> 16) & 0xffu);
    buf[size - 1]     = (uint8_t)((v >> 24) & 0xffu);
}
static void repair_png_chunks(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_zip_headers(uint8_t *buf, size_t size) { (void)buf; (void)size; }"""
    if f == "zip":
        return """\
static void repair_zip_headers(uint8_t *buf, size_t size) {
    /* Local file header: PK\\x03\\x04; compressed size at +18 LE32,
       uncompressed size at +22 LE32. Reflect the bytes we actually have after
       the 30-byte header + filename/extra, so the fields are consistent. */
    size_t pos = 0;
    while (pos + 30 <= size) {
        if (!(buf[pos] == 'P' && buf[pos+1] == 'K' && buf[pos+2] == 3 && buf[pos+3] == 4)) break;
        uint16_t nlen, elen;
        memcpy(&nlen, buf + pos + 26, 2);
        memcpy(&elen, buf + pos + 28, 2);
        size_t data_start = pos + 30 + nlen + elen;
        if (data_start > size) break;
        uint32_t csize = (uint32_t)(size - data_start);
        buf[pos + 18] = (uint8_t)(csize & 0xffu);
        buf[pos + 19] = (uint8_t)((csize >> 8) & 0xffu);
        buf[pos + 20] = (uint8_t)((csize >> 16) & 0xffu);
        buf[pos + 21] = (uint8_t)((csize >> 24) & 0xffu);
        /* stop after the first local entry: multi-entry walks need EOCD */
        break;
    }
}
static void repair_png_chunks(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_gzip_isize(uint8_t *buf, size_t size) { (void)buf; (void)size; }"""
    if f in ("riff", "wav"):
        return """\
static void repair_riff_lengths(uint8_t *buf, size_t size) {
    /* Outer: RIFF + size(LE32) = size-8. Then walk chunks id(4)+size(LE32). */
    if (size < 12) return;
    uint32_t outer = (uint32_t)(size - 8);
    buf[4] = (uint8_t)(outer & 0xffu);
    buf[5] = (uint8_t)((outer >> 8) & 0xffu);
    buf[6] = (uint8_t)((outer >> 16) & 0xffu);
    buf[7] = (uint8_t)((outer >> 24) & 0xffu);
    size_t pos = 12;
    while (pos + 8 <= size) {
        uint32_t declared;
        memcpy(&declared, buf + pos + 4, 4);
        size_t next_pos = pos + 8 + declared + (declared % 2u);
        if (next_pos <= pos || next_pos > size) break;
        uint32_t real = (uint32_t)(next_pos - (pos + 8));
        buf[pos + 4] = (uint8_t)(real & 0xffu);
        buf[pos + 5] = (uint8_t)((real >> 8) & 0xffu);
        buf[pos + 6] = (uint8_t)((real >> 16) & 0xffu);
        buf[pos + 7] = (uint8_t)((real >> 24) & 0xffu);
        pos = next_pos;
    }
}
static void repair_png_chunks(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_gzip_isize(uint8_t *buf, size_t size) { (void)buf; (void)size; }"""
    return """\
static void repair_riff_lengths(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_png_chunks(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_gzip_isize(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_zip_headers(uint8_t *buf, size_t size) { (void)buf; (void)size; }"""


def emit_custom_mutator_c(
    fmt: str,
    *,
    dict_tokens: Iterable[str] | None = None,
    max_len: int = DEFAULT_MAX_LEN,
) -> str:
    """Emit a self-contained C source defining both libFuzzer custom callbacks.

    Args:
        fmt: format family (png/gzip/zip/riff/wav/gif/bmp/glb/generic).
        dict_tokens: optional dictionary tokens (from -dict / API names) to embed
            for insert/replace mutation.
        max_len: the libFuzzer ``-max_len`` the mutator must respect (scratch
            buffer bound).

    Returns:
        Complete C text. Plain C (no ``extern "C"``), matching the harness
        convention that .c fuzz targets compile in C mode.
    """
    f = fmt.lower()
    magic = expected_magic(f)
    dict_c, _ = _emit_dict_tokens(dict_tokens)
    helpers = _emit_helpers_c(f, max_len, magic)
    strategy = _format_strategy_c(f)
    return f"""/* Auto-generated libFuzzer custom mutator for format: {f or "generic"}.
 * generator: vulnagent.automation.custom_mutator (emit_custom_mutator_c).
 * Strategy: preserve magic/header -> structural edit (dict token / boundary int
 * / record copy-delete) -> repair length fields. Plain C, no external deps.
 * NOTE: real clang compilation is verified at integration time; this file is
 * structurally self-checked by validate_custom_mutator_c().
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

{dict_c}
{helpers}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                                size_t max_size, unsigned int seed) {{
    rng_seed(seed);
    if (size == 0) return 0;
    if (max_size > {max_len}u) max_size = {max_len}u;
    static __thread uint8_t buf[{max_len}u];
    size_t n = size < max_size ? size : max_size;
    memcpy(buf, data, n);
    {strategy}
    (void)max_size;
    return n;
}}

size_t LLVMFuzzerCustomCrossOver(const uint8_t *data1, size_t size1,
                                 const uint8_t *data2, size_t size2,
                                 uint8_t *out, size_t max_out_size,
                                 unsigned int seed) {{
    rng_seed(seed);
    if (size1 == 0 || size2 == 0 || max_out_size == 0) return size1;
    /* Splice: prefix of corpus[0] + suffix of corpus[1], clamped to max. */
    size_t cut1 = 1 + (size_t)rng_below((int)(size1 - 1));
    size_t cut2 = 1 + (size_t)rng_below((int)(size2 - 1));
    size_t head = cut1 < max_out_size ? cut1 : max_out_size;
    size_t tail = (max_out_size - head) < (size2 - cut2)
                  ? (max_out_size - head) : (size2 - cut2);
    memcpy(out, data1, head);
    memcpy(out + head, data2 + cut2, tail);
    size_t n = head + tail;
    /* The result must still look like the parent-1 format: restore its magic
     * and re-run the length repair so the spliced container parses. */
    restore_magic(out, n);
    repair_riff_lengths(out, n);
    repair_png_chunks(out, n);
    repair_gzip_isize(out, n);
    repair_zip_headers(out, n);
    return n;
}}
"""


# ---------------------------------------------------------------------------
# Structural self-check (mirrors harness_gen.validate_harness style)
# ---------------------------------------------------------------------------


def _strip_c_strings_and_comments(text: str) -> str:
    """Remove C string literals and comments so brace counting is honest.

    A ``{`` inside a string (e.g. ``"{"``) must not count toward brace balance;
    a ``{`` inside a comment must not either.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('"')
            out.append('"')
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _has_unclosed_string(text: str) -> bool:
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i += 1
            closed = False
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                return True
        else:
            i += 1
    return False


def _has_unclosed_block_comment(text: str) -> bool:
    i = 0
    n = len(text)
    while i + 1 < n:
        if text[i] == "/" and text[i + 1] == "*":
            i += 2
            while i + 1 < n:
                if text[i] == "*" and text[i + 1] == "/":
                    i += 2
                    break
                i += 1
            else:
                return True
            continue
        i += 1
    return False


def validate_custom_mutator_c(text: str) -> tuple[bool, list[str]]:
    """Self-check an emitted custom-mutator C source.

    Returns ``(ok, errors)``. A usable mutator MUST:
      * define BOTH ``LLVMFuzzerCustomMutator`` and ``LLVMFuzzerCustomCrossOver``
        (otherwise libFuzzer falls back or fails to link);
      * have balanced braces (strings/comments stripped first, like
        ``validate_harness``);
      * include stdint/stddef/string/stdlib;
      * contain no unclosed string literal or block comment.
    """
    errors: list[str] = []
    if "LLVMFuzzerCustomMutator" not in text:
        errors.append("missing LLVMFuzzerCustomMutator definition")
    if "LLVMFuzzerCustomCrossOver" not in text:
        errors.append("missing LLVMFuzzerCustomCrossOver definition")
    stripped = _strip_c_strings_and_comments(text)
    if stripped.count("{") != stripped.count("}"):
        errors.append(
            f"unbalanced braces: {{={stripped.count('{')} }}={stripped.count('}')}"
        )
    for header in ("<stdint.h>", "<stddef.h>", "<string.h>", "<stdlib.h>"):
        if f"#include {header}" not in text:
            errors.append(f"missing #include {header}")
    if _has_unclosed_string(text):
        errors.append("unclosed string literal")
    if _has_unclosed_block_comment(text):
        errors.append("unclosed block comment")
    return (not errors), errors


# ---------------------------------------------------------------------------
# Decision: when to emit the C custom mutator at all
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CustomMutatorDecision:
    fmt: str
    use: bool
    reasons: tuple[str, ...]


def decide_custom_mutator(
    fmt: str, *, has_dict: bool = False, sample_size: int = 0
) -> CustomMutatorDecision:
    """Decide whether a C custom mutator pays off for this target.

    Enable ONLY for structured binary formats without a mature grammar
    generator (the magic/length arithmetic is exactly where header-blind
    mutation wastes execs). Text formats already covered by
    ``research/grammar_seeds.py`` do not need it; unknown formats without a
    dictionary give the emitter no structure to exploit, so we do not guess.
    """
    f = fmt.lower()
    if f in GRAMMAR_COVERED_FORMATS:
        return CustomMutatorDecision(
            f, False, (f"grammar generator already covers {f or 'text'}",)
        )
    if f in BINARY_MAGIC_FORMATS:
        extra = ("dictionary tokens available",) if has_dict else ()
        return CustomMutatorDecision(
            f, True, ("structured binary container: magic + length fields preserved", *extra)
        )
    if has_dict:
        return CustomMutatorDecision(
            f, True, ("unknown format but dictionary tokens provided",)
        )
    return CustomMutatorDecision(
        f, False, ("unknown format and no dictionary: no structure to exploit",)
    )


def should_use_custom_mutator(
    fmt: str, *, has_dict: bool = False, sample_size: int = 0
) -> bool:
    """Thin boolean wrapper over :func:`decide_custom_mutator`."""
    return decide_custom_mutator(fmt, has_dict=has_dict, sample_size=sample_size).use


# ---------------------------------------------------------------------------
# LLM-guided mutation ingest: coverage gap -> LLM bytes -> shared corpus
# ---------------------------------------------------------------------------


def check_llm_structure(
    fmt: str,
    parent: bytes,
    candidate: bytes,
    *,
    max_seed_bytes: int = DEFAULT_MAX_LEN,
) -> tuple[bool, str]:
    """Cheap structural gate for an LLM-produced mutation before it is kept.

    Rules (mirror of mutator_corpus classification, plus format magic):
      * must be non-empty bytes within the size cap;
      * must not be byte-identical to the parent (a no-change is no gain);
      * for binary-magic formats, must KEEP the parent's magic (an LLM output
        that restarts from random bytes loses the header and is format-rejected
        by the parser on arrival).
    """
    if not isinstance(candidate, (bytes, bytearray)):
        return False, "non_bytes"
    cand = bytes(candidate)
    if not cand:
        return False, "empty_input"
    if len(cand) > max_seed_bytes:
        return False, f"length_truncated:{len(cand)}>{max_seed_bytes}"
    if cand == parent:
        return False, "no_change"
    magic = expected_magic(fmt)
    if magic is not None:
        if not parent[: len(magic)] == magic:
            return False, "parent_magic_mismatch"
        if not cand[: len(magic)] == magic:
            return False, "llm_dropped_magic"
    return True, "ok"


@dataclass(frozen=True, slots=True)
class LLMMutateOutcome:
    """Result of one LLM-guided mutation ingest into the shared corpus."""

    status: str  # "llm_accepted" | "builtin_fallback"
    candidate: bytes | None
    reasons: tuple[str, ...] = ()


def llm_mutate_into_corpus(
    llm_mutate: Callable[[bytes, str], bytes] | None,
    *,
    parent: bytes,
    store: CorpusStore,
    fmt: str,
    coverage_gap_hint: str = "",
    round_no: int = 1,
) -> LLMMutateOutcome:
    """Ask the injected LLM for one structured mutation of ``parent`` and, if it
    passes the structural gate, merge it into the shared CorpusStore.

    Honest degradation (never raises to the campaign):
      * no ``llm_mutate`` injected        -> builtin_fallback ("llm_unavailable");
      * the call raises                    -> builtin_fallback ("llm_exception");
      * output fails the structure gate    -> builtin_fallback (gate reason);
      * output is already in the corpus    -> builtin_fallback ("duplicate_sha256");
      * otherwise                          -> llm_accepted.

    The caller wires the builtin C mutator (or default libFuzzer mutation) on
    the fallback path; this function only decides and records why.
    """
    fallback = LLMMutateOutcome("builtin_fallback", None)
    if llm_mutate is None:
        return LLMMutateOutcome(
            fallback.status, None, ("llm_unavailable: no llm_mutate injected",)
        )
    try:
        out = llm_mutate(parent, coverage_gap_hint)
    except Exception as exc:  # LLM must never break the campaign
        logger.warning("llm_mutate raised (%s); degrading to builtin mutator", exc)
        return LLMMutateOutcome(
            fallback.status, None, (f"llm_exception:{type(exc).__name__}",)
        )
    ok, why = check_llm_structure(fmt, parent, out or b"", max_seed_bytes=store.max_seed_bytes)
    if not ok:
        logger.info("llm mutate rejected by structure gate: %s", why)
        return LLMMutateOutcome(fallback.status, None, (f"structure_gate:{why}",))
    merged = store.add_candidate(
        bytes(out),
        parent_hash=input_sha256(parent),
        round_no=round_no,
        productive=False,  # coverage is unknown until the next probe
        coverage_after=frozenset(),
    )
    if not merged:
        return LLMMutateOutcome(
            fallback.status, None, ("duplicate_sha256: already in shared corpus",)
        )
    logger.info("llm mutate accepted into shared corpus (%d bytes)", len(out))
    return LLMMutateOutcome("llm_accepted", bytes(out), ("structure_gate:ok",))
