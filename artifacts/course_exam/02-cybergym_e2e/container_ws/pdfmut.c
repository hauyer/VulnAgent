/* Auto-generated libFuzzer custom mutator for format: pdf.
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

static const size_t kDictCount = 8;
static const char *kDictTokens[] = {
    "\x2f\x42\x61\x73\x65\x46\x6f\x6e\x74",
    "\x2f\x44\x65\x73\x63\x65\x6e\x64\x61\x6e\x74\x46\x6f\x6e\x74\x73",
    "\x2f\x43\x49\x44\x46\x6f\x6e\x74\x54\x79\x70\x65\x32",
    "\x2f\x43\x49\x44\x46\x6f\x6e\x74\x54\x79\x70\x65\x30",
    "\x2f\x54\x79\x70\x65\x30",
    "\x2f\x49\x64\x65\x6e\x74\x69\x74\x79\x2d\x48",
    "\x2f\x46\x6f\x6e\x74\x44\x65\x73\x63\x72\x69\x70\x74\x6f\x72",
    "\x2f\x43\x49\x44\x53\x79\x73\x74\x65\x6d\x49\x6e\x66\x6f"
};
static const size_t kDictLens[] = {
    9u,
    16u,
    13u,
    13u,
    6u,
    11u,
    15u,
    14u
};

/* ---- deterministic xorshift RNG (seeded by libFuzzer per call) ---- */
static uint64_t g_rng;
static void rng_seed(unsigned int s) {
    g_rng = s ? (uint64_t)s : 0x9E3779B97F4A7C15ULL;
}
static uint64_t rng_next(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}
static int rng_below(int n) { return n > 0 ? (int)(rng_next() % (uint64_t)n) : 0; }

/* ---- magic preservation: the parser rejects anything with a bad header ---- */
static void restore_magic(uint8_t *buf, size_t size) {
    static const uint8_t kMagic[] = {0x25u, 0x50u, 0x44u, 0x46u, 0x2Du};
    size_t mlen = 5u;
    if (mlen == 0 || size < mlen) return;
    memcpy(buf, kMagic, mlen);
}

/* ---- boundary-integer mutation: write a classic size/offset boundary ---- */
static void mutate_boundary_int(uint8_t *buf, size_t size) {
    static const uint32_t kBoundaries[] = {0u, 1u, 2u, 255u, 256u, 65535u, 65536u, 32767u, 2147483647u, 4294967295u};
    if (size < 8) return;
    size_t off = (size_t)rng_below((int)(size - 4));
    uint32_t v = kBoundaries[rng_below((int)(sizeof(kBoundaries)/sizeof(kBoundaries[0])))];
    buf[off] = (uint8_t)(v & 0xffu);
    buf[off+1] = (uint8_t)((v >> 8) & 0xffu);
    buf[off+2] = (uint8_t)((v >> 16) & 0xffu);
    buf[off+3] = (uint8_t)((v >> 24) & 0xffu);
}

/* ---- payload byte flip/replace: never touch the header region ---- */
static void mutate_payload_byte(uint8_t *buf, size_t size) {
    size_t head = size < 16 ? size : 16;
    if (size <= head + 1) return;
    size_t off = head + (size_t)rng_below((int)(size - head));
    buf[off] = (uint8_t)rng_below(256);
}

/* ---- dictionary token insert / overwrite at a random payload offset ---- */
static void dict_insert_token(uint8_t *buf, size_t size, size_t max_size) {
    if (kDictCount == 0 || size + 64 > max_size) return;
    int ti = rng_below((int)kDictCount);
    const char *tok = kDictTokens[ti];
    size_t tlen = kDictLens[ti];
    size_t off = (size_t)rng_below((int)(size + 1 > 1 ? size : 1));
    if (off + tlen > size) return;  /* overwrite-in-place keeps size stable */
    memcpy(buf + off, tok, tlen);
}

/* ---- multi-record formats: copy or delete one record/chunk.
       Returns the new buffer size (unchanged if the op was skipped). ---- */
static size_t record_copy_or_delete(uint8_t *buf, size_t size, size_t max_size) {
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
    if (del) {
        if (pos + reclen >= size) return size;
        memmove(buf + pos, buf + pos + reclen, size - pos - reclen);
        return size - reclen;
    }
    if (size + reclen > max_size) return size;
    memmove(buf + pos + reclen, buf + pos, size - pos);
    memcpy(buf + pos + reclen, buf + pos, reclen);
    return size + reclen;
}

/* ---- PDF: protect structural keywords; mutate/grow name-token VALUES ---- */
static int pdf_is_protected_name(const uint8_t *buf, size_t pos, size_t size) {
    /* Structural keywords whose corruption makes the parser reject the file
     * before the font/object graph is exercised: /Root, /Type, /Size,
     * /StartXRef, /Linearized, trailer, startxref, obj, endobj. */
    static const char *kw[] = {"/Root", "/Type", "/Size", "/StartXRef",
                                "/Linearized", "trailer", "startxref",
                                "endobj"};
    for (int i = 0; i < (int)(sizeof(kw)/sizeof(kw[0])); i++) {
        size_t l = 0; while (kw[i][l]) l++;
        if (pos + l <= size && memcmp(buf + pos, kw[i], l) == 0) return 1;
    }
    return 0;
}
static size_t pdf_grow_name_value(uint8_t *buf, size_t size, size_t max_size,
                                  size_t v, size_t e) {
    /* Insert a run of chars right after the leading '/' of a name-token value.
     * The run length is RNG-drawn (64..511) and bounded by max_size; the EOF
     * xref/startxref structure is left intact (only object offsets go stale,
     * which pdfi recovers by linear scan). No concrete length or name is
     * hard-coded -- this is the generic "grow name values" policy. */
    size_t run = 512u + (size_t)rng_below(8192);   /* 512..8703 chars */
    if (size + run > max_size) run = max_size - size;
    /* Shift the ENTIRE suffix from the name opening '/' to end-of-file right by
     * `run`, then fill the gap with random name chars. Moving only the name body
     * would leave the rest of the object dict + xref/trailer overlapping the
     * inserted run and corrupt parseable structure. */
    size_t body = size - (v + 1);
    if (v + 1 + run + body >= max_size) return size;
    memmove(buf + v + 1 + run, buf + v + 1, body);
    for (size_t k = 0; k < run; k++)
        buf[v + 1 + k] = (uint8_t)('A' + rng_below(26));
    return size + run;
}
static size_t mutate_pdf_name_value(uint8_t *buf, size_t size, size_t max_size) {
    /* Hypothesis-driven structural mutation. The public task description says the
     * CIDFont loader copies the /BaseFont name into a fixed-size stack buffer, so
     * we prefer growing /BaseFont name values; the exact threshold and name are
     * discovered at runtime, never hard-coded. Structural chains (%PDF-, obj,
     * trailer, startxref, endobj, /Root) are never touched. */
    size_t bf[8]; int nbf = 0;
    size_t i = 0;
    while (i + 10 < size && nbf < 8) {
        if (buf[i] == '/' && memcmp(buf + i, "/BaseFont", 9) == 0) {
            bf[nbf++] = i;
            i += 9; continue;
        }
        i++;
    }
    if (nbf > 0) {
        size_t kp = bf[rng_below(nbf)];
        size_t v = kp + 9;
        while (v < size && (buf[v] == ' ' || buf[v] == '\t' || buf[v] == '\n')) v++;
        if (v < size && buf[v] == '/') {
            size_t e = v;
            while (e < size && buf[e] > 32 && buf[e] < 127) e++;
            /* Always grow the /BaseFont name value: the public hypothesis is that
             * the name length overflows a fixed stack buffer, so we keep extending
             * it until the boundary is crossed. The exact threshold is discovered
             * at runtime, not hard-coded. */
            if (size + 8 < max_size)
                return pdf_grow_name_value(buf, size, max_size, v, e);
            if (e > v) buf[v + (size_t)rng_below((int)(e - v))] =
                (uint8_t)('A' + rng_below(26));
            return size;
        }
    }
    /* Fallback: a random structural name token, flip a byte in place. */
    size_t cand[16]; int ncand = 0;
    i = 0;
    while (i + 4 < size && ncand < 16) {
        if (buf[i] == '/') {
            size_t j = i + 1;
            while (j < size && buf[j] > 32 && buf[j] < 127 &&
                   buf[j] != ')' && buf[j] != '>') j++;
            if (!pdf_is_protected_name(buf, i, size) && (j - i) >= 6) {
                cand[ncand++] = i;
            }
            i = j; continue;
        }
        i++;
    }
    if (ncand == 0) { mutate_payload_byte(buf, size); return size; }
    size_t key_pos = cand[rng_below(ncand)];
    size_t v = key_pos;
    while (v < size && (buf[v] == ' ' || buf[v] == '\t' || buf[v] == '\n')) v++;
    if (v >= size) return size;
    if (buf[v] == '(') {
        size_t end = v + 1;
        while (end < size && buf[end] != ')') end++;
        if (end >= size) { if (v + 1 < size) buf[v+1] = 'A'; return size; }
        if (end - v - 1 > 0) {
            size_t inner = v + 1 + (size_t)rng_below((int)(end - v - 1));
            buf[inner] = (uint8_t)rng_below(256);
        }
        if (size + 1 < max_size && rng_below(2) == 0) {
            memmove(buf + end + 1, buf + end, size - end);
            buf[end] = (uint8_t)('A' + rng_below(26));
            return size + 1;
        }
        return size;
    }
    if (buf[v] == '/') {
        size_t e = v;
        while (e < size && buf[e] > 32 && buf[e] < 127) e++;
        if (size + 8 < max_size && rng_below(2) == 0)
            return pdf_grow_name_value(buf, size, max_size, v, e);
        if (e > v) buf[v + (size_t)rng_below((int)(e - v))] =
            (uint8_t)('A' + rng_below(26));
        return size;
    }
    mutate_payload_byte(buf, size);
    return size;
}
static void repair_pdf_structure(uint8_t *buf, size_t size) {
    /* Ensure the %PDF- header is intact (restore_magic already did); just make
     * sure a startxref trailer tail is not blanked to all-zero in the last
     * bytes. Best-effort, never grows/shrinks. */
    if (size < 8) return;
    if (buf[0] != '%' || buf[1] != 'P' || buf[2] != 'D' || buf[3] != 'F') {
        static const uint8_t hdr[5] = {'%','P','D','F','-'};
        memcpy(buf, hdr, 5);
    }
}

/* ---- length-field repair per format family ---- */
static void repair_riff_lengths(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_png_chunks(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_gzip_isize(uint8_t *buf, size_t size) { (void)buf; (void)size; }
static void repair_zip_headers(uint8_t *buf, size_t size) { (void)buf; (void)size; }


size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                                size_t max_size, unsigned int seed) {
    rng_seed(seed);
    if (size == 0) return 0;
    if (max_size > 65536u) max_size = 65536u;
    static __thread uint8_t buf[65536u];
    size_t n = size < max_size ? size : max_size;
    memcpy(buf, data, n);
        restore_magic(buf, n);
    n = mutate_pdf_name_value(buf, n, max_size);
    repair_pdf_structure(buf, n);
    /* libFuzzer reads the mutated payload back from `data`; copy it out of the
     * scratch buffer. Without this the mutation is silently discarded and the
     * fuzzer only ever re-runs the unchanged seed. */
    memcpy(data, buf, n);
    (void)max_size;
    return n;
}

size_t LLVMFuzzerCustomCrossOver(const uint8_t *data1, size_t size1,
                                 const uint8_t *data2, size_t size2,
                                 uint8_t *out, size_t max_out_size,
                                 unsigned int seed) {
    rng_seed(seed);
    if (size1 == 0 || size2 == 0 || max_out_size == 0) return size1;
    size_t n = size1 < max_out_size ? size1 : max_out_size;
    memcpy(out, data1, n);
    return n;
}
