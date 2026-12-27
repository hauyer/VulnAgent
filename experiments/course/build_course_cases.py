"""Generate the course high-risk dynamic case corpus (vuln/fix pairs).

Each case is a self-authored, deterministic pair that defines the standard
``LLVMFuzzerTestOneInput`` entry (so it is also libFuzzer-compatible) and can
be driven from a file by a universal harness. Cases are compiled in
research-base:m1 with clang-18 + ASan/UBSan: the vulnerable build must emit a
sanitizer report (non-zero exit) on a fixed trigger while the minimal-fix
build exits cleanly on the same input.

These are *self-authored* teaching cases (not third-party CVEs). They satisfy
the course "verified high-risk case with log + report + CWE" requirement
honestly: every claim is backed by a real container run.

Usage:
    python experiments/course/build_course_cases.py
"""

from __future__ import annotations

import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "benchmarks" / "course_cases"

# Each entry: id, cwe, title, family, severity, kind (c|cpp), signature,
# trigger bytes, vulnerable source, fixed source.
CASES: list[dict] = []


def case(case_id, cwe, title, family, severity, kind, signature,
         trigger, vuln, fix, note=""):
    CASES.append(dict(
        case_id=case_id, cwe_id=cwe, title=title, family=family,
        severity=severity, kind=kind, signature=signature,
        trigger=trigger, vuln=vuln, fix=fix, note=note,
    ))


_HEAD = "#include <stdint.h>\n#include <stddef.h>\n#include <stdlib.h>\n#include <string.h>\n"

case(
    "c121_stack_frame", "CWE-121", "Length-prefixed frame stack overflow",
    "stack_buffer_overflow", "critical", "c", "stack-buffer-overflow",
    bytes([0x40, 0x00]) + b"A" * 64,
    _HEAD + """
int parse_frame(const uint8_t *data, size_t size) {
    if (size < 2) return -1;
    volatile uint16_t len = (uint16_t)(data[0] | (data[1] << 8));
    char frame[8];
    for (size_t i = 0; i < len; i++) {
        frame[i] = (char)((size >= 2 + i) ? data[2 + i] : 0);
    }
    return (int)frame[0];
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return parse_frame(data, size);
}
""",
    _HEAD + """
int parse_frame(const uint8_t *data, size_t size) {
    if (size < 2) return -1;
    volatile uint16_t len = (uint16_t)(data[0] | (data[1] << 8));
    char frame[8];
    if (len > sizeof(frame)) return -2;
    for (size_t i = 0; i < len; i++) {
        frame[i] = (char)((size >= 2 + i) ? data[2 + i] : 0);
    }
    return (int)frame[0];
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return parse_frame(data, size);
}
""",
)

case(
    "c122_heap_copy", "CWE-122", "Heap block copy without length bound",
    "heap_buffer_overflow", "critical", "c", "heap-buffer-overflow",
    b"A" * 40,
    _HEAD + """
static void copy_block(const uint8_t *src, size_t len) {
    uint8_t *dst = (uint8_t *)malloc(8);
    if (!dst) return;
    for (size_t i = 0; i < len; i++) {
        dst[i] = src[i];
    }
    free(dst);
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size) copy_block(data, size);
    return 0;
}
""",
    _HEAD + """
static void copy_block(const uint8_t *src, size_t len) {
    uint8_t *dst = (uint8_t *)malloc(8);
    if (!dst) return;
    if (len > 8) len = 8;
    for (size_t i = 0; i < len; i++) {
        dst[i] = src[i];
    }
    free(dst);
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size) copy_block(data, size);
    return 0;
}
""",
)

case(
    "c125_oob_read", "CWE-125", "Out-of-bounds read at index == size",
    "out_of_bounds_read", "medium", "c", "heap-buffer-overflow",
    bytes([8, 0, 0, 0, 0, 0, 0, 0, 0]),
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    uint8_t *b = (uint8_t *)malloc(8);
    if (!b) return 0;
    memcpy(b, data, size < 8 ? size : 8);
    volatile size_t idx = data[0];
    volatile int r = b[idx];
    free(b);
    return r;
}
""",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    uint8_t *b = (uint8_t *)malloc(8);
    if (!b) return 0;
    memcpy(b, data, size < 8 ? size : 8);
    volatile size_t idx = data[0];
    if (idx >= 8) { free(b); return 0; }
    volatile int r = b[idx];
    free(b);
    return r;
}
""",
)

case(
    "c787_oob_write", "CWE-787", "Indexed table write past allocation",
    "out_of_bounds_write", "critical", "c", "heap-buffer-overflow",
    bytes([5]),
    _HEAD + """
static void store(int *table, size_t count, size_t idx, int value) {
    table[idx] = value;
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    int *table = (int *)malloc(4 * sizeof(int));
    if (!table) return 0;
    volatile size_t idx = data[0];
    store(table, 4, idx, 0x41414141);
    free(table);
    return 0;
}
""",
    _HEAD + """
static void store(int *table, size_t count, size_t idx, int value) {
    if (idx < count) table[idx] = value;
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    int *table = (int *)malloc(4 * sizeof(int));
    if (!table) return 0;
    volatile size_t idx = data[0];
    store(table, 4, idx, 0x41414141);
    free(table);
    return 0;
}
""",
)

case(
    "c416_uaf_write", "CWE-416", "Write to freed heap allocation",
    "use_after_free", "critical", "c", "heap-use-after-free",
    b"\x01",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    int *p = (int *)malloc(64);
    if (!p) return 0;
    p[0] = 1;
    free(p);
    ((volatile int *)p)[0] = 0xdead;
    return 0;
}
""",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    int *p = (int *)malloc(64);
    if (!p) return 0;
    p[0] = 1;
    free(p);
    p = NULL;
    return 0;
}
""",
)

case(
    "c415_double_free", "CWE-415", "Double free of the same allocation",
    "double_free", "critical", "c", "double-free",
    b"\x01",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    char *p = (char *)malloc(16);
    if (!p) return 0;
    free(p);
    free(p);
    return 0;
}
""",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    char *p = (char *)malloc(16);
    if (!p) return 0;
    free(p);
    p = NULL;
    if (p) free(p);
    return 0;
}
""",
)

case(
    "c476_null_deref", "CWE-476", "NULL pointer dereference on sum",
    "null_dereference", "medium", "c", "SEGV",
    b"\x00",
    _HEAD + """
static int sum(const int *values, size_t n) {
    int s = 0;
    for (size_t i = 0; i < n; i++) s += values[i];
    return s;
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const int *p = (size && data[0]) ? (const int *)malloc(4 * sizeof(int)) : NULL;
    volatile int r = sum(p, 4);
    return r;
}
""",
    _HEAD + """
static int sum(const int *values, size_t n) {
    if (!values) return 0;
    int s = 0;
    for (size_t i = 0; i < n; i++) s += values[i];
    return s;
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const int *p = (size && data[0]) ? (const int *)malloc(4 * sizeof(int)) : NULL;
    volatile int r = sum(p, 4);
    if (p) free((void *)p);
    return r;
}
""",
)

case(
    "c190_int_overflow", "CWE-190", "16-bit size overflow shrinks allocation",
    "integer_overflow", "critical", "c", "heap-buffer-overflow",
    b"\x00\x01\x00\x01",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    uint16_t count = (uint16_t)data[0] | ((uint16_t)data[1] << 8);
    uint16_t width = (uint16_t)data[2] | ((uint16_t)data[3] << 8);
    if (count == 0 || width == 0) return 0;
    uint16_t bytes = (uint16_t)(count * width);  /* 16-bit truncation -> 0 */
    char *buf = (char *)malloc((size_t)bytes + 1);
    if (!buf) return 0;
    for (uint32_t i = 0; i < count; i++) {
        for (uint32_t j = 0; j < width; j++) {
            buf[(size_t)i * width + j] = 'A';
        }
    }
    free(buf);
    return 0;
}
""",
    _HEAD + """
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    uint64_t count = (uint64_t)data[0] | ((uint64_t)data[1] << 8);
    uint64_t width = (uint64_t)data[2] | ((uint64_t)data[3] << 8);
    if (count == 0 || width == 0) return 0;
    if (width > (SIZE_MAX - 1) / count) return -1;
    size_t bytes = (size_t)(count * width);
    char *buf = (char *)malloc(bytes + 1);
    if (!buf) return 0;
    for (uint64_t i = 0; i < count; i++) {
        for (uint64_t j = 0; j < width; j++) {
            buf[(size_t)i * width + (size_t)j] = 'A';
        }
    }
    free(buf);
    return 0;
}
""",
)

case(
    "c369_div_zero", "CWE-369", "Attacker-controlled division by zero",
    "divide_by_zero", "medium", "c", "division by zero",
    b"\x00",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    volatile int denom = (size ? (int)data[0] : 0);
    volatile int r = 100 / denom;
    return r;
}
""",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    volatile int denom = (size ? (int)data[0] : 0);
    if (denom == 0) return 0;
    volatile int r = 100 / denom;
    return r;
}
""",
)

case(
    "c805_memcpy_len", "CWE-805", "memcpy with attacker-controlled length",
    "incorrect_copy_size", "critical", "c", "heap-buffer-overflow",
    b"B" * 64,
    _HEAD + """
static void store(const uint8_t *src, size_t len) {
    uint8_t *buf = (uint8_t *)malloc(16);
    if (!buf) return;
    memcpy(buf, src, len);
    free(buf);
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    store(data, size);
    return 0;
}
""",
    _HEAD + """
static void store(const uint8_t *src, size_t len) {
    uint8_t *buf = (uint8_t *)malloc(16);
    if (!buf) return;
    size_t n = len > 16 ? 16 : len;
    memcpy(buf, src, n);
    free(buf);
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    store(data, size);
    return 0;
}
""",
)

case(
    "c617_assert", "CWE-617", "Reachable assertion on attacker data",
    "reachable_assertion", "low", "c", "Assertion",
    b"\x14",
    _HEAD + "#include <assert.h>\n" + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    assert(data[0] < 10);
    return (int)data[0];
}
""",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    if (data[0] >= 10) return -1;
    return (int)data[0];
}
""",
)

case(
    "c404_leak", "CWE-404", "Error-path resource leak (context not freed)",
    "resource_leak", "low", "c", "LeakSanitizer",
    b"\xff",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    void *ctx = malloc(40);
    if (!ctx) return 0;
    if (size && data[0] == 0xff) {
        return 0;  /* error path: ctx leaked */
    }
    free(ctx);
    return 0;
}
""",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    void *ctx = malloc(40);
    if (!ctx) return 0;
    if (size && data[0] == 0xff) {
        free(ctx);  /* release on error path */
        return 0;
    }
    free(ctx);
    return 0;
}
""",
    note="DoS-class leak (CWE-404), not memory corruption; recorded honestly.",
)

case(
    "c124_underwrite", "CWE-124", "Write before the start of a heap buffer",
    "buffer_underwrite", "critical", "c", "heap-buffer-overflow",
    b"\x01",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *p = (char *)malloc(16);
    if (!p) return 0;
    volatile size_t off = (size ? (size_t)data[0] : 1);
    p[-(off ? off : 1)] = 'X';
    p[off % 16] = 'Y';
    free(p);
    return 0;
}
""",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *p = (char *)malloc(16);
    if (!p) return 0;
    volatile size_t off = (size ? (size_t)data[0] : 1);
    if (off < 16) p[off] = 'Y';
    free(p);
    return 0;
}
""",
)

case(
    "c131_size_calc", "CWE-131", "Wrong element size in allocation",
    "incorrect_buffersize", "critical", "c", "heap-buffer-overflow",
    b"\x10",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint32_t cnt = (size ? (uint32_t)data[0] : 0);
    if (cnt == 0) return 0;
    uint64_t *vals = (uint64_t *)malloc(cnt * sizeof(uint32_t));
    if (!vals) return 0;
    for (uint32_t i = 0; i < cnt; i++) vals[i] = (uint64_t)i;
    free(vals);
    return 0;
}
""",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint32_t cnt = (size ? (uint32_t)data[0] : 0);
    if (cnt == 0) return 0;
    uint64_t *vals = (uint64_t *)malloc(cnt * sizeof(uint64_t));
    if (!vals) return 0;
    for (uint32_t i = 0; i < cnt; i++) vals[i] = (uint64_t)i;
    free(vals);
    return 0;
}
""",
)

case(
    "c762_mismatch", "CWE-762", "new[] allocation released with free()",
    "alloc_dealloc_mismatch", "high", "cpp", "alloc-dealloc-mismatch",
    b"\x01",
    "#include <cstdlib>\n#include <cstdint>\n#include <cstddef>\n" + """
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    int *p = new int[16];
    free(p);
    return 0;
}
""",
    "#include <cstdlib>\n#include <cstdint>\n#include <cstddef>\n" + """
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    int *p = new int[16];
    delete[] p;
    return 0;
}
""",
)

case(
    "c119_strcpy", "CWE-119", "Unbounded strcpy into fixed heap buffer",
    "buffer_copy_overflow", "critical", "c", "heap-buffer-overflow",
    b"C" * 40,
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *dst = (char *)malloc(16);
    char *src = (char *)malloc(size + 1);
    if (!dst || !src) { free(dst); free(src); return 0; }
    memcpy(src, data, size);
    src[size] = 0;
    strcpy(dst, src);
    free(src);
    free(dst);
    return 0;
}
""",
    _HEAD + """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *dst = (char *)malloc(16);
    char *src = (char *)malloc(size + 1);
    if (!dst || !src) { free(dst); free(src); return 0; }
    memcpy(src, data, size);
    src[size] = 0;
    size_t n = size > 15 ? 15 : size;
    memcpy(dst, src, n);
    dst[n] = 0;
    free(src);
    free(dst);
    return 0;
}
""",
)

DRIVER_C = """#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    if (fseek(f, 0, SEEK_END) != 0) return 2;
    long n = ftell(f);
    if (n < 0) return 2;
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)n ? (size_t)n : 1);
    if (!buf) return 2;
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    int rc = LLVMFuzzerTestOneInput(buf, got);
    free(buf);
    return rc;
}
"""

DRIVER_CPP = """#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    if (fseek(f, 0, SEEK_END) != 0) return 2;
    long n = ftell(f);
    if (n < 0) return 2;
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)n ? (size_t)n : 1);
    if (!buf) return 2;
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    int rc = LLVMFuzzerTestOneInput(buf, got);
    free(buf);
    return rc;
}
"""


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "driver.c").write_text(DRIVER_C, encoding="utf-8")
    (OUT / "driver.cpp").write_text(DRIVER_CPP, encoding="utf-8")
    for c in CASES:
        d = OUT / c["case_id"]
        d.mkdir(parents=True, exist_ok=True)
        ext = "cpp" if c["kind"] == "cpp" else "c"
        (d / f"vuln.{ext}").write_text(c["vuln"], encoding="utf-8")
        (d / f"fix.{ext}").write_text(c["fix"], encoding="utf-8")
        (d / "trigger.bin").write_bytes(c["trigger"])
        meta = {
            "case_id": c["case_id"],
            "cwe_id": c["cwe_id"],
            "title": c["title"],
            "family": c["family"],
            "severity": c["severity"],
            "kind": c["kind"],
            "expected_signature": c["signature"],
            "origin": "self-authored course case",
            "authorization": (
                "local self-authored teaching target; authorized dynamic "
                "analysis; not a third-party CVE"
            ),
            "note": c["note"],
        }
        (d / "meta.json").write_text(
            json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {len(CASES)} cases to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
