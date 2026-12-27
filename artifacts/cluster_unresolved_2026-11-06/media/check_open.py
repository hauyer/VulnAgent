"""Open-check harness using local libarchive.so.13 via ctypes (no pip, no build)."""
import ctypes
import ctypes.util
import hashlib
import json
import sys
from pathlib import Path

lib = ctypes.CDLL(ctypes.util.find_library("archive") or "libarchive.so.13")
P = ctypes.c_void_p
lib.archive_read_new.restype = P
lib.archive_read_support_filter_all.argtypes = [P]
lib.archive_read_support_format_all.argtypes = [P]
lib.archive_read_open_filename.restype = ctypes.c_int
lib.archive_read_open_filename.argtypes = [P, ctypes.c_char_p, ctypes.c_size_t]
lib.archive_read_next_header.restype = ctypes.c_int
lib.archive_read_next_header.argtypes = [P, ctypes.POINTER(P)]
lib.archive_read_data.restype = ctypes.c_ssize_t
lib.archive_read_data.argtypes = [P, ctypes.c_char_p, ctypes.c_size_t]
lib.archive_read_free.argtypes = [P]
lib.archive_error_string.restype = ctypes.c_char_p
lib.archive_error_string.argtypes = [P]

BUF = 65536


def check(path: Path):
    a = lib.archive_read_new()
    lib.archive_read_support_filter_all(a)
    lib.archive_read_support_format_all(a)
    rc = lib.archive_read_open_filename(a, str(path).encode(), 1024)
    if rc != 0:
        err = lib.archive_error_string(a) or b""
        lib.archive_read_free(a)
        return {"open": rc, "error": err.decode("utf-8", "replace")}
    entries = 0
    total = 0
    digest = hashlib.sha256()
    entry = P()
    while True:
        r = lib.archive_read_next_header(a, ctypes.byref(entry))
        if r != 0:
            break
        entries += 1
        while True:
            buf = ctypes.create_string_buffer(BUF)
            n = lib.archive_read_data(a, buf, BUF)
            if n <= 0:
                break
            total += n
            digest.update(buf.raw[:n])
    lib.archive_read_free(a)
    return {"open": 0, "entries": entries, "bytes": total, "sha256": digest.hexdigest()}


def main() -> int:
    files = sorted(Path(sys.argv[1]).glob("*.7z"))
    results = {}
    for f in files:
        results[f.name] = check(f)
    print(json.dumps(results, indent=1, sort_keys=True))
    bad = [k for k, v in results.items() if v.get("open") != 0]
    print(f"TOTAL={len(files)} OPEN_OK={len(files)-len(bad)} OPEN_FAIL={len(bad)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
