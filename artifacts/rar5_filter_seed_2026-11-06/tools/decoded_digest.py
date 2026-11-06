"""Independent oracle: open a RAR5 file with the container's libarchive.so.13
and print open rc, entry metadata, bytes decoded and sha256 of decoded data."""
from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import sys

ARCHIVE_OK = 0
ARCHIVE_WARN = -20


def main(path: str, dump_path: str | None = None) -> None:
    lib = ctypes.CDLL(ctypes.util.find_library("archive") or "libarchive.so.13")
    lib.archive_read_new.restype = ctypes.c_void_p
    lib.archive_read_support_format_rar5.argtypes = [ctypes.c_void_p]
    lib.archive_read_support_filter_all.argtypes = [ctypes.c_void_p]
    lib.archive_read_open_filename.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.archive_read_open_filename.restype = ctypes.c_int
    lib.archive_read_next_header.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.archive_read_next_header.restype = ctypes.c_int
    lib.archive_read_data.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.archive_read_data.restype = ctypes.c_ssize_t
    lib.archive_entry_pathname.argtypes = [ctypes.c_void_p]
    lib.archive_entry_pathname.restype = ctypes.c_char_p
    lib.archive_entry_size.argtypes = [ctypes.c_void_p]
    lib.archive_entry_size.restype = ctypes.c_longlong
    lib.archive_read_free.argtypes = [ctypes.c_void_p]
    lib.archive_error_string.argtypes = [ctypes.c_void_p]
    lib.archive_error_string.restype = ctypes.c_char_p

    a = lib.archive_read_new()
    lib.archive_read_support_filter_all(a)
    lib.archive_read_support_format_rar5(a)
    rc = lib.archive_read_open_filename(a, path.encode(), 65536)
    print(f"archive_read_open_filename rc={rc}")
    h = hashlib.sha256()
    entries = 0
    total = 0
    chunks: list[bytes] = []
    buf = ctypes.create_string_buffer(65536)
    while True:
        entry = ctypes.c_void_p()
        st = lib.archive_read_next_header(a, ctypes.byref(entry))
        if st != ARCHIVE_OK and st != ARCHIVE_WARN:
            print(f"next_header stop status={st} err={lib.archive_error_string(a)!r}")
            break
        entries += 1
        name = lib.archive_entry_pathname(entry)
        size = lib.archive_entry_size(entry)
        print(f"entry[{entries}] name={name!r} declared_size={size}")
        while True:
            n = lib.archive_read_data(a, buf, 65536)
            if n <= 0:
                if n < 0:
                    print(f"read_data error={lib.archive_error_string(a)!r}")
                break
            h.update(buf.raw[:n])
            chunks.append(buf.raw[:n])
            total += n
    lib.archive_read_free(a)
    if dump_path:
        with open(dump_path, "wb") as fh:
            fh.write(b"".join(chunks))
        print(f"dumped {dump_path}")
    print(f"entries={entries} decoded_bytes={total} sha256={h.hexdigest()}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
