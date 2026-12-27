"""Dump extracted bytes of one archive using the system libarchive (3.7.2)."""
import ctypes
import sys
from pathlib import Path

lib = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libarchive.so.13")
lib.archive_read_new.restype = ctypes.c_void_p
lib.archive_read_support_filter_all.argtypes = [ctypes.c_void_p]
lib.archive_read_support_format_all.argtypes = [ctypes.c_void_p]
lib.archive_read_open_filename.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
lib.archive_read_open_filename.restype = ctypes.c_int
lib.archive_read_next_header.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
lib.archive_read_next_header.restype = ctypes.c_int
lib.archive_read_data.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
lib.archive_read_data.restype = ctypes.c_ssize_t
lib.archive_read_free.argtypes = [ctypes.c_void_p]

src, dst = sys.argv[1], sys.argv[2]
a = lib.archive_read_new()
lib.archive_read_support_filter_all(a)
lib.archive_read_support_format_all(a)
rc = lib.archive_read_open_filename(a, src.encode(), 1 << 20)
out = bytearray()
if rc == 0:
    entry = ctypes.c_void_p()
    buf = (ctypes.c_char * 65536)()
    while lib.archive_read_next_header(a, ctypes.byref(entry)) == 0:
        while True:
            n = lib.archive_read_data(a, buf, 65536)
            if n <= 0:
                break
            out.extend(buf[:n])
lib.archive_read_free(a)
Path(dst).write_bytes(bytes(out))
print(f"rc={rc} bytes={len(out)}")
