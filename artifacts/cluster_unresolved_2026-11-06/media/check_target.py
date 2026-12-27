#!/usr/bin/env python3
"""用目标源码构建的 libarchive.so 对 7z fixture 做 open + 解出内容验证。

输出 open_target_results.json：每个样本的 open 返回码、entries、解出字节数、
解出内容 sha256、错误串。与 check_open.py 的差别只在库来源（目标版本而非系统 3.7.2）。
"""
import ctypes
import glob
import hashlib
import json
import sys
from pathlib import Path

DIRS = [Path(p) for p in sys.argv[2:]] or [Path("/media/corpus_7z")]
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/media/open_target_results.json")

libs = sorted(glob.glob("/tmp/lab/libarchive/libarchive.so*"))
if not libs:
    sys.exit("no libarchive.so under /tmp/lab/libarchive")
lib = ctypes.CDLL(libs[0])

lib.archive_read_new.restype = ctypes.c_void_p
lib.archive_read_support_filter_all.argtypes = [ctypes.c_void_p]
lib.archive_read_support_format_all.argtypes = [ctypes.c_void_p]
lib.archive_read_open_filename.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
lib.archive_read_open_filename.restype = ctypes.c_int
lib.archive_read_next_header.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
lib.archive_read_next_header.restype = ctypes.c_int
lib.archive_read_data.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
lib.archive_read_data.restype = ctypes.c_ssize_t
lib.archive_error_string.argtypes = [ctypes.c_void_p]
lib.archive_error_string.restype = ctypes.c_char_p
lib.archive_read_free.argtypes = [ctypes.c_void_p]

BUF = 1 << 20
buf = (ctypes.c_char * BUF)()

results = {}
paths = []
for d in DIRS:
    paths.extend(sorted(d.glob("*")))
for p in paths:
    if not p.is_file():
        continue
    a = lib.archive_read_new()
    lib.archive_read_support_filter_all(a)
    lib.archive_read_support_format_all(a)
    rc = lib.archive_read_open_filename(a, str(p).encode(), 1 << 20)
    item = {"open": rc, "entries": 0, "bytes": 0}
    if rc != 0:
        item["error"] = (lib.archive_error_string(a) or b"").decode("utf-8", "replace")
    else:
        digest = hashlib.sha256()
        entry = ctypes.c_void_p()
        while True:
            n = lib.archive_read_next_header(a, ctypes.byref(entry))
            if n != 0:
                if n != 1:  # 1 == ARCHIVE_EOF
                    item["next"] = n
                    item["next_error"] = (lib.archive_error_string(a) or b"").decode(
                        "utf-8", "replace")
                break
            item["entries"] += 1
            while True:
                got = lib.archive_read_data(a, buf, BUF)
                if got <= 0:
                    break
                digest.update(bytes(buf[:got]))
                item["bytes"] += got
        item["sha256"] = digest.hexdigest()
    lib.archive_read_free(a)
    results[p.name] = item

OUT.write_text(json.dumps(results, indent=1, sort_keys=True), encoding="utf-8")
ok = sum(1 for v in results.values() if v["open"] == 0)
nonempty = sum(1 for v in results.values() if v.get("bytes", 0) > 0)
print(f"LIB={libs[0]}")
print(f"TOTAL={len(results)} OPEN_OK={ok} NONEMPTY={nonempty}")
