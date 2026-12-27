"""List RAR5 base blocks and file-header fields (offline, stdlib only)."""
from __future__ import annotations

import pathlib
import sys
import zlib


def read_var(data: bytes, off: int):
    value = 0
    shift = 0
    start = off
    while True:
        b = data[off]
        off += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            break
    return value, off, off - start


def main(path: pathlib.Path) -> None:
    data = path.read_bytes()
    print(f"file={path.name} size={len(data)}")
    assert data[:8] == b"Rar!\x1a\x07\x01\x00", "not RAR5"
    off = 8
    while off + 4 <= len(data):
        crc = int.from_bytes(data[off:off + 4], "little")
        hdr_size, off2, _ = read_var(data, off + 4)
        hdr_end = off2 + hdr_size
        htype = data[off2]
        # flags varint follows
        flags, off3, _ = read_var(data, off2 + 1)
        extra = 0
        datasize = 0
        cur = off3
        if flags & 0x0001:
            extra, cur, _ = read_var(data, cur)
        if flags & 0x0002:
            datasize, cur, _ = read_var(data, cur)
        names = {0: "MARK", 1: "MAIN", 2: "FILE", 3: "SERVICE", 4: "CRYPT", 5: "ENDARC"}
        print(
            f"block@{off} crc={crc:08x} raw_hdr={hdr_size} type={htype}({names.get(htype,'?')}) "
            f"flags=0x{flags:04x} extra={extra} data={datasize} hdr_end={hdr_end}"
        )
        if htype == 5:
            break
        off = hdr_end + datasize
        if hdr_size == 0 or hdr_end > len(data):
            print("stop: bad header")
            break


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]))
