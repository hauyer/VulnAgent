"""Locate and rewrite a RAR5 compressed-block header's declared block size.

Only touches bytes in the *input fixture copy*; no source code changes.
Block header layout: [flags_u8][cksum_u8][block_size 1..3 bytes, LE]
cksum = 0x5A ^ flags ^ b0 ^ b1 ^ b2 (missing size bytes count as 0).
"""
from __future__ import annotations

import pathlib
import sys


def _valid_block_header(buf: bytes, off: int) -> tuple[int, int, int] | None:
    """Return (flags, byte_count, block_size) if `off` is a valid block header."""
    if off + 5 > len(buf):
        return None
    flags = buf[off]
    if not (flags & 0x80):  # table-present flag must be set for our target block
        return None
    byte_count = (flags >> 3) & 0x07
    if byte_count > 2:
        return None
    size_len = byte_count + 1
    size = int.from_bytes(buf[off + 2:off + 2 + size_len], "little")
    cksum = 0x5A ^ flags
    for i in range(3):
        cksum ^= (size >> (8 * i)) & 0xFF
    if cksum != buf[off + 1]:
        return None
    return flags, byte_count, size


def find_block_header(buf: bytes, want_size: int | None = None) -> int:
    for off in range(0, min(len(buf) - 6, 512)):
        parsed = _valid_block_header(buf, off)
        if parsed is None:
            continue
        _, _, size = parsed
        if want_size is None or size == want_size:
            return off
    raise SystemExit("no matching RAR5 compressed-block header found")


def encode_two_byte_size(block_size: int) -> bytes:
    """flags: table=1 last=1 byte_count=1 (2-byte size), bit_size=0 -> 0xC8."""
    if not 0 <= block_size <= 0xFFFF:
        raise ValueError("2-byte encoding only")
    flags = 0xC8
    size = block_size.to_bytes(2, "little")
    cksum = 0x5A ^ flags ^ size[0] ^ size[1] ^ 0
    return bytes([flags, cksum]) + size


def main() -> None:
    src = pathlib.Path(sys.argv[1])
    dst = pathlib.Path(sys.argv[2])
    block_size = int(sys.argv[3])
    buf = bytearray(src.read_bytes())
    off = find_block_header(bytes(buf), want_size=None)
    old = _valid_block_header(bytes(buf), off)
    buf[off:off + 4] = encode_two_byte_size(block_size)
    dst.write_bytes(bytes(buf))
    print(f"header_off={off} old={old} new_size={block_size} dst={dst} bytes={len(buf)}")


if __name__ == "__main__":
    main()
