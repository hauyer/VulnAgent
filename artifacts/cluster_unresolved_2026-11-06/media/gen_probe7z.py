#!/usr/bin/env python3
import struct, zlib, os
from pathlib import Path

MAGIC = b"7z\xbc\xaf\x27\x1c"
VER = b"\x00\x04"
K_END, K_HEADER, K_MAIN, K_PACK, K_UNPACK, K_SUB = 0x00, 0x01, 0x04, 0x06, 0x07, 0x08
K_SIZE, K_FOLDER, K_CODERS_SIZE, K_NUM_UNPACK = 0x09, 0x0B, 0x0C, 0x0D
K_FILES, K_NAME = 0x05, 0x11


def crc(b):
    return zlib.crc32(bytes(b)) & 0xFFFFFFFF


def wnum(v):
    for k in range(8):
        mask = 0x80 >> k
        if (v >> (8 * k)) < mask:
            marker = ((0xFF << (8 - k)) & 0xFF) if k else 0
            return bytes([marker | (v >> (8 * k))] + [(v >> (8 * i)) & 0xFF for i in range(k)])
    return bytes([0xFF] + [(v >> (8 * i)) & 0xFF for i in range(8)])


def build_7z(nh, pd):
    tail = struct.pack("<QQI", len(pd), len(nh), crc(nh))
    return MAGIC + VER + struct.pack("<I", crc(tail)) + tail + pd + nh


def make(coders, data, filesize, names, crc_folders=None):
    """coders: list of (id_bytes, props_bytes)"""
    h = bytes([K_HEADER, K_MAIN])
    h += bytes([K_PACK]) + wnum(0) + wnum(1) + bytes([K_SIZE]) + wnum(len(data)) + bytes([K_END])
    h += bytes([K_UNPACK, K_FOLDER]) + wnum(1) + b"\x00"
    h += bytes([len(coders)])
    total_in = total_out = 0
    for cid, props in coders:
        flags = len(cid) | (0x20 if props else 0)
        h += bytes([flags]) + bytes(cid)
        if props:
            h += wnum(len(props)) + props
        total_in += 1
        total_out += 1
    for _ in range(total_out - 1):
        h += wnum(_ + 1) + wnum(_)
    # one packed stream if total_in == len(bind)+1
    h += bytes([K_CODERS_SIZE])
    for _ in range(total_out):
        h += wnum(filesize)
    if crc_folders:
        h += bytes([0x0A, 0x01]) + struct.pack("<I", crc(data))
    h += bytes([K_END])
    h += bytes([K_SUB, K_NUM_UNPACK]) + wnum(1) + bytes([K_END])
    h += bytes([K_END])     # end MainStreamsInfo
    h += bytes([K_FILES]) + wnum(len(names))
    if names:
        block = b"".join(n.encode("utf-16-le") + b"\x00\x00" for n in names)
        h += bytes([K_NAME]) + wnum(len(block) + 1) + b"\x00" + block
    h += bytes([K_END])     # end FilesInfo
    h += bytes([K_END])     # end header
    return build_7z(h, data)


out = Path("/tmp/probe")
out.mkdir(exist_ok=True)
d100 = bytes(range(100))
(out / "a_copy1.7z").write_bytes(make([(b"\x00", b"")], d100, 100, ["a"]))
(out / "b_copy_x86.7z").write_bytes(
    make([(b"\x00", b""), (b"\x03\x03\x01\x03", b"")],
         (Path("/media/p7corpus/bcjx86.bin").read_bytes()), 100000, ["c"]))
(out / "c_copy_nofiles.7z").write_bytes(make([(b"\x00", b"")], d100, 100, []))
print("written")
