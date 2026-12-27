#!/usr/bin/env python3
"""Build remaining G1 samples:
 - g1_bcj_x86_copy.7z : 2-coder [COPY, x86] -> line 1758 (odd_bcj copy)
 - g1_bcj2_reorder.7z: reorder big_c1c2 coders to [LZMA2,COPY,COPY,BCJ2]
                       -> lines 4111/4112/4113 (#176/#177/#71)
 - g162_folderdigest.7z: 2 folders, folder digest + substream kCRC
                       -> line 2767 (#162)
"""
import struct
import zlib
from pathlib import Path

MAGIC = b"7z\xbc\xaf\x27\x1c"
VER = b"\x00\x04"
PC = Path("/media/p7corpus")

K_END, K_HEADER, K_MAIN, K_PACK, K_UNPACK, K_SUB = 0x00, 0x01, 0x04, 0x06, 0x07, 0x08
K_SIZE, K_CRC, K_FOLDER, K_CODERS_SIZE, K_NUM_UNPACK = 0x09, 0x0A, 0x0B, 0x0C, 0x0D
K_FILES, K_NAME = 0x05, 0x11


def crc(b):
    return zlib.crc32(bytes(b)) & 0xFFFFFFFF


def wnum(v):
    for k in range(8):
        mask = 0x80 >> k
        if (v >> (8 * k)) < mask:
            marker = ((0xFF << (8 - k)) & 0xFF) if k else 0
            high = v >> (8 * k)
            return bytes([marker | high] + [(v >> (8 * i)) & 0xFF for i in range(k)])
    return bytes([0xFF] + [(v >> (8 * i)) & 0xFF for i in range(8)])


def build_7z(next_header, pack_data):
    tail = struct.pack("<QQI", len(pack_data), len(next_header), crc(next_header))
    start = struct.pack("<I", crc(tail))
    return MAGIC + VER + start + tail + pack_data + next_header


def name_prop(names):
    block = b""
    for n in names:
        block += n.encode("utf-16-le") + b"\x00\x00"
    return bytes([K_NAME]) + wnum(len(block) + 1) + b"\x00" + block


def copy_folder(size):
    """One COPY coder, one in/out, one packed stream."""
    f = bytes([0x01])              # numCoders
    f += bytes([0x01, 0x00])       # coder: simple, id=COPY
    # numBindPairs=0, numPackedStreams=1 (no index list)
    return f


def two_coder_folder(coder1_id, coder2_id, props1=b"", props2=b""):
    """Two simple coders chained: coder0 out -> coder1 in, one packed stream."""
    f = bytes([0x02])
    for cid, props in ((coder1_id, props1), (coder2_id, props2)):
        flags = len(cid) | (0x20 if props else 0)
        f += bytes([flags]) + bytes(cid)
        if props:
            f += wnum(len(props)) + props
    # numBindPairs = 2-1 = 1 ; pair (in=1, out=0)
    f += wnum(1) + wnum(0)
    # numPackedStreams = 2 - 1 = 1 -> no index list
    return f


def sample_x86_copy():
    data = bytearray((PC / "bcjx86.bin").read_bytes())
    N = len(data)
    h = bytes([K_HEADER, K_MAIN])
    h += bytes([K_PACK]) + wnum(0) + wnum(1) + bytes([K_SIZE]) + wnum(N) + bytes([K_END])
    h += bytes([K_UNPACK, K_FOLDER]) + wnum(1) + b"\x00"
    h += two_coder_folder(bytes([0x00]), bytes([0x03, 0x03, 0x01, 0x03]))
    h += bytes([K_CODERS_SIZE]) + wnum(N) + wnum(N) + bytes([K_END])
    h += bytes([K_SUB, K_NUM_UNPACK]) + wnum(1) + bytes([K_END])
    h += bytes([K_END])
    h += bytes([K_FILES]) + wnum(1) + name_prop(["code.bin"]) + bytes([K_END])
    h += bytes([K_END])
    p = PC / "g1_bcj_x86_copy.7z"
    p.write_bytes(build_7z(h, bytes(data)))
    print("wrote", p, p.stat().st_size)


def sample_bcj2_reorder():
    src = (PC / "big_c1c2.7z").read_bytes()
    off = struct.unpack("<Q", src[12:20])[0]
    hsz = struct.unpack("<Q", src[20:28])[0]
    h = bytearray(src[32 + off:32 + off + hsz])
    i = 0

    def num():
        nonlocal i
        b = h[i]; i += 1
        mask, val = 0x80, 0
        for k in range(8):
            if (b & mask) == 0:
                return val | ((b & (mask - 1)) << (8 * k))
            val |= h[i] << (8 * k); i += 1; mask >>= 1
        return val

    assert h[i] == K_HEADER; i += 1
    assert h[i] == K_MAIN; i += 1
    assert h[i] == K_PACK; i += 1
    num(); npack = num()
    assert h[i] == K_SIZE; i += 1
    for _ in range(npack):
        num()
    assert h[i] == K_END; i += 1
    assert h[i] == K_UNPACK; i += 1
    assert h[i] == K_FOLDER; i += 1
    nf = num(); assert nf == 1
    assert h[i] == 0; i += 1
    nc = h[i]; i += 1
    starts = []
    for _ in range(nc):
        st = i
        flags = h[i]
        i += 1
        idsz = flags & 0x0F
        i += idsz
        if flags & 0x10:
            num(); num()
        if flags & 0x20:
            ps = num(); i += ps
        starts.append((st, i))
    assert len(starts) == 4
    e0, e2 = starts[0], starts[2]
    new_entries = bytes(h[e2[0]:e2[1]]) + bytes(h[e0[0]:e0[1]]) + bytes(h[e0[1]:e2[1]])
    # original order: [e0][e1][e2][e3]; desired: [e2][e1][e0][e3]
    e1, e3 = starts[1], starts[3]
    new_entries = (bytes(h[e2[0]:e2[1]]) + bytes(h[e1[0]:e1[1]])
                   + bytes(h[e0[0]:e0[1]]) + bytes(h[e3[0]:e3[1]]))
    head = bytes(h[:starts[0][0]])
    tail = bytes(h[e3[1]:])
    nh = head + new_entries + tail
    out = build_7z(nh, src[32:32 + off])
    p = PC / "g1_bcj2_reorder.7z"
    p.write_bytes(out)
    print("wrote", p, p.stat().st_size, "hdr", hsz, "->", len(nh))


def sample_162():
    d0 = b"AAAA-folder0-content-0123456789"
    d1 = b"BBBB-folder1-part1|" + b"CCCC-folder1-part2-0123456789"
    s0 = 20
    N0, N1 = len(d0), len(d1)
    h = bytes([K_HEADER, K_MAIN])
    h += bytes([K_PACK]) + wnum(0) + wnum(2) + bytes([K_SIZE])
    h += wnum(N0) + wnum(N1) + bytes([K_END])
    h += bytes([K_UNPACK, K_FOLDER]) + wnum(2) + b"\x00"
    h += copy_folder(N0) + copy_folder(N1)
    h += bytes([K_CODERS_SIZE]) + wnum(N0) + wnum(N1)
    # folder digests, all defined
    h += bytes([K_CRC, 0x01]) + struct.pack("<I", crc(d0)) + struct.pack("<I", crc(d1))
    h += bytes([K_END])
    # substreams: folder0 -> 1 stream (digest defined) ; folder1 -> 2 streams
    h += bytes([K_SUB, K_NUM_UNPACK]) + wnum(1) + wnum(2)
    h += bytes([K_SIZE]) + wnum(s0)
    # kCRC: numDigests = 2 (from folder1 only)
    c0, c1 = crc(d1[:s0]), crc(d1[s0:])
    h += bytes([K_CRC, 0x01]) + struct.pack("<I", c0) + struct.pack("<I", c1)
    h += bytes([K_END])
    h += bytes([K_END])
    h += bytes([K_FILES]) + wnum(3) + name_prop(["f0.bin", "f1.bin", "f2.bin"]) + bytes([K_END])
    h += bytes([K_END])
    p = PC / "g162_folderdigest.7z"
    p.write_bytes(build_7z(h, d0 + d1))
    print("wrote", p, p.stat().st_size)


if __name__ == "__main__":
    sample_x86_copy()
    sample_bcj2_reorder()
    sample_162()
