"""Mirror x86_Convert to compute decoded content, then fix the entry CRC
so the synthetic x86-prevMask sample has open=0 + real content digest."""
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

media = Path(__file__).resolve().parent
corpus = media / "corpus_7z"
out = media / "corpus_g1"

K_ALLOWED = [1, 1, 1, 0, 1, 0, 0, 0]
K_BITNUM = [0, 1, 2, 2, 3, 3, 3, 3]
MASK = (1 << 64) - 1


def test86(b):
    return 1 if b in (0, 0xFF) else 0


def le32(b, i):
    return b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)


def x86_convert(data: bytes, size: int, ip: int = 5) -> bytes:
    out = bytearray(data[:size])
    bufferPos = 0
    prevPosT = MASK  # (size_t)0 - 1
    prevMask = 0
    while True:
        p = bufferPos
        limit = size - 4
        while p < limit and (out[p] & 0xFE) != 0xE8:
            p += 1
        bufferPos = p
        if p >= limit:
            break
        prevPosT = (bufferPos - prevPosT) & MASK
        if prevPosT == 0 or prevPosT > 3:
            prevMask = 0
        else:
            prevMask = (prevMask << (prevPosT - 1)) & 0x7
            if prevMask != 0:
                b = out[p + 4 - K_BITNUM[prevMask]]
                if not K_ALLOWED[prevMask] or test86(b):
                    prevPosT = bufferPos
                    prevMask = ((prevMask << 1) & 0x7) | 1
                    bufferPos += 1
                    continue
        prevPosT = bufferPos
        if test86(out[p + 4]):
            src = le32(out, p + 1)
            while True:
                dest = (src - (ip + bufferPos)) & 0xFFFFFFFF
                if prevMask == 0:
                    break
                b_index = K_BITNUM[prevMask] * 8
                b = (dest >> (24 - b_index)) & 0xFF
                if not test86(b):
                    break
                src = dest ^ ((1 << (32 - b_index)) - 1)
            out[p + 4] = (~(((dest >> 24) & 1) - 1)) & 0xFF
            out[p + 3] = (dest >> 16) & 0xFF
            out[p + 2] = (dest >> 8) & 0xFF
            out[p + 1] = dest & 0xFF
            bufferPos += 5
        else:
            prevMask = ((prevMask << 1) & 0x7) | 1
            bufferPos += 1
    return bytes(out)


def crc(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF


def build_fix(src: bytes, packsize: int, newcrc: int) -> bytes:
    nh_off = struct.unpack("<Q", src[12:20])[0]
    nh_len = struct.unpack("<Q", src[20:28])[0]
    nh = bytearray(src[32 + nh_off: 32 + nh_off + nh_len])
    old = None
    for cand in (crc(decoded_orig),):
        pos = nh.find(struct.pack("<I", cand))
        if pos >= 0:
            old = pos
            break
    if old is None:
        sys.exit("stored CRC not found")
    nh[old:old + 4] = struct.pack("<I", newcrc)
    body = bytearray(src)
    body[32 + nh_off:32 + nh_off + nh_len] = nh
    body[28:32] = struct.pack("<I", crc(bytes(nh)))
    body[8:12] = struct.pack("<I", crc(bytes(body[12:32])))
    return bytes(body)


src = (corpus / "test_read_format_7zip_bcj_copy.7z").read_bytes()
packsize = struct.unpack("<Q", src[12:20])[0]
packed = src[32:32 + packsize]
decoded_orig = x86_convert(packed, packsize)
sha_orig = hashlib.sha256(decoded_orig).hexdigest()
print("orig decoded", len(decoded_orig), sha_orig)
ref = json.loads((media / "open_target_results.json").read_text())["test_read_format_7zip_bcj_copy.7z"]["sha256"]
if sha_orig != ref:
    sys.exit(f"emulation mismatch ref={ref}")

patch = bytes((0xE8, 0xE8, 0x22, 0x33, 0x11, 0x00, 0x00, 0x00))
packed2 = bytearray(packed)
packed2[:len(patch)] = patch
decoded2 = x86_convert(bytes(packed2), packsize)
sha2 = hashlib.sha256(decoded2).hexdigest()
print("patched decoded", len(decoded2), sha2, "crc", hex(crc(decoded2)))
fixed = build_fix(src, packsize, crc(decoded2))
# 写入 patch 后的 packed 流（32 偏移起）
body = bytearray(fixed)
body[32:32 + len(patch)] = patch
(out / "g2_x86_prevmask.7z").write_bytes(bytes(body))
print("rewritten g2_x86_prevmask.7z")
