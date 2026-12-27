"""Build G4 samples and the x86 prevMask sample (patch existing fixtures)."""
import struct
import sys
import zlib
from pathlib import Path

media = Path(__file__).resolve().parent
corpus = media / "corpus_7z"
out = media / "corpus_g1"
out.mkdir(exist_ok=True)

MAGIC = b"7z\xbc\xaf\x27\x1c"
VER = b"\x00\x04"


def crc(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF


def build_7z(next_header: bytes) -> bytes:
    tail = struct.pack("<QQI", 0, len(next_header), crc(next_header))
    return MAGIC + VER + struct.pack("<I", crc(tail)) + tail + next_header


# G4 #83: 顶层首字节不是 kHeader/kEncodedHeader（0x1A），p[0] 走 default。
(out / "g4_unknown_prop.7z").write_bytes(build_7z(bytes((0x1A,))))

# G2 #36/#40：patch bcj_copy.7z 的 packed 流（PackPos=0，数据从偏移 32 起）。
src = (corpus / "test_read_format_7zip_bcj_copy.7z").read_bytes()
nhdr_off = struct.unpack("<Q", src[12:20])[0]
print("bcj_copy size", len(src), "next_header_off", nhdr_off, "pack_size", nhdr_off)
patch = bytes((0xE8, 0xE8, 0x22, 0x33, 0x11, 0x00, 0x00, 0x00))
patched = bytearray(src)
patched[32:32 + len(patch)] = patch
nh = bytes(patched[32 + nhdr_off: 32 + nhdr_off + struct.unpack("<Q", src[20:28])[0]])
patched[28:32] = struct.pack("<I", crc(nh))
patched[8:12] = struct.pack("<I", crc(bytes(patched[12:32])))
(out / "g2_x86_prevmask.7z").write_bytes(bytes(patched))

# G4 #85：patch copy.7z 的 substream CRC，并重算两个头部 CRC。
content = (media / "copy_content.bin").read_bytes()
crc_val = crc(content)
print("copy content bytes", len(content), "crc", hex(crc_val))
src = (corpus / "test_read_format_7zip_copy.7z").read_bytes()
nhdr_off = struct.unpack("<Q", src[12:20])[0]
nh = bytearray(src[32 + nhdr_off:])
needle = struct.pack("<I", crc_val)
pos = nh.find(needle)
print("crc needle at", pos, "header len", len(nh))
if pos < 0:
    sys.exit("stored CRC not found")
nh[pos] ^= 0x01
patched = bytearray(src[:32 + nhdr_off]) + nh
patched[28:32] = struct.pack("<I", crc(bytes(nh)))
patched[8:12] = struct.pack("<I", crc(bytes(patched[12:32])))
(out / "g4_bad_crc.7z").write_bytes(bytes(patched))
print("written", sorted(p.name for p in out.glob("*.7z")))
