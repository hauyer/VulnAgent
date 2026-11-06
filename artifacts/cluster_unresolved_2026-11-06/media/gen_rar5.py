"""Build G7 minimal RAR5 sample and G9 concatenated volume chain."""
import struct
import zlib
from pathlib import Path

media = Path(__file__).resolve().parent
out = media / "corpus_g1"
out.mkdir(exist_ok=True)

SIG = bytes((0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00))


def crc(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF


def rar5_vint(v: int) -> bytes:
    out = []
    while True:
        c = v & 0x7F
        v >>= 7
        out.append(c | 0x80 if v else c)
        if not v:
            return bytes(out)


def block(body: bytes) -> bytes:
    sz = rar5_vint(len(body))
    return struct.pack("<I", crc(sz + body)) + sz + body


# main: type=1, flags=0, archive_flags=0（非多卷）
main = block(rar5_vint(1) + rar5_vint(0) + rar5_vint(0))

# file: 压缩方法=3（bits 7-9），窗口因子=0
name = b"g7.bin"
payload = bytes((0x10, 0x00, 0x00, 0x00, 0x02, 0x00))
file_body = (
    rar5_vint(2)            # HEAD_FILE
    + rar5_vint(0x0002)     # HFL_DATA
    + rar5_vint(len(payload))
    + rar5_vint(0)
    + rar5_vint(1)          # unpacked size
    + rar5_vint(0)
    + rar5_vint(3 << 7)     # compression_info: method=3
    + rar5_vint(0)
    + rar5_vint(len(name))
    + name
)
(out / "g7_3byte_blocksize.rar").write_bytes(SIG + main + block(file_body) + payload)

# G9: 多卷链（part01..part08 顺序拼接），触发 endarc 后的 scan_for_signature
parts = sorted((media / "corpus_extra").glob("test_read_format_rar5_multiarchive.part*.rar"))
data = b"".join(p.read_bytes() for p in parts)
(out / "g9_volume_chain.rar").write_bytes(data)
print("g7 bytes", (out / 'g7_3byte_blocksize.rar').stat().st_size,
      "g9 parts", len(parts), "bytes", len(data))
