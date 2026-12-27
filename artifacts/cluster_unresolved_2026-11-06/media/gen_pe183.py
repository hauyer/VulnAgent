"""#183: PE SFX 样本，控制首块可用字节数。

关键：src_fuzzer 用 archive_read_open_memory（单块）时 690 结构性不可达；
本样本必须用文件客户端（read_size=1MB）且 e_lfanew 落在首块之外。
文件 1.5MB；e_lfanew=1500000 > 1MB；PE 处 opt_hdr_sz=0（提前 break）；
0x40000 处嵌入能正常解出的 minimal COPY 7z，保证 open=0 且有内容。
"""
import sys
from pathlib import Path

media = Path(__file__).resolve().parent
sys.path.insert(0, str(media))
import gen_probe7z  # noqa: E402  复用同目录的最小 7z 构造器

out_dir = media / "pe183"
out_dir.mkdir(exist_ok=True)

blob = gen_probe7z.make([(b"\x00", b"")], bytes(range(100)), 100, ["a"])

size = 1_500_100
pe = 1_500_000
embed = 0x40000
data = bytearray(size)
data[0:2] = b"MZ"
data[0x3C:0x40] = pe.to_bytes(4, "little")
data[pe:pe + 2] = b"PE"
data[pe + 6:pe + 8] = (0).to_bytes(2, "little")      # sec_cnt = 0
data[pe + 0x14:pe + 0x16] = (0).to_bytes(2, "little")  # opt_hdr_sz = 0
data[embed:embed + len(blob)] = blob

p = out_dir / "g183_pe_firstblock.bin"
p.write_bytes(bytes(data))
print("bytes", size, "lfanew", pe, "embed_7z", embed, "blob", len(blob))
