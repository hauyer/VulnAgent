"""#183 变体：大文件 + e_lfanew 落在首个 ahead 块之外，触发 690 的二次 ahead。"""
from pathlib import Path

media = Path(__file__).resolve().parent
out = media / "corpus_g1"
size = 200000
pe = 70000
data = bytearray(b"\x00" * size)
data[0:2] = b"MZ"
data[0x3C:0x40] = pe.to_bytes(4, "little")
data[pe:pe + 4] = b"PE\x00\x00"
data[pe + 4:pe + 6] = (1).to_bytes(2, "little")   # sec_cnt
data[pe + 6:pe + 8] = (0).to_bytes(2, "little")   # opt size
data[pe + 8:pe + 24] = bytes(16)
(out / "g3_pe_lfanew_big.exe").write_bytes(bytes(data))
print("bytes", size, "pe", pe)
