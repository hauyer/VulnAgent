#!/bin/sh
set -e
OUT=/media/p7corpus
mkdir -p "$OUT"
cd "$OUT"
cp true.bin a.bin

# 4-coder 变体：不同 COPY/LZMA2 组合
7z a -m0=BCJ2 -m1=COPY  -m2=LZMA2 -m3=LZMA2 bcj2_c0.7z a.bin
7z a -m0=BCJ2 -m1=LZMA2 -m2=COPY  -m3=LZMA2 bcj2_c1.7z a.bin
7z a -m0=BCJ2 -m1=COPY  -m2=LZMA2 -m3=COPY  bcj2_c0c2.7z a.bin
7z a -m0=BCJ2 -m1=LZMA2 -m2=COPY  -m3=COPY  bcj2_c1c2.7z a.bin

# odd_bcj：在 4096 与 65536 输出边界各放一条跨界的 E8 call
python3 - <<'PY'
d = bytearray(b'\x90' * 70000)
for pos in list(range(4094, 70000, 4096)) + [65534]:
    if pos + 5 <= len(d):
        d[pos:pos+5] = b'\xe8\x00\x00\x00\x00'
open('/media/p7corpus/odd2.bin', 'wb').write(bytes(d))
PY
7z a -m0=BCJ2 -m1=LZMA2 -m2=LZMA2 -m3=LZMA2 bcj2_odd2.7z odd2.bin

# 大头部：3000 个小文件，强制头压缩
python3 - <<'PY'
import os
os.makedirs('/media/p7corpus/many', exist_ok=True)
for i in range(3000):
    open('/media/p7corpus/many/f%05d.dat' % i, 'wb').write(b'x')
PY
7z a -mhc=on many.7z many >/dev/null
ls -l bcj2_c*.7z bcj2_odd2.7z many.7z
