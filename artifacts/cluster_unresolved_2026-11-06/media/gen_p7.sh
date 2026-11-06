#!/bin/sh
set -e
OUT=/media/p7corpus
rm -rf "$OUT"
mkdir -p "$OUT"
cp /bin/true "$OUT/true.bin"
python3 - <<'PY'
d = bytearray(b'\x90' * 70000)
d[65532:65537] = b'\xe8\x00\x00\x00\x00'
open('/media/p7corpus/odd.bin', 'wb').write(bytes(d))
PY
cd "$OUT"
7z a -m0=BCJ2 -m1=LZMA2 -m2=LZMA2 -m3=LZMA2 bcj2_4coder.7z true.bin
7z a -m0=BCJ2 -m1=LZMA2 -m2=LZMA2 -m3=LZMA2 bcj2_odd.7z odd.bin
7z a -mhc=on hc_on.7z true.bin
7z a -ms=on solid_multi.7z true.bin odd.bin
ls -l "$OUT"/*.7z
