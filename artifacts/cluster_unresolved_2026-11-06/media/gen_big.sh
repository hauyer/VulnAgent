#!/bin/sh
python3 /media/bigbin.py || exit 1
cd /media/p7corpus || exit 1
rm -f big_c0c2.7z big_c1c2.7z big_allcopy.7z
7z a -m0=BCJ2 -m1=COPY -m2=LZMA2 -m3=COPY big_c0c2.7z big.bin >/dev/null
7z a -m0=BCJ2 -m1=LZMA2 -m2=COPY -m3=COPY big_c1c2.7z big.bin >/dev/null
7z a -m0=BCJ2 -m1=COPY -m2=COPY -m3=COPY big_allcopy.7z big.bin >/dev/null
for f in big_c0c2.7z big_c1c2.7z big_allcopy.7z; do
  echo "== $f"
  7z l -slt "$f" 2>&1 | grep 'Method =' | head -1
done
echo GENBIGDONE
