#!/bin/sh
python3 /media/bigbin2.py || exit 1
cd /media/p7corpus || exit 1
rm -f big2_c0c2.7z big2_c1c2.7z x86copy.7z x86first.7z x86lzma.7z
7z a -m0=BCJ2 -m1=COPY -m2=LZMA2 -m3=COPY big2_c0c2.7z big2.bin >/dev/null
7z a -m0=BCJ2 -m1=LZMA2 -m2=COPY -m3=COPY big2_c1c2.7z big2.bin >/dev/null
7z a -m0=COPY -m1=x86 x86copy.7z bcjx86.bin >/dev/null
7z a -m0=x86 -m1=COPY x86first.7z bcjx86.bin >/dev/null
7z a -m0=LZMA2 -m1=x86 x86lzma.7z bcjx86.bin >/dev/null
for f in big2_c0c2.7z big2_c1c2.7z x86copy.7z x86first.7z x86lzma.7z; do
  echo "== $f"
  7z l -slt "$f" 2>&1 | grep 'Method =' | head -1
done
echo GENBIG2DONE
