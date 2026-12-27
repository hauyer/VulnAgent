#!/bin/sh
for t in 7z 7za 7zr p7zip rar unrar lzip plzip zip bsdtar; do
  printf '%-8s ' "$t"
  if command -v "$t" >/dev/null 2>&1; then
    "$t" --version 2>&1 | head -1
  else
    echo NOT_FOUND
  fi
done
printf 'xz       '
xz --version | head -1
printf 'python-lzma '
python3 -c 'import lzma; print("ok")'
printf 'py7zr    '
python3 -c 'import py7zr' 2>/dev/null && echo FOUND || echo NOT_FOUND
printf 'rarfile  '
python3 -c 'import rarfile' 2>/dev/null && echo FOUND || echo NOT_FOUND
printf 'libarchive(python) '
python3 -c 'import libarchive' 2>/dev/null && echo FOUND || echo NOT_FOUND
