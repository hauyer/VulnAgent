#!/bin/sh
for f in /media/p7corpus/big_c0c2.7z /media/p7corpus/big_c1c2.7z /media/p7corpus/big_allcopy.7z; do
  echo "=== $(basename "$f")"
  timeout 240 gdb -batch -x /media/diag5.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "M[0-9]+|HIT|MDONE" | head -60
done
echo DIAG5DONE
