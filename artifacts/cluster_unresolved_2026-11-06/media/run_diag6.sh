#!/bin/sh
for f in /media/p7corpus/g1_bcj2_reorder.7z /media/p7corpus/g1_bcj_x86_copy.7z /media/p7corpus/g162_folderdigest.7z /media/p7corpus/big2_c0c2.7z /media/p7corpus/big2_c1c2.7z /media/p7corpus/many.7z; do
  echo "=== $(basename "$f")"
  timeout 240 gdb -batch -x /media/diag6.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HIT[0-9]+|MDONE" | head -30
done
echo DIAG6DONE
