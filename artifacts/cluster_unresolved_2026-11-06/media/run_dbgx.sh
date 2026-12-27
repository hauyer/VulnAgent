#!/bin/sh
for f in /media/p7corpus/g1_bcj_x86_copy.7z /media/p7corpus/g162_folderdigest.7z; do
  echo "=== $(basename "$f")"
  timeout 120 gdb -batch -x /media/diag8.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | tail -25
done
echo DBGDONE
