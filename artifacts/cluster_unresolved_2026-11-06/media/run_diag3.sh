#!/bin/sh
for f in /media/p7corpus/*.7z; do
  echo "=== $(basename "$f")"
  timeout 180 gdb -batch -x /media/diag3.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "M[0-9]+|MDONE"
done
echo DIAGDONE
