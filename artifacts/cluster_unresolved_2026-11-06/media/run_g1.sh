#!/bin/sh
for f in /media/p7corpus/*.7z; do
  echo "=== $(basename "$f")"
  timeout 180 gdb -batch -x /media/round2_g1.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HIT |#0 |#1 "
done
echo ALLDONE
