#!/bin/sh
for f in /media/p7corpus/bcj2_c0c2.7z /media/p7corpus/bcj2_c1c2.7z /media/p7corpus/many.7z; do
  echo "=== $(basename "$f")"
  timeout 180 gdb -batch -x /media/round2_g1.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HIT |DONE"
done
echo G1B2DONE
