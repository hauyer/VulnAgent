#!/bin/sh
for d in /i1 /i2 /i3 /i4 /inputs_rar5; do
  for f in $d/*; do
    [ -f "$f" ] || continue
    echo "=== $f"
    timeout 120 gdb -batch -x /art/gdb/round2_b5.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HIT |#0 |#1 "
  done
done
echo "ALLDONE"
