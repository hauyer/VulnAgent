#!/bin/sh
for d in /i1 /i2 /i3; do
  for f in $d/*.7z; do
    [ -f "$f" ] || continue
    echo "=== $f"
    gdb -batch -x /art/gdb/round2_7z_b3.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HIT |#0 |#1 "
  done
done
