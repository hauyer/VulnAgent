#!/bin/sh
for f in /inputs_rar5/*.rar; do
  echo "=== $f"
  gdb -batch -x /art/gdb/round2_rar5_b2.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HITS|#0 |#1 "
done
