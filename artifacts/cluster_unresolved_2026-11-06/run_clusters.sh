#!/bin/sh
for f in /inputs/*.7z; do
  echo "=== $f"
  gdb -batch -x /art/gdb/count.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HITS|Running:"
done
