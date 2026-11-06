#!/bin/sh
for f in /media/corpus_g1/*.7z; do
  echo "=== $(basename "$f")"
  timeout 120 gdb -batch -x /media/round2_g4.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HIT |#0 |#1 "
done
echo ALLDONE
