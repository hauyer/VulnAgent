#!/bin/sh
for f in /media/corpus_g1/g7_3byte_blocksize.rar /media/corpus_g1/g9_volume_chain.rar; do
  echo "=== $(basename "$f")"
  timeout 180 gdb -batch -x /media/round2_rar5.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HIT |#0 |#1 "
done
echo ALLDONE
