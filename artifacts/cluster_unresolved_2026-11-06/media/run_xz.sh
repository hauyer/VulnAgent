#!/bin/sh
for f in /media/corpus_extra/test_compat_lzip_*; do
  echo "=== $(basename "$f")"
  timeout 120 gdb -batch -x /media/round2_xz.gdb --args /tmp/probe "$f" 2>&1 | grep -E "HIT |#0 |#1 "
done
echo ALLDONE
