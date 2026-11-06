#!/bin/sh
for f in /media/p7corpus/*.7z; do
  echo "=== $(basename "$f")"
  timeout 180 gdb -batch -x /media/diag2.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "AT|HIT|Program received|exited"
done
echo DIAGDONE
