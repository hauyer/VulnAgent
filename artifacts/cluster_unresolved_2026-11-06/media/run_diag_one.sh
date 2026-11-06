#!/bin/sh
echo "--- info break ---"
gdb -batch -x /media/diag2.gdb --args /workspace/build/src_fuzzer /media/p7corpus/bcj2_c1c2.7z -runs=1 2>&1 | head -80
echo "DIAGONE"
