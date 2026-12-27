#!/bin/sh
timeout 240 gdb -batch -x /media/diag8.gdb --args /workspace/build/src_fuzzer /media/p7corpus/g1_bcj_x86_copy.7z -runs=1 2>&1 | grep -E "HIT[0-9]+|MDONE" | head -40
echo DIAG8DONE
