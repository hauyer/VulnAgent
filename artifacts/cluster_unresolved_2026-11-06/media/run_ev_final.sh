#!/bin/sh
# 对 12 条缺口对应的样本逐个跑 gdb，命中标记写入 /media/gdb_ev_<sample>.log
set -u
for s in big2_c0c2.7z big2_c1c2.7z bcj2_c0c2.7z bcj2_c1c2.7z g1_bcj2_reorder.7z many.7z hc_on.7z g162_folderdigest.7z g1_bcj_x86_copy.7z; do
  echo "== $s"
  timeout 240 gdb -batch -x /media/ev_final.gdb \
    --args /workspace/build/src_fuzzer "/media/p7corpus/$s" -runs=1 2>&1 \
    | grep -E "HIT[0-9]+|MDONE" > "/media/gdb_ev_$s.log"
  sort "/media/gdb_ev_$s.log" | uniq -c
done
echo EVDONE
