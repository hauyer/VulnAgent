#!/bin/sh
for u in x86 arm thumb ia64 ppc riscv delta bcj2; do
  echo "=== UNIT $u"
  ASAN_OPTIONS=detect_leaks=0 LSAN_OPTIONS=detect_leaks=0 \
    timeout 660 /workspace/build/src_fuzzer /media/campaign/$u \
      -max_total_time=600 -print_final_stats=1 -rss_limit_mb=2048 \
      -artifact_prefix=/media/campaign/$u/ 2>&1
  echo "EXIT_$u=$?"
done
echo "CAMPAIGN_DONE"
