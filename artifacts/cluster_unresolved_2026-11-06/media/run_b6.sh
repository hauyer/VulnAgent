#!/bin/sh
for f in /media/corpus_7z/*.7z; do
  case "$(basename "$f")" in
    *bcj*|*arm*|*thumb*|*powerpc*|*ia64*|*riscv*|*delta*|*sparc*|*ppmd*) ;;
    *) continue ;;
  esac
  echo "=== $(basename "$f")"
  timeout 120 gdb -batch -x /media/round2_b6.gdb --args /workspace/build/src_fuzzer "$f" -runs=1 2>&1 | grep -E "HIT |#0 |#1 "
done
echo "ALLDONE"
