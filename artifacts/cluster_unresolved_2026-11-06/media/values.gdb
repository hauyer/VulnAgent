set pagination off
set confirm off
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4422
commands
  silent
  printf "VAL arm size=%ld i=%ld\n", size, i
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4465
commands
  silent
  printf "VAL thumb size=%ld i=%ld\n", size, i
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4811
commands
  silent
  printf "VAL ia64 size=%ld i=%ld j=%ld byte_pos=%d\n", size, i, j, byte_pos
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4626
commands
  silent
  printf "VAL ppc size=%ld i=%ld\n", size, i
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4672
commands
  silent
  printf "VAL riscv size=%ld i=%ld\n", size, i
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4870
commands
  silent
  printf "VAL delta size=%ld i=%ld\n", size, i
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4363
commands
  silent
  printf "VAL x86 size=%ld p=%p\n", size, p
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5002
commands
  silent
  printf "VAL bcj2 size0=%d inPos=%d outSize=%d outPos=%d limit=%d\n", size0, inPos, outSize, outPos, limit
  continue
end
run
printf "DONE\n"
