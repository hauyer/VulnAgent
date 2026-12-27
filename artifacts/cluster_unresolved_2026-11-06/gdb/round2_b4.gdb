set pagination off
set confirm off
set breakpoint pending on
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:630
commands
  silent
  printf "HIT 630\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1016
commands
  silent
  printf "HIT 1016\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1164
commands
  silent
  printf "HIT 1164\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1169
commands
  silent
  printf "HIT 1169\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3206
commands
  silent
  printf "HIT 3206\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3222
commands
  silent
  printf "HIT 3222\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3253
commands
  silent
  printf "HIT 3253\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3349
commands
  silent
  printf "HIT 3349\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3486
commands
  silent
  printf "HIT 3486\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3503
commands
  silent
  printf "HIT 3503\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3504
commands
  silent
  printf "HIT 3504\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3560
commands
  silent
  printf "HIT 3560\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3985
commands
  silent
  printf "HIT 3985\n"
  bt 2
  continue
end

run
printf "DONE\n"
