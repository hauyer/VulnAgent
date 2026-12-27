set pagination off
set confirm off
set breakpoint pending on
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0
set $c4074 = 0
set $c4209 = 0
set $c4211 = 0
set $c2745 = 0

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4074
commands
  silent
  set $c4074 = $c4074 + 1
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4209
commands
  silent
  set $c4209 = $c4209 + 1
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4211
commands
  silent
  set $c4211 = $c4211 + 1
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2745
commands
  silent
  set $c2745 = $c2745 + 1
  continue
end

run
printf "HITS 4074=%d 4209=%d 4211=%d 2745=%d\n", $c4074, $c4209, $c4211, $c2745
