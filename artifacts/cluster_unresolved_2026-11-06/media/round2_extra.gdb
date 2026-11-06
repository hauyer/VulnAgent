set pagination off
set confirm off
set breakpoint pending on
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:570
commands
  silent
  printf "HIT archive_read_support_format_7zip.c:570\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:630
commands
  silent
  printf "HIT archive_read_support_format_7zip.c:630\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:673
commands
  silent
  printf "HIT archive_read_support_format_7zip.c:673\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:690
commands
  silent
  printf "HIT archive_read_support_format_7zip.c:690\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:772
commands
  silent
  printf "HIT archive_read_support_format_7zip.c:772\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:773
commands
  silent
  printf "HIT archive_read_support_format_7zip.c:773\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:1560
commands
  silent
  printf "HIT archive_read_support_format_rar5.c:1560\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:1639
commands
  silent
  printf "HIT archive_read_support_format_rar5.c:1639\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:1670
commands
  silent
  printf "HIT archive_read_support_format_rar5.c:1670\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3112
commands
  silent
  printf "HIT archive_read_support_format_rar5.c:3112\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3577
commands
  silent
  printf "HIT archive_read_support_format_rar5.c:3577\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3720
commands
  silent
  printf "HIT archive_read_support_format_rar5.c:3720\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3764
commands
  silent
  printf "HIT archive_read_support_format_rar5.c:3764\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:358
commands
  silent
  printf "HIT archive_read_support_filter_xz.c:358\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:363
commands
  silent
  printf "HIT archive_read_support_filter_xz.c:363\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:543
commands
  silent
  printf "HIT archive_read_support_filter_xz.c:543\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:551
commands
  silent
  printf "HIT archive_read_support_filter_xz.c:551\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:556
commands
  silent
  printf "HIT archive_read_support_filter_xz.c:556\n"
  bt 2
  continue
end
run
printf "DONE\n"
