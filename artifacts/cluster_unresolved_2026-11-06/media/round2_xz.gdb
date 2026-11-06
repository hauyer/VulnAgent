set pagination off
set confirm off
set breakpoint pending on
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:358
commands
  silent
  printf "HIT xz:358\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:363
commands
  silent
  printf "HIT xz:363\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:543
commands
  silent
  printf "HIT xz:543\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:551
commands
  silent
  printf "HIT xz:551\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:556
commands
  silent
  printf "HIT xz:556\n"
  bt 2
  continue
end
run
printf "DONE\n"
