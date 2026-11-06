set pagination off
set confirm off
set breakpoint pending on

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2468
commands
  silent
  printf "SIZE_CHECK\n"
  info locals
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2487
commands
  silent
  printf "CRC_CHECK\n"
  info locals
  continue
end

run
