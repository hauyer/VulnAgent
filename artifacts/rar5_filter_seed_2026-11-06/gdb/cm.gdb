set pagination off
set confirm off
set breakpoint pending on

break circular_memcpy
commands
  silent
  printf "CM_HIT\n"
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:535
commands
  silent
  printf "BRANCH_TEST_535\n"
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:539
commands
  silent
  printf "LINE539_WRAP_MEMCPY1\n"
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:540
commands
  silent
  printf "LINE540_WRAP_MEMCPY2\n"
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:542
commands
  silent
  printf "LINE542_LINEAR_MEMCPY\n"
  continue
end

break read_filter_data
commands
  silent
  printf "READ_FILTER_DATA\n"
  continue
end

run
