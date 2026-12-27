set pagination off
set confirm off
set breakpoint pending on

break parse_filter_data
commands
  silent
  printf "PFD_ENTER\n"
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3169
commands
  silent
  printf "PFD_VALUE\n"
  info locals
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3239
commands
  silent
  printf "PARSE_FILTER_DONE\n"
  info locals
  continue
end

run
