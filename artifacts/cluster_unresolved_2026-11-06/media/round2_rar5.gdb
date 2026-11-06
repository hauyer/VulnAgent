set pagination off
set confirm off
set breakpoint pending on
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3112
commands
  silent
  printf "HIT rar5:3112\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3577
commands
  silent
  printf "HIT rar5:3577\n"
  bt 2
  continue
end
run
printf "DONE\n"
