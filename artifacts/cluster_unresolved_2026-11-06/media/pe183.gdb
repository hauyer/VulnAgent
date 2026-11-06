set pagination off
set confirm off
set breakpoint pending on
break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:690
commands
  silent
  printf "HIT690\n"
  bt 4
  continue
end
run
printf "MDONE\n"
