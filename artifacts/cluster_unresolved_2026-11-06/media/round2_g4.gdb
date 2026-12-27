set pagination off
set confirm off
set breakpoint pending on
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1169
commands
  silent
  printf "HIT 7z:1169\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3560
commands
  silent
  printf "HIT 7z:3560\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4351
commands
  silent
  printf "HIT 7z:4351\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4373
commands
  silent
  printf "HIT 7z:4373\n"
  bt 2
  continue
end
run
printf "DONE\n"
