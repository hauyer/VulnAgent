set pagination off
set confirm off
set breakpoint pending on
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:690
commands
  silent
  printf "HIT 7z:690\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1758
commands
  silent
  printf "HIT 7z:1758\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2767
commands
  silent
  printf "HIT 7z:2767\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3714
commands
  silent
  printf "HIT 7z:3714\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4108
commands
  silent
  printf "HIT 7z:4108\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4109
commands
  silent
  printf "HIT 7z:4109\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4110
commands
  silent
  printf "HIT 7z:4110\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4111
commands
  silent
  printf "HIT 7z:4111\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4112
commands
  silent
  printf "HIT 7z:4112\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4113
commands
  silent
  printf "HIT 7z:4113\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4981
commands
  silent
  printf "HIT 7z:4981\n"
  bt 2
  continue
end
run
printf "DONE\n"
