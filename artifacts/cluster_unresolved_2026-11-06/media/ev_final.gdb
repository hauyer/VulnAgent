set pagination off
set confirm off
set breakpoint pending on
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1758
commands
  silent
  printf "HIT1758\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2035
commands
  silent
  printf "HIT2035\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2074
commands
  silent
  printf "HIT2074\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2767
commands
  silent
  printf "HIT2767\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3714
commands
  silent
  printf "HIT3714\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4105
commands
  silent
  printf "HIT4105\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4108
commands
  silent
  printf "HIT4108\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4109
commands
  silent
  printf "HIT4109\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4110
commands
  silent
  printf "HIT4110\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4111
commands
  silent
  printf "HIT4111\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4112
commands
  silent
  printf "HIT4112\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4113
commands
  silent
  printf "HIT4113\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4981
commands
  silent
  printf "HIT4981\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5056
commands
  silent
  printf "HIT5056\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5061
commands
  silent
  printf "HIT5061\n"
  continue
end
run
printf "MDONE\n"
