set pagination off
set confirm off
set breakpoint pending on
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4980
commands
  silent
  printf "BCJ2_ENTRY outSize=%zu size0=%zu inPos=%zu odd=%zu\n", outSize, size0, inPos, zip->odd_bcj_size
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5056
commands
  silent
  printf "ODD_SET outPos=%zu outSize=%zu i=%d\n", outPos, outSize, i
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4124
commands
  silent
  printf "BRANCH4124\n"
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4114
commands
  silent
  printf "UNSUPPORTED4114\n"
  continue
end
run
printf "DONE\n"
