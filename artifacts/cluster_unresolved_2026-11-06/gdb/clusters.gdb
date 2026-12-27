set pagination off
set confirm off
set breakpoint pending on
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0
set $c4074 = 0
set $c4209 = 0
set $c4211 = 0
set $c2745 = 0
set $c2558 = 0
set $capf = 0

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2558
commands
  silent
  set $c2558 = $c2558 + 1
  if $c2558 == 1
    set $capf = ci->numFolders
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2745
commands
  silent
  set $c2745 = $c2745 + 1
  if $c2745 == 1
    printf "V2745 i=%zu numFolders=%zu capf=%zu\n", i, numFolders, $capf
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4074
commands
  silent
  set $c4074 = $c4074 + 1
  if $c4074 == 1
    printf "V4074 numCoders=%d in=%d out=%d packrem=%d\n", folder->numCoders, folder->numInStreams, folder->numOutStreams, zip->pack_stream_remaining
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4209
commands
  silent
  set $c4209 = $c4209 + 1
  if $c4209 == 1
    printf "V4209 i=%zu\n", i
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4211
commands
  silent
  set $c4211 = $c4211 + 1
  continue
end

run
printf "HITS 4074=%d 4209=%d 4211=%d 2745=%d\n", $c4074, $c4209, $c4211, $c2745
