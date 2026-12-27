set pagination off
set confirm off
set breakpoint pending on
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0
set $c556 = 0
set $c2803 = 0
set $c2828 = 0
set $c2833 = 0
set $c2834 = 0
set $c2835 = 0
set $c4029 = 0

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:556
commands
  silent
  set $c556 = $c556 + 1
  if $c556 == 1
    bt 3
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2803
commands
  silent
  set $c2803 = $c2803 + 1
  if $c2803 == 1
    bt 3
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2828
commands
  silent
  set $c2828 = $c2828 + 1
  if $c2828 == 1
    bt 3
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2833
commands
  silent
  set $c2833 = $c2833 + 1
  if $c2833 == 1
    bt 3
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2834
commands
  silent
  set $c2834 = $c2834 + 1
  if $c2834 == 1
    bt 3
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2835
commands
  silent
  set $c2835 = $c2835 + 1
  if $c2835 == 1
    bt 3
  end
  continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:4029
commands
  silent
  set $c4029 = $c4029 + 1
  if $c4029 == 1
    bt 3
  end
  continue
end

run
printf "HITS 556=%d 2803=%d 2828=%d 2833=%d 2834=%d 2835=%d 4029=%d\n", $c556, $c2803, $c2828, $c2833, $c2834, $c2835, $c4029
