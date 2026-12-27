set pagination off
set confirm off
set breakpoint pending on
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2846
commands
  silent
  printf "HIT 2846\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2852
commands
  silent
  printf "HIT 2852\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2855
commands
  silent
  printf "HIT 2855\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2857
commands
  silent
  printf "HIT 2857\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2880
commands
  silent
  printf "HIT 2880\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2898
commands
  silent
  printf "HIT 2898\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2900
commands
  silent
  printf "HIT 2900\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3313
commands
  silent
  printf "HIT 3313\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3314
commands
  silent
  printf "HIT 3314\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:659
commands
  silent
  printf "HIT 659\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:587
commands
  silent
  printf "HIT 587\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:592
commands
  silent
  printf "HIT 592\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:612
commands
  silent
  printf "HIT 612\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:434
commands
  silent
  printf "HIT 434\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:465
commands
  silent
  printf "HIT 465\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3720
commands
  silent
  printf "HIT 3720\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3764
commands
  silent
  printf "HIT 3764\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2964
commands
  silent
  printf "HIT 2964\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3012
commands
  silent
  printf "HIT 3012\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3044
commands
  silent
  printf "HIT 3044\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3053
commands
  silent
  printf "HIT 3053\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3062
commands
  silent
  printf "HIT 3062\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3071
commands
  silent
  printf "HIT 3071\n"
  bt 2
  continue
end

run
printf "DONE\n"
