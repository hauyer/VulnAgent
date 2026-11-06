set pagination off
set confirm off
set breakpoint pending on
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4981
commands
  silent
  printf "HIT 4981\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4802
commands
  silent
  printf "HIT 4802\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4351
commands
  silent
  printf "HIT 4351\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4363
commands
  silent
  printf "HIT 4363\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4373
commands
  silent
  printf "HIT 4373\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4379
commands
  silent
  printf "HIT 4379\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4380
commands
  silent
  printf "HIT 4380\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4381
commands
  silent
  printf "HIT 4381\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4382
commands
  silent
  printf "HIT 4382\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4870
commands
  silent
  printf "HIT 4870\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4872
commands
  silent
  printf "HIT 4872\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2612
commands
  silent
  printf "HIT 2612\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2613
commands
  silent
  printf "HIT 2613\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1758
commands
  silent
  printf "HIT 1758\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1821
commands
  silent
  printf "HIT 1821\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2639
commands
  silent
  printf "HIT 2639\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2643
commands
  silent
  printf "HIT 2643\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1668
commands
  silent
  printf "HIT 1668\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1669
commands
  silent
  printf "HIT 1669\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1406
commands
  silent
  printf "HIT 1406\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1495
commands
  silent
  printf "HIT 1495\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1547
commands
  silent
  printf "HIT 1547\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1548
commands
  silent
  printf "HIT 1548\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3810
commands
  silent
  printf "HIT 3810\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3811
commands
  silent
  printf "HIT 3811\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2679
commands
  silent
  printf "HIT 2679\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2682
commands
  silent
  printf "HIT 2682\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2696
commands
  silent
  printf "HIT 2696\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2719
commands
  silent
  printf "HIT 2719\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2724
commands
  silent
  printf "HIT 2724\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2731
commands
  silent
  printf "HIT 2731\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2745
commands
  silent
  printf "HIT 2745\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2747
commands
  silent
  printf "HIT 2747\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2765
commands
  silent
  printf "HIT 2765\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2767
commands
  silent
  printf "HIT 2767\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2771
commands
  silent
  printf "HIT 2771\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4032
commands
  silent
  printf "HIT 4032\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4033
commands
  silent
  printf "HIT 4033\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4038
commands
  silent
  printf "HIT 4038\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4039
commands
  silent
  printf "HIT 4039\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4050
commands
  silent
  printf "HIT 4050\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4052
commands
  silent
  printf "HIT 4052\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4078
commands
  silent
  printf "HIT 4078\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4083
commands
  silent
  printf "HIT 4083\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4084
commands
  silent
  printf "HIT 4084\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4107
commands
  silent
  printf "HIT 4107\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4110
commands
  silent
  printf "HIT 4110\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4113
commands
  silent
  printf "HIT 4113\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4123
commands
  silent
  printf "HIT 4123\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4128
commands
  silent
  printf "HIT 4128\n"
  bt 2
  continue
end

run
printf "DONE\n"
