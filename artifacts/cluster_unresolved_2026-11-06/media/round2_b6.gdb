set pagination off
set confirm off
set breakpoint pending on
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4351
commands
  silent
  printf "HIT 7z:4351\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4363
commands
  silent
  printf "HIT 7z:4363\n"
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
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4379
commands
  silent
  printf "HIT 7z:4379\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4380
commands
  silent
  printf "HIT 7z:4380\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4381
commands
  silent
  printf "HIT 7z:4381\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4382
commands
  silent
  printf "HIT 7z:4382\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4802
commands
  silent
  printf "HIT 7z:4802\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4811
commands
  silent
  printf "HIT 7z:4811\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4833
commands
  silent
  printf "HIT 7z:4833\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4422
commands
  silent
  printf "HIT 7z:4422\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4465
commands
  silent
  printf "HIT 7z:4465\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4466
commands
  silent
  printf "HIT 7z:4466\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4467
commands
  silent
  printf "HIT 7z:4467\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4468
commands
  silent
  printf "HIT 7z:4468\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4469
commands
  silent
  printf "HIT 7z:4469\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4470
commands
  silent
  printf "HIT 7z:4470\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4474
commands
  silent
  printf "HIT 7z:4474\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4475
commands
  silent
  printf "HIT 7z:4475\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4476
commands
  silent
  printf "HIT 7z:4476\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4477
commands
  silent
  printf "HIT 7z:4477\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4870
commands
  silent
  printf "HIT 7z:4870\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4872
commands
  silent
  printf "HIT 7z:4872\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4626
commands
  silent
  printf "HIT 7z:4626\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4627
commands
  silent
  printf "HIT 7z:4627\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4630
commands
  silent
  printf "HIT 7z:4630\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4631
commands
  silent
  printf "HIT 7z:4631\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4632
commands
  silent
  printf "HIT 7z:4632\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4633
commands
  silent
  printf "HIT 7z:4633\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4637
commands
  silent
  printf "HIT 7z:4637\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4638
commands
  silent
  printf "HIT 7z:4638\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4639
commands
  silent
  printf "HIT 7z:4639\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4641
commands
  silent
  printf "HIT 7z:4641\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4672
commands
  silent
  printf "HIT 7z:4672\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4676
commands
  silent
  printf "HIT 7z:4676\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4681
commands
  silent
  printf "HIT 7z:4681\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4682
commands
  silent
  printf "HIT 7z:4682\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4688
commands
  silent
  printf "HIT 7z:4688\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4690
commands
  silent
  printf "HIT 7z:4690\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4693
commands
  silent
  printf "HIT 7z:4693\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4702
commands
  silent
  printf "HIT 7z:4702\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4703
commands
  silent
  printf "HIT 7z:4703\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4704
commands
  silent
  printf "HIT 7z:4704\n"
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
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5002
commands
  silent
  printf "HIT 7z:5002\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5003
commands
  silent
  printf "HIT 7z:5003\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5018
commands
  silent
  printf "HIT 7z:5018\n"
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
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4107
commands
  silent
  printf "HIT 7z:4107\n"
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
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4113
commands
  silent
  printf "HIT 7z:4113\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4032
commands
  silent
  printf "HIT 7z:4032\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4033
commands
  silent
  printf "HIT 7z:4033\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4038
commands
  silent
  printf "HIT 7z:4038\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4039
commands
  silent
  printf "HIT 7z:4039\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1406
commands
  silent
  printf "HIT 7z:1406\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1495
commands
  silent
  printf "HIT 7z:1495\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1668
commands
  silent
  printf "HIT 7z:1668\n"
  bt 2
  continue
end
tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1669
commands
  silent
  printf "HIT 7z:1669\n"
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
run
printf "DONE\n"
