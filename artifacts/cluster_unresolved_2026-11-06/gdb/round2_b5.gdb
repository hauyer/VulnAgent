set pagination off
set confirm off
set breakpoint pending on
set environment ASAN_OPTIONS=detect_leaks=0
set environment LSAN_OPTIONS=detect_leaks=0

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:539
commands
  silent
  printf "HIT rar5:539\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:540
commands
  silent
  printf "HIT rar5:540\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:542
commands
  silent
  printf "HIT rar5:542\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2831
commands
  silent
  printf "HIT rar5:2831\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1305
commands
  silent
  printf "HIT 7z:1305\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:843
commands
  silent
  printf "HIT rar5:843\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:844
commands
  silent
  printf "HIT rar5:844\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:845
commands
  silent
  printf "HIT rar5:845\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:846
commands
  silent
  printf "HIT rar5:846\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:851
commands
  silent
  printf "HIT rar5:851\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:854
commands
  silent
  printf "HIT rar5:854\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:856
commands
  silent
  printf "HIT rar5:856\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:1073
commands
  silent
  printf "HIT rar5:1073\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3087
commands
  silent
  printf "HIT rar5:3087\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3102
commands
  silent
  printf "HIT rar5:3102\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3107
commands
  silent
  printf "HIT rar5:3107\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3112
commands
  silent
  printf "HIT rar5:3112\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2932
commands
  silent
  printf "HIT rar5:2932\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2944
commands
  silent
  printf "HIT rar5:2944\n"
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

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:1639
commands
  silent
  printf "HIT rar5:1639\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:1670
commands
  silent
  printf "HIT rar5:1670\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:1560
commands
  silent
  printf "HIT rar5:1560\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2765
commands
  silent
  printf "HIT 7z:2765\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2679
commands
  silent
  printf "HIT 7z:2679\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2682
commands
  silent
  printf "HIT 7z:2682\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2696
commands
  silent
  printf "HIT 7z:2696\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2719
commands
  silent
  printf "HIT 7z:2719\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2724
commands
  silent
  printf "HIT 7z:2724\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2731
commands
  silent
  printf "HIT 7z:2731\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2747
commands
  silent
  printf "HIT 7z:2747\n"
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

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2771
commands
  silent
  printf "HIT 7z:2771\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1821
commands
  silent
  printf "HIT 7z:1821\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:983
commands
  silent
  printf "HIT rar5:983\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2225
commands
  silent
  printf "HIT 7z:2225\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2851
commands
  silent
  printf "HIT 7z:2851\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4081
commands
  silent
  printf "HIT 7z:4081\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4082
commands
  silent
  printf "HIT 7z:4082\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4085
commands
  silent
  printf "HIT 7z:4085\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4105
commands
  silent
  printf "HIT 7z:4105\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4106
commands
  silent
  printf "HIT 7z:4106\n"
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

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4122
commands
  silent
  printf "HIT 7z:4122\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2115
commands
  silent
  printf "HIT rar5:2115\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:3577
commands
  silent
  printf "HIT rar5:3577\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:358
commands
  silent
  printf "HIT xz:358\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:673
commands
  silent
  printf "HIT 7z:673\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:690
commands
  silent
  printf "HIT 7z:690\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:363
commands
  silent
  printf "HIT xz:363\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:772
commands
  silent
  printf "HIT 7z:772\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:773
commands
  silent
  printf "HIT 7z:773\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3109
commands
  silent
  printf "HIT 7z:3109\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3095
commands
  silent
  printf "HIT 7z:3095\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:570
commands
  silent
  printf "HIT 7z:570\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:1168
commands
  silent
  printf "HIT rar5:1168\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_rar5.c:2639
commands
  silent
  printf "HIT rar5:2639\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:543
commands
  silent
  printf "HIT xz:543\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:551
commands
  silent
  printf "HIT xz:551\n"
  bt 2
  continue
end

tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_filter_xz.c:556
commands
  silent
  printf "HIT xz:556\n"
  bt 2
  continue
end

run
printf "DONE\n"
