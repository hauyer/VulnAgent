#!/bin/sh
# 构建 lzip 探针：复用目标源码共享库（build_libarchive.sh 已产出 /tmp/lab）。
set -e
sh /media/build_libarchive.sh >/tmp/lib_build.out 2>&1
clang -g -O1 -I/tmp/vulnagent-build/src-full/libarchive /media/probe.c \
  -L/tmp/lab/libarchive -larchive -Wl,-rpath,/tmp/lab/libarchive -o /tmp/probe
echo PROBE_OK
