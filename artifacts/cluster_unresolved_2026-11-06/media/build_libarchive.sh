#!/bin/sh
# 用目标源码在容器 /tmp 内构建共享库，供 ctypes 做“open + 解出内容”验证。
# 快照树缺少 config.h 等构建元数据，按 harness/build.sh 的既有做法从本地 git
# object store 恢复到 /tmp/src-full（不联网），再构建 libarchive.so。
set -e
rm -rf /tmp/vulnagent-build/src-full /tmp/lab
mkdir -p /tmp/vulnagent-build/src-full
git -c safe.directory=/workspace/src -C /workspace/src archive HEAD | tar -x -C /tmp/vulnagent-build/src-full
cmake -S /tmp/vulnagent-build/src-full -B /tmp/lab -G "Unix Makefiles" \
  -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_SHARED_LIBS=ON \
  -DENABLE_TEST=OFF -DENABLE_TAR=OFF -DENABLE_CPIO=OFF -DENABLE_CAT=OFF -DENABLE_UNZIP=OFF \
  -DENABLE_OPENSSL=OFF -DENABLE_MBEDTLS=OFF -DENABLE_LIBB2=OFF -DENABLE_LZ4=OFF \
  -DCMAKE_C_COMPILER=clang >/tmp/la_cmake.log 2>&1
cmake --build /tmp/lab --target archive --parallel 8 >/tmp/la_build.log 2>&1
ls -l /tmp/lab/libarchive/libarchive.so*
