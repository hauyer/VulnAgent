#!/bin/sh
# Brief networked container: pull upstream current sources for novelty audit.
set -u
mkdir -p /tmp/up && cd /tmp/up

echo "== uavs3d clone --depth1 =="
git clone --depth 1 https://github.com/uavs3d/uavs3d.git uavs3d 2>&1 | tail -3 || echo "uavs clone failed"
if [ -d uavs3d/.git ]; then
  cd uavs3d && echo "HEAD=$(git rev-parse HEAD)" && echo "DATE=$(git log -1 --format=%ci)" && cd ..
fi
echo "--- bitstream.c demulate loop ---"
grep -n "i + 1 < len\|AV_RN32A(start + i)\|i + 1 >= len" uavs3d/source/decoder/bitstream.c 2>/dev/null || echo "bitstream.c not found"
echo "--- uavs3d.c cur[3] / bs_len ---"
grep -n "cur\[3\]\|bs_len" uavs3d/source/decoder/uavs3d.c 2>/dev/null | head -20 || echo "uavs3d.c not found"

echo "== vvdec v3.2.0 clone --depth1 tag =="
git clone --depth 1 --branch v3.2.0 https://github.com/fraunhoferhhi/vvdec.git vvdec320 2>&1 | tail -3 || echo "vvdec clone failed"
echo "--- numNaluBytes guard ---"
grep -n "numNaluBytes" vvdec320/source/Lib/vvdec/vvdecimpl.cpp 2>/dev/null | head
echo "--- cabac strip lower-bound guard ---"
grep -n "it_write != nalUnitBuf.begin()\|it_write > nalUnitBuf.begin()\|while (it_write\[-1\]" vvdec320/source/Lib/vvdec/vvdecimpl.cpp 2>/dev/null | head
echo DONE
