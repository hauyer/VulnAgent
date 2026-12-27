#!/bin/sh
set -u
cd /tmp/up
echo "== uavs3/uavs3d clone --depth1 =="
rm -rf uavs3d
git clone --depth 1 https://github.com/uavs3/uavs3d.git uavs3d 2>&1 | tail -3 || echo "clone failed"
if [ -d uavs3d/.git ]; then
  cd uavs3d && echo "HEAD=$(git rev-parse HEAD)" && echo "DATE=$(git log -1 --format=%ci)" && echo "MSG=$(git log -1 --format=%s)" && cd ..
fi
echo "--- bitstream.c demulate loop (expect: guard i+1<len but AV_RN32A reads 4) ---"
grep -n "i + 1 < len\|AV_RN32A(start + i)\|i + 1 >= len" uavs3d/source/decoder/bitstream.c 2>/dev/null || echo "bitstream.c NOT FOUND"
echo "--- uavs3d.c cur[3] / bs_len guard ---"
grep -n "cur\[3\]\|bs_len\|bs->cur" uavs3d/source/decoder/uavs3d.c 2>/dev/null | head -20 || echo "uavs3d.c NOT FOUND"
echo DONE
