#!/bin/sh
set -u
mkdir -p /tmp/up && cd /tmp/up
echo "=== clone uavs3d ==="
rm -rf uavs3d; git clone --depth 1 https://github.com/uavs3/uavs3d.git uavs3d >/dev/null 2>&1 && echo "uavs3d cloned" || echo "uavs3d clone failed"
echo "--- uavs3d repo bitstream files ---"
find uavs3d -type f \( -iname '*.avs' -o -iname '*.bin' -o -iname '*.264' -o -iname '*.265' -o -iname '*.266' -o -iname '*.str' \) 2>/dev/null | head -30
echo "--- uavs3d top dirs ---"; ls uavs3d
echo "--- uavs3d test/example dirs ---"
find uavs3d -maxdepth 2 -type d \( -iname '*test*' -o -iname '*example*' -o -iname '*stream*' \) 2>/dev/null

echo "=== clone vvdec v3.2.0 ==="
rm -rf vvdec320; git clone --depth 1 --branch v3.2.0 https://github.com/fraunhoferhhi/vvdec.git vvdec320 >/dev/null 2>&1 && echo "vvdec cloned" || echo "vvdec clone failed"
echo "--- vvdec bitstream files ---"
find vvdec320 -type f \( -iname '*.266' -o -iname '*.bin' -o -iname '*.265' -o -iname '*.bit' \) 2>/dev/null | head -30
echo "--- vvdec test dir ---"; ls vvdec320/test 2>/dev/null | head
echo DONE
