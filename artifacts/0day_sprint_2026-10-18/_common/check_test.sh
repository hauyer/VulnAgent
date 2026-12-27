#!/bin/sh
set -u
mkdir -p /tmp/up && cd /tmp/up
rm -rf uavs3d; git clone --depth 1 https://github.com/uavs3/uavs3d.git uavs3d >/dev/null 2>&1
echo "=== uavs3d/test contents ==="
ls -la uavs3d/test
echo "--- all files under test/ ---"
find uavs3d/test -type f | head -40
echo DONE
