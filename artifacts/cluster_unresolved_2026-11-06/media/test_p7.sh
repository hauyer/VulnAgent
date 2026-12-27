#!/bin/sh
cd /media/p7corpus
for f in bcj2_odd2.7z bcj2_c1c2.7z bcj2_c0c2.7z; do
  echo "=== $f"
  7z t "$f" 2>&1 | tail -3
  7z l -slt "$f" 2>&1 | grep -E 'Method =|Size =|Packed Size =' | head -6
done
