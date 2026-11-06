#!/bin/sh
for f in bcj2_c0c2.7z bcj2_c1c2.7z g1_bcj2_reorder.7z bcj2_4coder.7z many.7z hc_on.7z; do
  m=$(7z l -slt "/media/p7corpus/$f" 2>/dev/null | grep -m1 'Method =')
  echo "$f | $m"
done
echo METHODDONE
