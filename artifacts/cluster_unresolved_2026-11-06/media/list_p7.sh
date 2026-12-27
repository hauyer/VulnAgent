#!/bin/sh
for f in /media/p7corpus/*.7z; do
  echo "=== $(basename "$f")"
  7z l -slt "$f" 2>&1 | grep -E 'Method =|Path =' | head -8
done
echo LISTDONE
