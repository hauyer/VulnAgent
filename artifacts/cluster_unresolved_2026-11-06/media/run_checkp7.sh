#!/bin/sh
sh /media/build_libarchive.sh >/tmp/build_la.log 2>&1
echo BUILD_RC=$?
ls -l /tmp/lab/libarchive/libarchive.so* 2>/dev/null | head -3
python3 /media/check_target.py /media/open_p7_results.json /media/p7corpus
echo CHECKP7DONE
