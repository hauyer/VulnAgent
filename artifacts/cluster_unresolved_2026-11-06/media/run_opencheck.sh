#!/bin/sh
python3 /media/check_open.py /media/corpus_7z > /media/open_results.json 2> /media/open_summary.txt
cat /media/open_summary.txt
grep -c '"open": 0' /media/open_results.json
