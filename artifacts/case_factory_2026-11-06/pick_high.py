import csv
import sqlite3
import sys
from pathlib import Path

base = Path(__file__).parent
rev = {}
with open(base / "oss_fuzz_mappings.csv", newline="", encoding="utf-8") as fh:
    for row in csv.reader(fh):
        if len(row) >= 2:
            rev.setdefault(row[1].strip(), row[0].strip())

con = sqlite3.connect(base / "arvo.db")
cur = con.cursor()
projects = [p.strip() for p in sys.argv[1:]]
for p in projects:
    rows = cur.execute(
        "select localId,crash_type,fix_commit,fuzz_target,substr(crash_output,1,300) "
        "from arvo where severity='High' and reproduced=1 and project=? order by localId",
        (p,),
    ).fetchall()
    writes = [r for r in rows if "WRITE" in r[1]]
    picks = writes[:1] or rows[:1]
    if not picks:
        print(f"{p}\t-\t-\t-\t-")
        continue
    for local_id, crash, fix, target, snippet in picks:
        old = rev.get(str(local_id), "-")
        one_line = " ".join(snippet.split())[:160]
        print(f"{p}\t{old}\t{local_id}\t{crash}\t{fix}\t{target}\t{one_line}")
