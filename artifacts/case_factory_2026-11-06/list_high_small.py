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
        "select localId,project,crash_type,fix_commit from arvo "
        "where severity='High' and reproduced=1 and project=? order by localId",
        (p,),
    ).fetchall()
    for local_id, proj, crash, fix in rows:
        old = rev.get(str(local_id), "-")
        print(f"{proj}\t{old}\t{local_id}\t{crash}\t{fix}")
