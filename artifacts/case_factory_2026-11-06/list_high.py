import csv
import json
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
con.row_factory = sqlite3.Row
cur = con.cursor()
project = sys.argv[1] if len(sys.argv) > 1 else None
sql = ("select localId,project,severity,crash_type,sanitizer,fix_commit,report "
       "from arvo where severity='High' and reproduced=1")
if project:
    sql += " and project like ?"
    rows = cur.execute(sql + " order by project,localId", (f"%{project}%",)).fetchall()
else:
    rows = cur.execute(sql + " order by project,localId").fetchall()
out = []
for r in rows:
    d = dict(r)
    d["old_id"] = rev.get(str(r["localId"]))
    out.append(d)
print(json.dumps(out, ensure_ascii=False, indent=1))
