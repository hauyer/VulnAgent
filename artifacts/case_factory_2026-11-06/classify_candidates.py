import csv
import json
import sqlite3
import sys
from pathlib import Path

base = Path(__file__).parent
mapping = {}
with open(base / "oss_fuzz_mappings.csv", newline="", encoding="utf-8") as fh:
    for row in csv.reader(fh):
        if len(row) >= 2:
            mapping[row[0].strip()] = row[1].strip()

con = sqlite3.connect(base / "arvo.db")
con.row_factory = sqlite3.Row
cur = con.cursor()
ids = [x.strip() for x in sys.argv[1:]]
out = []
for old in ids:
    new = mapping.get(old)
    rec = {"old_id": old, "new_id": new}
    if new:
        row = cur.execute(
            "select project,severity,crash_type,sanitizer,reproduced,patch_located,"
            "fix_commit,report from arvo where localId=?",
            (new,),
        ).fetchone()
        if row:
            rec.update(dict(row))
    out.append(rec)
print(json.dumps(out, ensure_ascii=False, indent=1))
