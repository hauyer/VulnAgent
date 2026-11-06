import json
import sqlite3
import sys
from pathlib import Path

ids = [int(x) for x in sys.argv[1:]]
db = Path(__file__).with_name("arvo.db")
con = sqlite3.connect(db)
con.row_factory = sqlite3.Row
cur = con.cursor()
out = []
for i in ids:
    row = cur.execute(
        "select localId,project,reproduced,verified,patch_located,severity,crash_type,"
        "sanitizer,fuzz_target,fuzz_engine,fix_commit,report,repo_addr,language,"
        "length(crash_output) as crash_len from arvo where localId=?",
        (i,),
    ).fetchone()
    if row is None:
        out.append({"id": i, "found": False})
        continue
    d = dict(row)
    d["found"] = True
    out.append(d)
print(json.dumps(out, ensure_ascii=False, indent=1))
