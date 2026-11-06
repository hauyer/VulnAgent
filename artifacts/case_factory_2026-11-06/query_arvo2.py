import json
import sqlite3
import sys
from pathlib import Path

db = Path(__file__).with_name("arvo.db")
con = sqlite3.connect(db)
con.row_factory = sqlite3.Row
cur = con.cursor()

if len(sys.argv) > 1 and sys.argv[1] == "id":
    ids = sys.argv[2:]
    for i in ids:
        for col in ("localId",):
            rows = cur.execute(
                f"select localId,project,severity,crash_type,reproduced,verified,patch_located,fix_commit,report from arvo where {col}=?",
                (i,),
            ).fetchall()
            print(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=1))
elif len(sys.argv) > 1 and sys.argv[1] == "project":
    name = sys.argv[2]
    rows = cur.execute(
        "select localId,project,severity,crash_type,reproduced,verified,patch_located,fix_commit "
        "from arvo where project like ? order by localId",
        (f"%{name}%",),
    ).fetchall()
    print(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=1))
else:
    print("usage: id <ids...> | project <name>")
