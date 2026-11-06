import json
import sqlite3
import sys
from pathlib import Path

db = Path(__file__).with_name("arvo.db")
con = sqlite3.connect(db)
cur = con.cursor()
tables = [r[0] for r in cur.execute("select name from sqlite_master where type='table'")]
print("TABLES:", tables)
for t in tables:
    cols = [r[1] for r in cur.execute(f"pragma table_info({t})")]
    print(f"\nTABLE {t} COLS: {cols}")
    if t == "sqlite_sequence":
        continue
    try:
        row = cur.execute(f"select * from {t} limit 1").fetchone()
        print("SAMPLE:", row)
    except Exception as exc:
        print("SAMPLE_ERR:", exc)
