import io
import json
import sys
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
ROOT = Path(__file__).resolve().parents[2]
rows = [json.loads(l) for l in open(ROOT / "vendor/VulnGym/data/entries.jsonl", encoding="utf-8")]
ids = sys.argv[1].split(",") if len(sys.argv) > 1 else []
for r in rows:
    if ids and r["entry_id"] not in ids:
        continue
    print(f"{r['entry_id']} {r['repo_url']} @ {r['commit'][:10]}")
    print(f"    EP {r['entry_point']['file']}:{r['entry_point']['line']}  CO {r['critical_operation']['file']}:{r['critical_operation']['line']}")
