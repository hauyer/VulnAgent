import json
from pathlib import Path

data = json.loads(Path(__file__).with_name("budget_plan.json").read_text(encoding="utf-8-sig"))
rows = {str(x["id"]): x for x in data}
sel = ["65393", "1972", "395207094", "43589", "16051", "11011", "33196"]
for k in sel:
    r = rows.get(k, {})
    print(k, r.get("pair_bytes"), r.get("vul_bytes"), r.get("fix_new_bytes"))
print("SUM6", sum(rows[k]["pair_bytes"] for k in sel[:6]))
print("SUM7", sum(rows[k]["pair_bytes"] for k in sel[:7]))
print("SUNK", 656402292)
