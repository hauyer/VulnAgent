"""Analyze VulnGym entries: project distribution + repo_url; group small repos."""
import collections
import json
import re
from pathlib import Path

p = Path("vendor/VulnGym/data/entries.jsonl")
lines = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
print("total entries:", len(lines))
by = collections.defaultdict(list)
for e in lines:
    by[e["project"]].append(e)

def owner_repo(url: str) -> str:
    m = re.search(r"github\.com[:/]([^/]+)/([^/.]+)", url)
    return f"{m.group(1)}/{m.group(2)}" if m else "?"

for proj, es in sorted(by.items(), key=lambda kv: -len(kv[1])):
    print(f"{len(es):3d}  {proj:26s}  {owner_repo(es[0]['repo_url'])}")
