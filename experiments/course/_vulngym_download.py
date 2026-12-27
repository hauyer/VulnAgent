"""Download VulnGym target-repo source snapshots at vulnerable commits via codeload.

Orchestration-only groundwork (mechanical). Commits are public advisory metadata.
The localization engine never reads ground-truth entry_point/critical_operation/trace.
"""
import io
import json
import os
import sys
import tarfile
import urllib.request
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

ROOT = Path(__file__).resolve().parents[2]
ENTRIES = ROOT / "vendor" / "VulnGym" / "data" / "entries.jsonl"
DEST = ROOT / "artifacts" / "vulngym" / "repos"
DEST.mkdir(parents=True, exist_ok=True)

# Target entry ids (advisory shortlist chosen by repo size/clarity).
TARGET_IDS = {
    "entry-00074", "entry-00075", "entry-00076", "entry-00077", "entry-00078", "entry-00079",
    "entry-00080", "entry-00081",
    "entry-00271", "entry-00272", "entry-00273", "entry-00274", "entry-00275", "entry-00276",
    "entry-00114", "entry-00115",
    "entry-00310", "entry-00311", "entry-00391", "entry-00392", "entry-00394", "entry-00395",
    "entry-00430", "entry-00431", "entry-00432", "entry-00433", "entry-00434", "entry-00435",
    "entry-00462", "entry-00463",
}

rows = [json.loads(l) for l in ENTRIES.open(encoding="utf-8")]
picked = [r for r in rows if r["entry_id"] in TARGET_IDS]
print(f"picked {len(picked)} entries")

# unique (repo, commit); a repo may appear at multiple commits
repos = {}
for r in picked:
    key = (r["repo_url"], r["commit"])
    repos.setdefault(key, set()).add(r["entry_id"])
print(f"unique repo snapshots: {len(repos)}")

for (repo_url, commit), ids in sorted(repos.items()):
    name = repo_url.replace("https://github.com/", "")
    slug = name.replace("/", "__") + "@" + commit[:10]
    outdir = DEST / slug
    if outdir.exists() and any(outdir.iterdir()):
        print(f"[skip] {slug} exists")
        continue
    url = f"https://codeload.github.com/{name}/tar.gz/{commit}"
    print(f"[get] {name}@{commit[:10]} <- {url}", flush=True)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "vulnagent-course"})
        data = urllib.request.urlopen(req, timeout=180).read()
        outdir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            tf.extractall(outdir)
        print(f"      ok, {len(data)//1024} KB -> {outdir}")
    except Exception as e:
        print(f"      FAIL {type(e).__name__}: {e}")

print("done")
