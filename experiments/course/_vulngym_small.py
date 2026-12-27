import json
import io
import sys
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

rows = [json.loads(l) for l in open("vendor/VulnGym/data/entries.jsonl", encoding="utf-8")]
small = ["typescript-sdk", "fastmcp", "onnx", "adk-python", "ollama", "WeKnora"]
for r in rows:
    name = r["repo_url"].replace("https://github.com/", "")
    if any(s in name for s in small):
        ep = r["entry_point"]
        co = r["critical_operation"]
        print(f"{r['entry_id']} | {r['project']} | {r['vuln_category_l1']}/{r['vuln_category_l2']} | verify={r['verify']}")
        print(f"   title: {r['vuln_title'][:120]}")
        print(f"   EP {ep['file']}:{ep['line']}   CO {co['file']}:{co['line']}")
        print()
