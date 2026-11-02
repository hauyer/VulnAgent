import json
from collections import defaultdict
reports = defaultdict(list)
for l in open(r'D:\课程设计小学期\20261013课程材料\assessment\vendor\VulnGym\data\entries.jsonl', encoding='utf-8'):
    e = json.loads(l)
    if e.get('vuln_category_l2','').startswith('PY') or e.get('language')=='python' or True:
        # only python verify=1
        if e.get('verify') != 1:
            continue
        # check critical_operation file is .py
        co = e.get('critical_operation',{})
        if not str(co.get('file','')).endswith('.py'):
            continue
        reports[e['report_id']].append(e)

done = {'GHSA-JM6W-M3J8-898G','GHSA-5H2M-4Q8J-PQPJ','GHSA-VV7Q-7JX5-F767',
        'GHSA-RG7C-G689-FR3X','GHSA-JJHC-V7C2-5HH6','GHSA-Q56X-G2FJ-4RJ6',
        'GHSA-4X5P-F36R-MXXR','GHSA-C6XV-RCVW-V685','GHSA-6QV9-48XG-FC7F',
        'GHSA-GQ3W-7JJ3-X7GR','GHSA-RVHJ-8CHJ-8V3C','GHSA-7QHF-V65M-G5F3',
        'GHSA-JJP7-G2JW-WH3J','GHSA-7429-HXCV-268M'}
print('=== NOT YET TRIED (python verify=1) ===')
for rid, entries in sorted(reports.items()):
    if rid in done: continue
    e0 = entries[0]
    print(f"{rid} n={len(entries)} {e0['repo_url'].replace('https://github.com/','')} @ {e0['commit'][:12]}  title={e0['vuln_title'][:70]}")
