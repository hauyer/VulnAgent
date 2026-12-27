import json
from collections import Counter
rows = [json.loads(l) for l in open(r'artifacts/course_exam/vulngym_batch/findings.jsonl', encoding='utf-8')]
# filter adk-python
adk = [r for r in rows if 'adk' in r['repo_url']]
print('adk findings:', len(adk))
files = Counter()
for r in adk:
    files[r['entry_point']['file']] += 1
for f, c in files.most_common(10):
    print(c, f)
print('--- agent_loader lines ---')
for r in adk:
    if 'agent_loader' in r['entry_point']['file']:
        print('ep', r['entry_point']['line'], 'co', r['critical_operation']['file'], r['critical_operation']['line'])
