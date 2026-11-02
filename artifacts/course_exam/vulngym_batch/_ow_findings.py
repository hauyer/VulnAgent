import json
rows = [json.loads(l) for l in open(r'artifacts/course_exam/vulngym_batch/findings.jsonl', encoding='utf-8')]
ow = [r for r in rows if 'open-webui' in r['repo_url']]
print('open-webui findings:', len(ow))
from collections import Counter
files = Counter()
for r in ow:
    files[r['entry_point']['file']] += 1
for f, c in files.most_common(8):
    print(c, f)
print('--- retrieval.py lines ---')
for r in ow:
    if 'retrieval.py' in r['entry_point']['file']:
        print('ep', r['entry_point']['line'], 'co', r['critical_operation']['file'][:60], r['critical_operation']['line'])
