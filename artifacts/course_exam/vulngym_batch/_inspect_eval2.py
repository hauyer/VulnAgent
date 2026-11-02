import json, sys
d = json.load(open(r'artifacts/course_exam/vulngym_batch/evaluate/eval_report.json', encoding='utf-8'))
print('top keys:', list(d.keys()))
ads = d.get('advisories', [])
print('num advisories:', len(ads))
if ads:
    print('first adv keys:', list(ads[0].keys()))
    print('first adv:', json.dumps(ads[0], indent=2, ensure_ascii=False)[:600])
print('--- covered ---')
for a in ads:
    # try common flags
    if a.get('covered') or a.get('hit') or a.get('matched') or a.get('num_hits',0)>0:
        print(json.dumps({k: a[k] for k in a if k not in ('entries',)}, ensure_ascii=False))
