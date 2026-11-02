import json
from pathlib import Path
for eid in ['entry-00171','entry-00389','entry-00413','entry-00062','entry-00419']:
    p = Path(f'artifacts/course_exam/vulngym_batch/decision_traces/{eid}.json')
    if not p.exists():
        print(eid, 'NO TRACE'); continue
    d = json.load(open(p, encoding='utf-8'))[0]
    print('===', eid, d.get('vuln_title','')[:90])
    ss = d.get('static_scan',{})
    print(' top files:')
    for f in ss.get('top',[])[:5]:
        print(f"   {f['n_sink']:3d}sink score={f['score']:4d} {f['file']}")
    m = d.get('model',{})
    print(' model picks:', json.dumps(m.get('picks',{}), ensure_ascii=False)[:300])
