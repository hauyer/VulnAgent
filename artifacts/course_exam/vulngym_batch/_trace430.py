import json, sys
from pathlib import Path
dt = Path(r'artifacts/course_exam/vulngym_batch/decision_traces/entry-00430.json')
if not dt.exists():
    print('no trace'); sys.exit()
d = json.load(open(dt, encoding='utf-8'))
print(json.dumps(d, indent=2, ensure_ascii=False)[:3000])
