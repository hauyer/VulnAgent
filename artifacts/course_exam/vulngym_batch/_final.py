import json
d = json.load(open(r'artifacts/course_exam/vulngym_batch/evaluate/eval_report.json', encoding='utf-8'))
print('recall', d['recall']['advisory_level'])
print('findings total:', d['totals']['findings'])
for a in d['advisories']:
    if a.get('covered'):
        print('COVERED', a['report_id'], a['matched_entries'])
