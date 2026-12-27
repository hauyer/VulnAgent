import json
d = json.load(open(r'artifacts/course_exam/vulngym_batch/evaluate/eval_report.json', encoding='utf-8'))
print('recall', d['recall']['advisory_level'])
print()
targets = ['GHSA-RG7C-G689-FR3X','GHSA-JJHC-V7C2-5HH6','GHSA-GQ3W-7JJ3-X7GR',
           'GHSA-RVHJ-8CHJ-8V3C','GHSA-7QHF-V65M-G5F3','GHSA-C6XV-RCVW-V685',
           'GHSA-JJP7-G2JW-WH3J','GHSA-7429-HXCV-268M']
for a in d['advisories']:
    if a['report_id'] in targets:
        print(a['report_id'], 'covered=', a['covered'],
              'matched=', a['matched_entries'], 'all=', a['all_usable_entries'])
