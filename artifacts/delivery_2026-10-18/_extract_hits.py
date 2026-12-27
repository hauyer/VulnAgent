import json, os
os.chdir(r"D:\课程设计小学期\VulnAgent")
d = json.load(open(r"artifacts\course_exam\vulngym_batch\evaluate\eval_report.json", encoding="utf-8"))
out = []
adv = d["advisories"]
out.append("total advisories: %d" % len(adv))
out.append("first element: " + json.dumps(adv[0], ensure_ascii=False))
# scan all keys for 'match'/'hit'
hits = []
for a in adv:
    s = json.dumps(a, ensure_ascii=False)
    if '"matched": [entry' in s or '"hit": true' in s or '"is_hit": true' in s or ('matched' in s and '[]]' not in s):
        hits.append(a)
out.append("scan hits: %d" % len(hits))
out.append(json.dumps(hits, ensure_ascii=False, indent=1))
open(r"artifacts\delivery_2026-10-18\_hits_dump.json", "w", encoding="utf-8").write("\n".join(out))
print("done")
