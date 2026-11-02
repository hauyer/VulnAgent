import json, collections, sys
p = r"D:\课程设计小学期\VulnAgent\artifacts\course_exam\vulngym_batch\findings.jsonl"
rows = [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
print("total findings:", len(rows))
c = collections.Counter(f["entry_point"]["file"] for f in rows)
for n, v in c.most_common(20):
    print(v, n)
print("--- wordnet_app findings ---")
for f in rows:
    if "wordnet_app" in f["entry_point"]["file"] or "wordnet_app" in f["critical_operation"]["file"]:
        print(f["entry_point"], "->", f["critical_operation"], f["origin"])
