import json, sys, collections

p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
tr = d["triage"]
print("triage status:", tr.get("status"), "location_count:", tr.get("location_count"), "lead_location_count:", tr.get("lead_location_count"))
for k, v in tr.items():
    if isinstance(v, list):
        print("LIST", k, len(v), "keys:", list(v[0].keys()) if v and isinstance(v[0], dict) else "")
    elif isinstance(v, dict):
        print("DICT", k, list(v.keys())[:10])
leads = tr.get("leads")
if leads:
    print("SAMPLE LEAD:", json.dumps(leads[0], ensure_ascii=False)[:1800])
    print("capacity_state counts:", collections.Counter(str(x.get("capacity_state")) for x in leads).most_common())
