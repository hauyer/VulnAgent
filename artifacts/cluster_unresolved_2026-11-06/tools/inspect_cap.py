import json, sys, collections

p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
cap = d["capacity"]
print("capacity.status:", cap.get("status"), "annotated:", cap.get("annotated_lead_count"))
print("states:", cap.get("states"))
print("evidence:", cap.get("evidence"))
print("states_by_evidence:", json.dumps(cap.get("states_by_evidence"), ensure_ascii=False)[:500])
facts = cap.get("facts")
print("facts type/len:", type(facts).__name__, len(facts) if hasattr(facts, "__len__") else "")
if isinstance(facts, list) and facts:
    print("FACT KEYS:", list(facts[0].keys()))
    print(json.dumps(facts[0], ensure_ascii=False)[:1500])
    print("state counts:", collections.Counter(f.get("capacity_state") for f in facts).most_common())
    print("evidence counts:", collections.Counter(f.get("evidence") for f in facts).most_common())
elif isinstance(facts, dict):
    print("FACT DICT KEYS:", list(facts.keys())[:10])
    k0 = list(facts.keys())[0]
    print(k0, json.dumps(facts[k0], ensure_ascii=False)[:1500])
