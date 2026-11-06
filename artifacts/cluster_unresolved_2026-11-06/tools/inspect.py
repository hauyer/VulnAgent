import json, sys, collections

p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
print("TOP KEYS:", list(d.keys()) if isinstance(d, dict) else type(d))
if isinstance(d, dict):
    for k, v in d.items():
        if isinstance(v, list):
            print(k, "list", len(v))
        elif isinstance(v, dict):
            print(k, "dict", list(v.keys())[:20])
        else:
            print(k, "=", v)
    # find leads list
    leads = None
    for k, v in d.items():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            leads = v; print("SAMPLE LIST:", k); break
    if leads:
        print("ENTRY KEYS:", list(leads[0].keys()))
        print(json.dumps(leads[0], ensure_ascii=False)[:2000])
        # capacity states
        for key in ("capacity_status","capacity","status"):
            vals = collections.Counter(str(x.get(key)) for x in leads if key in x)
            if vals: print("COUNTS", key, vals.most_common(10))
