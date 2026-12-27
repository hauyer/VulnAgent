import json, sys, collections

p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
leads = [l for l in d["triage"]["leads"] if l["capacity_state"] == "capacity_unresolved"]

def short(fn):
    parts = fn.split(".")
    return parts[-2] + "." + parts[-1] if len(parts) >= 2 else fn

def ftype(l):
    note = l.get("capacity_note") or ""
    return note.split(":")[0] if note else "(none)"

clusters = collections.defaultdict(list)
for l in leads:
    clusters[(l["function"], ftype(l))].append(l)

targets = []
for (fn, typ), ls in clusters.items():
    targets.append((len(ls), short(fn), typ, fn, ls))
targets.sort(key=lambda t: (-t[0], t[1], t[2]))

for idx in range(3):
    n, sf, typ, fn, ls = targets[idx]
    print(f"\n===== CLUSTER C{idx+1}: {sf} [{typ}] n={n} =====")
    for l in sorted(ls, key=lambda x: (-x.get("min_cross_function_edges", 0), -x.get("path_count", 0), x["line"])):
        print(json.dumps({
            "line": l["line"], "field": l["field"], "subtype": l["subtype"], "tier": l["tier"],
            "obj": l["capacity_object"], "expr": l["capacity_expr"], "note": l["capacity_note"],
            "cross": l.get("min_cross_function_edges"), "max_path": l.get("max_path_len"),
            "paths": l.get("path_count"), "sources": l.get("source_kinds"), "conf": l.get("confidence"),
        }, ensure_ascii=False))
