import json, sys, collections

p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
leads = d["triage"]["leads"]
unres = [l for l in leads if l["capacity_state"] == "capacity_unresolved"]
print("total leads", len(leads), "unresolved", len(unres))

def short(fn):
    parts = fn.split(".")
    return parts[-2] + "." + parts[-1] if len(parts) >= 2 else fn

def ftype(l):
    note = l.get("capacity_note") or ""
    return note.split(":")[0] if note else "(none)"

# global note types
print("\nNOTE TYPES:")
for k, v in collections.Counter(ftype(l) for l in unres).most_common():
    print(f"  {k}: {v}")

# bounded functions
bounded_funcs = collections.Counter(l["function"] for l in leads if l["capacity_state"] == "capacity_proven_bounded")

clusters = collections.defaultdict(list)
for l in unres:
    clusters[(l["function"], ftype(l))].append(l)

rows = []
for (fn, typ), ls in clusters.items():
    lines = sorted(l["line"] for l in ls)
    rows.append({
        "function": short(fn),
        "full": fn,
        "type": typ,
        "count": len(ls),
        "line_min": lines[0],
        "line_max": lines[-1],
        "bounded_in_func": bounded_funcs.get(fn, 0),
        "cross2": sum(1 for l in ls if l.get("min_cross_function_edges", 0) >= 2),
    })
rows.sort(key=lambda r: (-r["count"], r["function"], r["type"]))

print("\nTOTAL CLUSTERS:", len(rows))
print("TOP 10:")
tot = len(unres)
cum = 0
for i, r in enumerate(rows[:10], 1):
    cum += r["count"]
    print(f"{i}. {r['function']} [{r['type']}] n={r['count']} ({r['count']/tot*100:.1f}%, cum {cum/tot*100:.1f}%) lines {r['line_min']}-{r['line_max']} bounded_in_func={r['bounded_in_func']} cross>=2={r['cross2']}")

print("\nSUSPICIOUS (evidence none & min_cross_function_edges>=2):",
      sum(1 for l in unres if l.get("min_cross_function_edges", 0) >= 2))
print("SUSPICIOUS clusters (bounded_in_func==0 & any cross>=2):",
      sum(1 for r in rows if r["bounded_in_func"] == 0 and r["cross2"] > 0))

# write full table
out = sys.argv[2]
with open(out, "w", encoding="utf-8") as f:
    f.write("| 簇 | 函数 | 行范围 | 条数 | 缺失事实类型 | 簇内已有 bounded | 能 REACH-JUDGE |\n")
    f.write("|---|---|---|---|---|---|---|\n")
    for i, r in enumerate(rows, 1):
        f.write(f"| C{i} | {r['function']} | {r['line_min']}-{r['line_max']} | {r['count']} | {r['type']} | {r['bounded_in_func']} | 是 |\n")
print("\nwrote", out)
