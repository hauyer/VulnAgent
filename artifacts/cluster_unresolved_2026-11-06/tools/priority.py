import json, sys, collections

SRC = r"d:\课程设计小学期\VulnAgent\artifacts\taint_recall_2026-11-05\results_aud23\libarchive-03b4260-baseline.json"
OUT = r"d:\课程设计小学期\VulnAgent\artifacts\cluster_unresolved_2026-11-06\PRIORITY.md"

JUDGED = {
    ("libarchive.archive_read_support_format_7zip.setup_decode_folder", 4209),
    ("libarchive.archive_read_support_format_7zip.read_SubStreamsInfo", 2745),
    ("libarchive.archive_read_support_format_7zip.setup_decode_folder", 4074),
}

TYPE_ORDER = [
    "copy_length_not_bounded",
    "copy_destination_has_offset",
    "index_unbounded",
    "no_capacity_fact_for_container",
    "not_index_sink",
]


def ftype(l):
    note = l.get("capacity_note") or ""
    return note.split(":")[0] if note else "(none)"


d = json.load(open(SRC, encoding="utf-8"))
leads = [l for l in d["triage"]["leads"] if l["capacity_state"] == "capacity_unresolved"]
rows = []
for l in leads:
    if (l["function"], l["line"]) in JUDGED:
        continue
    rows.append(l)

order = {t: i for i, t in enumerate(TYPE_ORDER)}
rows.sort(key=lambda l: (
    order.get(ftype(l), len(TYPE_ORDER)),
    -int(l.get("min_cross_function_edges") or 0),
    -int(l.get("path_count") or 0),
    l["function"],
    l["line"],
))

def short(fn):
    parts = fn.split(".")
    return parts[-2] + "." + parts[-1] if len(parts) >= 2 else fn

with open(OUT, "w", encoding="utf-8") as f:
    f.write("# PRIORITY — 259 条未判项排序（写死判据）\n\n")
    f.write("排序键（从上到下逐级比较）：\n\n")
    f.write("1. 缺失事实类型：`copy_length_not_bounded` → `copy_destination_has_offset` → "
            "`index_unbounded` → `no_capacity_fact_for_container` → `not_index_sink`（最后，批量说明）\n")
    f.write("2. 同类型内：`min_cross_function_edges` 降序\n")
    f.write("3. 再按 `path_count` 降序\n")
    f.write("4. 再按函数名、行号升序（仅用于稳定次序）\n\n")
    f.write("已排除上一轮已判 3 条（7z:4209、7z:2745、7z:4074）。\n\n")

    cnt = collections.Counter(ftype(l) for l in rows)
    f.write("| 类型 | 条数 |\n|---|---|\n")
    for t in TYPE_ORDER:
        f.write(f"| `{t}` | {cnt.get(t, 0)} |\n")
    f.write(f"| **合计** | **{len(rows)}** |\n\n")

    f.write("| # | 函数 | 行 | 字段 | 类型 | cross | paths | max_path |\n")
    f.write("|---|---|---|---|---|---|---|---|\n")
    for i, l in enumerate(rows, 1):
        f.write(
            f"| {i} | {short(l['function'])} | {l['line']} | `{l.get('field','')}` | "
            f"`{ftype(l)}` | {l.get('min_cross_function_edges')} | {l.get('path_count')} | "
            f"{l.get('max_path_len')} |\n"
        )

print("rows", len(rows))
print("type counts", dict(cnt))
for l in rows[:10]:
    print(f"{short(l['function'])}:{l['line']} {l.get('field')} [{ftype(l)}] cross={l.get('min_cross_function_edges')} paths={l.get('path_count')} maxpath={l.get('max_path_len')} obj={l.get('capacity_object')} expr={l.get('capacity_expr')}")
