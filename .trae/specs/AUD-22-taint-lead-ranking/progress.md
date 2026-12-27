# AUD-22 Progress

## 2026-11-06 — 可行性核对（写代码前）

- (a) 支配：`program_model.py:619-626` 的 `control_flow_summary` 只有 `node_count`/`edge_count`；`TaintStep` 无 condition → 否决。
- (b) 容量同源：`alloc_size` 只有调用行 + `field` 文本，无分配↔约束绑定、无符号等价 → 否决。
- (c) 跨函数距离：`taint.py:1076-1082` 每个跨函数跳转追加 `call_arg` 步（步内 `function` 为调用方）→ 可由相邻步函数切换数计算。
- (d) 危险度×可控性：`SinkRef.tier/subtype/cwe/driven_by` 与 `TaintSource.kind/trust_level` 都在路径上；`trust_level` 唯一构造点为 `"attacker"`，`kind` 仅 `entry_param_buffer`/`entry_param_length` → 可实现但只能作弱信号。

结论：只实现 (c)(d)，(a)(b) 进否决表。

## 2026-11-06 — 实现

- `taint_triage.py`：`cross_function_edges()`、`DANGER_RANK`、`SOURCE_RANK`、`RANKING_KEY_FIELDS`、`_lead_sort_key`、`TriageLead.rank` 与排序字段；抑制逻辑未改。
- `experiments/taint_recall_eval.py`：`ranking`（`truth_rank` / `lead_location_count` / `truth_in_top_12`）。
- `tests/research/test_taint_triage.py`：新增 5 例（跨函数边、键完整/可复算、位置集合不变、hazard 优先、长度源优先）；定向 28 passed。

## 2026-11-06 — 重测结果（`results_aud22/`）

| 案例 | 旧名次 | 新名次 | 说明 |
|---|---|---|---|
| A | 13 / 73 | **11 / 73** | 同桶 10 行按行号在前，非信号排序 |
| A2 | 13 / 27 | **11 / 27** | 同上 |
| B | 4 / 47 | **4 / 47** | 不变 |
| C | 30 / 43 | **30 / 43** | 同桶行号决定 |

基线：180,061 路径 → 1,039 代表 / 369 位置（与 AUD-21 完全一致）；R1 64,744、R2 114,278、整体降级 3、`leads_truncated=false`。耗时 456.24 s（AUD-21 280.94 s，机器负载上浮，排序本身无新增 I/O）。

前 12 条源码判定（N=12）：**1/12 有信号**（7zip.c:4200 `memcpy(b[i]+s[i], buff, bytes)`），其余 11 条在调用点已夹紧或为常量；旧顺序前 12 为 2/12。→ 排序可解释性提升，信号密度未提升。

AUD-21 前 12 条 read lead：12/12 位置仍在，新全局名次 107–138（= read 层第 1–12 名）。

