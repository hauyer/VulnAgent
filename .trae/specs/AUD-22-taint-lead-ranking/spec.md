# AUD-22 lead 集可复算排序 — 规格

日期：2026-11-06　分支：`baseline-2026-11-02`
前置：AUD-21 分诊（`.trae/specs/AUD-21-taint-read-triage/spec.md`），本批 lead 视图 = 1,039 条代表 / 369 个位置。

## 1. 目标与边界

AUD-21 的结论是“收益来自折叠，不是排序”。本任务只增加**排序信号**，让审查顺序更接近真实入口；**不抑制、不删除、不隐藏任何路径**。

硬边界：
- 4/4 `exact` 位置在排序后仍必须在 lead 视图内（位置集合与 AUD-21 完全一致）。
- `taint.py` 零改动：`budget_exhausted ⇒ paths==()`、`truncated`、`TaintCaps`、路径产出全部不动。
- 排序键必须完整可复算：字段顺序、升/降序、tie-break 全部写在本文件 §4，任何人按定义能复现同一顺序。
- 不引入模型、不联网、不装包。

## 2. 四条候选信号可行性（先判事实，再决定做什么）

| 信号 | 需要什么静态事实 | 当前解析层有没有 | 结论 |
|---|---|---|---|
| (a) 支配/夹紧 | 下标使用点与 `i < size` 检查之间的**分支极性 + 支配关系**（谁必经谁） | **没有**。`ProgramIndex.source_facts` 的 `control_flow_summary` 只有 `node_count` / `edge_count`（`program_model.py:619-626`），不携带条件表达式、极性、支配树；`TaintStep` 只有 `kind/function/file/line/expression/via_global`，没有 condition | **否决**：缺条件事实与支配关系。硬造“就近出现 `<` 即视为夹紧”会把 C 的真命中当有界，属近似 |
| (b) 容量同源 | 分配大小表达式（`malloc` 实参文本）与下标约束表达式（`i < n`）的符号等价判定 | **没有**。`alloc_size` 只记录调用行与 `field` 文本（`sink_catalog.py:124-128`），没有“分配大小 ↔ 比较表达式 ↔ 数组对象”的绑定；也没有符号执行/约束求解 | **否决**：缺分配-约束绑定与表达式等价能力。文本相似度不是同源 |
| (c) 跨函数距离 | 路径里“函数切换”的次数 | **有**。`TaintPath.steps` 是 `TaintStep` 序列，每个跨函数跳转都追加一个 `call_arg` 步（`taint.py:1076-1082`），步内 `function` 是调用方；相邻步 `function` 不同即一次跨函数边 | **可实现**，见 §3 |
| (d) sink 危险度 × 数据源可控性 | sink 类别（`tier/subtype/cwe`）、驱动原因（`driven_by`）、源的可控性（`source.kind/trust_level`） | **有，但有限**。`SinkRef.cwe/subtype/driven_by` 与 `TaintSource.kind/trust_level` 都在 `TaintPath` 上；本批 `trust_level` 恒为 `"attacker"`（`taint.py:1395` 唯一构造点），源种类只有 `entry_param_buffer` / `entry_param_length`（`taint.py:1387`） | **可实现但只作弱信号**，见 §3；`trust_level` 记为常量、不声称有区分力 |

### 2.1 否决表（写死，不在实现里绕过）

| 信号 | 缺的事实 | 为什么不能用近似替代 |
|---|---|---|
| (a) dominance | 条件表达式、分支极性、支配树/必经边 | “同一函数里出现过 `<`”不是支配；会与 C 的 `it_write[-1]`（无上界检查）冲突 |
| (b) capacity_aligned | 分配表达式与约束表达式的绑定、符号等价 | 文本相同不等于同一对象/同一界；`malloc(n*4)` 与 `i<n` 需要单位/形状推理 |
| (d) 扩展：内部常量驱动 | 常量下标/常量源的显式事实 | `SinkRef.field` 是源码文本，解析 `[0]` 属文本猜测；本轮不做 |

## 3. 已实现的信号与计算定义

### 3.1 (c) `cross_function_edges`（每个路径）

```text
edges(path) = count of i in [1, len(steps)) where steps[i].function != steps[i-1].function
```
- 空 `function` 不参与比较（跳过该步），避免把缺失函数名当成一次跳转。
- 与 `path_len` 不同：`path_len` 是步数（调用 sink 会多 1 个终点步），`edges` 只数真实的函数切换。
- 每个 lead 取其组内**最小** `min_cross_function_edges`（越少越接近入口）；该值写入 lead 行，可复算。

### 3.2 (d) `danger_rank` / `source_rank`

固定表（写死，不可运行时调）：

```text
danger_rank(tier, subtype):
  write: memcpy_dst 0 > use_after_free 1 > str_write 2 > array_index_write 3 > alloc_size 4 > other 5
  exec : command_exec 0 > path_traversal 1 > privilege_change 2 > other 3
  leak : format_string 0 > other 1
  read : array_index_read 0 > macro_read 1 > lib_read 2 > other 3
source_rank(kind):
  entry_param_length 0 > entry_param_buffer 1 > other 2
```
- 语义：`tier` 已表达“写 > 执行 > 泄露 > 读”；`danger_rank` 只在同 tier 内区分形状。read 层把 `array_index_read` 排前，因为它是唯一“攻击者控制偏移量”的形状；`lib_read` 只是把已污点缓冲区交给库函数，偏移不可控。
- `source_rank`：`entry_param_length` 表示源是长度/计数值，作为下标时攻击者直接选偏移；`entry_param_buffer` 表示源是缓冲区内容，攻击者控制内容但不直接选下标。
- 每个 lead 的 `source_rank` = 组内所有路径 `source.kind` 的最小 rank（只要有一条长度源就算可控），`source_kinds` 一并输出供复算。
- `trust_level` 只输出、不参与排序：本批恒为 `attacker`，若未来出现其它值再出 spec 修订。

## 4. 排序键（完整定义）

lead 行按以下元组升序排列（越小越靠前）：

```text
1. tier_rank                  write=0, exec=1, leak=2, read=3        （与 sink_catalog.SINK_TIER_ORDER 一致）
2. danger_rank                见 §3.2
3. source_rank                见 §3.2
4. min_cross_function_edges   见 §3.1（越小越接近入口）
5. -source_count              源越多越靠前（多个独立外部源 = 更强的攻击者控制证据）
6. min_path_len               组内最短路径步数（越小越直接）
7. file                      字符串升序
8. line                      整数升序
9. function                  字符串升序
10. subtype                  字符串升序
11. tier                     字符串升序
```
- 该键不含时间、随机数、模型或文件系统顺序；同一 `taint_digest` 必然产生同一顺序。
- `rank` 从 1 开始按该顺序编号，写入每条 lead。

## 5. 度量（必须报）

1. 4 个案例：ground-truth 位置在新顺序下的 `rank` / `lead_location_count`；是否 ≤12。
2. AUD-21 报告里列出的“前 12 条 read lead”：在新顺序下的 `rank`，以及它们的位置是否仍存在（必须 12/12 存在）。
3. 基线：新顺序前 12 条逐条对源码判定“是否比 AUD-21 顺序更有信号”，N=12，写明判定标准：
   - **是**：该行是真实数据访问，且索引/长度来自解析出的输入，且函数内无就近明显夹紧（或夹紧不完全）；
   - **否**：常量下标、固定数组、明显夹紧循环、或非数据访问；
   - 必须给出每条的 `rank`、位置、判定与依据。
4. 排序前后路径总数、lead 位置数、`by_reason` 计数必须完全一致（证明只改顺序）。
5. 用时对比与 JSON 回查命令。

## 6. 交付

- `artifacts/taint_recall_2026-11-05/report_aud22.md`：结论、可行性、排序键、名次、前 12 判定、诚实段落。
- `results_aud22/*.json`（5 个案例，含 `triage.leads[].rank` 与新字段）。
- 定向测试：排序键全字段可复算、位置集合不变、4/4 `exact` 位置仍在、`taint.py` 零改动（由既有 fail-closed 测试覆盖）。
- 提交：代码与文档/产物分开，显式路径，提交前贴 `git diff --cached --name-only`。

## 7. 红线

不 pull / 不联网 / 不装包；不碰 `src/vulnagent/cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`；不 amend、不 `git add -A/-u`；不暂存他人未提交文件；每个数字可回查 JSON。
