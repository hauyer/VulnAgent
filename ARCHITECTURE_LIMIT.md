# 静态 taint 引擎架构上限与改造方案（AUD-28）

日期：2026-11-06。适用对象：后续接手 `vulnagent.research.taint` 的开发者。
结论先行：**逐条枚举路径（path enumeration）在真实库上救不回来；必须改为函数摘要（summary-based）传播。** 本文给出证据、必须改动的模块、可复用代码和验收方式。

## 1. 冻结复跑结果（同一 `blind_config.json`，未改上限数值）

| case | 状态 | reason | paths | leads | 真值档位/名次 | 耗时 |
|---|---|---|---|---|---|---|
| arvo-1972 libxml2 | `budget_exhausted` | `max_path_len` | 0 | 0 | miss / 无名次 | 671.89 s（parse 82.52 s；其中前约 7 分钟与 libarchive baseline 并行，计时含干扰） |
| arvo-65393 quickjs | `budget_exhausted` | `max_path_len` | 0 | 0 | miss / 无名次 | 49.95 s |

A1（深度按调用计）**无可改**：见第 2 节，`max_path_len` 本来就是按函数跳计数。
A2（路径合并）**有效但只省存储**：libarchive 03b4260 baseline 从 `paths_visited=180 061` 折到 `paths=1 151`（`paths_merged=178 910`，压缩 156×），`leads=369` 不变、`path_found`、407.28 s。它不改变能否到达真值，因此不改变上面两个 0。
说明：libxml2 冻结配置在 `paths_visited` 累计前就已 fail-closed（返回时 `paths_visited=0`），因此用户提到的 88 932 条单源路径无法在冻结 caps 下复现；压缩效果以同引擎的 libarchive baseline 实测为准。

## 2. 为什么 A1 的前提不成立

- [`TaintCaps.max_path_len`](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L87-L125) 是 32，但判定用的不是 `steps`，而是 `edges`：[taint.py L959-L1130](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L959-L1130) 中只有跨函数调用执行 `edges = edges + 1`，检查为 `edges + 1 > max_path_len` 时抛 `_BudgetExceeded("max_path_len")`。
- `global` 与 `call_arg` 两个 `TaintStep` 只是记录用，不参与该 cap。冻结诊断 [budget_arvo-65393.json](file:///d:/课程设计小学期/VulnAgent/artifacts/aud27_2026-11-06/budget_arvo-65393.json) 实测 `max_edges=32、max_span=33`：32 就是 32 次函数跳、33 个函数，不是 16 层。
- 因此“把 global+call_arg 合并成 1 步”只会改 `path_len`/`path_id`，不会多走一层。在不改 32 的前提下，quickjs 无解；把 32 改成 64 属于用户明确禁止的作弊。

## 3. 路径枚举的结构性问题（不是调参能修的）

1. **全有或全无**：任一分支触发任一 cap，整次投影 fail-closed（`budget_exhausted ⇒ paths == ()`，[taint.py L1911-L1920](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L1911-L1920)）。所以一条无关的超深链或扇出，会把其他所有已找到的 lead 一起丢掉。这在 644 函数的库上必然发生。
2. **成本随路由数增长，不随“是否有漏洞”增长**：libarchive 仅 3 个 scope 文件、169 个函数就产生 180 061 条具体路径；libxml2 路由数更大，`TaintCaps` 的 262 144/1 048 576 只是延迟爆炸，不是消除爆炸。
3. **深度是真值距离的函数**：32 跳是硬墙；真值行可能在 33 跳之外，也可能在墙内但被同一次 DFS 的其他超深分支连坐。两条都不可通过“更好的排序”稳定解决。
4. **合并发生在“已经枚举完”之后**：[`_record`](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L1432-L1465) 只压缩存储，遍历仍要走完每条路由；A2 不改变 `max_path_len` 的命中时刻。
5. **步骤级证据不是免费信息**：路径枚举为了让报告能贴出一条完整 witness，必须保留每一步；summary 不需要。继续在枚举上打补丁，等于为“可读 witness”支付指数成本。

结论：在真实库上要“有效”，需要的是 *入口参数是否可达某 sink* 的摘要，而不是“把每一条参数到 sink 的路线都走一遍”。

## 4. 目标架构：summary-based

核心定义：每个函数维护
`param_to_sinks: {(parameter_position, sink_callsite_id, tier)}`、`param_to_return`、`param_to_out`、`source_to_return`；按 SCC 自底向上替换，入口只查 `(entry, parameter)` 的映射。复杂度从“路径数”降到“函数 × 参数 × sink”，与库规模线性相关。

### 4.1 现成骨架（已存在但未被主链消费）

| 能力 | 位置 | 现状 |
|---|---|---|
| `FunctionSummary` DTO | [taint.py L185-L204](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L185-L204) | 已定义，含 `param_to_return/param_to_out/param_to_sinks/source_to_return/direct_sinks` |
| 直接摘要 | [`_direct_summary` L649-L709](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L649-L709) | 已计算参数→sink、参数→return、direct sinks |
| SCC 顺序 | [`_components` L712-L766](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L712-L766) | Tarjan，可用 |
| 自底向上替换 | [`_substitute` L786-L852](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L786-L852) | 已替换 `param_to_sinks`/`param_to_return`，受 `max_summary_depth`/`max_steps_per_function` 约束 |
| 全局识别 | [`_global_names` L769-L783](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L769-L783) | 已识别跨函数全局，但替换不使用 |
| 路径枚举器 | [`_Tracer` L906-L1465](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L906-L1465) | 默认主链；**`self.summaries`（L922）从未被读取** |

也就是说：摘要表已经算出来，但 `build_taint_summary` 最终仍用 `_Tracer` 重新走具体路径。改造不是从零写，而是把“已被计算但被忽略的摘要”变成唯一判定来源。

### 4.2 必须补齐的能力（按依赖顺序）

| # | 改动 | 文件/落点 | 验收 |
|---|---|---|---|
| W1 | 用摘要表取代 `_Tracer` 作为默认投影；入口 `(entry, param)` → `param_to_sinks` 直接产出 lead | `taint.py build_taint_summary` L1570-L1945；保留 `_Tracer` 作 legacy 分支（显式开关） | 默认路径下不再调用 `_walk` |
| W2 | 补齐输出参数流（`param_to_out` 目前恒为空：L703） | `_direct_summary`/`_substitute` | `void fill(uint8_t *out){ out[0]=... }` 的调用者参数能被标注 |
| W3 | 补齐返回流形状（`param_to_return` 只有 `"value"`；`source_to_return` 恒空：L705） | `_direct_summary`/`_substitute` | `uint8_t *p = get(in); p[0]=...` 能找到 |
| W4 | 全局变量的 summary 传播（`_global_names` 结果进入替换，不再依赖 `_Tracer` 的 `global_hit_pairs`） | `_substitute` + 新 `global_to_sinks` | `load_global→store_global` 案例与 `test_taint_budget` 的 `g_cur` 回归通过 |
| W5 | witness 降级：每条 lead 只保留一条最短“入口→首个跨函数边→sink”的可读链，或明确标注 `summary_only` | `TaintPath.steps` / `report_builder` | 报告不再要求完整逐步链；`missing_evidence_ids` 为空的口径不变 |
| W6 | sink 语义补齐：`field_write` 目前不产 lead（`_store_target` L616-L634 只认 `kind="index"`） | `taint.py _store_target` + `sink_catalog.py` | quickjs `list.h:51` 这类 inline 字段写能被登记；注意它仍需 UAF/生命周期语义才成立 |
| W7 | 三态与预算迁移：`max_summary_depth`（16）成为主深度旋钮；`max_path_len` 仅约束 witness 长度或退役 | `TaintCaps` | 不再出现“一个深分支连坐全库” |

注意：**换架构不等于 quickjs 一定命中**。`list.h:51` 是 `__list_add` 的字段写，静态 taint 只能证明“指针值到达写入点”，不能证明“对象已被释放”；要判 UAF 还需为分配/释放建模（或保持 `unknown`）。这一点不要用“架构换了”掩盖。

### 4.3 预计工作量（1 人，熟悉本仓库）

| 工作 | 估计 |
|---|---|
| W1 主链切换 + 摘要 lead 产出 + 与 triage 对接 | 1.0–1.5 人日 |
| W2/W3/W4 摘要完整性（输出参数、返回形状、全局） | 1.5–2.0 人日 |
| W5 witness/报告降级与口径同步 | 0.5 人日 |
| W6 sink 语义（字段写；UAF 建模单独评估） | 0.5–1.0 人日 |
| 测试重写 + libarchive/benchmark 重新基线 | 1.0–1.5 人日 |
| libxml2 + quickjs 冻结复跑与报告 | 0.5 人日 |
| **合计** | **约 5–6.5 人日** |

不含“把摘要结果接入新报告/前端”的额外产品化工作。

## 5. 可以直接复用的部分（不要重写）

- 事实来源：`ProgramIndex.source_facts` / `ProgramMap.call_facts` 的既有 schema，解析与索引完全不动（`program_index.py`、`program_model.py`）。
- 调用点身份：[`_CallResolver` L509-L526](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L509-L526)、`target_ref.CallSiteRegistry`。
- sink 目录与 tier：`sink_catalog.py`（`ARRAY_INDEX_READ/WRITE`、`USE_AFTER_FREE`、`_tier_for_argument`）。
- 摘要相关函数：`_direct_summary`、`_substitute`、`_components`、`_global_names`、`_parameters`、`_danger_indices`、`_sink_of`、`_callee_base`。
- 公共 DTO：`TaintCaps`（预算名与 fail-closed 语义）、`TaintSummary`（status/counters/digests）、`TaintSource`、`SinkRef`。
- triage 与报告：`taint_triage.py` 的 `(source, location, subtype, tier)` 折叠与 rank；`report/`、证据库、API 不需要改口径。
- AUD-28 的等价合并表：`_merge_key` / `merged_path_ids` 可直接用作“同一 `(entry param, sink location)` 只留一条 witness”的存储结构。

## 6. 迁移、回退与测试

1. **并行期**：`_Tracer` 保留为 legacy，显式参数选择（默认 summary）。两者共用 `TaintCaps`、`TaintSummary` 和契约测试；legacy 的退场条件是：summary 在 libarchive baseline 上 `leads=369` 等价（按 `(file,line,function,subtype,tier)` 集合比对），且 `tests/research` 全绿。
2. **公共契约不变**：`budget_exhausted ⇒ paths==()` 保持；`CANDIDATE/VERIFYING/CONFIRMED/REJECTED/UNCERTAIN` 权限不变；summary 结果仍是 lead，不是漏洞判定。
3. **测试策略**：
   - 新增“摘要等价性”测试：同一 fixture 下 legacy 与 summary 的 sink 位置集合一致（允许 witness 不同）。
   - 现有精确 steps/path_len 测试（`test_taint_lifecycle.py`、`test_taint_propagation.py`、`test_taint_store_and_length.py`）跟随 legacy 分支，summary 分支断言“位置 + tier + 参数位置”。
   - 真实库基线：libarchive 03b4260 的 369 leads 必须逐位置一致；libxml2/quickjs 用冻结 `blind_config.json` 复跑，报告 lead 数、真值档位/名次、`exhausted`、耗时。
4. **回退**：summary 分支若未达等价，默认开关切回 legacy；不删除 legacy 直到退场条件满足。

## 6.1 下一步怎么开工（W1–W7 的施工顺序与验收判据）

**先做 W1，但先以 shadow 模式做，不直接切默认。** 理由：摘要骨架已经存在（`FunctionSummary`、`_direct_summary`、`_substitute`、`_components`），但 `_Tracer` 从未读取 `self.summaries`（[L922](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L922)）。在不知道“摘要比 legacy 少哪些 lead”之前补 W2–W4 属于盲写；W1-shadow 先把差距变成可数的 `same/missing/extra`，后续每一项才有可验收的单调改进指标。

推荐顺序与理由：

1. **W1-shadow（先做，0.5–1 人日）**。同一索引、同一 caps 下并行跑 legacy 与摘要，只输出差异，不改默认、不改报告。它同时验证 W1 的骨架接线是否成立，并为 W2/W3/W4 排序。
2. **W2 与 W3 按 shadow diff 的最大 missing 簇决定先后**（各 0.5–1 人日）。若 missing 集中在“调用者把缓冲区传给被调者”先 W2；集中在“返回值继续被索引”先 W3。
3. **W4 全局流**（0.5–1 人日）。可与 W2/W3 并行实现，但必须在 W1-shadow 里单独统计它的 missing 簇，避免把全局问题误算到参数流。
4. **W6 字段写 sink**（0.5–1 人日）。若目标是 quickjs 可提前，与 W2–W4 无依赖；但必须与 UAF 语义分开报告。
5. **W5 witness 降级**（0.5 人日）。放在摘要能产出 lead 之后，否则没有可渲染的 witness 可验。
6. **W7 预算/三态收尾**（0.5 人日）。必须在 W1–W5 等价性达标后再做，避免用 cap 语义变化掩盖召回差异。
7. **全量重跑与冻结复跑**（0.5 人日）。见下方总 gate。

### 每项的验收判据（可跑出数）

| 项 | 判据（命令 + 数值） | 不通过的样子 |
|---|---|---|
| W1-shadow | 产出 `artifacts/architecture_shadow/<commit>.json`，含 `same/missing/extra` 三个位置集合计数；默认模式插桩 `legacy_walk_calls == 0`，shadow 模式 `>= 1`；libarchive baseline 摘要侧耗时 `< 407.28 s`。**默认切换另设 gate：`same == 369 且 extra == 0`** | 拿不出差异计数，或用“看起来对”代替位置集合比较 |
| W2 | 新增 fixture：`void fill(uint8_t *out){ out[0]=... }` 经调用者写入，摘要必须给出该 store 的精确 `file:line`；libarchive diff 的 `missing` 至少减少 1，且 `extra` 仍为 0，`same` 不下降 | missing 减少但 extra 增加（假阳性换召回） |
| W3 | 新增 fixture：`uint8_t *p = get(in); p[0]=...` 必须给出精确 `file:line`；diff 指标同 W2（`missing↓`、`extra==0`、`same` 不降） | 只能找到“函数级”而不能定位到 sink 行 |
| W4 | 复用 `test_taint_budget.py` 的 `g_cur` 链：摘要与 legacy 的 sink 位置集合完全相同；摘要模式 `max_global_flows` 命中数 `== 0`；diff 的 `missing` 中 global 簇降为 0 | 靠调大 `max_global_flows` 通过 |
| W5 | libarchive baseline 每条 lead 满足 `witness_kind` 有值、`witness_steps >= 1`、`witness_steps_max <= 32`；报告 `missing_evidence_ids == []`；`leads_with_witness == leads_total` | 把 summary-only 写成完整逐步链，或证据缺口非空 |
| W6 | fixture 内联字段写产出 `subtype_counts["field_write"] >= 1` 且精确 `file:line`；quickjs 冻结复跑 lead 集包含 `list.h:51`（`exact` 档）。该 lead 只能标 candidate，不得写成 UAF confirmed | 用字段写 lead 冒充 UAF 判定 |
| W7 | 摘要模式插桩：`max_path_len` 命中 `== 0`；`max_summary_depth` 命中映射为 `taint_budget_exhausted:max_summary_depth` 且 `paths == ()`；libarchive baseline `status != budget_exhausted`；`tests/research`+`tests/architecture` 全绿 | 仍有分支因 `max_path_len` 导致全库 fail-closed |
| 总 gate | libarchive 03b4260 的 lead 位置集合与 `b117fd9` 基线**逐位置相等（369）**；libxml2/quickjs 用冻结 `blind_config.json` 复跑，报告 lead 数、真值档位/名次、`exhausted`、耗时；`python -m pytest tests/research tests/architecture -q` 全绿 | 只报 lead 数不报位置集合，或改了冻结配置 |

最小起点命令（W1-shadow 的第一天）：

```powershell
python experiments/taint_recall_eval.py --only libarchive-03b4260-baseline --out artifacts/architecture_shadow
python -m pytest tests/research tests/architecture -q --basetemp="$env:TEMP\pytest_w1"
```

差异脚本应只读两份 run JSON（legacy / summary），按 `(file,line,function,subtype,tier)` 求交并输出 `same/missing/extra`；不要靠人工看报告。

## 7. 不要再尝试的补救（已证伪）

- 调大 `max_path_len` / `max_global_flows`：只是延后爆炸，且用户明确视为作弊。
- 在枚举上做反向 sink 裁剪：AUD-27 已实现后被 `max_global_flows=0` 契约测试证伪并完整回退（全局变量不是调用图边）。
- 只做路径合并（A2）就宣布修复：本轮已证明合并只省存储，两个目标仍 0。
- 换更快的解析器/更短的超时：不改变“全有或全无”和深度墙。

## 8. 接手者验收清单

- [ ] 默认 `build_taint_summary` 不进入 `_Tracer._walk`（可用调用计数或日志断言）。
- [ ] `TaintCaps.max_summary_depth` 生效；深分支不再导致全库 `budget_exhausted`。
- [ ] libarchive 03b4260：`leads=369` 逐位置一致，`path_found`。
- [ ] libxml2（arvo-1972）：非空 lead 且给出真值行档位/名次；若仍 miss，按“四类归因”记录，不调参。
- [ ] quickjs（arvo-65393）：能解释 `list.h:51` 是字段写 + 缺生命周期语义，而不是含糊地报“无路径”。
- [ ] `python -m pytest tests/research tests/architecture -q` 全绿；`budget_exhausted ⇒ paths==()` 保持。
- [ ] 报告口径：summary-only witness 明确标注，不把“未发现”写成“无漏洞”。
