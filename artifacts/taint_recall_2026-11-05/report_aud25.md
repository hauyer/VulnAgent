# AUD-25 报告：支配 / 条件 / 别名 / 跨函数形参容量事实

日期：2026-11-06　分支：`baseline-2026-11-02`
规格：`.trae/specs/AUD-25-dominance-alias/`（spec/tasks/checklist/progress）
结果目录：`artifacts/taint_recall_2026-11-05/results_aud25/`
对照：`results_aud24/`、`report_aud24.md`

## 1. 结论

| 事实 | 建成级别 | 本批对 369 lead 的效果 |
|---|---|---|
| T1 条件事实 | 源码 AST 结构化 `polarity/source/conjunct_index/conjunct_total`；`||`/goto/异常/else/复杂条件**显式记录未登记原因** | 新 bounded +0；`goto` 守卫 15 条被移除，未影响任何 lead 判定 |
| T2 块支配 | 前向单入口词法块近似（branch/function/loop 三种 scope） | 新 bounded +0；**bounded→unresolved 0**（369 lead 中没有依赖 else 泄漏的守卫） |
| T3 别名 L3 | 同一数组声明 / 同一分配点 / ≤3 跳纯 `=` 绑定链 / 一致形参槽位；末级同名仍 `alias_absent` | **新 bounded +8**（rar5 `dist_cache`，L1 别名接入 index 容量解析）；回落 0 |
| T4 形参摘要 | 全数值取 min（`C1min`）、同符号取符号、混合/异符号/失败拒绝、常量偏移扣减 | 新 bounded +0；3 条 rar5 `circular_memcpy` 从 `unavailable` 变为 `conflict`，1 条变为 `unresolved_callsite` |

- libarchive 三态：**89 / 280 / 0 → 97 / 272 / 0**（`bounded` / `unresolved` / `violatible`）。
- 新增可证 bounded **8 条**；由 bounded 回落 unresolved **0 条**；`capacity_violatible` 仍为 **0**。
- 4/4 `exact_at_lead` 保持；lead 集 369 条逐条相同（`file,line,subtype,rank`）。
- 其余 4 案例（ghostscript / ghostscript-real-entry / libmspack / vvdec）三态与 AUD-24 完全相同：
  10/63/0、4/23/0、0/47/0、0/43/0。

## 2. 每个 T 的三态变化

### T1 条件事实（+0 / 回落 0 / violatible 0）

- 新增字段：`_Guard.polarity`（`escape` 48 / `inside_branch` 56 / `loop_head` 90）、
  `source`（`if`/`loop`）、`conjunct_index`、`conjunct_total`。
- 新增 `unregistered_conditions`（原因, 函数, 行, 原文）：
  `complex_condition 212`、`disjunction 66`、`else_branch 135`、`goto_escape 26`、
  `unresolved_comparison 585`、`unscoped_escape 3`。下游读“缺条件”必须先看该桶。
- `guard_facts` 209 → 194：减少的 15 条全部来自 `goto` 逃逸不再登记（26 个 goto 条件中的
  15 个可比较项）。这 15 条守卫未被任何 369 lead 使用，所以三态无变化。
- 定向测试：`test_condition_polarity_conjunct_and_loop_head`、
  `test_disjunction_goto_else_complex_are_unregistered`。

### T2 同函数块支配（+0 / 回落 0 / violatible 0）

- `inside_branch` / `loop_head` 守卫现在只在其 consequence/body 范围
  （`branch_start..branch_end`）适用；AUD-24 的 `if.end` 会把 `else` 包含进来。
- `escape` 守卫 scope：`return`→函数体（48 条）、`break/continue`→最近包围循环；
  找不到循环记 `unscoped_escape`（3 条）；`goto` 不登记。
- 369 lead 中没有任何一条的判定依赖“else 泄漏守卫”，因此无回落。
- 反例测试：`test_inside_guard_does_not_leak_into_else`（then bounded / else unresolved）、
  `test_break_guard_scope_is_loop_body_only`（循环内 bounded / 循环外 unresolved）。

### T3 别名 L3（+8 / 回落 0 / violatible 0）

- `_classify_index` 从“直接容量”改为 `_resolve_capacity`（含 L1 与 ≤3 跳 L3 纯绑定链）；
  这是 8 条新增的直接原因。
- `_object_identity` 只接受四种机械证据：同一数组声明、同一 `malloc/calloc/realloc` 行、
  多次单次 `=` 绑定链终结点、全部同文件调用点一致的形参槽位。末级同名仍
  `alias_absent:member_name_only`（7z `si->ci.numFolders` vs `ci->numFolders` 未放宽）。
- 定向测试：`test_alias_l3_multi_hop_binding_chain`（bounded，`alias:L3(depth=2)`）、
  `test_alias_l3_rebound_variable_is_not_proven`（二次写 → unresolved）；
  AUD-24 的 `test_7zip_folder_index_alias_is_not_proven` 继续通过。

### T4 形参容量摘要（+0 / 回落 0 / violatible 0）

- 策略：全数值取 **min**（`C1min` note 列出每站点值）；全部同一符号取该符号；
  数值与非数值混合 / 不同符号 / 任一站点失败 → 拒绝；常量偏移 `dst+k` 从容量扣除。
- rar5 `circular_memcpy`（rank 10–12）：站点同时有 `linear_buf[4]`（数值 4）与
  `filtered_buf`（`calloc(1, window_size)`，无单一符号）→
  `param_summary_conflict:mixed_symbol_and_value`，仍 unresolved。
- rank 368（line 3087）：`param_summary_unavailable:unresolved_callsite`（比原来的
  “无调用点”更精确）。
- 理由与反例（spec §5.2）：
  - 取 max 反例：两个站点容量 `a[4]`/`b[8]`，max=8 时站点 A 长度 6 会越界；min=4 才成立。
  - 拒绝反例：`copy(linear_buf[4])` 与 `copy(filtered_buf)` 混用；单看符号站点可能真实
    bounded，但形参摘要必须对全体站点成立。未做“逐站点长度代入”前拒绝，属于保守
    false-negative，不声称 bounded。

## 3. 8 条新增 bounded 的四段回查

公共事实：`archive_read_support_format_rar5.c`，结构体字段声明行 **280**
`int dist_cache[4];`；容量事实 `array=4`；别名事实 `q = rar5->cstate.dist_cache`
（行 **841** / **850**，L1 单次 `=` 绑定）。

| rank | 行 | 类型 | 索引 | 声明行 | 容量 | 约束 | 别名 |
|---|---|---|---|---|---|---|---|
| 69 | 843 | write | 3 | 280 | 4 | `constant index 3 < 4` | `L1(q=rar5->cstate.dist_cache)` |
| 70 | 844 | write | 2 | 280 | 4 | `constant index 2 < 4` | 同上 |
| 71 | 845 | write | 1 | 280 | 4 | `constant index 1 < 4` | 同上 |
| 72 | 846 | write | 0 | 280 | 4 | `constant index 0 < 4` | 同上 |
| 74 | 856 | write | 0 | 280 | 4 | `constant index 0 < 4` | 同上 |
| 319 | 843 | read | 2 | 280 | 4 | `constant index 2 < 4` | 同上 |
| 320 | 844 | read | 1 | 280 | 4 | `constant index 1 < 4` | 同上 |
| 321 | 845 | read | 0 | 280 | 4 | `constant index 0 < 4` | 同上 |

原始 `capacity_note` 示例：
`constant index 3 < capacity 4; alias:L1(q=rar5->cstate.dist_cache)`。

## 4. 由 bounded 回落 unresolved

**0 条。** T1 删除 goto 守卫、T2 收紧 else/loop scope 都未命中 369 lead 中的任何判定。
三态变化只有单向 +8。

## 5. 未变化判定但事实更精确的 unresolved（21 条）

| 数量 | lead | 旧 note → 新 note |
|---|---|---|
| 3 | rar5 539/540/542（rank 10–12） | `param_summary_unavailable:needs_call_graph...` → `param_summary_conflict:mixed_symbol_and_value` |
| 1 | rar5 3087（rank 368） | 同上 → `param_summary_unavailable:unresolved_callsite` |
| 3 | rar5 851/854 | `no_capacity_fact_for_container:q` → `index_unbounded:identifier/expression_without_bound`（容量已解析为 4） |
| 11 | 7z 4074–4122（`fc`） | `no_capacity_fact_for_container:fc` → `index_unbounded:constant index`（容量已解析，数值未知） |
| 1 | 7z 2851（`f`） | `no_capacity_fact_for_container:f` → `index_unbounded:identifier_without_bound` |
| 2 | rar5 2857 / 7z 4373 | 追加 `guard ... alias_absent:distinct_objects` / `capacity symbol unresolved` |

这些都没有被判成 bounded；只是把“容器不可解析”细化为“容量已知、约束未知”，
或把形参失败原因说清。

## 6. AUD-23 的 7 条容量未决 lead

| rank | 位置 | 本轮状态 | 依据 |
|---|---|---|---|
| 1 | 7z 4200 | unresolved | `copy_destination_has_offset:s[i]`（目标带偏移，T4 只支持形参实参常量偏移，不支持数组元素目标） |
| 2 | 7z 3714 | unresolved | `copy_length_not_bounded:zip->uncompressed_buffer_bytes_remaining` |
| 3 | 7z 3095 | **bounded**（AUD-24 已达成） | `invariant:B2(lockstep np/nb<=ll); alias:L1(np=zip->entry_names)` |
| 4 | 7z 1821 | unresolved | `no_capacity_fact_for_container:t_next_out`（仍缺该游标的分配点） |
| 10–12 | rar5 539/540/542 | unresolved | `param_summary_conflict:mixed_symbol_and_value` |

7 条中消解 0 条（rank 3 在 AUD-24 已消解）；本轮新增的 8 条来自另一组 lead。

## 7. 回归与工程门禁

- `pytest tests/research -q`：**642 passed, 1 skipped**。
  跳过项：`tests/research/test_taint_real_libarchive_optin.py:167`
  （`real libarchive workspace or VULNAGENT_AUD15_REAL_TARGET=1 missing`，既有 opt-in 跳过）。
- `pytest tests/architecture -q`：**76 passed**。
- 定向 `tests/research/test_capacity_facts.py`：**29 passed**（19 旧 + 10 新）。
  - 新增断言：`test_aud25_keeps_lead_set_and_exact`（369 条逐条不变、4/4 exact）。
- `taint.py` 零改动；`tests/research/test_taint_budget.py` 全绿，
  `budget_exhausted ⇒ paths==()` 与 `truncated` 语义未变。
- 附带修复一个既有失败测试：`test_taint_path_sample.py` 的桩函数
  `_boom(summary)` 不接受 `_record_taint_stage` 已传入的 `capacity_index`，
  改为 `_boom(summary, **kwargs)`；不改被测逻辑。

## 8. 耗时

| 运行 | libarchive 耗时 |
|---|---|
| AUD-24 基线 | 340.77 s |
| AUD-25 全量首跑 | 248.75 s |
| AUD-25 单案例复跑 | 225.98 s |

（同一机器、同一 180061 条路径、`truncated=False`。）

## 9. 已知边界（spec 已先行写死，未事后补）

1. 分类器没有 `TaintStep`，条件事实挂在源码守卫上，不写进 taint 路径；因此不声称
   “每一步带条件”。
2. 不做支配树；`switch` fallthrough、`do/while` 后置条件、递归栈、循环迭代间支配
   一律 `undetermined`（反例已固定）。
3. 跨文件调用图、字段敏感堆形状、union 互斥不做；7z `numFolders` 继续 `alias_absent`。
4. T4 不做“逐站点长度代入”配对；混合站点一律拒绝，列为保守 false-negative。
