# AUD-29 静态污点：路径枚举 → 函数摘要自底向上传播

日期：2026-11-07。设计依据：[ARCHITECTURE_LIMIT.md](../../../ARCHITECTURE_LIMIT.md)。
范围：`src/vulnagent/research/taint.py` 与其定向测试。不改 `taint_triage.py` 排序/抑制规则，
不改 `cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`。

## 1. 问题与目标

冻结盲测（`artifacts/blind_recall_2026-11-06/run_aud28_*.json`）：

| case | status | reason | paths | leads |
|---|---|---|---|---|
| arvo-1972 libxml2 | `budget_exhausted` | `max_path_len` | 0 | 0 |
| arvo-65393 quickjs | `budget_exhausted` | `max_path_len` | 0 | 0 |

根因不是调参：`_Tracer._walk` 在 `edges + 1 > max_path_len` 时抛 `_BudgetExceeded`，而失败是
全有或全无（`budget_exhausted ⇒ paths == ()`），一条无关超深链会丢掉其它所有 lead。

目标：**不再让单条深链导致全库 fail-closed**。路径枚举仍是默认产生器（保持 369 基线），
但当它撞上深度墙时，改用已算好的函数摘要（`FunctionSummary.param_to_sinks`）产出
summary-only lead，而不是丢弃全部结果。

## 2. 不可破坏契约（逐条对应任务输入）

1. `budget_exhausted ⇒ paths == ()` 保持。只有在摘要分支也产出 0 条时，`max_path_len` 才写回
   `budget_exhausted:max_path_len`。
2. 三态 `reached / undetermined / not_reached_proven` 不动；taint 结果仍是 lead，不是判定。
   `undetermined` 永不折算 ok。
3. `tests/research` + `tests/architecture` 全绿（基线 719 passed, 1 skipped）。
4. libarchive 03b4260 lead 集 369 条、顺序、分布（97 bounded / 272 unresolved / 0 violatible）
   不静默改数：默认链先跑 legacy，未撞墙时结果逐字节等价。
5. 摘要 witness 必须显式标注 `witness_kind="summary_only"`；不得伪造成完整逐步链。

## 3. W1 设计（本轮唯一实现项）

### 3.1 输入 / 输出

- 输入：`ProgramIndex.source_facts`、`ProgramMap.call_graph/entry_points`、`TaintCaps`。
- 输出：`TaintSummary.paths`（默认 `projection="auto"`）。
- 新增参数：`build_taint_summary(..., projection: str = "auto")`
  - `"legacy"`：只跑 `_Tracer`，行为与现值逐字节相同（回退开关）。
  - `"summary"`：只跑摘要投影，不进入 `_walk`。
  - `"auto"`（默认）：先跑 `_Tracer`；只有两种“枚举本身造成”的失败才丢弃部分结果并改跑
    同一 caps 的摘要投影：`max_path_len`（深度墙）与 `max_paths_per_source`（路由扇出）。
    `max_steps_per_function` / `max_total_paths` / `max_global_flows` /
    `max_summary_depth` / `max_functions` / `max_entry_names` 仍 fail-closed。
    `legacy` 永不兜底；兜底自身超预算时仍 `budget_exhausted ⇒ paths == ()`。

### 3.2 摘要构建：函数内污点闭包 + 现有 SCC 自底向上替换

`_direct_summary` / `_substitute` 目前只认“参数直接作为 sink 实参”。真实库的污点常先经过
本地变量。W1 把两者统一为 `_function_summary(...)`：

- 维护 `masks: dict[local_name, set[parameter_position]]`，初始为每个形参 `{position}`。
- 顺序扫描 facts（与 `_Tracer` 同序）：
  - `assignment`：`expr_mask = ∪ masks[expression_identifiers]`；`targets` 各名字并入；
    若 `_store_target` 命中，登记 `(param_pos, 合成 store callsite, "write")`。
  - `index`（`role=="load"`）：容器 base + index 标识符的 `masks` 并集非空 →
    `(param_pos, 合成 index callsite, "read")`。
  - `call`：
    - sink：按 `danger_arg_indices` 求实参 `masks` 并集 → `(param_pos, callsite, tier)`；
      `memcpy` 的 length-driven 形状按现有 `_length_driven` 规则保留；`free` 只登记生命周期。
    - 已摘要的被调者：把 `callee.param_to_sinks` 中实参位置被污染的项上提到调用者
      `param_to_sinks`（不再要求实参“恰好是形参”）；`callee.param_to_return` 污染
      `assigned_to` 并上提 `param_to_return`。
  - `return`：`expression_identifiers` 的 `masks` → `param_to_return`（shape=`value`）。
- SCC/Tarjan 顺序不变：callee 先算，caller 后算；多节点 SCC 保持“只算 intra、标 partial”。
- `direct_sinks` 仍只收真实 call sink（store/index 合成 ID 不进该字段，避免扩大
  `paths_by_callsite` 口径）。

`param_to_out`（原 W2，2026-11-07 重新定界后顺延为 W3）与 global 流（W4）本轮不实现，
字段保持现状（`()`）。

### 3.3 摘要投影

`_summary_projection(entry_functions, analyzed_summaries, parameter facts, sink_sites, caps)`：

- 对每个入口函数、每个形参 `p`：取 `entry_summary.param_to_sinks` 中位置匹配的
  `(p, callsite_id, tier)`。
- 用 `_sink_site_table`（一次扫描已分析 facts：真实 sink call、`store:`/`index:` 合成 ID）
  还原 `SinkRef`（file/line/function/subtype/cwe/tier）。表里没有的 ID 直接跳过，
  计入 `summary_unresolved_sinks`，绝不猜测位置。
- witness：`steps = (TaintStep(kind="summary", function=entry, ...), TaintStep(kind="call_arg", ...))`，
  `witness_kind="summary_only"`，`path_len` ≤ 2。
- 仍计入 `max_total_paths` / `max_paths_per_source`；超限抛 `_BudgetExceeded`，保持 fail-closed。

### 3.3b 进程内兜底（2026-11-07 盲测定位后补充）

盲测 aud29/aud29b/aud29c 证明：真实库先撞的是 `max_paths_per_source`，深度墙尚未到达，
因此只在深度墙降级无法救回。`auto` 追加第二条兜底：

- tracer 因 `max_paths_per_source` 抛出时，保留其真实计数（`try/finally`），丢弃其部分路径，
  在同一 `TaintCaps` 下重跑 `_summary_projection`。
- 成功：`status="path_found"`、`truncated=True`、`reason=""`；
  `counters["tracer_budget_fallback"]=1`、`counters["tracer_budget_max_paths_per_source"]=1`。
- 失败：沿用摘要投影自己的 cap 名，`budget_exhausted` 且 `paths==()`。
- `analysis_complete` 排除兜底情形，未被摘要覆盖的 callsite 只能是 `unknown`，不得写 `no_path`。

### 3.4 数据结构变更（内部、可回退）

- `TaintPath` 追加带默认值字段 `witness_kind: str = "steps"`（legacy 不变）。
- `TaintSummary.counters` 追加整数字段 `summary_paths` / `summary_unresolved_sinks`。
- `taint_digest`：`projection != "auto"` 时才把 `projection` 放进 payload；默认 anchor 不变。

### 3.5 W2：C++ 构造声明 fact（2026-11-07 重新定界）

用户把 W2 重定为“补入口参数 → 对象内容的 fact 层”，原 W2（`param_to_out`）顺延为 W3。
盲测证据：libxml2 `arvo-1972` 入口第 24 行
`std::string data_string(reinterpret_cast<const char*>(data), size);` 没有任何 fact，
摘要闭包拿不到 `data_string`，`param_to_sinks=0`，tracer 只能靠全局伪源扇出直到
`max_paths_per_source`。

- tree-sitter-cpp 对“实参全是裸标识符/抽象声明符”的声明会解析成
  `declaration → function_declarator → parameter_list`，与函数原型同形；实参含字面量/调用/
  成员访问时则解析成 `init_declarator → argument_list`（已有 assignment fact 覆盖）。
- 新增 `native_parser._construction`，只处理第一种形状：声明类型为类名
  （`type_identifier`/`qualified_identifier`/`template_type`）、实参的 type 也是类名、
  且实参 declarator 缺省或为 `abstract_function_declarator`。产出
  `kind="assignment"` 事实（`targets=[对象名]`、`expression_identifiers=实参标识符`、
  `declaration_kind="constructor"`），语义仅为“实参被污染 ⇒ 对象内容被污染”。
- 拒绝：primitive_type 形参（`int a`）、普通 identifier/pointer/reference declarator
  （命名原型参数）、`variadic_parameter_declaration`。
- 已知残余歧义：`Obj f(SomeType)` 这类“类名返回 + 无名类名参数”在语法上与构造调用同形，
  会被当作构造。它是保守方向（多一条传播），不是伪造路径；报告需标注。
- `assign`/`append`/`insert` 容器写方法：先观察第一类 fact 的效果，再决定是否补第二类。
  每补一类 fact 都要独立跑一次契约回归。

## 4. 明确做不到 / 本轮不做

- W3 输出参数流（原 W2）、返回形状（`pointee|field`）、W4 global summary、W5 报告口径、W6 字段写
  sink、W7 `max_summary_depth` 收尾：单独立项，不在 W1 混入。
- quickjs 真值 `list.h:51` 是字段写 + 缺生命周期语义；换架构不改变“静态只能证明指针到达
  写入点”。本轮不以命中真值为成功判据。
- 不通过放大任何 cap 追数字；`max_path_len` 数值保持 32。

## 5. 验收（W1）

- 新增 fixtures：深层调用链（>32 跳）仍能在 `auto` 下产出非空路径，且
  `witness_kind == "summary_only"`、`reason` 不含 `max_path_len`；`projection="legacy"` 仍报
  `budget_exhausted:max_path_len` 且 `paths == ()`。
- `tests/research` + `tests/architecture` 全绿。
- libarchive baseline：`leads == 369`（逐位置集合），三态分布不变。
- 盲测两例：不再 `budget_exhausted:max_path_len`，或虽 exhausted 但 `paths != ()`。
