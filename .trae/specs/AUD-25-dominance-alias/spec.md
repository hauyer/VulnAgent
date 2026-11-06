# AUD-25 支配/条件/别名/跨函数容量事实 — 规格

日期：2026-11-06　分支：`baseline-2026-11-02`
前置：AUD-24（89 bounded / 280 unresolved / 0 violatible，`artifacts/taint_recall_2026-11-05/report_aud24.md`）。
输入：`results_aud24/libarchive-03b4260-baseline.json` 的 369 个 lead（其余 4 个案例 73/27/47/43 条同样处理）。

## 0. 关键事实：分类器没有 TaintStep

`triage_taint_paths` 只把 `file / line / function / subtype / field` 交给
`CapacityFactIndex.classify_sink`，**不传 `TaintPath` / `TaintStep`**。因此本批
的“条件事实”只能从源码 AST 重建，挂在 `_Guard` 上，而不是写进 `TaintStep`。

- `src/vulnagent/research/taint.py` **零改动**：`budget_exhausted ⇒ paths==()`、
  `truncated`、caps 行为全部保持。
- 若要在 step 上存条件，必须改 taint 契约并扩大路径冻结格式；本批不做，写入
  §7 的已知边界，不事后补。

## 1. 目标

把三类缺失事实建成**可验证、可回查、fail-closed** 的结构化数据，使跨语句/
跨块判定从“不可判定”变成“可判定或明确不可判定”：

| 事实 | 输出字段 | 消费者 |
|---|---|---|
| T1 条件事实 | `_Guard.polarity / source / conjunct_index / conjunct_total`；`counts()["condition_facts"]` | `guard_bound`、`lower_guard` |
| T2 同函数块支配 | `_Guard.dominance_scope`（`branch`/`function`/`loop`）+ 使用点包含检查 | `guard_bound`、`_offset_copy_bound` |
| T3 别名 L3 | `alias:L3(array@line)` / `alias:L3(heap@line)`；多跳局部绑定链 | `_alias_matches`、`_resolve_capacity` |
| T4 形参容量摘要 | `param_summary:C1` / `C1min(...)` / `param_summary_conflict:<reason>` | `_classify_copy` |

所有事实仍只做**标注**：lead 集合、顺序、计数不变；4/4 `exact` 保持。

## 2. T1 条件事实

### 2.1 输入 / 输出

输入：`if_statement` / `for_statement` / `while_statement` 的 condition AST。
输出：每条被登记的 `_Guard` 增加

- `polarity`：`"escape"`（`if (v >= C) return` 后使用）、`"inside_branch"`
  （`if (v < C) { ... }` 内使用）、`"loop_head"`（`for/while` 条件在体内成立）。
- `source`：`"if"` / `"loop"`。
- `conjunct_index` / `conjunct_total`：`&&` 链内序号与总数（单独比较时 1/1）。
- `counts()["condition_facts"]`：按 `polarity` 分桶的计数。

同时新增 `_FileFacts.unregistered_conditions`（结构化“为什么没登记”），
每条为 `(reason, function, line, detail)`，`reason` 固定枚举：

| `unregistered_reason` | 触发 |
|---|---|
| `disjunction` | 顶层或任一合取层出现 `||` |
| `goto_escape` | consequence 以 `goto` 逃逸 |
| `exception_path` | `setjmp/longjmp`、`abort` 等不可静态定界的逃逸 |
| `complex_condition` | 条件含函数调用/赋值/逗号表达式 |
| `else_branch` | 存在 `else`，取反条件不登记 |
| `unresolved_comparison` | 比较两侧无法归成“变量 vs 常量/符号” |
| `unscoped_escape` | `break/continue` 找不到包围循环 |

`counts()["unregistered_conditions"]` 按 `reason` 分桶。下游读“缺条件”时必须
先看该桶：有登记说明不可判定，**不得**当成无约束。

### 2.2 必须 `undetermined`（不登记）的边界

1. `||` 顶层析取：任一分支都可能成立，不产生上界 → 一律不登记（`_conjunctive_comparisons`
   已返回空；新增回归测试钉住）。
2. `goto` / `setjmp` / 异常路径：逃逸目标不可静态确定 → 不登记。`_ESCAPE_TYPES`
   中的 `goto_statement` 不再视为逃逸守卫。
3. `else` 分支：条件取反，本批不登记取反上界（不猜）。
4. 条件中含函数调用、赋值、逗号表达式 → 不登记。
5. 比较两侧都不可解析为“变量 vs 常量/符号” → 不登记（现有规则保持）。
6. 源码缺失/解析失败/截断 → 该文件所有 lead `capacity_unresolved`（现有 fail-closed）。

### 2.3 已知做不到

- 不做符号执行、不做区间抽象：`if (a < b && b <= c)` 只登记各自比较，不推导 `a < c`
  （除非其中一侧本就是容量符号且已通过别名证明）。
- 不做条件之间的路径合取（例如 `if (x) return; ... if (v >= C) return;` 之后
  `v < C` 成立，但 `x` 分支的约束不参与推导）。
- 不登记 `switch`/三元表达式的分支极性。

## 3. T2 同函数块支配

### 3.1 支持的近似（写死）

**只支持前向、单入口、词法块支配**，不建支配树。判定表（可执行）：

| CFG 形态 | 处置 |
|---|---|
| 使用点在 `if` 的 consequence / 循环体内，且文本上位于守卫之后 | 适用（`dominance_scope=branch`） |
| 使用点在 `else` 分支 | `undetermined`：该守卫不适用 |
| 使用点在守卫所在块的兄弟块/后续兄弟 `if` | `undetermined`：不借用 |
| 逃逸守卫为 `return`，使用点在同一函数任意后向位置 | 适用（`dominance_scope=function`） |
| 逃逸守卫为 `break/continue`，使用点在最近包围循环体内 | 适用（`dominance_scope=loop`） |
| 逃逸守卫为 `break/continue` 但找不到包围循环 | `undetermined`，记 `unscoped_escape` |
| `goto` / `setjmp/longjmp` 逃逸 | `undetermined`，不登记 |
| 使用点在守卫之前（行号更小） | `undetermined` |
| 守卫与使用之间对同一变量有写（循环内写按 `loop_start..loop_end` 豁免） | `undetermined`（`_guard_write_blocked`） |
| `switch` fallthrough / `do/while` 后置条件 / 递归栈 | `undetermined`：不在支持范围 |

- `inside_branch` / `loop_head` 守卫：使用行必须落在 `branch_start..branch_end`
  （`if` 的 consequence 或循环体）内；否则该守卫**不适用**。
  （AUD-24 的 `end_line = if.end` 会把 `else` 也算进去，本批修正为 branch 范围。）
- `escape` 守卫：`return` → 函数体结束；`break/continue` → 最近包围循环体结束。

### 3.2 反例（测试必须钉住）

1. `if (v < N) { a[v]; } else { a[v]; }`：`else` 中的使用**不得**判 bounded。
2. `if (x) { if (v >= N) break; } a[v];`：`break` 的作用域是循环体；循环外使用不得借用。
3. 两个兄弟 `if`：`if (v < N) {} if (x) { a[v]; }` 中第二个块不得借用第一个守卫。
4. `if (v >= N) goto fail; a[v];`：不登记，必须 unresolved。

### 3.3 已知做不到

- 不做循环迭代间的支配（`while` 内的守卫只在体内成立；对下一次迭代头不成立，
  除 `_recheck_loop` 已覆盖的“循环体首语句复检”）。
- 不做 `switch` fallthrough、`do/while` 后置条件、递归调用栈的支配。

## 4. T3 别名 L3（同对象可证）

### 4.1 只接受的机械证据

在 L0（文本相同）、L1（同函数单次局部绑定）、L2（一级形参 ↔ 全部同文件调用点一致）
之外，新增：

- **L3-array**：两侧都解析到**同一条数组声明**（file + 声明行 + 名字）。
- **L3-heap**：两侧都解析到**同一次 `malloc/calloc/realloc` 赋值点**
  （file + 调用行 + 目标末级名）。
- **L3-binding**：同函数内沿**多次**单次赋值链（深度 ≤ 3）落到同一终结点：
  同一局部绑定根、同一形参槽位、同一全局/成员路径。每一跳都必须满足
  “该变量在函数内恰有一次 `=` 写且无 `++/--/复合赋值`”。
- 形参槽位证明跨函数时，要求**全部同文件调用点**都解析到同一身份；任一调用点
  不同 → 不证明。

### 4.2 必须回落 `alias_absent`

- 只有末级成员名相同（`alias_absent:member_name_only`，AUD-24 语义保持）。
- 根不同、绑定链有多次写、有复合更新、调用点不一致或跨文件。
- 身份只能靠“路径看起来一样”但没有 L0/L1/L2/L3 证据。

### 4.3 已知做不到

- 不做跨文件调用图、不做字段敏感的堆形状分析、不做 `union` 字段互斥。
- `si->ci.numFolders` vs `ci->numFolders`（7z，rank 44 附近）若两条链终止于不同
  函数的形参槽位且调用点不一致，**必须**继续 `alias_absent`；本批不为此放宽。
- 多跳绑定只用于**容量解析**（`_resolve_capacity`），不用于放宽“末级同名”。

## 5. T4 跨函数形参容量摘要（多调用点）

### 5.1 策略与理由

对形参 `dst`（`_param_capacity`），枚举同文件全部调用点的第 `i` 个实参：

| 情形 | 结果 | 理由 |
|---|---|---|
| 全部调用点解析成功且数值相同 | `C1(N calls)` | AUD-24 行为保持 |
| 全部为数值但不同 | 取**最小值**，`C1min(N calls; v1,v2,...)` | 上界语义：容量摘要必须对每个调用点都成立；最小值是唯一同时 ≤ 所有站点的上界，取最大值会不成立 |
| 全部为同一符号 | 该符号 | 同一对象/同一长度参数，等价容量 |
| 数值与符号混合、或符号不同 | 拒绝：`param_summary_conflict:mixed_symbol_and_value` / `:distinct_symbols` | 无证据能排序 `symbol` 与 `literal`，取 min 会无根据地忽略符号站点 |
| 任一调用点解析失败/偏移非常量 | 拒绝：`param_summary_unavailable:<reason>` | fail-closed：不能因部分站点成功就声称全体成立 |

常量偏移：`dst + k` 且 `k` 为可求值整数 → 容量减 `k`（数值型）；符号容量带偏移 →
拒绝（无法表达 `sym - k` 的上界）。

### 5.2 为什么是“全数值取 min”（含反例）

反例 A（取 max 会不成立）：同一被调函数 `copy(uint8_t *dst, int n)` 的两个调用点
分别传 `uint8_t a[4]` / `uint8_t b[8]`；若取 max=8，则站点 A 中 `n=6` 时
`memcpy(dst, src, 6)` 会越过 `a[4]`，判定不成立。取 min=4 时对两个站点都成立，
是唯一可靠的无条件上界。

反例 B（拒绝混用是保守而非“误杀”）：
`copy(linear_buf[4])` 与 `copy(filtered_buf)`（`filtered_buf` 容量是符号
`window_size`）。单看站点 B 可能“真实 bounded”，但形参级摘要必须对全体站点成立；
在未做“按站点代入长度”的配对检查前，取 min 会忽略符号站点，属于无证据放宽。
因此本批选择拒绝（`param_summary_conflict:mixed_symbol_and_value`），并在报告中
把它列为已知 false-negative 边界，等后续实现逐站点长度代入再消解。

### 5.3 已知做不到

- 不做逐调用点的“长度也按站点代入”配对证明。rar5 `circular_memcpy`（rank 10–12）
  的调用点同时含 `linear_buf[4]` 与 `filtered_buf`（符号容量）→ 按上表拒绝，
  仍为 `param_summary_conflict`，不得判 bounded。
- 不做递归形参摘要、不做跨文件调用点。

## 6. 判定顺序（不改变三态契约）

- index sink：常量下标 → 位移/掩码/取模 → 位宽 → 显式比较（T1/T2 作用域）→
  生产点夹紧（T3 别名）→ unresolved。
- copy sink：目标容量（数组/堆/T3 多跳别名/形参摘要 T4）→ 长度常量 →
  长度与容量同源 → B2 → B1 → 显式比较 → unresolved。
- `violatible` 仍只在“容量已知 + 常量下标/长度越界”出现。

## 7. 报告与验收

1. 三态前后对比（libarchive 89/280/0 对照），并单列：
   - 新增可证 bounded 条数；
   - 由 bounded 回落 unresolved 条数（逐条给原因）。
2. 每条 lead 判定可用“声明行 + 容量事实 + 约束事实 + 别名事实”四段回查
   （`capacity_note` 必须含相应 `alias:L*` / `guard ... at line` / `capacity ...`）。
3. 4/4 `exact`；lead 集 369/73/27/47/43 逐条不变（测试断言）。
4. `tests/research`、`tests/architecture` 全量通过，报通过数与跳过项。
5. 基线耗时对照 340.77 s。

## 8. 红线

不改 `taint.py`；不动 `cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`；
不联网/装包；不 amend、不 `-A/-u`；提交前贴 staged 清单。时间盒 150 分钟。
