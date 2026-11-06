# AUD-23 容量/分配事实 — 规格

日期：2026-11-06　分支：`baseline-2026-11-02`
前置：AUD-21 分诊（`.trae/specs/AUD-21-taint-read-triage/spec.md`）、AUD-22 排序（`.trae/specs/AUD-22-taint-lead-ranking/spec.md`）。
本批：1,039 条代表路径 / 369 个 lead 位置（`results_aud22/libarchive-03b4260-baseline.json`）。

## 1. 目标与边界

AUD-22 的结论是“排序在现有事实面上到头了”，其否决的 (a) 支配/夹紧与 (b) 容量同源都缺同一类事实：**对象容量与下标约束**。

本任务只做**标注**，不做抑制、不做删除、不改排序键：

- 每个 lead 位置额外得到三态 `capacity_proven_bounded` / `capacity_unresolved` / `capacity_violatible`，以及依据类别。
- **`capacity_proven_bounded` 只是统计与标注**：lead 位置集合、路径集合、顺序、`exact` 判定全部保持不变。
- 事实必须**从源码文本静态复算**，不得依赖运行时、模型、网络或人工名单。
- 不碰 `taint.py`（`budget_exhausted ⇒ paths==()`、`truncated`、`TaintCaps` 一字不动）。

## 2. 三类事实能建到什么程度（先判事实，再实现）

解析基础：本地 `tree_sitter_c`（`src/vulnagent/analyzers/source/parser/native_parser.py` 已用同一语法），只读源文件字节；不做编译、不执行目标。

| 事实族 | 已能建 | 建不到的部分与原因 |
|---|---|---|
| **F1 数组容量** | `declaration` / `field_declaration` 里的 `array_declarator`，逐维取 `size` 表达式；常量求值器支持十进制/十六进制/八进制、`+ - * / <<`、括号、`#define` 常量、已解析的数组名；二维逐维记录。`1 << 10` 得 1024，`16 + 2` 得 18。 | `sizeof(...)`、含 `->` 的数量表达式、依赖结构体定义的表达式一律 `expr + unresolved`；不做预处理器求值（宏函数、条件编译）；指针参数没有容量。 |
| **F2 堆容量** | `assignment_expression` / `init_declarator` 右值为 `malloc/calloc/realloc`，记录分配点、目标对象（最后一级成员名或局部变量名）、各实参文本；`calloc(n, sizeof(T))` 合成为 `n * sizeof(T)` 并把 `n` 记为容量符号；`malloc(n * A)` 在两者皆常量时合成值。 | `sizeof(T)` 不解析成字节数（缺完整 `typedef`/结构体布局/对齐），因此只保留表达式；`realloc` 之后的容量变更点单独记录、不并入原分配；跨函数包装（`alloc_buffer()`）没有容量；别名（`p = q->arr`）不追踪。 |
| **F3 下标约束** | (i) 变量声明的**精确位宽**（仅 `(u)int8/16/32/64_t`、`_Bool`；`int`/`long`/`size_t` 只保证最小宽度，不记上界）；(ii) 同一函数内、使用点之前的 `if` 显式比较（`v < C` 正向包裹；`v >= C` 逃逸式前导检查），记录变量、算子、界表达式、界值、行区间、逃逸与否。 | 完整支配树、分支极性合并、循环不变量、跨函数条件传播都没有；`control_flow_summary` 仍只有 `node_count/edge_count`，`TaintStep` 仍无 condition。 |

### 2.1 AUD-22 两个否决项的消解程度

| AUD-22 否决 | 本任务能消解到哪 | 仍缺什么 |
|---|---|---|
| (a) dominance/夹紧 | **部分消解**：登记“同一函数、同一块内、使用点之前”的显式比较（前导逃逸式 + 正向包裹），并把它绑定到对象容量符号。不做完整支配树。 | 跨块/跨函数的必经关系；`else` 分支极性的合并；循环回边上的不变量。 |
| (b) capacity_aligned | **部分消解**：建立“对象 / 分配点 / 容量表达式 / 使用点约束表达式”四元绑定，符号等价按**文本 + 末级成员名**判定（同名成员视为同一符号，并记录匹配级别 `exact_text` / `member_name`）。 | 真正的别名/符号等价（`zip->si.ci.folders` 与 `read_CodersInfo` 里的 `ci->folders` 只靠末级成员名 `folders` 对齐）；跨调用的参数映射。 |

绑定级别写入每条 lead 的 `capacity_note`，不允许把 `member_name` 级匹配说成“同一对象已证明”。

## 3. 判定定义

### 3.1 三态

```text
capacity_proven_bounded  容量上界 < 对象容量，且依据属于 {declaration_capacity, width_bound, explicit_comparison, heap_capacity}
capacity_violatible      已知对象容量，下标/长度是常量且 ≥ 容量（或显式比较允许 == 容量）
capacity_unresolved      没有可用容量事实，或容量表达式 unresolved，或不是下标/拷贝目标 sink
```

`capacity_violatible` 是“静态已知越界”，不是漏洞判定；它同样不改路径。

### 3.2 依据类别（写死，不自由文本）

| `capacity_evidence` | 含义 |
|---|---|
| `declaration_capacity` | 对象是带常量容量的数组声明，下标/长度是常量或 `sizeof` 同型 |
| `heap_capacity` | 对象来自 `malloc/calloc/realloc`，且长度表达式与分配表达式同源（文本相同） |
| `width_bound` | 下标变量的上界由精确整数位宽（及右移/掩码）推出 |
| `explicit_comparison` | 使用点或生产点的显式比较给出上界，且界符号与容量符号同源 |
| `not_index_sink` | 该 sink 不是下标读/写或拷贝目标，容量问题不适用 |
| `none` | 无任何可用事实 |

### 3.3 判定顺序（下标 sink）

1. 从 `SinkRef.field` 取 `base[index]`（本批 284/284 下标 lead 均为该形状；非该形状直接 `unresolved`）。
2. 解析 `base` 的末级对象名（`zip->si.ci.folders` → `folders`）与 `index` 文本。
3. 取容量：同函数局部数组声明优先 → 同文件结构体字段数组 → 同文件堆分配点。
4. 判下标：
   - 常量 `k`：有容量值时 `0 <= k < C` → `bounded(declaration_capacity)`；`k >= C` → `violatible`；容量表达式未求值 → `unresolved`。
   - 标识符 `v`：
     - 若 `v` 在函数内有定义式 `v = w >> S` / `v = w & M` / `v = w % M`，且 `w` 有精确位宽、`S`/`M` 可复算（`S` 取所有常量取值的最小值）→ 上界 `2^(W-S)-1` / `M` / `M-1`；小于容量 → `bounded(width_bound)`。
     - 若 `v` 本身有精确位宽且 `2^W-1 < C` → `bounded(width_bound)`。
     - 使用点存在前导/包裹比较 `v < G`（或 `v >= G` 逃逸），且 `G` 与容量符号同源（`exact_text`/`member_name`）→ `bounded(explicit_comparison)`。
     - 否则 `unresolved`。
   - 成员路径（`a->b.c`）：查**生产点**（同文件对该成员的赋值）。全部生产点满足以下之一才 `bounded(explicit_comparison, site=producer)`：赋值为受前导逃逸式比较夹紧的符号；或赋值为负哨兵且紧接 `continue`/`return`（记为 `sentinel_exit`，单独计数）。任一生产点无界 → `unresolved`。
   - `v + k` / `v - k`（k 常量）：在上界上做常量偏移后与容量比较，依据沿用 `v` 的依据。
5. 无法取到容量或下标无法解析 → `unresolved`。

### 3.4 判定顺序（`memcpy_dst` / `str_write` 目标）

1. 取该行调用 `memcpy/memmove/strcpy/strncpy/sprintf/snprintf` 的目标实参与长度实参。
2. 取目标容量：数组声明（`&x` / `x.arr` / `x->arr`）→ 堆分配点（同函数、目标同名）→ 参数类型 `T*` 且长度为 `sizeof(T)`（按“一个对象”记，`evidence=declaration_capacity`）。
3. 长度判定：常量（含 `sizeof(一个对象类型)`）、与分配表达式同源、紧邻前导比较 `len <= C`（界与容量同源）、`len = min(a, C)`，命中即 `bounded`；其余 `unresolved`。
4. 常数长度 ≥ 容量 → `violatible`；其余 `unresolved`。

## 4. 数据与接线

- 新模块 `src/vulnagent/research/capacity_facts.py`：`build_capacity_facts(source_dir, files) -> CapacityFactIndex`，只读、确定性、有界（`MAX_CAPACITY_FILES=64`、`MAX_CAPACITY_FACTS_PER_FILE=8192`、单文件 AST 节点上限复用 `_MAX_AST_NODES`）。
- `TriageLead` 增加字段：`capacity_state`、`capacity_evidence`、`capacity_object`、`capacity_expr`、`capacity_note`（全部有默认值，不影响既有构造）。
- `TriageReport` 增加 `capacity` 摘要块：三态计数、依据计数、生产点哨兵排除数、事实族计数、`facts_digest`、`status`。
- `triage_taint_paths(summary, *, capacity_index=None)`：传入索引则标注；未传则所有 lead 标 `unresolved`（fail-closed，不伪造）。
- `automation/discovery._record_taint_stage` 传入源目录（新增可选参数，缺省不标注）。
- `experiments/taint_recall_eval.py` 用 `cfg["source_dir"]` 建索引并传入。

## 5. 必报数字

1. 369 个位置三态分布；按依据分类计数。
2. `rar5.c:2882`（`table->quick_len[code]`）必须 `capacity_proven_bounded` + `width_bound`。
3. `7z.c:3869`（`folderIndex`）必须 `capacity_proven_bounded` + `explicit_comparison(producer)`。
4. 4 个已确认案例 `exact` 仍 4/4；并用测试断言 lead 位置集合与 AUD-22 完全一致。
5. AUD-22 前 12 条逐条是否被自动标注（N=12，逐条写依据或缺失事实）。
6. 基线耗时变化（同机同命令，AUD-22 vs AUD-23）。

## 6. 交付

- `.trae/specs/AUD-23-capacity-facts/{spec,tasks,checklist,progress}.md`（先于实现）。
- `src/vulnagent/research/capacity_facts.py` + `taint_triage.py` 标注 + `discovery.py` 接线 + 定向测试。
- `artifacts/taint_recall_2026-11-05/report_aud23.md`、`results_aud23/*.json`。
- 提交：代码与文档/产物分开，显式路径，提交前贴 `git diff --cached --name-only`。

## 7. 红线

不 pull / 不联网 / 不装包；不改 `taint.py` 的 fail-closed 语义；不碰 `src/vulnagent/cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`；不 amend、不 `git add -A/-u`；不暂存他人未提交文件；每个数字可回查 JSON。
