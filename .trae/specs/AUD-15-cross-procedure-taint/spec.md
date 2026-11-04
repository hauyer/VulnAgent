# AUD-15 跨过程污点（纯 Python，零新依赖）Spec

> 状态：**仅规格，未实施，未改任何代码**。
> 范围：在研究主链（`research/` + `automation/discovery.py`）把"函数级可达"扩展为"跨过程 source→sink 数据流候选"。
> 硬约束：零新依赖（不引 Joern/Soot/tree-sitter 新语言包/pycparser 新用途）；纯 Python + 现有 `ProgramIndex`；不改 `verification/` 判定；不做 git 写操作；不跑 Docker；不跑全量 pytest。
> 本文所有现状描述均带 `文件:行号`；所有未来行为均对应 `tasks.md` 中的可执行断言。

## 0. 结论摘要

- 现状断点：可达性只走**函数名**（`reachability.py:61-80`），跨过程参数绑定只存在于"已解析入口路径"上的**单向后向链**（`program_index.py:1820-1930`），且这条链一旦遇到非单标识符实参、多次赋值、无支配关系就整体放弃（`program_index.py:1864-1866`、`1890-1892`、`1903-1905`）。`bounded_propagation.py:196-198` 明确写着"数据流越过函数边界**不做**声明"。因此从"函数可达"到"跨函数数据流"的断点，就落在 `bounded_propagation.py:188-199` 这条 `call_argument` 事实：它只记录"实参到达被调方"，从不把实参绑定到被调方的形参位置，也从不把被调方体内传播结果回传给调用方。
- 方案核心：在索引阶段（`program_index.py:2862-3015`，即 `source_facts` 被清空前）一次性构建**函数摘要表**（形参→返回值/出参/内部 sink 的污点映射），再以入口 source 为起点做有界前向传播，逐调用点代入摘要；复用 `reachable_function_names` 做函数剪枝，复用既有 CFG 支配检查做内过程路径可行性过滤。
- 爆炸控制：函数数、每函数步数、摘要深度、每源路径数、总路径数、全局流条数全部硬上限；任一上限命中即 `status="budget_exhausted"` + `reason="taint_budget_exhausted:<counter>"`，**绝不**退化成空结果。
- 验收：3 层合成 C 工程必须报 source→write-sink；仅函数可达但无数据流的样例必须报 `no_path`（不是 `path_found`）；预算耗尽必须报 `budget_exhausted`（不是 `no_path`）。
- 最大风险：`ProgramIndex.source_facts` 在 `index_from_ingest_and_map` 末尾被清空（`program_index.py:3011-3015`），只在索引阶段有 16 个预计算 `semantic_contexts`（`program_index.py:3003-3015`）。如果污点模块晚于该点启动、且拿不到 `ProgramMap`，就只能返回 `unavailable`，功能等于没接。

---

## 1. 现状取证

### 1.1 现有静态分析链（按真实调用顺序）

| 阶段 | 位置 | 真实能力 | 边界 |
|---|---|---|---|
| 源码事实 | `analyzers/source/parser/native_parser.py:579-700` | tree-sitter 产出 `call` / `assignment` / `condition` / `index` / `pointer_dereference` / `array_declaration` facts（`579-674`），`call` 含 `arguments`/`argument_identifiers`/`assigned_to`（`597-613`） | **无 `return` fact**（`382` 只把 `return_statement` 当作 CFG 语句）；LHS 数组写/结构体字段写的目标结构缺失（`_assignment` 的 `index_expressions` 是对 **右值** 求的，`712-720`） |
| ProgramMap | `research/program_model.py:301-321` | `symbols`（305）、`call_graph`（306）、`entry_points`（307）、`lifecycle_facts`（312）、`call_facts`（313）；CFG facts 由 `636-747` 转换 | 图是函数名粒度，边不带实参 |
| 调用点 | `research/call_site.py:40-66`（`CallSiteRef`）、`104-246` | 稳定 `site_id`、`file/line/column`、`arg_range`（`161`）；无 AST 时降级为 `unresolved`（`199-246`） | `arg_range` 只给区间，不给"实参表达式→被调形参位置"的绑定；绑定逻辑在 `program_index.py` 里另写 |
| 索引 | `research/program_index.py:1191-1237`（`SourceFunctionRange`/`ProgramIndex`） | `function_ranges`（1223）、`source_facts`（1228）、`semantic_contexts`（1232）、`reachability`（1237）；`source_facts` 实际来自 `program_map.call_facts`（`2955`），而 `call_facts` 保留**全量** native facts（`program_model.py:648-669`）与 `parameter` facts（`684-698`） | `source_facts` 在 `3011-3013` 被清空；`semantic_contexts` 只预算 16 条（`3003-3015`） |
| 内过程语义上下文 | `program_index.py:1304-1306`（入口）、`346-464`（CFG 支配）、`540-596`（有界标识符/字节指针）、`832-865`（输入范围投影） | 同文件同函数的赋值支配、字面量下标、入口参数来源、"输入长度"比较 | 显式声明"不是 taint / 不是路径敏感证明"（`1309-1313`、`844-847`） |
| 跨过程参数链（**唯一已有**） | `program_index.py:1810-1930` | 沿 `entry_to_callsite_path` **反向**回溯：形参位置（`1831-1832`）→ 唯一调用点（`1835-1848`）→ 唯一前置赋值（`1874-1892`）→ CFG 支配（`1903-1905`），产出 `call_argument_bindings`（`1851-1863`） | 一旦实参不是单个标识符就放弃（`1850`、`1864-1866`）；多次前置赋值放弃（`1890-1892`）；赋值源无法解析放弃（`1928-1929`）；入口路径深度 >8 放弃（`1815`，`866`）；**不产出可被其他调用方复用的摘要** |
| 有界传播事实 | `research/bounded_propagation.py:139-257` | `assignment_flow` / `call_argument` / `length_relation` / `lifecycle_adjacent` 四条内过程事实 | `188-199` 记录"实参→被调名"，**`196-198` 原文**："data-flow beyond the boundary is NOT claimed"；上限 200（`248-257`），无跨函数组合 |
| 可达性 | `research/reachability.py:61-80` | 从 `entry_points` 出发对 `call_graph` 做名字 BFS；`reachable_chains` 仅按名字枚举（83-133）；分类只产出 `reachable`/`unknown`（136-175，`unknown` 永不等于不可达） | 完全无数据流、无实参、无返回值 |
| Sink 目录 | `research/sink_catalog.py:37-54` | 16 个危险调用，`kind ∈ {str_write, memcpy, fmt, alloc, free}`，带 `arg_index` | 按**函数符号名**匹配（`67-81`），不是 callsite；无 exec/路径/权限族；无"写侧"分层 |
| 假设生成 | `research/hypothesis_generator.py:80-132` | 每个 callsite 一条 `Hypothesis`；`reach_chain=(enclosing_symbol, resolved_callee)`（`112`） | `DANGEROUS` 只有 7 个名字（`54-56`）；CWE 由名字表决定（`152-158`）；`reach_chain` 是名字序列，不是数据流 |
| 预执行假设集 | `hypothesis_generator.py:535-691` | 排序：路径已解析 > 可达 sink > 直接入口 > 未解析（`575-584`）；`reach_chain` 来自 `entry_to_callsite_path`（`592-596`）；`reachability_status` 只有 `reachable/unknown`（`638-642`） | 无 source、无 sink tier、无数据流距离 |
| 主链消费 | `automation/discovery.py:5032-5039`（建索引+`ensure_reachability`）、`5062-5070`（reachability stage）、`5072-5087`（预执行假设集）、`12109`/`12979`（`semantic_context_for_callsite`） | 索引、可达性、假设、callsite 语义都已在主链 | 没有污点 stage/evidence；`semantic_context_for_callsite` 每次都会检查 `parser == "tree_sitter"` 与 `source_facts`（`1369-1375`），索引末尾清空后大范围重算不可用 |

### 1.2 与 Python 侧既有跨过程污点的关系（避免重复实现）

- Python 语言已有真正的跨过程摘要：`analyzers/source/audit/auditor.py:229-270` 收集 `FunctionSummary`（`200-211` 存表），`326-328` 在调用点命中摘要，`375-404` 代入摘要，`390-419` 实参↔形参对齐；测试 `tests/source_audit/test_interprocedural_taint.py:66`（三层链）、`:107`（返回值传播）、`:170`（跨文件）、`:83`/`:195`（负向与守卫）。**它只处理 Python AST，不处理 C/C++**。
- `analyzers/source/taint_tracker.py:21-49` 是**名字级**占位实现（`DEFAULT_SOURCES`/`DEFAULT_SINKS` 都是函数名字符串，`24-25`；`track` 只沿 `call_graph` 找名字，`31-49`），唯一消费者是 `tests/unit/test_taint_tracker.py`。本轮不复制它，也不把它当跨过程能力；处置见 §8 D-3。
- 结论：AUD-15 必须**新建** C/C++ 跨过程摘要，但摘要语义对齐 Python 侧（形参→返回值/出参/内部 sink），且不得再写第三份"名字级 taint"；A1/A3/A9 的样例形状直接对齐 Python 侧已有测试（三层链、负向、跨文件）。

### 1.3 现状能力与课程缺口的因果链（不用百分比表述）

- `sink_catalog.py:37-54` 与 `hypothesis_generator.py:54-56` 的危险面以"字符串写/内存拷贝"为主，没有"越界写-数组下标/结构体字段"、"free 后使用"、"命令执行"这三类高价值族。
- 既有 5 个真实案例均为只读越界（CWE-125），而报告/台账只按 `verification/` 的结果计数（`docs/current/status.md:9` 记录课程硬指标 0/10）。只读类无论多少条都不会变成高危写/执行类，因此**在不扩 sink 族、不做数据流的前提下，静态侧结构上无法产出可计分候选**。这是本规格的直接动机，但结论仍只由 `verification/` 给出。

---

## 2. 设计

### 2.1 总体形态（单一新增模块 + 索引期计算）

新增 `src/vulnagent/research/taint.py`（纯 Python，无新依赖），只做四件事：

1. `build_taint_summary(program_map, index, *, caps) -> TaintSummary`：在索引阶段（`program_index.py:2974` 之后、`2975` 的"无 program_map 提前返回"之前）一次性构建摘要 + 路径，此时 `source_facts` 尚未被清空（清空发生在 `3011-3015`）。
2. `ensure_taint(index, *, program_map=None, sinks=None, caps=None) -> ProgramIndex`：与 `ensure_reachability`（`program_index.py:2828-2859`）同构的缓存入口，校验 `taint_digest`。
3. 摘要 DTO 与固定词汇（§3）。
4. 与假设层/报告层的纯投影函数（不改判定）。

调用关系：

```text
build_sync_program_index (program_facts.py:295-358)
  └─ index_from_ingest_and_map (program_index.py:2862-3015)
       ├─ _summarize_index(reachability)          ← 既有
       └─ build_taint_summary(program_map, index) ← 新增（source_facts 清空前）
automation/discovery.py:5039  ensure_reachability(...)          ← 既有
automation/discovery.py:5039  ensure_taint(...)（紧随其后）      ← 新增（缓存命中）
automation/discovery.py:5065  _record_reachability_stage(...)    ← 既有
automation/discovery.py:5071  taint stage（在假设集之前）         ← 新增
automation/discovery.py:5078  build_pre_execution_hypothesis_set(..., taint=...)
```

### 2.2 Source 建模

在 `taint.py` 里用固定表 + 现有参数事实（`parameter` facts，`program_model.py:684-698`；它们随 `call_facts` 进入 `source_facts`，`program_index.py:2955`）；入口参数来源复用 `program_index.py:1707-1751`：

| source kind | 判定依据（可测试） | 污点落点 | 置信度 |
|---|---|---|---|
| `entry_param_buffer` | 函数在 `ProgramIndex.declared_entries`（`program_index.py:1217`）/ `entry_api_names`（`1240-1242`）且形参声明匹配 `const uint8_t *` / `const char *` / `char *` / `uint8_t *` / `unsigned char *` / `const void *`（复用 `_is_bounded_byte_pointer`，`578-596`） | 该形参名 | high |
| `entry_param_length` | 同一函数存在 `entry_param_buffer` 形参，且另一个形参声明为 `size_t/int/unsigned/uint32_t/uint64_t` 并紧跟其后 | 该长度形参名 | high |
| `argv` | 入口函数名为 `main` 且存在 `argv` 形参 | `argv`/`argv[i]` | high |
| `read_return_bytes` | 调用名 ∈ `{fgets, gets}`（返回值即输入缓冲区指针） | 赋值目标 | high |
| `out_param_fill` | 固定映射：`fread→0`、`read→1`、`recv→1`、`recvfrom→1`、`fgets→0`、`getline→0`（第 2 参为长度出参）、`archive_read_data→1`、`archive_read_data_block→1` | 该实参标识符（调用后置污点） | high |
| `length_return` | `read/recv/recvfrom/fread` 的返回值（字节数，不是数据本体） | 赋值目标，作为长度污点（CWE-190） | medium |
| `archive_api_return` | 返回值为指针/缓冲区的 `archive_read_*`、`archive_entry_*` getter（`archive_entry_pathname`、`archive_entry_size`、`archive_entry_filetype`） | 赋值目标 | medium |
| `getenv` | 调用名 `getenv` | 赋值目标 | low（`trust_level="environment"`） |

`TaintSource` 必须记录 `callsite_id`（`call_site.py:40-66`）或 `(function,file,line)` 之一，二者都没有时该 source 记为 `unknown`，不可作为路径起点。

### 2.3 Sink 分层建模

`SinkTier` 固定四档，**按危险程度排序**：`write` > `exec` > `leak` > `read`。`sink_catalog.py:25-33` 的 `Sink` 增加 `tier: str = "write"`、`subtype: str = ""`、`danger_arg_index: int | None = None`、`pattern: str = "call"`，既有 16 条（`37-54`）**位置与顺序不变**（`localized_candidates.py:72` 用 `enumerate` 顺序给分值 `0.45+0.1*i`，追加在尾部只让新条目落在 1.0 上限，不改变既有 16 条分值）。

> 注意 `Sink.arg_index`（`sink_catalog.py:27-31`）是"长度/缓冲区实参"，语义按 kind 不同（`memcpy` 的 2 是长度、`strcpy` 的 0 是目标），**不能**直接当作危险实参索引。污点侧必须用新增的 `danger_arg_index` 显式声明危险实参：`memcpy/memmove/bcopy` 目标=0、源=1；`str_write` 目标=0；`system/popen/exec*` 命令=0（`exec*` 每个实参都算）；`chmod/chown` 路径=0；`printf` 族格式=0/1；`free` 目标=0。

既有 16 条的 tier 归属必须逐条显式（若依赖默认值 `tier="write"`，`printf/fprintf` 会被误纳入 lead 面）：

| kind | 既有条目（`sink_catalog.py:38-53`，共 16 条） | tier | 备注 |
|---|---|---|---|
| `str_write` | `strcpy/strcat/sprintf/vsprintf/gets/scanf/sscanf` | `write` | 全部既有；`vsprintf/gets/scanf/sscanf` 原本不在 lead 面，派生后进入 |
| `memcpy` | `memcpy/memmove/bcopy` | `write` | 全部既有；`bcopy` 原本不在 lead 面，派生后进入 |
| `fmt` | `printf/fprintf` | `leak` | **不进入** lead 面（避免与 exec/write 抢 8 条假设额度） |
| `alloc` | `malloc/calloc/realloc` | `write` | 全部既有；`calloc/realloc` 原本不在 lead 面，派生后进入 |
| `free` | `free` | `write` | `subtype="free_operation"`；只有后续存在 `p->f`/`*p` 访问时才产出 `use_after_free`，单独 `free` 不产路径 |

lead 面派生规则（可测试、无歧义）：

```python
DANGEROUS = {"strcpy", "strcat", "sprintf", "memcpy", "memmove", "free", "malloc"} \
          | {s.name for s in DANGEROUS_SINKS if s.tier in {"write", "exec"}}
```

该规则**只增不减**：既有 7 个名字必须仍被命中（断言 `DANGEROUS ⊇ 原 7 名`）；派生新增的 7 个名字必须逐条可枚举，且全部是 `DANGEROUS_SINKS` 里**已存在**的条目：`vsprintf`、`gets`、`scanf`、`sscanf`、`bcopy`、`calloc`、`realloc`；`printf/fprintf` 不出现。catalog 侧只允许追加 exec/权限/路径/泄露族（`system/popen/exec*/chmod/chown/fopen/open/...`、`vfprintf/syslog`），**不新增任何 write 族条目**。

**write（可计分高危）**

| 子类 | 触发形状 | 判据 | CWE |
|---|---|---|---|
| `memcpy_dst` | `memcpy/memmove/bcopy` 的目标实参被污染，或**长度实参**被污染且目标是 `array_declaration`（`native_parser.py:662-674`）带字面量大小的局部数组 | 调用名 + `danger_arg_index` 0/2 污点 + 目标大小可证 | CWE-787/CWE-119 |
| `str_write` | `strcpy/strcat/sprintf/vsprintf/scanf/sscanf` 的目标实参被污染 | 既有 `kind=str_write`（`sink_catalog.py:38-44`）+ `danger_arg_index`（`strcpy/strcat/sprintf/vsprintf`=0；`scanf/sscanf` 为格式串之后的每个输出实参） | CWE-120/121/122/787 |
| `array_index_write` | 赋值语句 LHS 是下标写（`buf[i] = tainted`）且下标或右值被污染 | 需要 T1 新增 LHS 目标结构 | CWE-787/CWE-124 |
| `struct_field_write` | 赋值 LHS 是 `s->f` / `s.f` 且右值被污染，或 `s` 被污染后写 `*s` | 需要 T1 新增字段目标结构 | CWE-787 |
| `use_after_free` | 同一函数内 `free(p)`（`sink_catalog.py:53` 既有 `kind=free`）之后出现 `p->f`/`*p` 写或读 | 行序 + 生命周期事实（`program_model.py:312`） | CWE-416（跨函数 UAF 本轮不建模，记 `unknown`） |
| `double_free` | 同一函数/同一入口路径内 `free(p)` 出现两次 | 行序 + 同名指针 | CWE-415 |

**exec（可计分高危）**

| 子类 | 调用 | 判据 | CWE |
|---|---|---|---|
| `command_exec` | `system`, `popen`, `execl/execlp/execle/execv/execvp/execve` | 对应实参被污染 | CWE-78 |
| `path_traversal` | `fopen/open/unlink/rename/remove/chdir` | 路径实参被污染 | CWE-22 |
| `privilege_change` | `chmod/fchmod/chown/fchown` | 路径/模式实参被污染 | CWE-732/CWE-59 |

**leak（信息泄露）**：`printf/fprintf/vfprintf/syslog` 格式串实参被污染（CWE-134）。

> 路径拼接不单独成 sink：`strcat/snprintf` 只贡献 `write` 传播步；拼接结果若进入 `system` 记为 `command_exec`（CWE-78），进入 `fopen/open/...` 记为 `path_traversal`（CWE-22）。同一 callsite 可同时有 `write` 与 `exec` 两档，`primary_tier` 取 `exec`。

**read（只读，课程不计分）**：`buf[i]` 读且 `i` 被污染、`*p` 读且 `p` 被污染、`memcpy` 的 **src** 实参被污染（dst 与长度均干净）→ CWE-125。该档保留是为了**显式分桶**，让只读结果不再冒充高危；报告与台账必须单列 `read`。

> `memcpy` 写侧判定要求目标大小可证（`array_declaration` 字面量）；目标为 `malloc` 指针、大小来自参数/全局、或目标无法定位时，该 callsite 记 `unknown`，**不得**硬判 `write`，也不得因"没判 write"就记 `no_path`。

分层规则：一个 callsite 可同时命中多档，取**最高档**为 `primary_tier`，其余进 `secondary_tiers`；排序/展示用 `primary_tier`，**不得**因低档而丢弃候选。

### 2.4 传播规则

基于现有 fact（`native_parser.py:579-700`）+ T1 补齐的两类结构：

| 规则 | 输入 fact | 传播 | 备注 |
|---|---|---|---|
| 赋值 | `assignment.expression_identifiers`（`718`） | 表达式内任一标识符污 ⇒ `targets` 全污 | 与 `bounded_propagation.py:153-167` 语义一致 |
| 算术/位运算 | 同上 | 污点保持（不做值域） | 整数污点驱动 `CWE-190` 长度 |
| 调用结果 | `call.assigned_to`（`610`）+ 被调摘要 | 摘要声明"形参 i→返回值"且实参 i 污 ⇒ 赋值目标污 | 无摘要且非 source ⇒ `external_unknown` |
| 出参 | 摘要"形参 i→出参 j" | 调用后实参 j 所在标识符污 | 以 fact `line` 排序近似执行序（`native_parser.py:693-700`） |
| 结构体字段写 | T1 `write_targets`：`{base, field_path, index}` | 右值污 ⇒ 字段路径污 | `s->f` 与 `s.f` 分别记录 |
| 结构体字段读 | `pointer_dereference.expression`（`650-661`） | base/field 污 ⇒ 读取值污 | 粗粒度：整结构污点近似 |
| 指针解引用读 | `pointer_dereference`（`650-661`） | `*p` 且 p 污 ⇒ 值污 | |
| 数组下标写/读 | T1 `write_targets` / `index` fact（`634-649`） | 下标污 ⇒ `array_index_write`/`read` | |
| 全局变量 | 赋值 target 不属于当前函数形参（`parameter` facts）或数组声明（`array_declaration`），且**同名 target 在 ≥2 个不同函数的 facts 中作为写目标** | 记 `via_global=true`，跨函数传播 | 无局部标量声明 fact，故用"跨函数出现"判定全局；置信度 medium，受 `max_global_flows` 限制 |
| 递归 | SCC 内回边 | 两轮不动点；未收敛 ⇒ `partial` + `recursive_incomplete` | 不猜 |
| 显式转换 | `expression` 文本含 `(type)` | 污点**不**被清除 | 与 AUD-01 type_origin 语义一致：cast 不洗白 |
| 比较/守卫 | `condition.comparisons`（`621-632`） | 只记 `guard_observed`，**不清除**污点 | 默认无 sanitizer 白名单，避免假阴性 |

### 2.5 函数摘要与增量缓存

```python
FunctionSummary(
    function, file, file_hash,
    param_to_return: tuple[(param_pos, return_shape)],   # value | pointee | field
    param_to_out: tuple[(param_pos, arg_pos, shape)],
    param_to_sinks: tuple[(param_pos, sink_callsite_id, tier)],
    source_to_return: tuple[(source_kind, return_shape)],
    direct_sinks: tuple[sink_callsite_id],
    completeness: "complete" | "partial" | "unknown",
    reasons: tuple[str, ...],
)
```

- **计算顺序**：对 `call_graph` 中"被 `reachable_function_names(pm)` 命中"的函数子图（`reachability.py:61-80`）做 Tarjan SCC 缩点，自底向上；同 SCC 内两轮不动点。
- **复用**：形参位置来自 `parameter.parameter_position`（`program_model.py:684-692`）；调用实参绑定沿用 `program_index.py:1835-1848` 的"唯一调用点 + 位置索引"判定，但**不再要求**入口路径形态（`1810-1816`），因此结果可被多个调用方复用。
- **增量缓存**：`ProgramIndex` 增加 `taint: TaintSummary | None`（与 `reachability`，`program_index.py:1237`，同构）；`ensure_taint` 在 `taint_digest` 相等时直接返回，否则重算；无 `program_map` 时返回 `status="unavailable"`（与 `_summarize_index` 的 `2810-2818` 同构）。
- **`taint_digest`**（必须显式定义，因为 `index_digest` 只覆盖 `source_snapshot_id/parser/callsite_ids`，`program_index.py:2779-2786`，不含 facts 与摘要上限）：

```text
sha256(canonical_json({
  "index_digest": index_digest(index),
  "caps": {"max_functions","max_steps_per_function","max_summary_depth",
           "max_paths_per_source","max_total_paths","max_path_len"},
  "functions": sorted[(qualified_function, file, file_hash) for function_ranges],
  "sink_surface": sorted[(name, tier) for DANGEROUS_SINKS]
}))
```

任一函数缺 `file_hash` ⇒ `completeness="partial"` 且 `reason="function_identity_missing"`，摘要不得当完整结论。

失效锚点：`taint_digest` 是 `index_digest` 的**超集**——`index_digest` 变化必然导致 `taint_digest` 变化，因此既有"快照/parser/callsite 变化即失效"的路径（`program_index.py:2771-2787`）天然被继承；`taint_digest` 额外覆盖摘要真实依赖但 `index_digest` 未覆盖的两项：函数 `file_hash` 与摘要 caps。反向不成立时必须视为"摘要过期"，不得复用。

### 2.6 路径可行性剪枝

1. **函数剪枝**：只分析 `reachable_function_names(pm)` 内的函数；不在集合内 ⇒ 该函数摘要 `unknown`，路径状态 `unknown`，**不写** `no_path`（与 `reachability.py:136-175` 的"unknown 永不等于不可达"一致）。
2. **内过程支配**：赋值→sink 的顺序用现有 `_bounded_cfg_assignment_dominates_call`（`program_index.py:346-464`）判定；不满足时该步标 `control_not_proven`，路径置信度降为 `low`，但仍可作为候选（**不拒绝**）。
3. **入口路径深度**：复用既有上限 8（`program_index.py:866`、`1815`）作为 `max_summary_depth` 默认值，超出即 `partial`。
4. **只读/写侧分桶**：先按 sink tier 收窄要展开的目标集合（`write`/`exec` 优先），避免为 `read` 档耗尽预算；`read` 档在预算有余时才补算，且绝不影响高危档的完整性状态。

### 2.7 复杂度与爆炸控制（失败关闭）

默认上限（全部为模块常量，可通过参数覆盖，测试必须能注入小值）：

| 名称 | 默认 | 命中语义 |
|---|---|---|
| `max_functions` | 4096 | 超过 ⇒ 未处理函数 `unknown`，`status="budget_exhausted"` |
| `max_steps_per_function` | 256 | 与 CFG 节点上限一致（`program_index.py:385`） |
| `max_summary_depth` | 8 | 与 `program_index.py:866` 一致 |
| `max_paths_per_source` | 32 | 与 `reachability.py:87` 一致 |
| `max_total_paths` | 256 | 跨 source 合计 |
| `max_path_len` | 16 | 与 `reachability.py:88` 一致 |
| `max_global_flows` | 64 | 全局变量传播上限 |

失败关闭语义（**必须可测**）：

- 任一上限命中 ⇒ `TaintSummary.status="budget_exhausted"`、`truncated=True`、`reason="taint_budget_exhausted:<counter>"`。
- 受影响 callsite 的 `taint_status="budget_exhausted"`，**不得**写成 `no_path`/`unreachable`，**不得**产生空 `paths` 冒充"没有数据流"。
- 无入口点 ⇒ `status="unknown"`、`reason="no_entry_points"`。
- 解析器不是 tree-sitter 或 facts 为空 ⇒ `status="unavailable"`、`reason="native_ast_facts_unavailable"`（对齐 `program_index.py:1369-1375` 的既有判定）。
- 只有"函数集合完整分析 + 入口可达 + 无预算截断"三条件同时成立时，才允许 `taint_status="no_path"`。

### 2.8 与既有门禁的关系（不绕过任何门禁）

| 门禁 | 位置 | AUD-15 的消费方式 | 禁止 |
|---|---|---|---|
| `type_origin`（AUD-01） | `automation/harness_validity.py:139-150`、`799` | 若 `type_origin=confused`，污染路径标注 `blocked_by_type_origin=true`，仍保留为线索；若 `undetermined`，标注 `blocked_by_type_origin=false` 但 `taint_confidence` 不高于 `low` | 不得用污点路径把 `confused/undetermined` 洗成有效；不得改 `normalize_harness_validity` 的三态映射 |
| `harness_validity` | `discovery.py:8057-8071`、`10022-10037`、`7711`/`7922` | 摘要与路径记录 `harness_validated = build_valid and preconditions_ok and input_reached_entry`；false 时 `taint_confidence` 上限 `low` | 不得把未验证 harness 的污点路径当强证据 |
| 报告 `sink_reachability` | `report/generator.py:299`、`1901-1958` | **完全不改**；新增独立 `content["taint_reachability"]`，只读 `stage="taint"` 的 Evidence；缺失时 `status="unavailable"` | 不得并入/覆写 `sink_reachability`，不得在报告里重算 |
| 候选不可拒绝 | `tests/architecture/test_no_reachability_candidate_rejection.py:28-36`（`_SUMMARY_NAMES`）、`245-256`（断言） | 新增同类守卫：`taint_status` 只允许用于排序/注释，禁止参与 `continue/break/filter/discard` | 不得因 `no_path` 丢弃候选（评测口径：`no_path` 只是"未发现数据流"，不是"漏洞不存在"） |
| 状态权限 | `AGENTS.md` §7、`verification/evidence_verifier.py:31,465,658` | `TAINT_PATH` 证据只作为 `security_impact_supported` 的支撑层之一 | 不得由污点层产生/升级 `CONFIRMED`；`CANDIDATE` 保持 |

---

## 3. 契约

### 3.1 新增（研究内部 DTO，不进 `contracts/`）

```python
TaintStatus = Literal["path_found", "no_path", "unknown", "budget_exhausted", "unavailable"]
SinkTier    = Literal["write", "exec", "leak", "read"]

@dataclass(frozen=True, slots=True)
class TaintSource:
    kind: str            # entry_param_buffer | entry_param_length | argv | read_return_bytes |
                         # out_param_fill | length_return | archive_api_return | getenv
    name: str            # 形参名 / 赋值目标 / 表达式（截断 120）
    function: str
    file: str
    line: int
    callsite_id: str
    trust_level: str     # attacker | environment | unknown

@dataclass(frozen=True, slots=True)
class SinkRef:
    callsite_id: str
    sink_name: str
    tier: str            # write | exec | leak | read
    subtype: str         # memcpy_dst | array_index_write | use_after_free | ...
    cwe: str
    file: str
    line: int
    function: str

@dataclass(frozen=True, slots=True)
class TaintStep:
    kind: str            # assign | call_arg | call_return | field_write | field_read |
                         # deref | index_write | index_read | global | out_param
    function: str
    file: str
    line: int
    expression: str      # 截断 160，不保存模型文本
    via_global: bool

@dataclass(frozen=True, slots=True)
class TaintPath:
    path_id: str         # 稳定：sha256(source_id + sink_callsite_id + step 摘要)[:16]
    source: TaintSource
    sink: SinkRef
    steps: tuple[TaintStep, ...]
    path_len: int        # = 跨函数调用边数（不含 source 起点与 sink 端点自身）
    confidence: str      # high | medium | low
    control_status: str # proven_by_cfg | control_not_proven | unknown

@dataclass(frozen=True, slots=True)
class FunctionSummary: ...   # §2.5 字段

@dataclass(frozen=True, slots=True)
class TaintSummary:
    status: str                  # TaintStatus
    taint_digest: str
    index_digest: str
    paths: tuple[TaintPath, ...]                  # 上限 max_total_paths
    paths_by_callsite: dict[str, str]             # callsite_id -> taint_status
    summary_table: dict[str, FunctionSummary]     # 上限 max_functions
    truncated: bool
    reason: str                                   # 空串 或 固定 reason code
    counters: dict[str, int]                      # functions_analyzed / steps / paths / global_flows ...
    caps: dict[str, int]
    scope: str = "bounded_static_cross_procedure"
```

`scope` 固定词表，禁止自由文本（与 `reachability.py:35-38` 的 `SCOPE_FUNCTION_LEVEL_STATIC_ONLY` 同风格）。

### 3.2 扩展（既有 `Hypothesis`，`research/hypothesis.py:24-56`）

新增字段（全部带默认值，保证 `from_dict`（`73-91`）能读旧记录）：

| 字段 | 类型 | 默认 | 语义 |
|---|---|---|---|
| `taint_status` | `str` | `"unknown"` | 固定词表 `path_found/no_path/unknown/budget_exhausted/unavailable` |
| `taint_path` | `tuple[str,...]` | `()` | 仅当 `path_found` 时非空；元素是 `function@file:line` |
| `source_kind` | `str` | `""` | `TaintSource.kind` |
| `sink_tier` | `str` | `""` | `write/exec/leak/read` |
| `sink_subtype` | `str` | `""` | 见 §2.3 |
| `taint_confidence` | `str` | `"unknown"` | `high/medium/low/unknown` |
| `taint_reason` | `str` | `""` | 预算/降级固定原因码 |

`__post_init__`（`58-68`）新增校验：`taint_status` 必须属于固定词表；`taint_status=="path_found"` ⇒ `taint_path` 非空；`taint_status!="path_found"` ⇒ `taint_path` 必须为空。既有 `reachability_status` 校验保持不变。

### 3.3 Evidence / metadata 落点

| 内容 | 落点 | 类型/键 | 说明 |
|---|---|---|---|
| 汇总摘要 | `Evidence`：`source="research.discovery"`、`data["stage"]="taint"` | `EvidenceType.TOOL_RESULT`（`contracts/evidence.py:23`） | 与 `_record_reachability_stage`（`discovery.py:1268-1305`）同构；`artifact_path=workspace/taint_summary.json`；`record` 自动算 `artifact_sha256` |
| 单条路径 | `Evidence`：`EvidenceType.TAINT_PATH`（`contracts/evidence.py:13`） | `data={path_id, source, sink, steps, taint_digest, index_digest}` | **仅当路径绑定到已产生的假设/候选**，上限 8 条 |
| 假设侧 | `PreExecutionHypothesisSet.evidence_refs`（`hypothesis_generator.py:644-663`） | `evidence_refs[i]["taint"]` = `{taint_status, path_id, source_kind, sink_tier, confidence}` | 与既有 `semantic_context`（`660-662`）并列 |
| 候选侧 | `VulnerabilityCandidate.metadata["taint_context"]` | 与既有 `replay_context`（`discovery.py:15850-15857`）并列 | 只为已有候选补注释，不新增候选 |
| task.metadata | **不写** | — | 避免 checkpoint 白名单/续跑身份问题（`AGENTS.md` §8；`research/checkpoint.py` 为既有校验） |

### 3.4 只产候选、不产结论

- `TaintSummary` 不包含任何漏洞状态字段；`taint_status` 与 `VulnerabilityStatus` 无映射关系。
- 正式确认仍只在 `verification/`；`TAINT_PATH` 只进入 `evidence_verifier` 的支撑层（`31`、`465`、`658`），不作为单独确认依据。
- 报告层只投影计数与路径，不重新判定（§2.8）。

---

## 4. 失败模式矩阵（逐项降级 + 是否失败关闭）

| # | 场景 | 检测方式 | 降级结果 | fail-closed？ |
|---|---|---|---|---|
| F1 | 文件无法读取/解析 | `ProgramMap.snapshot`（`program_model.py:301-321`）的 `parse_errors`（`program_facts.py:350` 填充） | 该文件函数摘要 `partial`，涉及 callsite `taint_status="unknown"` | 是（不写 `no_path`） |
| F2 | 宏展开 | tree-sitter 无预处理展开；`fact.callee` 不含已知名 | 该调用边 `unknown`，`reason="macro_or_preprocess_unresolved"` | 是（仅本调用点） |
| F3 | 函数指针/间接调用 | `callee` 是变量名或含 `(*`（`native_parser.py:597-613` 的文本） | `indirect_call_unresolved`；依赖它的 sink `unknown` | 是 |
| F4 | 递归/SCC 不收敛 | 两轮不动点后仍变化 | `completeness="partial"`、`recursive_incomplete`；路径 `confidence≤low` | 是 |
| F5 | 跨文件同名函数 | `(function,file_hash)` 不唯一（`program_index.py:1823-1829` 既有"ambiguous"判定） | 不合并，摘要 `unknown` | 是 |
| F6 | 无源码库调用 | callee 不在 source/sink/summary 表 | `external_unknown`；若实参污且无摘要 ⇒ 不判 sink | 是 |
| F7 | 无入口点 | `_entry_names` 为空（`reachability.py:50-58`） | `status="unknown"`、`no_entry_points` | 是 |
| F8 | 非 tree-sitter 解析器 | `index.parser != "tree_sitter"` 或 facts 空（对齐 `program_index.py:1369-1375`） | `status="unavailable"`、`native_ast_facts_unavailable` | 是 |
| F9 | 预算耗尽 | 任一 cap 命中 | `budget_exhausted` + 计数原因码 | 是 |
| F10 | 全局变量跨 TU | 同名写目标出现在 ≥2 个函数（§2.4 判定） | `via_global=true`、`confidence=low`，计入 `max_global_flows` | 否（保留线索） |
| F11 | 出参/返回值顺序不确定 | 同一行多调用、行序无法区分（`native_parser.py:693-700`） | 该步 `control_not_proven`，`confidence=low` | 否（保留线索） |
| F12 | CFG 不可用/超限 | `program_index.py:370-388` 既有判定 | 该步 `control_not_proven` | 否 |

---

## 5. 验收标准（可量化、可执行）

全部使用 `tmp_path` 合成工程与假 recorder，不启动容器、不调用模型。

| ID | 输入 | 断言 | 对应用途 |
|---|---|---|---|
| A1 | 3 层合成 C：`entry(const uint8_t *data,size_t len)`→`parse(buf,n)`→`copy(dst,src,n)`→`memcpy(buf2,dst,n)`，`buf2[16]`；`ProgramMap.entry_points` 显式声明 `entry`（等价 `LLVMFuzzerTestOneInput`） | 恰好 1 条 `tier=write` 路径；`path_len=3`（= 跨函数调用边数）；`source_kind=entry_param_buffer`；`sink_subtype=memcpy_dst`；`callsite_id` 等于索引里那条 callsite | 跨过程成立 |
| A2 | `int i=ibuf[0]; out[i]=x` | `tier=write`、`subtype=array_index_write`；同工程另一条纯读 `y=buf[i]` 落 `tier=read` 并在汇总中单列 | 写侧优先、只读分桶 |
| A3 | `main`→`parse`→`helper`→`memcpy(buf,"fixed",4)`，无污点实参 | 该 callsite `taint_status="no_path"`；`TaintSummary.paths` 中无该 callsite；**该条假设仍保留**（只改注释不删候选）；同时 `reachability` 仍报该函数 `reachable`（证明区分了函数可达与数据可达） | **负向验收** |
| A4 | `max_total_paths=1` 强制截断 | `status="budget_exhausted"`；`reason` 以 `taint_budget_exhausted:` 开头；受影响 callsite `taint_status="budget_exhausted"`；`paths` 不为空也算截断 | 失败关闭 |
| A5 | 正则回退索引（`parser="regex-static-v2"`，`program_facts.py:11`） | `status="unavailable"`、`native_ast_facts_unavailable`；无任何 `no_path` | 降级诚实 |
| A6 | 全局 `g` 在 A 函数被写污，在 B 函数被读并传入 `system` | 路径 `via_global=true`、`confidence=low`、`tier=exec` | 全局传播 |
| A7 | `s->len = attacker; memcpy(buf,s->buf,s->len)`，`buf` 为 `char buf[16]` | 路径步骤含 `field_write` 与 `call_arg`（长度）；`sink_subtype=memcpy_dst`（length-driven）；目标大小字面量 16 写入 `sink` 证据 | 结构体字段 + 长度驱动写 |
| A8 | `free(p); p->f = x` | `subtype=use_after_free`，`tier=write`；假设层 `taint_status=path_found` 但不得改变候选状态 | 生命周期 sink |
| A9 | `snprintf(cmd,...); system(cmd)` | `tier=exec`、`cwe=CWE-78`；`sink_tier` 写入 Hypothesis | 执行类 sink |
| A10 | 同快照跑两次；再改一个文件 hash 跑第三次 | 前两次 `taint_digest` 与路径顺序完全一致；第三次 digest 不同；`ensure_taint` 第一次命中缓存（不重算，可用计数 stub 断言） | 缓存与确定性 |
| A11 | `harness_validity.type_origin="confused"` + 有污染路径 | 路径仍在，但 `blocked_by_type_origin=true`；`verification` 结论仍为 REJECTED（既有测试不变） | 门禁不绕过 |
| A12 | AST 扫描 `src/vulnagent` | `taint_status` 不出现在任何 `if` 条件的 `continue/break/filter/discard` 中（具名豁免表必须为空） | 候选不可拒绝 |
| A13 | 合成 50 函数工程 | 定向测试在 5s 内完成且 `status` 不为 `budget_exhausted`（默认 caps 下） | 规模/性能下限 |

**报告投影**（A14）：有 `stage="taint"` 证据 ⇒ `content["taint_reachability"]` 含 `status/tier_counts/path_count/truncated/taint_digest/index_digest`；无该证据 ⇒ `status="unavailable"` 且不伪造 0；`content["sink_reachability"]` 前后完全一致。

---

## 6. 明确不做（边界）

- 不做路径敏感/别名分析：结构体与指针按"整对象污点"近似；不做字段级别名消解。
- 不判定"漏洞不存在"：`no_path` 的正式含义是"**在已解析、已可达、未截断的静态范围内**未找到 source→sink 数据流"；报告必须带 `scope`，界面不得显示裸"不可达"。
- 不改 `verification/`、不改 `contracts/` 公共模型（仅在研究侧扩 `Hypothesis` 与 Evidence `data`）。
- 不新增依赖：`tree-sitter` / `tree-sitter-c` / `tree-sitter-cpp` 已在 `pyproject.toml:28-31` 主依赖中；`pycparser 2.23` 本机存在但**不使用**（C 预处理需要 fake headers，收益低、成本高）。
- 不改镜像、不跑容器、不改 settings 默认值、不动 `.env`、不做 git 写操作。

---

## 7. 设计 → 验收映射

| 设计条款 | 验收 ID | 任务 |
|---|---|---|
| §2.2 source 表 | A1、A6、A9 | T3、T9 |
| §2.3 sink 分层 | A2、A8、A9 | T2、T9 |
| §2.4 传播规则（含字段/下标/返回） | A1、A2、A7 | T1、T4 |
| §2.5 摘要与缓存 | A1、A10 | T3、T5 |
| §2.6 剪枝 | A3、A5 | T4 |
| §2.7 预算与失败关闭 | A4、A5、A13 | T4、T5 |
| §2.8 门禁 | A11、A12、A14 | T8、T9 |
| §3.2 Hypothesis 扩展 | A1、A9 | T6 |
| §3.3 Evidence/metadata | A1、A14 | T7 |

---

## 8. 需要用户拍板的取舍（每项两个选项 + 代价）

- **D-1 是否把 exec 族纳入假设选择面**
  - 选项 A（保守默认）：把 `system/popen/exec*/chmod/chown/路径 API` 加进 `sink_catalog.DANGEROUS_SINKS` 与选点面，并按 tier 优先排序。代价：危险 callsite 变多，8 条预执行假设的构成会变，若干既有测试的"具体名字/顺序"断言需升级为"存在性 + tier"。
  - 选项 B：只做注释，仍只用 `hypothesis_generator.py:54-56` 的 7 个名字。代价：执行类/权限类永远进不了预执行假设集，课程高危缺口不变。
- **D-2 `no_path` 的对外措辞**
  - 选项 A（保守默认）：对外只显示"已解析范围内未发现 source→sink 数据流（bounded static）"，内部状态 `no_path`；报告带 `scope`。代价：不是字面"不可达"，但可辩护、不会被误读为"漏洞不存在"。
  - 选项 B：直接显示"不可达"。代价：与 `reachability.py:136-175`"静态永不声称不可达"的既有口径冲突，且会被用于错误排除。
- **D-3 既有名字级 `TaintTracker` 的处置**
  - 选项 A（保守默认）：保留 `analyzers/source/taint_tracker.py:21-49`，在新模块 docstring 与重复审计里标 `legacy_name_level_placeholder`，不接入主链。代价：仓库里仍有一个易被误认为跨过程能力的名字。
  - 选项 B：删除该文件与 `tests/unit/test_taint_tracker.py`。代价：删测试、可能影响覆盖率门槛；且本任务期间其他会话在改 `src`，删除冲突风险高。
- **D-4 结构事实补齐方式**
  - 选项 A（保守默认）：在 `native_parser.py:579-700` 增加 `return` fact 与 LHS `write_targets`（`base/field_path/index`），保持既有 `targets`/`index_expressions` 字段不变（纯追加）。代价：改解析器事实 schema，需回归 `tests/research/test_program_index.py`、`tests/unit/test_bounded_propagation.py` 等。
  - 选项 B：不改解析器，在污点模块内对 `fact["text"]` 做正则解析。代价：返回/出参/字段写靠文本猜测，A1/A7 大概率不满足，验收会挂。
- **D-5 全局变量是否参与传播**
  - 选项 A（保守默认）：参与，但 `via_global=true`、`confidence=low`、受 `max_global_flows=64` 限制。代价：跨 TU 全局会造成中低置信度假阳性，需报告显式标注。
  - 选项 B：不参与。代价：真实解析器常用全局状态承载输入，会漏掉一部分跨过程路径。

---

## 9. 实施工作量（按 T 计）

预计 **T1–T10 共 10 个任务**（拆分见 `tasks.md`）：解析器事实补齐 1、sink 分层 1、摘要核心 1、传播+预算 1、索引/缓存接线 1、假设层 1、Evidence/主链 1、报告+门禁 1、负向验收 1、收口审计 1。其中 T1、T3、T4 为技术风险最高（事实 schema、摘要不动点、预算语义），建议按此顺序先做并把 A1/A3/A4 三条断言尽早跑绿，再扩 tier 与报告。

## 10. 自主推进时的保守假设

- 用户长时间不在时，默认采用 §8 全部 **选项 A**。
- 若实施期间发现 `verify`/checkpoint 身份哈希把 `workspace/taint_summary.json` 计入 `code_tree_hash`（运行产物导致 `identity_mismatch`），**停止并上报**，不得自行改哈希口径（既有约定：运行产物应落在已忽略目录）。
- 若实施期间发现其他会话已改动 `program_index.py`/`native_parser.py` 导致行号漂移，以**符号名**为准重新定位，不按本文行号硬改。
