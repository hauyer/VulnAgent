# AUD-20 补 sink 目录读类缺口 — Spec（执行前冻结）

日期：2026-11-05
分支：`baseline-2026-11-02`
前置：AUD-19 结论已接受（`artifacts/taint_recall_2026-11-05/report.md`）。三个 miss 的根因是 **sink 目录缺类**，不是分析没跑。

## 0. 目标与范围

在不放宽既有语义的前提下，向 `DANGEROUS_SINKS` 补齐三类“读”类 sink，并用同一批案例（A/A2/B/C + libarchive 基线）重测，给出前后对比。

明确不做：不改 `budget_exhausted ⇒ paths==()`、不改 `truncated`、不抬 `TaintCaps`、不为 `chmd.c` / `vvdecimpl.cpp` 写特例分支、不新增排序、不新增召回判定档位（沿用 AUD-19 四档）。

## 1. 三类缺口的判定依据（写死）

### 1.1 库读函数族（`read` tier，CWE-125）

**算**：命名 callee 完全匹配下表；该函数从指针参数读数据，且**不向调用者内存写入**。

| name | danger_arg_indices | 说明 |
|---|---|---|
| `strlen` | (0,) | 读到 NUL 为止 |
| `strnlen` | (0,) | 同上，带上界 |
| `strcmp` | (0,1) | 两串逐个比较 |
| `strncmp` | (0,1) | 同上，带上界 |
| `memcmp` | (0,1) | 两段内存比较 |
| `memchr` | (0,1) | 在缓冲内找字节 |
| `strchr` | (0,) | 在串内找字符 |
| `strrchr` | (0,) | 同上，反向 |
| `strstr` | (0,1) | 子串搜索 |

**不算**：
- 会写调用者内存的函数（`strcpy`/`strncpy`/`sprintf`/`memcpy`/`memmove`/`gets` 等）——它们已在 write 类，不重复建档。
- 纯格式化/输出（`printf`/`syslog`）、纯分配（`malloc`）、纯控制流（`system`）。
- 未列名的同族函数（如 `strspn`）本次不加入：不在“看到像读的就加”的范围里；后续要加必须另立条目并单独回归。

**tier 归属**：这 9 条统一 `tier="read"`、`subtype="lib_read"`、`kind="read"`、`needs_length_check=False`。既有 `memcpy` 的“第 1 参数按 `read` 计”逻辑（`_tier_for_argument`）不变。

### 1.2 数组下标读（`read` tier，CWE-125）

**算**：解析器产出的下标事实，且同时满足：
1. 角色为 **load**（不是赋值左侧的 store；store 继续走既有 `ARRAY_INDEX_WRITE`）；
2. 容器可确定为**裸标识符**，或 `p->buf` / `p.buf` 形式的字段访问（取基底 `p`）；容器文本是复杂表达式（如 `f()->a`、`(a+b)[i]`）时**不算**（不猜）；
3. 触发条件（二者之一）：
   - 容器基底标识符被污点标记（读到攻击者控制缓冲），或
   - 下标表达式中的标识符被污点标记（下标本身可控）。

**产出形状**：`sink_name = ARRAY_INDEX_READ`（`"array_index_read"`），`tier="read"`、`subtype=ARRAY_INDEX_READ`、`cwe="CWE-125"`、`driven_by="indexed_load"`、`field` = 下标节点原文。
**合成 callsite id**：`index:<file>:<line>:<function>:<column>`；它不是真实调用点，**不进入** `paths_by_callsite`（该映射只由真实 call-site 的 `direct_sinks` 生成），也不新增 `sink_ids`。

**不算**：
- 赋值左侧下标（`store` 角色）；
- 常量下标 + 未被污点的容器；
- 二维数组的第二个下标单独再生成一条（同一 AST 节点只生成一条；内层节点按自身事实独立处理，不做折叠）。

### 1.3 宏读（`read` tier，CWE-125）—— 方案选定 (b)

**选定：数据驱动的宏名单，放 profile 层（案例/请求配置），`research/` 只提供参数入口，不硬编码任何项目宏名。**

候选与取舍（写死，不中途更换）：

| 方案 | 判定 | 理由 |
|---|---|---|
| (a) tree-sitter 层“宏调用即读” | 否决 | 无法从语法区分读宏与写宏/控制宏/常量宏；只能靠名字或大写形态猜，误报面等于全部未知 callee；要压误报最终还是回到名单，等于绕路实现 (b)。 |
| (b) profile 配置宏名单 | **采用** | 数据与代码分离：`research/` 只接受 `taint_macro_reads` 参数（默认空 = 历史行为逐字节不变），宏名由调用方（评估配置/请求）显式声明；可按项目演进，不污染默认目录。 |
| (c) 预处理展开 | 否决 | 需要编译命令、头文件搜索路径与预处理输出，离线环境不具备；展开后 sink 位置也会漂移到宏定义处/实参处，破坏 `file:line` 回查；成本与收益不成比例。 |

**算**：callee 基名（`_callee_base` 后）命中配置名单，且第一个实参中的标识符被污点标记。
**触发形状**：`tier="read"`、`subtype="macro_read"`、`cwe="CWE-125"`、`danger_arg_indices=(0,)`、`driven_by="macro_read"`；callsite id 来自真实 call-site 解析（宏调用在 AST 上是普通 `call_expression`）。
**不算**：名单外的宏；宏名硬编码进 `research/`；对宏做体内展开或跨宏传播（本次不做）。

**语义边界**：宏 sink 只在显式配置时出现；配置为空时 `DANGEROUS_SINKS` 与 digest 完全不变，默认生产路径行为不变。

## 2. 对既有度量口径的影响（写死）

1. **路径数会涨**：`read` 层新增路径，`path_count` 上升；涨幅按案例实测报告，不预估。
2. **tier 归属**：新增三类全部计入 `read`；`write` 层条数不变（store 仍走 `ARRAY_INDEX_WRITE`）。既有 `memcpy` 第 1 参数归 `read` 的规则不变。
3. **read 层的预算行为不变**：`build_taint_summary` 现有规则——高 tier 先入，read 超出 `max_total_paths` 时整段丢弃（不抛错）——一字不改；若因此出现 `budget_exhausted`，如实报告，**不抬 cap**。
4. **`paths_by_callsite`**：只包含真实 call-site（`free`/库函数/宏）；`ARRAY_INDEX_READ` 的合成 id 不进入该映射，避免伪造“调用点覆盖率”。
5. **digest**：新增 sink 会改变 `_digest` 的 `sink_surface`；宏配置非空时追加 `macro_reads_digest`。两者都使旧缓存失效并重算，这是预期行为。
6. **`truncated`**：仅由既有 budget 分支置真；新增类不引入新的 truncated 来源。
7. **解释字段**：`driven_by` 取 `"indexed_load"` / `"macro_read"` / 空；不改变既有取值。

## 3. 实现落点（只加类，不改判定）

| 文件 | 变更 |
|---|---|
| `src/vulnagent/research/sink_catalog.py` | 追加 1.1 的 9 条 `Sink`（tier=`read`）；新增 `ARRAY_INDEX_READ` 形状常量。不把形状常量放进 `DANGEROUS_SINKS`。 |
| `src/vulnagent/analyzers/source/parser/native_parser.py` | 给 `kind="index"` 事实追加 `role: "store" | "load"`（按 AST 祖先是否为赋值左侧判定）；纯加法，不删改既有字段。 |
| `src/vulnagent/research/taint.py` | 1) `_sink_of` / `_direct_summary` / `_Tracer` 接受可选 `extra_sinks`（宏名单构造的 Sink）；2) `build_taint_summary` 新增 `macro_reads` 参数（默认取 `index.taint_macro_reads`）；3) 处理 `kind="index"` load 事实 → `ARRAY_INDEX_READ`；4) digest 纳入宏名单。 |
| `src/vulnagent/research/program_index.py` | `ProgramIndex` 新增 `taint_macro_reads: tuple[str, ...] = ()`；`index_from_ingest_and_map` 新增 `taint_macro_reads` 参数并冻结；`ensure_taint` 无需新增参数（从 index 读取）。 |
| `experiments/taint_recall_cases.json` | 为 B 案例加 `taint_macro_reads: ["EndGetI32"]`（profile 层数据）。 |
| `experiments/taint_recall_eval.py` | 透传 `taint_macro_reads`；输出到 `results_aud20/`；记录新旧对比所需字段。 |

## 4. 重测协议

- 案例：A（`ghostscript-44034`）、A2（真实入口）、B（`libmspack-2004-chmd`）、C（`vvdec-3.1.0-rbsp`），配置与 AUD-19 完全一致；B 仅追加宏名单。
- 基线：libarchive `03b4260`，条目/scope 原样取自冻结 `program_index.json`，`TaintCaps()` 默认值；**必须重跑**，报告新 `path_count`、是否 `truncated`/`budget_exhausted`、耗时。
- 判定：沿用 AUD-19 四档（`exact`/`function`/`file`/`miss`），定义不改。
- 输出：`artifacts/taint_recall_2026-11-05/results_aud20/<case>.json`，每案例含 `status`、`path_count`、`truncated`、`counters`、`elapsed_sec`、四档计数、exact 命中 `path_id`。
- 报告：`artifacts/taint_recall_2026-11-05/report_aud20.md`，含前后对比表、每类实测效果、噪声与耗时代价、诚实结论。

## 5. 完成判据

1. 四档判定不变；`miss` 如实写 `miss`。
2. 三类 sink 各自有明确规则并落到代码；宏名不在 `research/` 出现（以 `grep EndGetI32 src/` 为空证明）。
3. 前后对比表齐全，每个数字可回查 JSON。
4. 定向测试通过；不改既有断言。
5. 提交 code 与 docs+artifacts 分开，提交前贴 `git diff --cached --name-only`。

## 6. 红线

不 pull / 不联网 / 不装包；不碰 `harness_gen.py`、`tests/unit/test_harness_lifecycle.py`、`src/vulnagent/fuzz/`、前端、`src/vulnagent/cases/`；不跑全量 pytest；不 amend、不 `-A/-u`；不改 taint fail-closed 语义与既有断言；规格与报告只落 `.trae/specs/` 与 `artifacts/`。
