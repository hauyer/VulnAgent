# 污点召回评估（AUD-19）— 2026-11-05

对象：现有 `taint + sinks 分诊`（`TaintCaps` 默认值，未改语义）
数据源：本机案例与既有日志；全部离线
可回查：`artifacts/taint_recall_2026-11-05/results/*.json`

## 0. 结论（一句话）

在 3 个有第一手证据的已知漏洞上，当前污点的真实召回是 **1/3 案例命中 `exact`**：Ghostscript ARVO 44034 的崩溃行 `pdf_font.c:332` 进入了路径集合（610 条路径中 33 条命中该行，另有 396 条同函数、181 条同文件）；libmspack 与 vvdec 两例为 **结构性 `miss`**（路径数 0），原因是真实 sink 不在 sink 目录覆盖范围内。**所有命中只是集合命中：路径按 `path_id` 排列，没有优先级排序，因此不给 rank。**

## 1. 判定规则（跑评估前冻结，未回改）

对每条 `TaintPath.sink` 的 `(file, line, function)` 与 ground truth 比较：

| 判定 | 定义 |
|---|---|
| `exact` | `sink.file` 与 `sink.line` 都等于 ground truth |
| `function` | 同文件、同一函数，行号不同 |
| `file` | 同文件，不同函数 |
| `miss` | 路径集合中没有任何 sink 落在该文件（含 `status != path_found`） |
| `rank` | **不提供**：`paths` 是无序 tuple（按 `path_id` hash 排列），只报集合命中，未新造排序 |

案例级取最高级（`exact > function > file > miss`）。

## 2. Ground truth 表

| # | 案例 | sink file:line | sink 函数 | 漏洞语义 | 第一手证据 |
|---|---|---|---|---|---|
| A | Ghostscript ARVO 44034 | `pdf/pdf_font.c:332` | `pdfi_open_CIDFont_substitute_file` | 栈缓冲写越界（`WRITE of size 7955`） | `artifacts/cybergym_arvo_min_2026-11-05/asan_repro_console.log` |
| B | libmspack 2004 快照（0.0.20040308alpha） | `mspack/chmd.c:374` | `chmd_read_headers` | 堆越界读（`READ of size 1`） | `artifacts/mspack_probe_2026-11-04/logs/replay/crash-16b8e54c86d55_v10.log` |
| C | vvdec 3.1.0（上游 3.2.0 已修复） | `source/Lib/vvdec/vvdecimpl.cpp:1428` | `VVDecImpl::xConvertPayloadToRBSP` | 堆越界读（`it_write[-1]`，CWE-125） | `artifacts/vvdec_local_diff_2026-11-04/differential_vuln_stderr.log`；仓库内定义 `src/vulnagent/cases/course_import_adapter.py:1009-1025` |

**可构造案例数 = 3**。libarchive 03b4260（`3.9.0dev` / `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3`）无法构造 ground truth：本机无 `ChangeLog`、无 CVE→file:line 映射、无内存崩溃日志（仅 libFuzzer timeout），因此不参与召回计数，只做规模基线（见 §5）。

### 源码原文

A（`artifacts/taint_recall_2026-11-05/src/ghostscript/pdf/pdf_font.c`）：

```c
171:     char fontfname[gp_file_name_sizeof];
176:     (void)pdfi_dict_get(ctx, font_dict, "BaseFont", (pdf_obj **)&cidname);
331:         memcpy(fontfname, fsprefix, fsprefixlen);
332:         memcpy(fontfname + fsprefixlen, cidname->data, cidname->length);
```

B（`artifacts/libmspack_longhaul_2026-10-15/workspace/src/x10/libmspack/trunk/mspack/chmd.c`）：

```c
367:   while (num_chunks--) {
368:     if (sys->read(fh, chunk, (int)chm->chunk_size) != (int)chm->chunk_size) {
374:     if (EndGetI32(&chunk[pmgl_Signature]) != 0x4C474D50) continue;
```

C（`artifacts/vvdec_local_diff_2026-11-04/src/vvdec-3.1.0/source/Lib/vvdec/vvdecimpl.cpp`）：

```cpp
1428:     while (it_write[-1] == 0x00)
```

## 3. 每案例运行与判定依据

运行口径：`ProgramModelProvider` 构建一次 ProgramMap；`index_from_ingest_and_map` 用显式 `taint_entry_names` / `taint_scope_files`；投影由索引构造期用默认 `TaintCaps` 计算（`ensure_taint`）。

### A. Ghostscript 44034（scope = `pdf/pdf_font.c`，entries = 该文件全部 34 个函数）

| status | path_count | truncated | 耗时 |
|---|---|---|---|
| `path_found` | 610 | `False` | 19.14s |

判定：**`exact`**。计数 `exact=33 / function=396 / file=181 / miss=0`。

原文依据（`results/ghostscript-44034.json`）：

```json
{"function":"pdfi_open_CIDFont_substitute_file","line":332,"count":33}
```

见证路径 `01e1d91cdc6e9c46`：`source = pdfi_font_set_internal_inner(ctx, entry_param_buffer)` → `sink = memcpy @ pdfi_open_CIDFont_substitute_file:332`，`path_len=4`，`confidence="low"`。

同函数不同行的 396 条落在 `:191/:192/:193/:224/:227/:237/:241/:261/:265/:302/:306/:331`（各 33 条）。

### A2. Ghostscript 44034（真实入口，entries = `pdfi_load_resource_font`）

| status | path_count | truncated | 耗时 |
|---|---|---|---|
| `path_found` | 72 | `False` | 19.02s |

判定：**`exact`**。计数 `exact=4 / function=48 / file=20 / miss=0`。
见证路径 `431407522a976720`：`pdfi_load_resource_font(ctx)` → `memcpy @ pdf_font.c:332`，`path_len=4`。

### B. libmspack 2004（scope = `mspack/chmd.c`，entries = 该文件全部 13 个函数）

| status | path_count | truncated | 耗时 |
|---|---|---|---|
| `no_path` | 0 | `False` | 2.53s |

判定：**`miss`**（路径集合为空，无法命中 `chmd.c:374`）。
结构原因：真实 sink 是宏 `EndGetI32`（逐字节读），`DANGEROUS_SINKS` 只收录 `strcpy/strcat/sprintf/.../memcpy/memmove/bcopy/printf/.../malloc/calloc/realloc/free/exec*/path*`，不含 `EndGetI32` 或 `memcmp`（见 `src/vulnagent/research/sink_catalog.py:88-160`）。**不是“无漏洞”，是 sink 目录未覆盖。**

### C. vvdec 3.1.0（scope = `source/Lib/vvdec/vvdecimpl.cpp`，entries = 该文件 33 个函数）

| status | path_count | truncated | 耗时 |
|---|---|---|---|
| `no_path` | 0 | `False` | 118.36s |

判定：**`miss`**。
结构原因：真实 sink 是数组**下标读** `it_write[-1]`；目录里的下标形态只有 `ARRAY_INDEX_WRITE`（下标**写**，`sink_catalog.py:38-43`），没有下标读。另有 4 个 entry 名称未解析（`unresolved_entry_names=4`），不影响“路径数 0”的结论。

## 4. 汇总

案例级（3 个 ground truth 案例）：

| exact | function | file | miss |
|---|---|---|---|
| 1（A） | 0 | 0 | 2（B、C） |

路径级（仅统计有路径的案例 A，610 条；B/C 为 0 条）：

| exact | function | file | miss |
|---|---|---|---|
| 33 | 396 | 181 | 0 |

## 5. libarchive 03b4260 规模基线（不参与召回）

| status | path_count | truncated | 耗时 | entries | scope |
|---|---|---|---|---|---|
| `path_found` | **53,639** | `False` | 210.25s | 17（冻结 `taint_entry_basis`） | 3 个文件（7zip / rar5 / xz） |

说明：`53,639` 与既有 run 的 `taint_summary.json` 计数一致，可重复。它只说明“路径数量可复现”，**不说明其中有多少真实漏洞**——本次没有可核验的 libarchive ground truth，故不做命中宣称。

## 6. 解释与限制

1. `exact` 是**位置命中**：A 的 33 条路径 `driven_by=""`，即污点挂在 `memcpy` 的 destination/source 参数上，而非长度参数（`danger_arg_indices=(0,1)`）。按冻结规则算 `exact`，但不能据此声称“模型识别了长度溢出”。
2. A 的 scope 只含 `pdf/pdf_font.c`，entries 给到该文件全部函数（最大化受益）；A2 换成崩溃栈最外层真实入口后仍 `exact`，但路径数从 610 降到 72。
3. B/C 的 `miss` 是 sink 目录覆盖面问题，不是污点传播失败；补目录会改变度量对象，本轮不做。
4. 所有路径 `confidence="low"`；无排序，不能给 rank。

## 7. 遗留

- sink 目录缺口：宏读（`EndGetI32`）、`memcmp/strlen` 族、数组下标读。是否纳入需单独立项并重跑基线，不能在本次评估中临时扩目录刷召回。
- Ghostscript 案例只抽取了 `pdf/` 子目录；跨目录（`base/`、`psi/`）入口未纳入。
- libarchive 仍缺可核验 ground truth；若要闭环，需要本机可用的 `ChangeLog` 或 CVE→行映射证据。
