# AUD-20 补 sink 目录读类缺口 — 重测报告

日期：2026-11-05（运行完成于 2026-11-06 凌晨）
分支：`baseline-2026-11-02`
规格：[AUD-20 spec](../../.trae/specs/AUD-20-sink-catalog-read/spec.md)
原始结果：`artifacts/taint_recall_2026-11-05/results_aud20/*.json`（本报告所有数字均来自这些文件）

## 1. 结论

1. **补类后，之前 miss 的两个案例都变成 `exact`**：B（mspack `chmd.c:374`）从 `no_path`/0 条 → `path_found`/323 条，`exact` 20 条；C（vvdec `vvdecimpl.cpp:1428`）从 `no_path`/0 条 → `path_found`/375 条，`exact` 3 条。
2. 四个案例（A、A2、B、C）现在 **4/4 `exact`**。A/A2 的 `exact` 命中 `path_id` 与补类前完全一致（`01e1d91cdc6e9c46` / `431407522a976720`），说明新类没有改变既有命中，只增加了新路径。
3. **代价很高且集中在“数组下标读”**：libarchive 基线 53,639 → **180,061** 条（+126,422，+235.6%），其中 126,380 条（99.9% 的新增）是 `array_index_read`；write 层 51,607 条**一条没变**。耗时 210.25 s → **305.57 s**（+45.3%）。
4. **未触发任何 cap**：基线 `truncated=false`、`status=path_found`、无 `budget_exhausted`；总路径 180,061 仍低于 `max_total_paths=1,048,576`。没有抬 `TaintCaps`。
5. **必须承认的中间发现**：仅把 sink 加进目录并不够。`index.call_sites`（taint 解析 `file:line` 身份的唯一来源）历史上只登记 write/exec 与既有 lead 集合，新加的 read 族与宏读解析不到 callsite，路径一律被既有 `if not callsite_id: continue` 丢弃。本轮因此同时**只扩展了调用点登记面**（`extract_call_sites` 的 surface），未改 `dangerous`（可达性分类与 lead 排序）语义。若不改这一处，本报告第 1 条不会发生，`lib_read`/`macro_read` 全为 0。

## 2. 前后对比表

判定沿用 AUD-19 四档（`exact`/`function`/`file`/`miss`），定义与代码未改。

| 案例 | 旧判定 | 新判定 | 旧路径数 | 新路径数 | 旧 exact path_id | 新 exact path_id | 分诊后是否仍 exact（AUD-21） |
|---|---|---|---|---|---|---|---|
| A Ghostscript 44034（`pdf_font.c:332`，`memcpy`） | exact | exact | 610 | 1019 | `01e1d91cdc6e9c46` | `01e1d91cdc6e9c46`（不变） | **exact**（行 332 位置仍在 lead；代表 `1698ba04805452a4`） |
| A2 Ghostscript 真实入口（同一 sink） | exact | exact | 72 | 114 | `431407522a976720` | `431407522a976720`（不变） | **exact**（代表不变） |
| B libmspack 2004（`chmd.c:374`，`EndGetI32` 宏读） | **miss** | **exact** | 0 | 323 | 无 | `174a97e6cd18bb04` | **exact**（行 374 位置仍在 lead；代表 `2700c4c9d26a2b88`） |
| C vvdec 3.1.0（`vvdecimpl.cpp:1428`，`it_write[-1]` 下标读） | **miss** | **exact** | 0 | 375 | 无 | `679fcba9bdeab8ad` | **exact**（代表不变，`path_len=0` 未被抑制） |
| 基线 libarchive 03b4260 | 无 ground truth | 无 ground truth | 53,639 | **180,061** | — | — | 无 ground truth；lead 视图 180,061 路径 → 1,039 代表 / 369 位置 |

分诊细节与计数见 [report_aud21.md](report_aud21.md)；本表 AUD-20 历史数字未改动。

四档计数（新）：

| 案例 | exact | function | file | miss |
|---|---|---|---|---|
| A | 33 | 495 | 491 | 0 |
| A2 | 4 | 60 | 50 | 0 |
| B | 20 | 143 | 160 | 0 |
| C | 3 | 1 | 371 | 0 |

## 3. 三类 sink 的判定规则与实测效果

规则原文见 spec §1，以下只写实现后的实测。

### 3.1 库读函数族（`strlen`/`strnlen`/`strcmp`/`strncmp`/`memcmp`/`memchr`/`strchr`/`strrchr`/`strstr`）

- 判定：callee 基名精确命中这 9 个名字；`danger_arg_indices` 只标读指针参数；`tier=read`、`cwe=CWE-125`。不收录会写调用者内存或纯格式化/分配函数。
- 实测：A 240 条、A2 30 条、B 40 条、C 0 条、基线 42 条。**在 A/A2 上没有新增任何 `exact`/`function`**（其 exact 仍来自 `memcpy` write sink）；也没有让任何案例从 miss 变 exact。它是真实存在但本轮未改变召回的一类。

### 3.2 数组下标读（`ARRAY_INDEX_READ`）

- 判定：parser 下标事实 `role == "load"`（赋值左侧为 `store`，继续走 `ARRAY_INDEX_WRITE`）；容器可解析为裸标识符或字段基底（`p->buf[i]` → `p`）；触发条件为容器基底被污点或下标标识符被污点。合成 id `index:<file>:<line>:<func>:<col>`，不进 `paths_by_callsite`。
- 实测：**这一类是本轮唯一产生新 `exact` 的类**。
  - C：`xConvertPayloadToRBSP` 内 `payload` 参数 → `it_write[-1]`（源码行 1428），3 条 `exact`，`confidence=medium`、`path_len=0`（同函数内）。
  - B：`chmd_fast_open.base` → `chmd_read_headers` → `&chunk[pmgl_Signature]`（行 374），10 条 `exact`（另 10 条来自同行的宏读，见 3.3）。
  - 基线：126,380 条读路径，是噪声主体。

### 3.3 宏读（方案 (b)：profile 数据驱动）

- 判定：callee 基名命中案例配置 `taint_macro_reads`（B 配 `["EndGetI32"]`），且第 0 实参含污点标识符；`tier=read`、`subtype=macro_read`、`cwe=CWE-125`。`research/` 内无任何宏名硬编码（`Select-String -Path src/vulnagent/research/*.py -Pattern EndGetI32` 为空）。
- 实测：B 85 条 `macro_read` 路径；`chmd_read_headers:374` 的 exact 由补调用点面之前的 10 条增加到 20 条，增量即宏读。其余案例配置为空，宏读 0 条，行为与补类前一致。
- 已知边界：宏读依赖 callsite 登记。未扩展登记面时 `EndGetI32` 根本不在 `index.call_sites`（实测登记名集合只有 `calloc/fopen/free/malloc/memcpy/realloc/strcat/strcpy/unlink`），路径会被既有 fail-closed 规则丢弃——这正是本轮必须同时改登记面的原因。

## 4. 噪声与耗时代价

基线 libarchive 03b4260（同一冻结 entry basis/scope，`TaintCaps()` 默认值）：

| 指标 | 补类前 | 补类后 | 变化 |
|---|---|---|---|
| 总路径 | 53,639 | 180,061 | +126,422（+235.6%） |
| write 层 | 51,607 | 51,607 | 0 |
| read 层 | 2,032 | 128,454 | +126,422 |
| 其中 array_index_read | 0 | 126,380 | +126,380 |
| 其中 lib_read | 0 | 42 | +42 |
| 其中 memcpy 源参数（既有 read） | 2,032 | 2,032 | 0 |
| 耗时 | 210.25 s | 305.57 s | +95.32 s（+45.3%） |
| `truncated` | false | false | 不变 |
| `budget_exhausted` | 无 | 无 | 未触发 |
| 总路径 / `max_total_paths` | 5.1% | 17.2% | 仍远低于 cap |

案例耗时：A 19.14→26.55 s；A2 19.02→25.90 s；B 2.53→2.04 s；C 118.36→138.28 s。

结论：**新类把 read 层放大约 63 倍，几乎全部是数组下标读；write 层零噪声。** 代价可接受只体现在“未触发 cap”，不代表分诊精度可接受。

## 5. 每类是否真的提升了召回

| 类 | 是否产生新 exact | 说明 |
|---|---|---|
| 库读函数族 | **否** | A/A2/B/C 的 exact 均来自 write 或下标读；该类只增加 read 路径。**如实记为“补了没命中”**：这些案例的已知 sink 不是库读函数，该类对它们天然无效；不能当作召回成果。 |
| 数组下标读 | **是** | C 由 0 → 3 exact；B 由 0 → 10 exact。 |
| 宏读 | **是（与下标读同行叠加）** | B 行 374 的 exact 从 10 → 20；但同一行的下标读已先命中，因此**单独看宏读对“命中/不命中”没有决定性贡献**，只增加了同一行的证据条数。 |

诚实结论：**补类后 4 个已知漏洞全部 `exact`（4/4），但真正改变 miss 状态的是“数组下标读”一类；库读族对本批案例召回为零贡献，宏读只在已被下标读命中的同一行增加条数。** 代价是基线 read 路径 ×63、耗时 +45%。

## 6. 改动清单

| 文件 | 内容 |
|---|---|
| `src/vulnagent/research/sink_catalog.py` | 追加 9 条 read 族 Sink；新增 `ARRAY_INDEX_READ` 形状常量（不进 `DANGEROUS_SINKS`）。 |
| `src/vulnagent/analyzers/source/parser/native_parser.py` | `kind="index"` 事实追加 `role`（`store`/`load`，按最近赋值左侧判定）；纯加法。 |
| `src/vulnagent/research/taint.py` | `extra_sinks` 贯通 sink 查找/直接摘要/替换；`build_taint_summary(macro_reads=...)` 与 digest；`kind="index"` load → `ARRAY_INDEX_READ`。 |
| `src/vulnagent/research/program_index.py` | 冻结 `taint_macro_reads`；**仅扩展 `extract_call_sites` 的 surface**（`dangerous` 不变）。 |
| `experiments/taint_recall_cases.json` | B 案例加 `"taint_macro_reads": ["EndGetI32"]`（profile 数据）。 |
| `experiments/taint_recall_eval.py` | 透传宏配置；输出 `tier_counts`/`subtype_counts`/`taint_macro_reads`。 |
| `tests/research/test_taint_store_and_length.py` | 该 fixture 现在有 2 条 read 路径（memcpy 源参数 + 下标读），断言由 1 改为 2 并分别校验 subtype。 |
| `tests/unit/test_sink_catalog_tiers.py` | `read` 现在也是 call-shaped，tier 集合断言加入 `read`。 |

未改动：`budget_exhausted ⇒ paths==()`、`truncated` 产生条件、`TaintCaps` 默认值、四档判定、`paths_by_callsite` 语义（合成 id 不进入）、无 `chmd.c`/`vvdecimpl.cpp` 特例。

定向测试：`tests/research` 全目录 595 passed / 1 skipped；`tests/unit -k "index or program or sink or parser"` 57 passed。未跑全量 pytest。

## 7. 遗留

1. **races 精度**：read 层噪声（尤其数组下标读）没有排序与抑制，基线 71.3% 的路径是 read 类。下一步应做分诊（例如按 `role=load` + 容器来源、或对常量下标/循环内重复命中做折叠），而不是继续扩类。**已在 AUD-21 完成（折叠 + 深链降级），见 [report_aud21.md](report_aud21.md)。**
2. **宏读的适用范围**：只有进入 `index.call_sites` 的宏调用才有身份；宏体不展开，宏内 `sink` 与实参跳转不建模。若后续要支持项目自定义宏，应把宏名单纳入研究 profile 的正式配置（当前只在评估案例 JSON 中）。
3. **lib_read 的触发条件**未在真实漏洞上验证有效；9 个名字未做误报率评估。
4. **`extract_call_sites` surface 扩展**会改变 `index.call_sites` 数量（影响 `index_digest` 与任何基于 callsite 计数的一致性检查）；已在 research 测试中通过，但生产 profile 若缓存旧 index 需重算一次。
5. A/A2 的 read 类新增路径未带来新 exact，说明“路径多 ≠ 召回高”；本报告不把路径增长计为成果。
