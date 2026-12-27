# AUD-23 容量/分配事实 — 结果报告

日期：2026-11-06　分支：`baseline-2026-11-02`　规格：[spec.md](../../.trae/specs/AUD-23-capacity-facts/spec.md)

输入：`results_aud22/libarchive-03b4260-baseline.json`（369 个 lead 位置、1,039 条代表路径，未变）。
输出：`results_aud23/*.json`（同一 lead 集，新增 `capacity_state` / `capacity_evidence` / `capacity_object` / `capacity_expr` / `capacity_note`）。

## 0. 结论

1. **三类事实能建到什么程度**
   - F1 数组容量：可建。局部/全局/结构体字段的 `T name[N]`、`T name[N][M]` 全部登记；常量求值器覆盖十进制/十六进制/八进制、`+ - * / % << >> & | ^ ~`、括号、（常量）强制转换、`#define NAME <常量>`、`sizeof(数组)`。基线 3 个 sink 文件中 43 条数组声明、30 条解析出可判定容量。
   - F2 堆容量：部分可建。直接 `p = malloc/calloc/realloc(...)` 的分配点、实参与容量符号可登记（37 条分配、29 条有容量表达式）。`sizeof(T)` 不换算字节（无布局/对齐），保留 `n * sizeof(T)` 并把 `n` 记为容量符号；通过局部指针再赋值/包装函数拿到的堆容量不追踪。
   - F3 下标约束：部分可建。精确位宽只认 `(u)int8/16/32/64_t`、`_Bool`（359 条位宽事实）；显式比较登记为同函数内、使用点之前的 `inside`（正向包裹 / 循环条件）与 `after`（逃逸式 `if (v >= C) return`）区域，并记录 ``` && ``` 合取链里的每个比较（158 条 guard 事实）。不做支配树，也不跨函数传播。
2. **369 个位置的三态分布**：`capacity_proven_bounded` **107**、`capacity_unresolved` **262**、`capacity_violatible` **0**。按依据：声明容量 24、显式比较 79、位宽上界 3、堆容量 1；未判定 262（`none`）。
3. **两条实测假阳性都被正确判成 bounded**
   - `archive_read_support_format_rar5.c:2882` `table->quick_len[code]` → `capacity_proven_bounded` / `width_bound`（`bitfield` 位宽 16，`16 - quick_bits` 的最小位移 6 → `code ≤ 1023 < 1024`）。
   - `archive_read_support_format_7zip.c:3869` `zip->si.ci.folders[zip->entry->folderIndex]` → `capacity_proven_bounded` / `explicit_comparison`（生产点 `entries[i].folderIndex = folderIndex` 之前、同函数、同分支的 `folderIndex >= si->ci.numFolders` 逃逸检查；容量符号 `ci->numFolders` 匹配）。
   - 同源模式连带判定 `7z.c:3873`、`7z.c:3884`（经 `zip->folder_index` 传递）。

## 1. 三类事实的事实表（基线 3 个 sink 文件）

| 事实 | 数量 | 可判定 | 说明 |
|---|---|---|---|
| 数组声明 `array_declarations` | 43 | 30 有容量 | 每维 `value` 或 `expr + unresolved`；未解析多为宏函数/条件编译 |
| 堆分配 `heap_allocations` | 37 | 29 有容量表达式 | `malloc(n)` / `calloc(n, sizeof(T))`；`calloc` 合成 `n * sizeof(T)` |
| 位宽 `width_facts` | 359 | 仅精确位宽给上界 | `int`/`long`/`size_t` 一律不记上界 |
| 显式比较 `guard_facts` | 158 | — | `inside` / `after` 两区；`&&` 链逐个登记；`||` 不登记 |
| 生产点负哨兵 `sentinel_exit_excluded` | 3 | — | `field = -1; continue;` 被排除（不参与上界） |

## 2. AUD-22 的两个否决理由：消解到什么程度

### (b) 容量同源（四者绑定）

已建立绑定链：**数组对象 / 分配点 → 容量表达式（含容量符号）→ 使用点约束表达式**，判定符号等价只有两级：

| 级别 | 判定 | 例子 |
|---|---|---|
| `exact_text` | 规范化文本完全相同 | `f->coders[i].propertiesSize`（分配长度 = 拷贝长度） |
| `member_name` | 末级成员名相同 | 分配符号 `ci->numFolders` 与检查 `si->ci.numFolders` |

**缺的是别名分析**：`member_name` 级只能证明"同名末尾字段"，不能证明"同一对象"。`ci->numFolders` 与 `si->ci.numFolders` 视为同源，依据是字段名一致，不是对象等价；报告里的 note 如实写成 `guard ... >= ... @行号`，没有声称对象同一。真正要升级到对象等价，需要指针指向关系或结构体字段路径别名，当前解析层没有。

### (a) 支配/夹紧

不要求完整支配树，已能做到的是：

- **同函数、使用点之前、同一直线块**的正向包裹（`if (v < C) { ... use ... }`）与循环条件（`for (...; v < C; ...)`）；
- **逃逸式** `if (v >= C) return/goto/break/continue` 的作用域延伸到所在函数体，遇到对同一变量的后续写入即失效；
- **循环头复检**：`for (;;) { if (v >= C) return; ... v++; }` 中循环体内写入不使上界失效（下次迭代会重新检查），据此判定 `7z.c:3869`；
- **合取链**：`A && B` 中的每个比较都登记；`A || B` 不登记（无法单独结论）。

**缺的是**：跨函数与跨块的支配关系、`control_flow_summary` 的条件/极性（目前只有 `node_count`/`edge_count`）、`TaintStep` 的 condition。任何"函数里出现过 `<` 就算夹紧"的近似都没有采用。

## 3. 三态 × 依据（369 个 lead 位置）

| 状态 | 依据 | 数量 |
|---|---|---|
| `capacity_proven_bounded` | `declaration_capacity` | 24 |
| `capacity_proven_bounded` | `explicit_comparison` | 79 |
| `capacity_proven_bounded` | `width_bound` | 3 |
| `capacity_proven_bounded` | `heap_capacity` | 1 |
| `capacity_unresolved` | `none` | 262 |
| `capacity_violatible` | — | 0 |

`capacity_proven_bounded` 只做标注与统计：lead 位置集合、顺序、名次、抑制规则全部不变。

## 4. 前 12 条逐条判定（N=12，来自 `results_aud23/libarchive-03b4260-baseline.json` 的 `top_leads`）

| rank | 行 | 字段 | 判定 | 依据 / 缺失事实 |
|---|---|---|---|---|
| 1 | 7z:4200 | `b[i]+s[i]` | unresolved | 缺"指针数组元素堆容量 + 累加器不变量"：`b[3]` 每格单独 `malloc(folder_outbytes_remaining)`，写入偏移 `s[i]` 与 `bytes` 之和需循环不变量 |
| 2 | 7z:3714 | `zip->uncompressed_buffer_bytes_remaining` | unresolved | 缺"指针/剩余计数配对不变量"：`bytes_remaining ≤ uncompressed_buffer_size` 由多次调用维护，非声明或就近比较 |
| 3 | 7z:3095 | `np` | unresolved | 缺"局部指针别名 + 循环总量"：`np = zip->entry_names`（`malloc(ll)`），循环按 `b` 累加，需别名与总量不变量 |
| 4 | 7z:1821 | `t_next_out` | unresolved | 缺"指针偏移/剩余计数配对"：`t_next_out = zip->tmp_stream_buff`，`bytes = min(avail_in, t_avail_out)`，容量由计数器维护 |
| 5 | 7z:2078 | `zip->odd_bcj_size` | **bounded / explicit_comparison** | `zip->odd_bcj_size <= sizeof(zip->odd_bcj)`（合取链第 2 项，容量 16） |
| 6 | rar5:1321 | `hash_size` | **bounded / declaration_capacity** | `hash_size = sizeof(rar5->file.blake2sp)` = 32，目标数组容量 32 |
| 7 | rar5:3087 | `hdr` | **bounded / declaration_capacity** | 拷贝长度 `sizeof(struct compressed_block_header)` 恰为一个目标对象 |
| 8 | rar5:3764 | `cur_block_size` | **bounded / explicit_comparison** | `partial_offset + cur_block_size > block_size` 逃逸检查（容量 `block_size + 8`） |
| 9 | 7z:2449 | `f->coders[i].propertiesSize` | **bounded / heap_capacity** | 拷贝长度与 `malloc` 容量符号 `f->coders[i].propertiesSize` 完全相同 |
| 10 | rar5:539 | `dst` | unresolved | 缺"跨函数形参容量"：`dst` 是 `circular_memcpy` 的 `uint8_t *` 形参，容量只在调用点（`linear_buf[4]` / 窗口）可知 |
| 11 | rar5:540 | `dst + len1` | unresolved | 同上（形参容量 + 调用点摘要） |
| 12 | rar5:542 | `dst` | unresolved | 同上 |

结果：**5 / 12 自动标注为 bounded**（rank 5–9），7 条为 `capacity_unresolved` 并已写明缺失事实类型（指针别名、配对计数不变量、跨函数形参容量）。这 7 条不是 F1–F3（声明容量 / 堆容量 / 位宽与显式比较）能判定的对象；若 AUD-22 的"11 条可当场证出"包含它们，需要的正是上述三类新事实，而不是继续调排序键。

## 5. 不改变既有结论

- `results_aud23/*.json` 与 `results_aud22/*.json` 的 lead 位置集合与名次逐条相同（`tests/research/test_capacity_facts.py` 断言 `(file, line, subtype, rank)` 序列完全一致）；
- 4 个有 ground truth 的案例 `exact_at_lead` 仍为 **4/4**（同上测试断言）；
- `taint.py` 零改动（`git diff` 为空）：`budget_exhausted ⇒ paths==()`、`truncated` 一字未动；
- 基线 `path_count` 180,061、lead 位置 369，均与 AUD-22 一致。

## 6. 耗时

| 指标 | AUD-22 | AUD-23 |
|---|---|---|
| 基线全流程 `elapsed_sec` | 456.24 s | 399.23 s |
| 容量事实构建 `capacity_elapsed_sec` | — | 0.418 s（3 个文件） |

全流程耗时差异属同机抖动（本次更快）；容量事实的增量成本是 **0.42 s**，相对约 400 s 可忽略。

## 7. 回查命令

```powershell
python experiments\taint_recall_eval.py --out artifacts\taint_recall_2026-11-05\results_aud23
python -m pytest tests\research\test_capacity_facts.py -q
```

每个数字都可在 `results_aud23/libarchive-03b4260-baseline.json` 的 `capacity.states` / `capacity.evidence` / `capacity.facts` 与 `top_leads` 中回查；两条假阳性在 `triage.leads` 里按 `file`、`line` 过滤即可。

## 8. 红线遵守

未执行任何 `pull`/联网/装包；未改 `taint.py`；未触碰 `cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`；提交未 amend、未使用 `-A/-u`，提交前贴 staged 清单。
