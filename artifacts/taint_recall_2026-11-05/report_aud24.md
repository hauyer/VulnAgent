# AUD-24：别名证明、循环不变量与一级形参容量摘要

日期：2026-11-06　分支：`baseline-2026-11-02`
输入：`results_aud23/libarchive-03b4260-baseline.json` 的 369 个 lead 位置（AUD-23：107 bounded / 262 unresolved / 0 violatible）
产物：`results_aud24/`（5 个案例）、`src/vulnagent/research/capacity_facts.py`、`tests/research/test_capacity_facts.py`
规格：`.trae/specs/AUD-24-alias-invariants/spec.md`

## 0. 先给结论

| 事实 | 建到哪一级 | 本批实际效果 |
|---|---|---|
| A 同对象别名 | L0 文本规范化 + L1 同函数单层绑定 + L2 一级形参绑定；**L3 末级同名只作说明，不算证明** | 严格化后 5 个位置回落 `alias_absent:member_name_only`（含 `7z:3869`）；1 个位置（rank 3）用 L1 打通 B2 |
| B 循环累加器 / 配对计数器 | B1 单调剩余量 + B2 lockstep（`p = base`、`r = CAP`、成对 `p += k` / `r -= k`），要求完整维持链；min-branch（`if (r > C) b = C; else b = r` ⇒ `b ≤ r`）用下界事实 | 消解 **rank 3**（`np`/`nb` 对 `ll`） |
| C 跨函数形参容量摘要 | 一级 C1：同文件全部调用点实参容量必须**全部解析且一致**；不做递归、不做跨文件 | `circular_memcpy` 的 `dst` 有 3 个调用点，容量不一致（`linear_buf[4]` vs `filtered_buf = malloc(block_length)`），仍 `param_summary_unavailable` |

**7 条 AUD-23 未消解 lead：消解 1 条（rank 3），其余 6 条仍未消解。**

**`capacity_violatible` 仍为 0**（5 个案例全部为 0）。

369 个位置的新三态：**89 bounded / 280 unresolved / 0 violatible**（对照 AUD-23 的 107 / 262 / 0）。
相对 AUD-23：**-18 bounded / +18 unresolved**，其中 **19 条降级**（14 条 `index_unbounded:identifier_without_bound` + 5 条 `alias_absent:member_name_only`）、**1 条升级**（rank 3）。

## 1. A 同对象别名证明

### 1.1 证明等级

| 级别 | 规则 | 实现位置 | 写入 note |
|---|---|---|---|
| L0 | 表达式规范化后完全相同（去空白、去外层括号、去前导 `&`/`*`、`->` 统一为 `.`） | `_canonical` / `_alias_matches` | `alias:L0` |
| L1 | 同函数单层局部绑定：`p = &E` 或 `p = E`，绑定后到使用点无中间写入 | `_local_binding` + `_canonical`（深度 ≤ 3） | `alias:L1(container=value)` |
| L2 | 一级形参绑定：被调函数形参 ↔ 同文件全部调用点同一位置的实参；所有调用点必须解析到同一对象 | `_canonical`（仅深度 0 解析形参） | `alias:L2` |
| L3 | 仅末级成员名相同 | 明确拒绝 | `alias_absent:member_name_only` |

关键实现细节：

- `p = &o->ci` 会把 `ci->n` 规范化为 `o.ci.n`（`_join_suffix` 在替换 `&object` 时把 `->` 转 `.`），因此 L1 能真正证明“同一对象”，而不是同名字段。
- 形参在**没有任何同文件调用点**时保持不透明（返回本函数内的规范路径），仍可与本函数内的其他表达式比较；一旦参与跨函数摘要（C），才要求调用点齐全。
- 旧版“比较两侧末级成员同名”的放宽被移除；这正是 rank 3 旧的 `no_capacity_fact_for_container` 与 rank 10–12 旧的 `no_capacity_fact_for_container:dst` 的来源之一。严格化后，**不能证明就写证不出**。

### 1.2 本批影响

- **5 条降级**（`alias_absent:member_name_only`）：`7z:967`、`7z:3869`、`7z:3873`、`7z:3884`、`7z:4265`。原因是 guard 用的是 `si->ci.numFolders`（`read_Header` 的局部 `si = &(zip->si)` 路径），容量来自 `read_CodersInfo` 形参 `ci->numFolders`（调用点实参 `&(si->ci)`）；不建一条跨函数路径就无法证明同一对象。
- **14 条降级**（`index_unbounded:identifier_without_bound`）：guard 的界是 `folder->numCoders`、`si->pi.numPackStreams`、`zip->numFiles` 等符号，数组容量只来自另一个同名字段/形参；旧版按末级同名匹配，现版要求 A 级证明，故回落 unresolved。位置：`7z:2366`、`2515`、`2826`、`2828`、`3198`、`3244`、`3301`、`3302`、`3307`、`3308`、`3313`、`3314`、`969`、`3987`。
- **1 条打通**：`7z:3095` 的 `np = zip->entry_names` 是 L1 绑定（`alias:L1(np=zip->entry_names)`），使 B2 能用 `entry_names` 上的 `malloc(ll)` 容量。

`7z:3869` 特别说明：AUD-23 曾把它判为 bounded，依据是 `si->ci.numFolders` 与 `ci->numFolders` 末级同名。该依据现在被明确禁止，故回落 unresolved，**lead 仍保留、名次不变**。

## 2. B 循环累加器 / 配对计数器不变量

### 2.1 规则

- **B1 单调剩余量**：`r = CAP`（CAP 与容量同源，经 A 级证明）之后，对 `r` 的写入只有 `r -= k`（或 `r = r - k`）⇒ 任意使用点 `r ≤ CAP`。出现第二处 `r = ...` 或 `r += ...` 即作废。
- **B2 配对偏移/剩余量（lockstep）**：`p = base`、`r = CAP`，循环内同一块出现配对的 `p += k` 与 `r -= k`，且 `k` 为同一表达式 ⇒ `(p - base) + r ≤ CAP`；以 `p` 为目标的拷贝长度 `≤ r` 即 bounded。
- **min-branch**：`if (r > C) b = C; else b = r` ⇒ `b ≤ r`，要求 `if` 的比较被记录为**下界**（`kind="lower"`，`r ≥ C+1`），且 `b = C` 位于该分支区间内。
- 维持链一旦断裂（第三处赋值、`k` 不一致、只加不减），回落到 `capacity_unresolved`，不写 `invariant_broken` 之外的任何升级结论。

### 2.2 实现中发现并修复的事实缺口

`_DEFINE_RE` 缺少 `re.MULTILINE`：只有位于文件开头（前面仅空白）的 `#define` 才能被解析；像 7-Zip 这样先有许可证注释再 `#define UBUFF_SIZE (64 * 1024)` 的真实文件，数值常量**从未被解析**。这直接导致 `if (nb > UBUFF_SIZE)` 没有下界、`b = UBUFF_SIZE` 没有常量值，B2 的 min-branch 无法成立。

修复：正则改为 `re.MULTILINE`；新增测试 `test_define_after_leading_comment_resolves` 固定该行为。修复后 `guard_facts` 209（AUD-23 为 202）、`array_capacity_resolved` 30→32（仅 7-Zip 文件），并在 rank 3 上得到正向判定。

### 2.3 三条指定不变量的落地情况

| 模式 | 代码位置 | 本批是否给出可复算推导 |
|---|---|---|
| `np = entry_names` 循环累加 | `7z:3076-3097` | **是**：`np`/`nb` lockstep，`b = min(nb, UBUFF_SIZE)`，`np += b` / `nb -= b` ⇒ `(np-entry_names)+b ≤ ll` |
| `bytes_remaining ≤ size` 单调下降 | `7z:3662, 3714` | **否**：`bytes_remaining` 由 `bytes_avail` 赋值，`bytes_avail` 只被 `pack_stream_inbytes_remaining` / `folder_outbytes_remaining` 夹紧，未与 `uncompressed_buffer_size` 建立关系；`pointer += bytes_avail` 在另一函数（`7z:3622`），无法用单函数 B1/B2 复算 |
| `t_next_out` / `t_avail_out` 配对 | `7z:1741-1743, 1821-1823` | **否**：配对存在，但 `t_avail_out` 的初值是接口计数 `*outbytes`，不是源码中的容量事实；`t_next_out = buff` 的容量没有来源，不能把接口约定当成容量证明 |

## 3. C 一级跨函数形参容量摘要

实现：`_param_capacity` 在**同一文件**枚举 `callee` 的全部 `call_expression`，取第 `i` 个实参，解析为数组声明容量或堆分配容量（支持 `&obj.field`、`base + off` 的拒绝路径）；全部调用点必须解析且容量一致（同数值或同符号），否则 `capacity_unresolved`，note 为 `param_summary_unavailable:needs_call_graph_and_all_callsites`。长度支持 `(uint32_t)(end - start)` 形态的实参差（`offset+4` 与 `offset` ⇒ 4）。

`circular_memcpy(dst, window, mask, start, end)` 的 3 个同文件调用点：

| 调用点 | dst 实参 | 容量 |
|---|---|---|
| `rar5.c:548` `read_filter_data` | `linear_buf`（`uint8_t linear_buf[4]`） | 4 |
| `rar5.c:606` `run_e8e9_filter` | `rar5->cstate.filtered_buf`（`malloc(flt->block_length)`） | 符号 `flt->block_length`，数值未知 |
| `rar5.c:653` `run_arm_filter` | 同上 | 同上 |

容量不一致，故 `dst` 仍是 unresolved。C 建到了 C1，但对本批这 3 个位置**没有**消解。这是一个真实限制：要消解，需要把 `filtered_buf` 的分配点与 `flt->block_length` 的数值域接上，或允许按“全部具体值取最小”，两者都超出“只做一层”的范围。

## 4. 7 条未消解 lead 逐条

| AUD-23 rank | 位置 | AUD-23 note | AUD-24 判定 | 依据等级 | 消解? |
|---|---|---|---|---|---|
| 1 | `7z:4200` `memcpy_dst`，`b[i]+s[i]` | `copy_destination_has_offset:s[i]` | unresolved，note 不变 | 无（目标为下标和 `b[i]+s[i]`，`b[i]` 的堆容量是 `folder_outbytes_remaining`，`s[i]` 是循环累加下标；B2 只支持具名标识符，下标形式不在范围内） | 否 |
| 2 | `7z:3714` `memcpy_dst`，长度 `zip->uncompressed_buffer_bytes_remaining` | `copy_length_not_bounded:...remaining` | unresolved，note 不变 | 无（长度来自另一函数的 `bytes_avail`；无 `remaining ≤ size` 的维持链） | 否 |
| 3 | `7z:3095` `memcpy_dst`，`np` | `no_capacity_fact_for_container:np` | **bounded**，`invariant:B2(lockstep np/nb<=ll); length b<=nb; alias:L1(np=zip->entry_names)` | **L1 + B2 + min-branch（含 `#define` 修复）** | **是** |
| 4 | `7z:1821` `memcpy_dst`，`t_next_out` | `no_capacity_fact_for_container:t_next_out` | unresolved，note 不变 | 无（`buff` 的容量不可得；`t_avail_out = *outbytes` 是接口计数，不是容量事实） | 否 |
| 10 | `rar5:539`，`dst` | `no_capacity_fact_for_container:dst` | unresolved，`param_summary_unavailable` | C1 已建，但 3 个调用点容量不一致 | 否 |
| 11 | `rar5:540`，`dst + len1` | 同上 | unresolved，`param_summary_unavailable` | 同上（目标带偏移，还需 `len1 + len2` 的交叉约束） | 否 |
| 12 | `rar5:542`，`dst` | 同上 | unresolved，`param_summary_unavailable` | 同上（else 分支长度 `end-start` 可求 4，但同一形参的其他调用点不一致） | 否 |

rank 3 的可复算推导（写入 note 的完整依据）：

```text
zip->entry_names = malloc(ll)          // 7z:3076，容量 ll
np = zip->entry_names                  // 7z:3079，L1 绑定
nb = ll                                // 7z:3080，剩余量初值 = 容量
while (nb) {                           // 7z:3087
  b = (nb > UBUFF_SIZE) ? UBUFF_SIZE : nb   // 7z:3089-3092，min-branch ⇒ b ≤ nb
  memcpy(np, p, b)                     // 7z:3095，dst=np，length=b
  np += b;  nb -= b;                   // 7z:3096-3097，lockstep
}
```

不变量：每轮迭代后 `(np - entry_names) + nb == ll`；拷贝前 `(np - entry_names) + b ≤ ll`。因此 `bounded`（相对于 `malloc(ll)` 的实际分配大小），不是 `violatible`。

## 5. 三态与证据分布

| 指标 | AUD-23 | AUD-24 | 变化 |
|---|---|---|---|
| `capacity_proven_bounded` | 107 | **89** | -18 |
| `capacity_unresolved` | 262 | **280** | +18 |
| `capacity_violatible` | 0 | **0** | 0 |
| 合计 | 369 | 369 | 0 |

证据分布（AUD-24）：`declaration_capacity` 24、`explicit_comparison` 61、`heap_capacity` 1、`width_bound` 3、`none` 280。
（AUD-23：24 / 79 / 1 / 3 / 262。）

转移矩阵（以同一 `(file,line,subtype,rank)` 对齐，369 条中无增删）：

| 转移 | 数量 | 原因 |
|---|---|---|
| bounded → unresolved | 19 | 14 `identifier_without_bound`（guard 符号无法经 A 级证明与容量同源）+ 5 `alias_absent:member_name_only` |
| unresolved → bounded | 1 | rank 3（B2 + L1 + min-branch） |
| bounded → bounded / unresolved → unresolved | 348 | — |

事实规模（AUD-24，libarchive 3 文件）：数组声明 43、容量已解析 32、堆分配 37、堆容量已解析 29、位宽事实 359、guard 事实 209、哨兵退出 3。`capacity_elapsed_sec = 0.342`。

## 6. 各案例

| 案例 | leads | bounded | unresolved | violatible | exact | capacity 耗时 | 案例耗时 |
|---|---|---|---|---|---|---|---|
| ghostscript-44034 | 73 | 10 | 63 | 0 | `exact` | 0.080 s | 27.51 s |
| ghostscript-44034-real-entry | 27 | 4 | 23 | 0 | `exact` | 0.100 s | 26.28 s |
| libmspack-2004-chmd | 47 | 0 | 47 | 0 | `exact` | 0.098 s | 2.86 s |
| vvdec-3.1.0-rbsp | 43 | 0 | 43 | 0 | `exact` | 0.073 s | 149.30 s |
| libarchive-03b4260-baseline | 369 | 89 | 280 | 0 | 无 ground truth（历次均为 `None`） | 0.342 s | 340.77 s |

- **4/4 `exact`**：四个有 ground truth 的案例保持 `exact_at_lead=True`，由 `test_annotation_keeps_leads_and_exact` 断言。
- **lead 集不变**：369 / 73 / 27 / 47 / 43，位置、顺序、抑制规则均未变；`test_baseline_lead_set_and_states` 与 `test_annotation_keeps_leads_and_exact` 断言通过。
- **基线耗时**：libarchive 案例 340.77 s（AUD-23 399.23 s，快 58.46 s）；五案例合计 546.72 s。容量事实本身 0.342 s，耗时主要由 taint 路径枚举决定，AUD-24 未改变这一部分。

## 7. `capacity_violatible` 为 0 的证明边界

本批 `violatible` 只可能在两处产生：

1. 常量长度/下标与**具体容量**比较：`0 <= length <= cap.value` 判 bounded，`length > cap.value` 判 violatible（`_classify_copy` 的 `length_value` 分支）。
2. 偏移拷贝的显式 guard：`offset + length >= capacity` 且容量与 guard 界经 A 级证明同源时判 violatible（`_offset_copy_bound`）。

在 369 个位置上：

- 没有出现“具体长度 > 具体容量”的配对；
- 也没有出现“具体偏移 + 具体长度 ≥ 具体容量”的 guard 配对；
- 所有 89 条 bounded 都附有可复算依据（声明容量 24、显式比较 61、堆容量同源 1、位宽 3）；
- 其余 280 条是 `unresolved`，不是“无漏洞”，而是**现有事实不可判定**：缺少容量源（堆/形参摘要失败）、缺少维持链（B1/B2 条件不成立）、或调用点容量不一致。

因此本批“为零”的准确表述是：

> **在 L0/L1/L2 别名、B1/B2 不变量、C1 一级形参摘要这组可判定规则内，369 个 lead 位置没有出现可写成“容量已知且偏移/长度越界”谓词的候选；`capacity_violatible = 0` 是本规则集的判定结果，不是对目标代码无漏洞的断言。** 280 条 unresolved 保留原 lead、原名次、原路径，未删除、未隐藏、未包装成候选。

## 8. 红线与改动清单

- `taint.py` 零改动，fail-closed 语义不变（`budget_exhausted ⇒ paths==()`、`truncated` 未改）。
- 未触碰 `cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`。
- 未联网、未安装依赖、未拉取镜像。
- 代码改动仅 `src/vulnagent/research/capacity_facts.py`：别名层、B1/B2、C1、`#define` 的 `re.MULTILINE` 修复；测试仅 `tests/research/test_capacity_facts.py`（19 个测试，19 passed）。
- 规格与进度：`.trae/specs/AUD-24-alias-invariants/`。
- 数据：`artifacts/taint_recall_2026-11-05/results_aud24/`。

## 9. 剩余限制

1. C1 只能证明“全部调用点容量一致”；当存在符号化容量（如 `malloc(flt->block_length)`）与具体容量并存时，无法取最小值，回落 unresolved。
2. B2 只支持具名标识符；下标形式（`b[i]`/`s[i]`）的 lockstep 未建，rank 1 因此无法消解。
3. 跨函数的“接口计数即容量”约定（如 `*outbytes` 是 `buff` 的容量）没有被当作容量事实；rank 4 因此保持 unresolved。
4. `bytes_remaining ≤ size` 这类跨函数单调关系尚未建模；rank 2 仍不可判定。
