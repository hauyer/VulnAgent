# AUD-22 lead 集可复算排序 — 实测报告

日期：2026-11-06
分支：`baseline-2026-11-02`
规格：[AUD-22 spec](../../.trae/specs/AUD-22-taint-lead-ranking/spec.md)
原始结果：`artifacts/taint_recall_2026-11-05/results_aud22/*.json`（本报告所有数字均可回查）

## 1. 结论（先给结果）

### 1.1 四条信号：两条可实现，两条否决

| 信号 | 结论 | 依据 |
|---|---|---|
| (a) 支配/夹紧 | **不可实现** | 缺条件表达式、分支极性、支配树。`control_flow_summary` 只有 `node_count`/`edge_count`（`program_model.py:619-626`），`TaintStep` 无 condition |
| (b) 容量同源 | **不可实现** | 缺“分配大小 ↔ 约束表达式 ↔ 数组对象”绑定与符号等价；`alloc_size` 只有调用行 + `field` 文本 |
| (c) 跨函数距离 | **已实现** | `steps` 的相邻 `function` 切换可精确计数；写入 `min_cross_function_edges` |
| (d) 危险度 × 可控性 | **已实现（弱）** | `tier/subtype/cwe/driven_by` 与 `source.kind` 都在路径上；`trust_level` 本批恒为 `attacker`，只输出不参与排序 |

### 1.2 排序后 4 个案例的名次（名次 / lead 位置总数）

| 案例 | AUD-21 名次 | AUD-22 名次 | 是否前 12 | `exact` 是否保持 |
|---|---|---|---|---|
| A Ghostscript 44034 | 13 / 73 | **11 / 73** | **是（新进）** | 是 |
| A2 Ghostscript 真实入口 | 13 / 27 | **11 / 27** | **是（新进）** | 是 |
| B libmspack 2004 | 4 / 47 | **4 / 47** | 是（原本就在） | 是 |
| C vvdec 3.1.0 | 30 / 43 | **30 / 43** | 否 | 是 |

- **4/4 exact 位置全部仍在 lead 视图**，无一条被排序隐藏；`exact@lead` 全为 True。
- “原来在前 12 的案例”只有 B（AUD-21 名次 4），排序后仍为 4/47；A、A2 从 13 升到 11，新进前 12；C 仍 30/43（同桶内按行号决定，见 §5）。
- A 的 rank 11 不是“信号排序”的结果：行 191–332 的 10 个 memcpy sink 与真值行 332 在同一桶（同 tier、同 `danger_rank`、同 `source_rank`、`edges=0`、17 源、`min_path_len=1`），最终由行号升序决定先后。

### 1.3 lead 集合没有变（只改顺序）

| 项 | AUD-21 | AUD-22 |
|---|---|---|
| 路径总数 | 180,061 | **180,061** |
| 代表路径 / lead 位置 | 1,039 / 369 | **1,039 / 369** |
| R1 折叠 | 64,744 | **64,744** |
| R2 降级 | 114,278 | **114,278** |
| 位置整体降级 | 3 | **3** |
| write / read 位置 | 106 / 263（+3 降级） | **106 / 263（+3 降级）** |
| `leads_truncated` | false | **false** |

`taint.py` 零改动（`git diff -- src/vulnagent/research/taint.py` 为空），`budget_exhausted ⇒ paths==()`、`truncated`、`TaintCaps` 全部未动。

### 1.4 前 12 条是否真的更有信号：**没有，反而略差**

基线新前 12 条逐条对源码判定（N=12）：

| 新名次 | 位置 | `path_id` | hazard | 判定 | 依据 |
|---|---|---|---|---|---|
| 1 | 7zip.c:4200 `setup_decode_folder` | `079ec3a7dceb59da` | memcpy_dst | **是** | `memcpy(b[i]+s[i], buff, bytes)`，`s[i]` 随解压输出累加，拷贝点无显式夹紧 |
| 2 | 7zip.c:3714 `extract_pack_stream` | `34283259f9c2afdf` | memcpy_dst | 否 | `memmove(buffer, buffer+used, bytes_remaining)`，内部压实，目的偏移 0 |
| 3 | 7zip.c:3095 `read_Header` | `18e9236b4ac81c8d` | memcpy_dst | 否 | `entry_names = malloc(ll)`，`np` 前进总量恰为 `ll`（3076/3079-3080） |
| 4 | 7zip.c:1821 `decompress` | `23014a94b66e54f8` | memcpy_dst | 否 | `bytes = min(t_avail_in, t_avail_out)`，显式夹紧（1818-1819） |
| 5 | 7zip.c:2078 `decompress` | `06c6bbf346f0653d` | memcpy_dst | 否 | 紧邻 `odd_bcj_size <= sizeof(odd_bcj)`（2075-2076） |
| 6 | rar5.c:1321 `parse_file_extra_hash` | `b36165ae4a492949` | memcpy_dst | 否 | `hash_size = sizeof(blake2sp)` 常量（1315） |
| 7 | rar5.c:3087 `parse_block_header` | `dbcbf06cd66720ae` | memcpy_dst | 否 | `sizeof(struct compressed_block_header)` 常量（3087） |
| 8 | rar5.c:3764 `merge_block` | `38bed8b36d4d3b79` | memcpy_dst | 否 | 紧邻 `partial_offset + cur_block_size > block_size` 检查（3753），且 `cur_block_size = min(...)`（3729） |
| 9 | 7zip.c:2449 `read_Folder` | `10a5b473e325911a` | memcpy_dst | 否 | `malloc(propertiesSize)` 后 `memcpy(..., propertiesSize)`，尺寸自洽 |
| 10 | rar5.c:539 `circular_memcpy` | `07ee82d07d261337` | memcpy_dst | 否 | `len1 = mask+1-(start&mask)`，环形窗夹紧（AUD-21 已核对） |
| 11 | rar5.c:540 `circular_memcpy` | `88205ba9d4ae56ed` | memcpy_dst | 否 | `len2 = end&mask`，同上 |
| 12 | rar5.c:542 `circular_memcpy` | `3252eca64be5ceae` | memcpy_dst | 否 | `end-start` 分支，同上 |

**判定统计：1/12 有信号，11/12 可在调用点证明已夹紧或为常量。**
对比 AUD-21 顺序的前 12（9 条 `array_index_write` + 2 条 `alloc_size` + 1 条 `memcpy_dst`）：其中 4081–4084 是常量下标赋值、4201/4209–4211 是固定 `[3]` 数组、4218 是常量 32KB，真正有信号的只有 4200 与 4178（**2/12**）。

结论：**新排序把“常量下标结构写”换成了“memcpy 目的写”，可解释性更好，但信号密度没有提升（1/12 vs 2/12）**。原因正是 (a) 被否决：没有支配/夹紧事实，按 hazard 把 memcpy 提前，必然把大量“调用点已夹紧”的拷贝拉到前排。

### 1.5 AUD-21 的前 12 条 read lead：位置全在，名次下移

AUD-21 报告列出的前 12 条 read lead 在新顺序下为 **全局 107–138 = read 层第 1–12 名**（write 106 个位置全部排在其前）。12/12 位置仍存在，没有丢失：
`1164→107`、`1169→108`、`rar5:3985→115`、`3977→130`、`3987→131`、`4032→132`、`4033→133`、`4038→134`、`4039→135`、`4050→136`、`4052→137`、`4074→138`。

## 2. 排序键（写死，完整可复算）

```text
1. tier_rank                  write=0, exec=1, leak=2, read=3
2. danger_rank                write: memcpy_dst 0 > use_after_free 1 > str_write 2 > array_index_write 3 > alloc_size 4 > 其它 5
                              exec : command_exec 0 > path_traversal 1 > privilege_change 2 > 其它 3
                              leak : format_string 0 > 其它 1
                              read : array_index_read 0 > macro_read 1 > lib_read 2 > 其它 3
3. source_rank                entry_param_length 0 > entry_param_buffer 1 > 其它 2
4. min_cross_function_edges   min over surviving paths of "相邻 step.function 不同" 的次数
5. -source_count              源越多越前
6. min_path_len               组内最短步数
7. file → 8. line → 9. function → 10. subtype → 11. tier    （升序，稳定 tie-break）
```

- `cross_function_edges(path)` 只看**真实函数切换**：每个跨函数跳转在 `steps` 里追加一个 `call_arg` 步（`taint.py:1076-1082`），步内 `function` 是调用方；空函数名跳过，不当作一次切换。它不等于 `path_len`（调用 sink 多一个终点步）。
- 每条 lead 输出 `rank`、`danger_rank`、`source_rank`、`source_kinds`、`min_cross_function_edges`、`min_path_len`、`cwe`、`driven_by`，结果 JSON 的 `rules` 段同时写出完整键与两张 rank 表。
- 键中不含时间、随机数、模型、文件系统顺序；同一 `taint_digest` 必得同一顺序（`test_ranking_key_is_complete_and_reproducible` 用“输入路径顺序反转”验证）。

## 3. 为什么 (a)(b) 不能硬做

- **(a) dominance**：需要“某个 `i < size` 检查必然支配某个 `buf[i]` 使用”的图关系与分支极性。当前 `control_flow_summary` 只给节点/边数量，`TaintStep` 只有 `kind/function/file/line/expression/via_global`。若用“同函数里出现过 `<`”近似，就会把 `vvdec` 的 `it_write[-1]`（无上界检查，C 的真命中）误判为有界。
- **(b) capacity_aligned**：需要把 `malloc(n*4)` 的尺寸表达式和 `i < n` 的约束表达式绑定到同一对象并证明等价。`field` 是源码文本，文本相同不代表同一界；没有符号执行/约束求解就不能做。
- **(d) 的扩展“常量下标”**：需要显式的常量下标事实；从 `field` 文本解析 `[0]` 属于文本猜测，本轮不做（见 §1.4 第 9–12 条：常量/夹紧行仍被排到前排）。

## 4. 代价与可回查

| 指标 | AUD-21 | AUD-22 |
|---|---|---|
| 基线耗时 | 280.94 s | **456.24 s** |
| A / A2 / B / C | 25.19 / 22.83 / 2.42 / 120.28 s | 31.56 / 32.97 / 4.02 / 164.65 s |

两次运行在同一机器、同一工作区，耗时整体上浮；排序本身只是对 369 条 lead 排序 + 对路径做一次 `steps` 遍历，没有新增 I/O、模型或外部进程。**没有用耗时差异声称性能变化。**

回查命令（仓库根目录，纯本地）：

```text
python -c "import json;d=json.load(open('artifacts/taint_recall_2026-11-05/results_aud22/libarchive-03b4260-baseline.json',encoding='utf-8'));t=d['triage'];print(d['path_count'],t['lead_path_count'],t['lead_location_count'],t['by_reason']);print([l['rank'] for l in t['leads'][:12]])"
```

## 5. 诚实段落：排序让 lead 集“更好用”了吗

**部分更好用，但没有解决“前 12 条是否真可疑”。**

- **案例名次**：B 本来就在第 4，保持；A/A2 从 13 升到 11（新进前 12）；C 仍 30/43。C 的名次完全由“同桶内行号升序”决定——`xCreateFrame:1221` 排在 `xConvertPayloadToRBSP:1428` 前面，和哪一行更可疑无关。这说明 tie-break 仍是阅读顺序，不是证据强度。
- **前 12 条信号密度**：1/12 vs 旧顺序 2/12，**没有变好**。新顺序前列是 9 条 `memcpy_dst`，其中 8 条在调用点就能看到夹紧或常量；旧顺序前列是常量下标的 `array_index_write`。两种顺序都在“已知安全”的行上打转，因为缺 (a)(b) 的事实。
- **为排序付出的代价**：召回零代价（4/4 exact、位置集合 369 不变、抑制计数一模一样）；代价是**排序键的假设被证伪**——hazard 优先把已夹紧的 memcpy 提前，反而挤掉了旧顺序里 2 条有信号的行中的 1 条（4178 `malloc(folder_outbytes_remaining)` 从第 10 降到 83）。这不是 bug，是缺事实条件下的必然结果。
- **结论**：排序提供了“可复算、可解释、可审计”的顺序，并让 A/A2 的真值进入前 12；但**没有提升前 12 的信号密度**。下一轮若要继续，应该先补 dominance/容量事实（新增解析事实，不是调排序键），或者对新键做**预注册**的对照实验（例如按 `-source_count` 优先、或把 read 层常量下标排除），而不是在看到本轮结果后回头改键。

## 6. 改动清单

| 文件 | 内容 |
|---|---|
| `src/vulnagent/research/taint_triage.py` | 新增 `cross_function_edges`、`DANGER_RANK`、`SOURCE_RANK`、`RANKING_KEY_FIELDS`、完整排序键与 `rank`；`TriageLead` 增加排序字段；抑制逻辑未改 |
| `experiments/taint_recall_eval.py` | 输出 `ranking`（`truth_rank` / `lead_location_count` / `truth_in_top_12`），写入 `results_aud22/` |
| `tests/research/test_taint_triage.py` | 新增 5 例：跨函数边计数、键完整/可复算、位置集合不变、hazard 优先、长度源优先 |

**未改**：`taint.py`、`discovery.py`、`cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`。

## 7. 遗留

1. **(a) dominance**：需新增“分支条件 + 极性 + 支配边”事实；在这之前，任何“夹紧”排序都是猜。
2. **(b) capacity_aligned**：需新增“分配尺寸表达式 ↔ 下标约束”绑定与符号等价能力。
3. **常量下标检测**：需显式事实；当前 `field` 文本不可靠。
4. **tie-break 仍是行号**：同桶内多行（A 的 191–332、C 的 1221–1428）无法区分，名次差异不代表可疑度。
5. **阈值/键的对照实验**：若改排序键，必须先落新 spec 再跑，不能在本报告结果上回调参数。
