# AUD-21 read 层分诊/抑制 — 实测报告

日期：2026-11-06
分支：`baseline-2026-11-02`
规格：[AUD-21 spec](../../.trae/specs/AUD-21-taint-read-triage/spec.md)
原始结果：`artifacts/taint_recall_2026-11-05/results_aud21/*.json`（本报告所有数字均来自这些文件，可用下方“回查”命令逐项复算）

## 1. 结论（先给结果）

### 1.1 抑制规则（两条，均写死在 spec §1.2）

| 规则 | 判定（静态、可复算） | 处理 | 计数口径 |
|---|---|---|---|
| R1 `redundant_fanout` | 同一 sink 位置 `(file, line, function, subtype, tier)` 上，源身份 `(kind, function, name)` 重复 | 每源保留 1 条代表（`confidence` 排名 → `path_len` → `path_id` 字典序最小），其余移出 lead 视图 | 每条被折叠路径可按键找到代表（程序断言） |
| R2 `deep_global_chain` | `tier=="read"` 且 `confidence=="low"` 且 `path_len>=8` | 移出 lead 视图；位置只在**全部**路径都被降级时才整体降级 | 三条件同时成立才计数，阈值 8 写死在 spec |

- **不删除任何事实**：`TaintSummary.paths` 一条未动，被抑制路径仍可按 `path_id` 在 `taint_summary.json` 与分诊结果的 `suppressed` 样本里回查。
- **fail-closed**：`status != path_found` → `not_applicable`、`leads=()`（空视图不会被读成“无 lead”）；`truncated=true` → `triaged_partial`。`budget_exhausted ⇒ paths==()` 与 `truncated` 产生条件零改动。

### 1.2 每条规则的效果（libarchive 基线 03b4260，`TaintCaps()` 默认值）

| 项 | 数值 | 占被抑制总数 | 占全部路径 |
|---|---|---|---|
| 总路径（未变） | **180,061** | — | 100% |
| R1 折叠 | **64,744** | 36.2% | 36.0% |
| R2 降级 | **114,278** | 63.8% | 63.5% |
| 被抑制合计 | **179,022** | 100% | **99.42%** |
| **留在 lead 视图的路径** | **1,039** | — | 0.58% |
| 其中 write 代表 | 316 | — | — |
| 其中 read 代表 | 723 | — | — |
| 位置整体降级（R2 导致） | **3** | — | 位置 372 中的 0.8% |

按层拆分（`by_tier` 求和 = 180,061，已校验）：

| tier | 路径 | 位置 | lead 位置 | 整体降级 | R1 | R2 |
|---|---|---|---|---|---|---|
| write | 51,607 | 106 | 106 | 0 | 51,291 | 0 |
| read | 128,454 | 266 | 263 | 3 | 13,453 | 114,278 |

**lead 集从“180,061 条路径”降到“1,039 条代表路径 / 369 个位置”**（原 372 个位置，3 个 read 位置被整体降级）。

### 1.3 4 个案例的 `exact` 是否保持：4/4 保持

| 案例 | 路径数（与 AUD-20 一致） | 分诊前判定 | 分诊后判定 | 分诊后 exact 代表 `path_id` | lead 位置数 | 折叠 / 降级 |
|---|---|---|---|---|---|---|
| A Ghostscript 44034 | 1,019 | exact（33 条 exact） | **exact** | `1698ba04805452a4`（行 332，AUD-20 的 `01e1d91cdc6e9c46` 作为同源同位置冗余被折叠） | 73 | R1=490，R2=6 |
| A2 Ghostscript 真实入口 | 114 | exact（4 条 exact） | **exact** | `431407522a976720`（不变） | 27 | R1=86，R2=0 |
| B libmspack 2004 | 323 | exact（20 条 exact） | **exact** | `2700c4c9d26a2b88`（行 374，AUD-20 的 `174a97e6cd18bb04` 同位置被折叠） | 47 | R1=10，R2=0 |
| C vvdec 3.1.0 | 375 | exact（3 条 exact） | **exact** | `679fcba9bdeab8ad`（不变，`path_len=0` 同函数） | 43 | R1=118，R2=0 |

- **没有任何已命中案例被抑制没。** A/B 的“exact 代表 id 变了”是 R1 折叠的正常结果：`exact` 判定的单位是 sink 位置，两个 `path_id` 都在同一行（332 / 374），位置仍在 lead 视图；原 id 未被删除。
- 路径数 1,019 / 114 / 323 / 375 与 AUD-20 完全一致 → 分诊没有改动投影。

## 2. 误抑率评估（可复核）

### 2.1 R1：机械核对 100%

不抽样。判定是程序化的：每条 `redundant_fanout` 路径必须能在同一 `(source identity, sink location)` 键下找到留下的代表。落实在两处：

- `tests/research/test_taint_triage.py::test_every_folded_row_names_a_visible_representative`（12 路径 → 9 折叠，逐条断言代表存在且 `sources` 含该源）；
- `tests/research/test_taint_triage.py::test_redundant_fanout_folds_and_names_the_representative`。

因此 R1 的误抑率按定义是 **0**（不存在“折叠后无代表”的行）；它的风险不是误抑而是“同源同位置的多条证据被压成 1 条”，报告的 `path_count`/`suppressed_path_count` 保留了这个压缩比。

### 2.2 R2：人工抽查 N=20（抽样写死在 spec §5.3）

抽样规则：`seed = sha256(taint_digest + ":" + reason)[:8]`；候选按 `path_id` 升序；起点 `seed % n`、步长 `max(1, n // 20)`；取 20 条。基线 `taint_digest` 与结果文件相同，任何人可用同一规则复算到同样的 20 条。

| # | path_id | 位置 | 下标/字段 | 位置是否仍在 lead |
|---|---|---|---|---|
| 1 | `063198488eb53f9d` | 7zip.c:4681 `riscv_Convert` | `buf[i + 2]` | 是 |
| 2 | `12f9712ef667ff1a` | 7zip.c:4672 `riscv_Convert` | `buf[i]` | 是 |
| 3 | `1ff8f3190074f77e` | 7zip.c:4956 `Bcj2_Decode` | `zip->sub_stream_size[0]` | 是 |
| 4 | `2cf729f7d9f68615` | 7zip.c:4981 `Bcj2_Decode` | `zip->odd_bcj[i]` | 是 |
| 5 | `39baa7eada3de1e1` | 7zip.c:4470 `armthumb_Convert` | `buf[i + 2]` | 是 |
| 6 | `466becf2f523c31a` | 7zip.c:4956 `Bcj2_Decode` | `zip->sub_stream_buff[0]` | 是 |
| 7 | `53155cf4a315c0ab` | 7zip.c:4470 `armthumb_Convert` | `buf[i + 2]` | 是 |
| 8 | `5fada30d3ed8d818` | 7zip.c:4467 `armthumb_Convert` | `buf[i + 1]` | 是 |
| 9 | `6c70c58fd99b3293` | 7zip.c:4981 `Bcj2_Decode` | `zip->odd_bcj[i]` | 是 |
| 10 | `795a31bd5c16ba89` | 7zip.c:5064 `Bcj2_Decode` | `out[i]` | 是 |
| 11 | `864c04ab569d26aa` | 7zip.c:3811 `seek_pack` | `zip->si.pi.positions[zip->pack_stream_index]` | 是 |
| 12 | `93638b8e0fcc9b28` | 7zip.c:4955 `Bcj2_Decode` | `zip->sub_stream_bytes_remaining[0]` | 是 |
| 13 | `a0407a43f99c221f` | 7zip.c:4956 `Bcj2_Decode` | `zip->sub_stream_buff[0]` | 是 |
| 14 | `acdffc6020c8d20c` | 7zip.c:5018 `Bcj2_Decode` | `buf0[inPos++]` | 是 |
| 15 | `b99f74ee24dbb9e7` | 7zip.c:4959 `Bcj2_Decode` | `zip->sub_stream_bytes_remaining[2]` | 是 |
| 16 | `c653c4497a65abde` | 7zip.c:4703 `riscv_Convert` | `buf[i + 2]` | 是 |
| 17 | `d31b0d6fa2c7fbe8` | 7zip.c:1758 `decompress` | `zip->odd_bcj[i]` | 是 |
| 18 | `dfe41203fea95417` | 7zip.c:4190 `setup_decode_folder` | `b[0]` | 是 |
| 19 | `ece7b9c3d5024f98` | 7zip.c:4958 `Bcj2_Decode` | `zip->sub_stream_buff[1]` | 是 |
| 20 | `f971cab2ad65d988` | 7zip.c:4704 `riscv_Convert` | `buf[i + 3]` | 是 |

- 机械核对：**20/20 位置仍出现在 lead 视图**（0 条“降级后位置消失”）。
- 人工读源码核对（判定标准 a/b/c）：
  - `armthumb_Convert`：循环条件 `for (i = 0; i + 4 <= size; i += 2)`，故 `buf[i]..buf[i+3]` 均在同一循环上界内；
  - `riscv_Convert`：函数入口 `if (size < 8) return;` 后 `size -= 8`，再 `for (i = 0; i <= size; i += 2)`，`buf[i+1/i+2/i+3]` 受同一界约束；
  - `Bcj2_Decode`：`odd_bcj` 是固定 `[16]` 数组，`i` 由 `odd_bcj_size`（写入时夹紧）约束；`sub_stream_buff[]`/`sub_stream_bytes_remaining[]` 下标为常量 0/1/2；`buf0[inPos++]`/`out[i]` 受 `limit`/`outPos` 与 `size` 约束；
  - `setup_decode_folder` 的 `b[0]`、`seek_pack` 的 `positions[pack_stream_index]`：常量下标或已由 `pack_stream_index` 上界检查覆盖。
- 判定：这 20 条都属于“深链 + 全局跳转”的整对象传播，**不是该行的直接数据关系**；且所在位置仍有未降级代表可见 → 按 spec §5.3(c) 记为正确抑制。
- **R2 误抑 0/20 = 0%。**

### 2.3 位置整体降级：3 条，逐个核对

| 位置 | 函数 | subtype | 路径 / 源 | 判定 |
|---|---|---|---|---|
| rar5.c:539 | `circular_memcpy` | `memcpy_dst` | 16 / 3 | 正确：`len1 = mask+1-(start&mask)` |
| rar5.c:540 | `circular_memcpy` | `memcpy_dst` | 16 / 3 | 正确：`len2 = end&mask`，`len1+len2 = end-start` |
| rar5.c:542 | `circular_memcpy` | `memcpy_dst` | 16 / 3 | 正确：`(end-start)` 分支 |

源码核对：`if ((start & mask) > (end & mask)) { len1 = mask+1-(start&mask); len2 = end&mask; }`，两支的读写区间都落在 `window[0..mask]`（`mask+1` 字节环形窗）内，且 `len1+len2` 不超过 `mask+1`。这三行是**被 mask 夹紧的环形拷贝**，不是可疑越界读 → 整体降级正确，**误抑 0/3**。

### 2.4 汇总

| 项 | 样本 | 误抑 | 复核方式 |
|---|---|---|---|
| R1 折叠 | 64,744 条 | 0 | 程序断言（代表必须存在） |
| R2 降级 | 20 条抽样 | 0/20 | 逐条源码 + 位置可见性 |
| 位置整体降级 | 3 个位置 | 0/3 | 逐行源码夹紧关系 |

## 3. 代价与可回查

| 指标 | AUD-20 | AUD-21 | 说明 |
|---|---|---|---|
| 基线总路径 | 180,061 | **180,061** | 投影零改动 |
| `truncated` | false | **false** | 未触发 |
| `budget_exhausted` | 无 | **无** | 未触发 |
| `TaintCaps` | 默认 | **默认** | 未抬 cap |
| 基线耗时 | 305.57 s | **280.94 s** | 分诊开销在噪声内（单机同一工作区，波动可见） |
| 案例耗时 A / A2 / B / C | 26.55 / 25.90 / 2.04 / 138.28 s | 25.19 / 22.83 / 2.42 / 120.28 s | 同上 |

回查命令（在本仓库根目录执行，纯本地、无网络）：

```text
python -c "import json;d=json.load(open('artifacts/taint_recall_2026-11-05/results_aud21/libarchive-03b4260-baseline.json',encoding='utf-8'));t=d['triage'];print(d['path_count'],t['total_paths'],t['lead_path_count'],t['lead_location_count'],t['demoted_location_count'],t['by_reason'],t['by_tier'])"
```

产物：

| 文件 | 内容 |
|---|---|
| `results_aud21/libarchive-03b4260-baseline.json` | 180,061 路径的计数、369 个 lead（含代表 `path_id`）、3 个整体降级位置、R1/R2 各 20 条确定性样本 |
| `results_aud21/ghostscript-44034.json` / `-real-entry.json` / `libmspack-2004-chmd.json` / `vvdec-3.1.0-rbsp.json` | `triage` 段 + `verdict`（全路径）/`verdict_lead`（lead 视图）+ `exact_at_lead` |

**未生成逐路径台账 `paths_<case>.jsonl`**：基线 180k 行约数十 MB，不适合入库；spec §4 承诺的该产物在 `spec.md §8` 记为执行修订，由“完整 leads 列表 + 每原因 20 条确定性样本 + 折叠代表断言”替代，复算能力不降（见 §2 抽样规则）。

## 4. 诚实段落：lead 集是否“真的更好用”

**更好用，但“更好用”来自条数，不来自排序。**

- **还剩多少条**：369 个位置 / 1,039 条代表路径（write 106 位置 / 316 条，read 263 位置 / 723 条）。从 180,061 条降到 1,039 条，人工可读；按位置看只从 372 降到 369（-0.8%），说明**收益几乎全部来自“同源同位置证据折叠”，不是“更多噪声位置被消灭”**。
- **前 N 条是否还有真信号**：lead 视图按 `(tier, -source_count, max_path_len, file, line)` 排序，顺序**只是阅读顺序，不是漏洞优先级**（spec §1.3 明确不产生“可疑度”字段）。前 12 条 read lead 逐条看过：`7zip.c:1164/1169` 的 `zip->si.ss.digests[zip->entry->ssIndex]`、`rar5.c:3985` 的 `rar5->cstate.dready[i]`、`7zip.c` `setup_decode_folder` 的 `zip->sub_stream_buff[i]`/`folder->coders[i]`/`fc[3]` 都是真实的解析器结构体/数组读，**不是噪声文本**；但其中 `folder->coders[0]`、`folder->coders[1]` 是常量下标，属于低价值但真实的读。也就是说：**前部仍有真信号，但没有任何机制保证“真漏洞排在前”**。
- **为保持召回付出的代价**：
  1. 用户建议的“同函数 + `path_len<=N` 抑制”被**否决**——C 唯一的 `exact` 就是 `path_len=0` 同函数，实施会把 C 从 exact 打成 miss（spec §3 反例表）；
  2. “只要 `confidence=low` 就抑制”也被否决——B 的 exact 恰是 low（`174a97e6cd18bb04`）；
  3. R2 在本批 read 路径上实际等价于 `path_len>=8`（因为 100% read 路径 `confidence=low`），它压掉了 88.9% 的 read 路径。**代价是：一个“源在 8 条调用边之外、但确实可达”的深层读漏洞会被移出 lead 视图**。它没有被删除，但默认人工工作集里看不到；要复核必须回到 `taint_summary.json`/`suppressed`。这是为把 18 万降到 1 千而承担的真实风险，不能声称“零漏报”。
  4. 没有实现 dominance/上界与容量同源抑制：`TaintPath` 不携带 condition/支配/分配表达式，强行实现只能靠文本猜测，会把 C 这类真命中一起降级。**因此 lead 集里仍混有大量“循环上界内”的无害下标读**（如 `armthumb_Convert` 这类），只是它们被折叠成每源 1 条，不再占用人工条数。

**结论：分诊让 lead 集从“不可人工消费”回到“可人工消费”，代价是把深层读依赖整体移出工作集；它不是精度提升，而是可用性提升。**

## 5. 改动清单

| 文件 | 内容 |
|---|---|
| `src/vulnagent/research/taint_triage.py`（新增） | 纯函数分诊：R1/R2、固定 reason 常量、`DEEP_CHAIN_MIN_EDGES=8`、lead/样本上限、fail-closed 三态、确定性抽样。只读 `summary`。 |
| `src/vulnagent/automation/discovery.py` | `_record_taint_stage` 追加 `taint_leads.json` 与 `stage["lead_view"]`；异常隔离为 `lead_status="failed"`，不影响 `taint_summary.json` 与运行。 |
| `experiments/taint_recall_eval.py` | 输出 `triage` 段、`verdict_lead`、`exact_at_lead`；重测写入 `results_aud21/`。 |
| `tests/research/test_taint_triage.py`（新增） | 11 个用例：只读、R1 代表、异源不折叠、C 形状回归、R2 三条件、整体降级、`not_applicable`、`truncated`、抽样可复算、折叠代表可见、排序。 |
| `tests/research/test_taint_path_sample.py` | 新增 `taint_leads.json` 生成与失败隔离两例。 |
| `tests/research/test_taint_stage_wiring.py` | stage 键集合加入 `lead_view` 并断言计数关系。 |

**未改动**（以 `git diff` 为准）：`src/vulnagent/research/taint.py` 的路径产出、`budget_exhausted ⇒ paths==()`、`truncated`、`TaintCaps` 默认值、四档判定；未碰 `harness_gen.py`、`tests/unit/test_harness_lifecycle.py`、`src/vulnagent/cases/`、前端文件。

定向测试：`tests/research` 全目录（重点 `test_taint_triage.py` / `test_taint_path_sample.py` / `test_taint_stage_wiring.py` / `test_taint_budget.py`）。未跑全量 pytest。

## 6. 遗留

1. **dominance/上界抑制未实现**：需要先在 parser/taint 事实里增加“支配关系 + 分支极性 + 长度比较”，再在 `TaintPath` 上携带 condition 事实；否则只是 may-guard，会误伤真命中。这是下一轮才能做的工作，不是本轮遗漏。
2. **容量同源抑制未实现**：缺分配大小表达式与下标约束的等价判定，需要新增事实种类（分配点 ↔ 约束表达式），不能靠文本相似。
3. **lead 只按 tier/源数/长度排序**，不是漏洞优先级；若后续要“前 N 条更像真漏洞”，需要独立的可疑度模型与标注集，且不能回写成正式状态。
4. **R2 的阈值 8 只在本批验证过**（基线 read 路径 100% low）；若其他项目的 taint 会产出 medium/high 的跨函数读，需要重新测阈值分布，不能在实现里隐式调参。
5. 逐路径台账未入库（见 §3），如需全量复算，用 `results_aud21` 的 `taint_digest` + spec §5.3 抽样规则重跑即可。
