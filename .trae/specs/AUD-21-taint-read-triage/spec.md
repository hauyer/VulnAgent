# AUD-21 read 层分诊/抑制 — Spec（执行前冻结）

日期：2026-11-06
分支：`baseline-2026-11-02`
前置：AUD-20（`artifacts/taint_recall_2026-11-05/report_aud20.md`）。补类后 4/4 `exact`，但 read 层 128,454 条（`array_index_read` 126,380 条）让 lead 集不可人工消费。

## 0. 目标与范围

给 **read 层**加一层**只读分诊**：把 18 万条路径投影成可人工消费、可复核、可回查的 lead 视图；不删除、不改写 `TaintSummary.paths`，不改任何 fail-closed 语义。

明确不做：不改 `budget_exhausted ⇒ paths==()`；不改 `truncated` 的产生条件；不抬 `TaintCaps`；不改四档判定（`exact`/`function`/`file`/`miss`）；不改 `build_taint_summary` 的路径产出与顺序；不为 `chmd.c` / `vvdecimpl.cpp` / libarchive 写特例；不新增排序即定论的"漏洞优先级"字段。

## 1. 分诊模型（写死）

### 1.1 单位

- **路径（path）**：既有 `TaintPath`，仍是唯一权威事实；数量不变。
- **lead**：一个 **sink 位置** `(file, line, function, subtype)`。位置是人工复核的最小单位；同一位置的多条路径是**同一处的证据扇出**，不是多个线索。
- **suppressed（被抑制）**：不进 lead 视图的路径，但**保留在 `TaintSummary.paths`**，并在分诊结果里以 `path_id` + 原因 + 源/汇身份列出，可逐条回查。

因此"抑制"= 从 lead 视图移出，**不是删除事实**。"命中是否还可见"的答案固定为：是，`paths` 与 `suppressed` 两处都能按 `path_id` 找到。

### 1.2 规则（两条，均为静态、确定、可复算、有计数）

**R1 `redundant_fanout`（折叠，非抑制）**

- 判定：两条路径的 `(source.kind, source.function, source.name)` + `(sink.file, sink.line, sink.function, sink.subtype)` 完全相同。
- 处理：保留 1 条代表，其余标 `redundant_fanout`，移出 lead 视图。
- 代表选择（与遍历顺序无关，按内容确定）：`(confidence 排名 medium<low, path_len, path_id)` 字典序最小者。
- 可复核性：每个被抑制路径必须能按同一四元键找到其代表；选不出代表即为分诊错误（测试断言 0）。

**R2 `deep_global_chain`（降级，read 层）**

- 判定（同时满足）：`sink.tier == "read"`；`confidence == "low"`（链上出现过 global/indirect 跳转）；`path_len >= 8`。
- 处理：标 `deep_global_chain`，移出 lead 视图；**该位置若还有其它未被降级的路径，位置仍留在 lead 视图**（位置只有在其全部路径都被抑制时才整体降级，并单独计数）。
- 依据：`confidence="low"` 说明证据链经过全局变量/间接跳转；`path_len>=8` 说明源到汇至少跨 8 条调用边。两者同时成立时，路径表达的是"整个对象可控"的传递闭包，而不是源与汇之间的直接数据关系。阈值 8 写死在本 spec，实测分布见 §2，可被后续规格替换但不得在实现里隐式调整。

**规则 1（跨函数/局部性）为什么不用：实测反例。** C 的唯一 `exact` 路径 `679fcba9bdeab8ad`（`vvdecimpl.cpp:1428` `it_write[-1]`）正是"同函数、`path_len=0`"。按"同函数且 `path_len<=N` 即抑制"会在 C 上丢掉全部 3 条 `exact`，直接违反"不许把已命中的案例抑制没"。因此该方向**否决**，写入 §3 的反例表。

**规则 3（容量同源）为什么不用：** `malloc(n*4)` 与 `i<n` 的"同源"需要类型/别名/表达式等价判定；当前 `TaintPath` 不携带分配表达式，parser 事实里也没有"分配大小 ↔ 下标约束"的可判等价关系。强行按文本相似实现即为猜测，违反"可写死、可解释"。本次不实现，记为后续需要新增事实种类的工作。

**规则 2（dominance/上界）为什么不用：** parser 有 `condition`/`comparisons` 事实，但只有**语法**（操作符 + 左右文本 + 标识符），没有支配关系与分支极性；`TaintPath` 不携带这些事实，且 taint 层的 `control_status` 恒为 `unknown`。按"同函数内、位于 sink 之前的比较"实现只是 may-guard，会把 C 这类真命中一起降级。本次不实现（见 §3）。

### 1.3 排序（视图内，不产生结论）

lead 视图按固定键排序（仅用于阅读顺序，不作为漏洞优先级）：
`(tier_rank: write<exec<leak<read, -source_count, max_path_len, file, line)`。
`source_count` = 该位置的不同源身份数。该键不含"可疑度"字样，也不写回任何状态字段。

### 1.4 fail-closed

- `summary.status != "path_found"`（含 `no_path` / `budget_exhausted` / scope 失败）→ 分诊 `status="not_applicable"`，`leads=()`，`by_reason` 全 0，`reason=summary.status`。**空视图不得被读成"没有 lead"**：`not_applicable` 与"0 lead"在结构上可区分。
- `summary.truncated == True` → 分诊仍执行，但 `status="triaged_partial"` 并在结果里保留 `truncated=true`；不得声称 lead 集完整。
- 分诊自身异常（不可复算、代表缺失）→ 抛出，不返回半成品；生产写入侧按既有 sample 风格隔离为 `lead_status="failed"` + 原因，不影响 `taint_summary.json` 与运行。
- 分诊不改变 `TaintSummary` 的任何字段，不参与 `taint_digest`，不影响缓存。

## 2. 实测分布（规则设计依据，2026-11-06 只读测量）

同一 `TaintCaps()` 默认值、同一冻结 entry basis/scope（`artifacts/_aud21_probe/distribution.json`）：

| 指标 | libarchive 基线 | B mspack | C vvdec |
|---|---|---|---|
| `array_index_read` 路径 | 126,380 | 198 | 375 |
| 不同 path_id | 126,380 | 198 | 375 |
| **不同 sink 位置** | **240** | 27 | 43 |
| 不同源身份 | 19 | 16 | 22 |
| `path_len` 中 ≥8 的路径 | 112,393（88.9%） | 0 | 0 |
| `confidence=low` | 126,380（100%） | 174 | 206 |
| 同函数（`path_len=0`） | 17 | 70 | 138 |
| 单源最大扇出 | 121,027（95.8%，`read_header:a`） | 17 | 76 |
| 下标形状（常量/标识符/表达式） | 46,238 / 35,926 / 40,054 | 71 / 95 / 32 | 100 / 78 / 28 |

结论：噪声明细是**扇出**（一个 `a` 源 × 240 个位置 × 多条链），不是 240 个需要人看的不同位置。所以主收益来自 R1（折叠）；R2 只清理"深链 + 全局跳转"的残余。

## 3. 反例与否决记录（写死，不许在执行中改口）

| 候选规则 | 实测后果 | 判定 |
|---|---|---|
| 同函数 + `path_len<=N` 即抑制 | C 的 3 条 `exact`（`679fcba9bdeab8ad` 等，`path_len=0`）全部被抑制，C 由 exact 变 miss | **否决** |
| 按 `confidence=low` 抑制 | B 的唯一 `exact`（`174a97e6cd18bb04`，`confidence=low`）被抑制，B 由 exact 变 miss | **否决** |
| 按下标形状（常量/宏常量优先）抑制 | 无法区分宏常量与循环计数器（B 的 `pmgl_Signature` 与噪声 `i` 同为裸标识符）；且 C 的下标 `-1` 是数值常量 | **否决**（离散度高但不可判） |
| dominance/上界降级 | `TaintPath` 不含 condition 事实、`control_status` 恒 `unknown`；may-guard 会连带降级 C | **本次不实现** |
| 容量同源抑制 | 缺分配表达式与等价判定 | **本次不实现** |

## 4. 实现落点

| 文件 | 变更 |
|---|---|
| `src/vulnagent/research/taint_triage.py`（新增） | 纯函数式分诊：`triage_taint_paths(summary, ...)` → `TriageReport`；`sample_suppressed(report, reason, n, seed)` 确定性抽样；固定 reason 常量；`DEEP_CHAIN_MIN_EDGES=8`；lead 上限与抑制样本上限。 |
| `src/vulnagent/automation/discovery.py` | `_record_taint_stage` 追加有界 lead 视图 artifact `taint_leads.json` 与 `stage["lead_view"]`（异常隔离为 `lead_status="failed"`）；不改变 `taint_summary.json`、`taint_paths_sample.json` 与 stage 既有键。 |
| `experiments/taint_recall_eval.py` | 输出 `triage` 段（`lead_count`、`by_reason`、`by_tier`、`exact_at_lead`）+ 逐路径台账 `results_aud21/paths_<case>.jsonl`（供抽查复算）；`--out` 指向 `results_aud21/`。 |
| `tests/research/test_taint_triage.py`（新增） | R1/R2/排序/fail-closed/抽样可复算；B、C 的 exact 路径在 lead 视图内。 |
| `tests/research/test_taint_stage_wiring.py` 或新增用例 | `taint_leads.json` 生成且 `stage["lead_view"]` 有计数；`not_applicable` 不产生空 lead 结论。 |

`taint.py` 的 `paths` 产出、`truncated`、`budget_exhausted`、`TaintCaps` **零改动**（以 `git diff` 不含这些行为变更为准）。

## 5. 重测协议与必报指标

1. 案例：A、A2、B、C 配置与 AUD-20 完全一致；基线 libarchive 同一冻结 basis/scope、`TaintCaps()` 默认值，**必须重跑**。
2. 必报：
   - 4 个案例抑制前后 `exact` 是否保持（`exact@full` 与 `exact@lead` 两列，含 `path_id`）；
   - 基线 lead 数（路径数 → 位置数，分 read/write 列）；每类抑制各消多少条（R1 / R2 / 位置整体降级）；
   - 误抑率抽查：R1 为**机械核对 100%**（每条被抑制路径必须按四元键找到代表，程序断言）；R2 为**人工抽查 N=20**，抽样规则见下，判定标准见下；
   - 耗时前后对比、`truncated`/`budget_exhausted` 状态。
3. 抽查方法（写死，可复算）：
   - `seed = sha256(taint_digest + ":" + reason)[:8]`；候选按 `path_id` 升序；起点 `seed % n`，步长 `max(1, n // 20)`；取 20 条。
   - 判定：对该条被抑制路径，人工核对源码行——(a) 是否为读（下标/库读/宏读）；(b) 是否存在支配该行的长度/边界检查，或该位置是否另有未降级路径；(c) 若抑制后该位置仍留在 lead 视图，则视为"证据冗余、位置未丢"，记正确抑制；若位置被整体降级且该行确为可疑读，则记误抑。
   - 误抑率 = 误抑数 / 20，逐条给出 `path_id`、`file:line`、判定与一句话依据。
4. 报告：`artifacts/taint_recall_2026-11-05/report_aud21.md`；同时更新 `report_aud20.md` 的对照表，新增"分诊后是否仍 exact"列（保留 AUD-20 原表其余列，不改历史数字）。

## 6. 完成判据

1. 规格四文件先落盘，再有代码改动。
2. `TaintSummary.paths` 条数、`truncated`、`budget_exhausted`、`TaintCaps` 与 AUD-20 逐项一致（同一案例重跑对比）。
3. 4/4 `exact@lead` 保持；若某案例下降则必须回退对应规则，不允许调参掩盖。
4. 每类抑制有计数、有 `path_id` 样本、有抽查判定。
5. 定向测试通过；不跑全量 pytest。
6. 提交 code 与 docs+artifacts 分开；提交前贴 `git diff --cached --name-only`。

## 7. 红线

不 pull / 不联网 / 不装包；不改 `src/vulnagent/research/` 的 fail-closed 语义（`budget_exhausted ⇒ paths==()`、`truncated` 一字不动）；不碰 `harness_gen.py`、`tests/unit/test_harness_lifecycle.py`、`src/vulnagent/cases/`、前端文件；不 amend、不 `-A/-u`；不暂存他人未提交文件；每个数字可回查 JSON。

## 8. 执行修订记录

**修订 1（2026-11-06，实现后、报告前）**

- §4 承诺的逐路径台账 `results_aud21/paths_<case>.jsonl` **未生成**。原因：基线 180,061 行约数十 MB，入库会显著放大仓库；且 `TaintSummary.paths` 本身保留在冻结投影中，台账只是其拷贝。
- 替代可复算方案（已实现）：`results_aud21/*.json` 的 `triage.leads` 含全部 369 个 lead 位置与代表 `path_id`、`path_count`、`sources`；`triage.suppressed` 按 reason 各保留 20 条确定性样本；`triage.demoted_locations` 全量（3 条）。抽样规则与 §5.3 完全一致，任何人可用同一 `taint_digest` 复算到同 20 条。折叠完整性由 `tests/research/test_taint_triage.py` 的程序断言保证（不是抽样）。
- §4 列的 `sample_suppressed(report, reason, n, seed)` 落为模块内部 `_sample(rows, size, seed)`：行为相同（`seed=sha256(digest+":"+reason)`、`path_id` 升序、起点/步长同上），只是不对外导出；对外事实是 `TriageReport.suppressed` 与 `MAX_TRIAGE_SUPPRESSED_PER_REASON`。

**修订 2（2026-11-06，重测后）**

- §5.2 的“4 个案例 `exact` 保持”发现一个表述精度问题：`exact` 的判定单位是 **sink 位置**，而 lead 视图按 R1 只保留每源每位置的**代表**。因此 A 的 `01e1d91cdc6e9c46`、B 的 `174a97e6cd18bb04` 在 lead 视图中被同位置代表（`1698ba04805452a4` / `2700c4c9d26a2b88`）替代，**位置仍 exact**，原 `path_id` 仍存在于 `TaintSummary.paths`。报告 §1.3 按“位置是否仍 exact + 代表 id”两栏写清，不把 id 变化写成命中丢失。

