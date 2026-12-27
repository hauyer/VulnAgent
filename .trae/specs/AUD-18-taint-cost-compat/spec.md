# AUD-18 污点成本与任务租约/预算相容性（v3）

状态：**待批准，不实现**（只写规格；不改变 fail-closed 语义）
日期：2026-11-05
关联：AUD-15（跨过程污点）、AUD-17（focus_plan，T6/T7 仍关闭）、D3（已落地，见 §5）

## 1. 结论

| 问题 | 结论 | 依据 |
|---|---|---|
| Q1 污点在哪一步 | 索引构建期（`index_from_ingest_and_map` 内），在任务执行期的 `_discover` 工作线程中，不在事件循环上 | `discovery.py:4455-4457`、`4496`、`5250-5253`；`program_facts.py:295-334`；`program_index.py:3019-3031` |
| Q2 96.5 s 是否越租约 | **否**。租约 90 s + 20 s 心跳未过期、无重入、无 cancel、无漏 finalise | 实测：20 次刷新、最大间隔 21.36 s、`expired=False`、`lease_lost=False`、`runtime_cancels=[]`、事件循环最大停顿 3.35 s |
| Q2 真正的越界点 | **`RunBudget.wall_cap`**：准备期 404.98 s 被计入 fuzz 预算，默认 CLI 330 s / intake 300 s，构建完成即 `available == 0` | `discovery.py:4605-4607`（把准备期计入）、`4623` 建账早于 `5250` 建索引；`run_campaign.py:431-452`、`484-486` |
| Q3 (a) 索引期按格式收窄 | **否决** | 见 §4.1 |
| Q3 (b) 落盘缓存 | **明确不采用**（实测覆盖不了唯一要省的场景） | 见 §4.2 |
| Q3 (c) 入口集由 request 显式带入 | **采纳方向，本规格只定义接口与不变量，不实现** | 见 §4.3 |
| 预算归属（准备期计入 `wall_cap`） | **仍未修**。D2 未批准、未实施；(c) 不替代 D2 | 见 §4.4 |
| focus_plan | 已修：限定名归一为裸符号（D3，`792ef8d`）；465 条路径的 `applied=0` 已定位到限定名 | 见 §5 |

## 2. Q1 证据链

| 位置 | 事实 |
|---|---|
| `automation/discovery.py:4455-4457` | `asyncio.create_task(asyncio.to_thread(self._discover, ...))` |
| `automation/discovery.py:4496` | `def _discover(...)`：任务执行期同步函数 |
| `automation/discovery.py:4605-4607` | 注释：预算在 admission/ingestion/indexing **之前**开始，准备时间计费 |
| `automation/discovery.py:4623` | `RunBudget(wall_cap=float(request.time_budget_seconds))` |
| `automation/discovery.py:5250-5253` | `build_sync_program_index(source_dir=..., ingest_result=..., source_snapshot_id=...)` |
| `automation/discovery.py:5257` / `5294` | `ensure_reachability` / `ensure_taint`（后者只做 digest 校验） |
| `research/program_facts.py:295-334` | 调用 `index_from_ingest_and_map(...)`，**未传 `taint_caps`** → 默认 `TaintCaps()` |
| `research/program_index.py:3019-3031` | `build_taint_summary` 在索引组装内、`source_facts` 释放（`:3068-3073`）之前执行 |

所以污点在 90 s 租约覆盖的时间窗内发生，但运行在工作线程，不阻塞心跳协程。

## 3. Q2 实测

`aud15_probe18.py`（真实 libarchive 工作区 + 真实 `Orchestrator._maintain_task_lease`）：

```text
ingest=3.29s
build_sync_program_index=404.98s
taint status=path_found reason='' paths=435847
ensure_taint(second call)=0.019s status=path_found paths=435847
lease refreshes=20 gaps=[20.01, ...] max refresh gap=21.36s expired=False
lease_lost=False runtime_cancels=[]
loop ticks=1308 max_tick_gap=3.35s
```

- 丢租约分支（`orchestrator.py:559-563`）未触发 → 未进入跳过 `_finalise_report` 的路径。
- `ensure_taint` 第二次 0.019 s：索引期已算好，任务期是 digest 命中。

预算缺口（同一实测）：准备期 404.98 s ≈ 非污点 308.4 s + 污点 96.54 s；默认 `wall_cap`：

- CLI：`--rounds` 默认 `60,60,90,120`（`cli.py:817`）→ 330 s（`cli.py:1001`）→ `metadata['time_budget_seconds']=330`（`cli.py:1110`）；
- intake：300 s（`intake/loader.py:78-80`、`intake/models.py:84`）；
- 契约兜底 1 s（`contracts/fuzz.py:19`），取值见 `agents/fuzz_agent.py:743-786`。

`available = wall_cap - max(epoch_booked, epoch_elapsed) - committed`（`run_campaign.py:444-452`）在索引构建后归零 → fuzz 拿不到预算，任务“空转”。

**关键判断：`rounds=60,60,90,120` 语义上是 fuzz 回合时长，把 405 s 准备期记入同一 `wall_cap` 是记账口径错误；这不是 fail-closed 语义，是预算归属语义。**

## 4. Q3 选型

三入口集的实测基数（2026-11-05，真实 libarchive 03b4260 工作区，caps 全开到 `1<<31` 只用于测峰值）：

| 入口集 | 路径数 | 污点耗时 | 吞吐 |
|---|---|---|---|
| 7z + RAR5 | 465 | 0.45 s | 1 033 paths/s（固定开销占主导） |
| tar | 105 671 | 22.28 s | 4 743 paths/s |
| 全 declared（690 条声明入口） | 435 847 | 96.54 s | 4 515 paths/s |

### 4.1 否决 (a)：索引期按目标格式硬收窄

1. 索引期没有“目标格式”输入：`detect_format(spec.name)` 在 `discovery.py:5902`，晚于索引构建 `5250`；且 `focused_libarchive` 只在 harness 生成后才确定（`discovery.py:5877`）。
2. 在 `research/` 内硬编码 libarchive 的“格式→入口函数”映射会越过 AGENTS §4 模块边界（`research/` 只消费程序事实，不持有产品/格式知识）。
3. 默认路径无法收窄：`--focus-symbol` 默认空（`cli.py:955`）；把空集当“污点不可用”与 AUD-15 已验收的三入口集 `path_found` 冲突，属语义回退。
4. 即使收窄到 tar 档，准备期 308.4 + 22.28 ≈ 330.7 s 仍 ≥ CLI 330 s：**(a) 单独不修复预算缺口**。

### 4.2 明确不采用 (b)：落盘缓存

**(b) 的实测结论**（实现已完成、已实测、随后回滚）：

```text
build#1=326.05s status=path_found paths=435847 taint_digest=5aeb2688bb36b0b4
cache_write=skipped:path_count_too_large bytes=0
cache_read=miss:absent
AssertionError: cache miss: build_taint_summary was called
```

`_TAINT_CACHE_MAX_PATHS = 131 072`，而全 declared 入口集实测 435 847 条路径 > 131 072 → 缓存 **根本没写**（`bytes=0`），第二次构建仍然全量重算。它唯一想省的场景（“全 declared 首次 96.5 s 之后的重复付费”）不在覆盖范围内。

而 (b) 能覆盖的两个入口集，本来就不值得缓存：

| 入口集 | 路径数 ≤ 131 072 | 污点耗时 | 缓存收益 |
|---|---|---|---|
| 7z + RAR5 | 是 | 0.45 s | ≈ 0.45 s，低于一次缓存读写的量级 |
| tar | 是（105 671） | 22.28 s | 最大 22.28 s，但需序列化 105 671 条路径（>100 MiB） |

**成本收益判定：** 覆盖不了的场景（435 847 > 131 072）正是主要痛点；能覆盖的场景收益近零。若为覆盖它而调大 `_TAINT_CACHE_MAX_PATHS`（≥ 435 847），就要接受 ≥ 400 MiB 级 payload 与同量级 IO，且与进程内 `ensure_taint`（0.019 s）相比净收益为负。

**留档（不是删除）**：

- 补丁：`artifacts/aud18_abandoned_cache/taint_cache_abandoned.patch`（24 510 B，4 个 `diff --git`：`discovery.py`、`program_facts.py`、`program_index.py`、`tests/research/test_taint_cache.py`；`git apply --check` 退出码 0）。
- 上述 4 个路径已 `git restore`（新测试文件已删除）；**未**改 `_TAINT_CACHE_MAX_PATHS`（源码中已不存在该常量，`Select-String` 计数 0）；**未**提交任何缓存代码。
- 当前 `src/vulnagent/automation/discovery.py` 的未提交改动属观测闭环线（`observation_round` 证据 ID），**不是**本线改动，未触碰。

### 4.3 采纳方向 (c)：入口集由 request 显式带入

**一句话**：把“入口集”从“索引期无法知道”变成“request 显式带入”；有线索时索引期只对匹配入口集做污点，无线索时按入口数量上限走保守路径，超出即 `budget_exhausted` fail-closed。

#### 4.3.1 接口与数据流（只定义，不实现）

```text
CLI / intake（automation，持有格式/产品知识）
  └─ 解析目标格式线索 → request.metadata["taint_entry_names"]: list[str]（可选）
       ↓（FuzzRequest.metadata，随请求带入；不新增 FuzzRequest 字段）
AutomationDiscoveryEngine._discover
  └─ build_sync_program_index(..., taint_entry_names=tuple(...))
       └─ index_from_ingest_and_map(..., taint_entry_names=...)
            ├─ ProgramIndex.taint_entry_basis = 归一后的显式入口集（冻结在索引里）
            └─ build_taint_summary(index, program_map=..., caps=..., entries=index.taint_entry_basis or None)
                 └─ 仍在 source_facts 释放之前（program_index.py:3019-3031 位置不变）
ensure_taint(index)：仍只做 digest 校验，不接受任何新参数
```

- 新键 `metadata["taint_entry_names"]`：`list[str]`；生产者 = 请求构造处（CLI `automation/cli.py:1085-1128` 的 metadata 字典；intake 侧对应构造处）；消费者 = `_discover` → `build_sync_program_index`。缺失 / 非 list / 全空 → 视为**无线索**（不是“无入口”）。
- 入口集只允许是**已声明/已解析入口总体**的子集：用 `taint._entry_functions(entries, analyzed)` 做名字级 join；解析不到的名字只计入 `counters.unresolved_entry_names`，绝不凭空造入口、绝不加入可达子集。
- `ProgramIndex` 新增冻结字段 `taint_entry_basis: tuple[str, ...] = ()`（末尾新增、有默认值，`replace`/kwargs 构造兼容）；`taint_digest_for(index, caps)` 的输入增加 `entry_basis_digest`。

#### 4.3.2 三件事

**(i) `source_facts` 释放前必须构建这条不变量怎么保持**

1. 入口集是**构造期参数**，不是“先建索引、再回头重算污点”。`build_taint_summary` 的位置（`program_index.py:3019-3031`，即 `source_facts=()` 的 `replace`（`:3068-3073`）之前）**一字不动**。
2. 入口集在 `index_from_ingest_and_map` 入口即归一（`str` 化、去空、去重、排序）并冻结到 `ProgramIndex.taint_entry_basis`，同一次构造调用内传给 `build_taint_summary(entries=...)`；不存在“带入口集的迟到重建”。
3. `ensure_taint`（`program_index.py:2891-2902`）签名不变，判据从 `taint_digest_for(index, caps)` 自动包含 `entry_basis_digest`（因为 basis 在 index 里）。若 digest 不匹配（例如 caps 变更），它仍走现有重算路径；`source_facts` 已释放时 `build_taint_summary` 的第一道守卫仍返回 `unavailable`，**不会**因为多了入口集而变成可重算或可猜测。
4. 现有守卫测试 `tests/research/test_taint_index_wiring.py`（“污点必须在 `source_facts` 释放前算好，否则生产索引一律 `unavailable`”）必须继续通过，不需要改断言；新增一条：带 `taint_entry_names` 构造后 `source_facts == ()` 且 `taint.status` 与路径数符合预期。

**(ii) 成本上界（写死具体数值 + 实测依据）**

| 项 | 数值 | 依据 |
|---|---|---|
| 显式入口名上限 `MAX_TAINT_ENTRY_NAMES` | **2048** | 实测最大入口总体 690 条（全 declared，`taint.py:63-66` 校准注释）→ 2× = 1380 → 取 2 的幂 2048（沿用 caps 的“峰值×2 向上取 2 的幂”方法） |
| 污点路径上限（沿用） | `max_total_paths = 1 048 576` | 已提交的 `TaintCaps`（`9e8ed00`） |
| 污点 wall 上界（由上限推出） | **240 s** | 1 048 576 / 4 515 paths/s（全 declared 实测吞吐 435 847 / 96.54 s）= 232.3 s → 取 240 s |
| 有线索（7z + RAR5） | **0.45 s 实测** | 465 条路径 |
| 有线索（tar） | **22.28 s 实测** | 105 671 条路径 |
| 无线索（全 declared 690） | **96.54 s 实测** | 435 847 条路径 |
| 准备期上界（非污点 + 污点上限） | **308.4 + 240 = 548.4 s** | 非污点 308.4 s 为同一次实测；< 600 s 准备期硬界 |

- 时间**不作为判定条件**引入（不新增 wall clock 检查、不做“超时即失败”）：`budget_exhausted` 仍只由静态计数器（`max_functions` / `max_total_paths` / `max_paths_per_source` / `max_steps_per_function` / `max_global_flows` / `max_path_len` / `max_summary_depth`）触发，保证同输入同输出、`taint_digest` 稳定。240 s 是**由既有上限推出的解释性上界**，不是新开关。
- 首个实现 PR 必须用真实工作区复算并贴出实际值；若实测超出上表任何一格 > 10%，停止并回报，不调常数。

**(iii) 无线索 / 超限时 fail-closed 语义：一字不变**

| 情形 | 现有行为（AUD-15 已验收） | (c) 之后 |
|---|---|---|
| `metadata` 无 `taint_entry_names` | `entries = _entry_names(program_map)` → `index.entry_api_names` | **完全相同**（保守路径） |
| 键存在但为空 / 非 list | 同上（视为无线索） | **完全相同** |
| 两者都空 | `unknown` / `no_entry_points`，`paths == ()` | **完全相同** |
| 显式入口集非空但全部解析不到 | `unknown` / `function_identity_missing` | **完全相同**（只多一个 `counters.unresolved_entry_names`） |
| 显式入口数 > `MAX_TAINT_ENTRY_NAMES`(2048) | 不存在 | `budget_exhausted` / `taint_budget_exhausted:max_entry_names`、`truncated=True`、`paths == ()`；**不等于** `no_path` |
| 无线索且入口数 > 2048 | 不存在 | 同上（保守路径也受同一上限约束） |
| 任一既有 cap 命中 | `budget_exhausted`、`paths == ()`、`reason=taint_budget_exhausted:<cap>` | **完全相同** |
| `parser != tree_sitter` / 无 `source_facts` | `unavailable` / `native_ast_facts_unavailable` | **完全相同** |
| 释放后 digest 不匹配 | `unavailable`（不猜、不复用旧结论） | **完全相同** |
| `ensure_taint` 二次调用 | 0.019 s digest 命中 | **完全相同** |

`FocusPlan` 侧不受影响：`budget_exhausted` 仍映射 `DEGRADED_TAINT_BUDGET`，`no_path` 仍是“已测量但无焦点 sink”，两者不可互换（`fuzz/focus_plan.py:196-203`）。

#### 4.3.3 身份、digest 与迁移

- `taint_digest` 仍是 `index_digest` 的超集，输入增加 `entry_basis_digest`（对排序后的入口集做 canonical JSON + sha256）。**同一快照、不同入口集必须得到不同 digest**，否则 `ensure_taint` 会把 A 入口集的摘要当成 B 的命中——这是本方案唯一的正确性风险点，必须由测试钉住。
- `TaintSummary` 增加只读回查字段：`entry_basis_digest: str`、`entry_count: int`（不新增判定字段）。完整入口名单（≤ 2048 条）只落 `program_index.json` / taint stage 证据，不塞进公共候选。
- 迁移：`taint_digest` 值会变（输入多了 basis）→ 任何旧摘要都判不匹配并重算；因为 (b) 已放弃、生产无落盘缓存，代价是一次重算，无数据迁移。API/报告不读 digest 明文，只读 `status/reason/paths`，展示口径不变。

#### 4.3.4 与 (a)/(b) 的对比表

| 维度 | (a) 索引期按格式硬收窄 | (b) 落盘缓存 | **(c) 入口集由 request 显式带入** |
|---|---|---|---|
| 想要的场景（全 declared 96.5 s） | 部分（须先知道格式） | **否**（435 847 > 131 072，`cache_write=skipped`，实测） | **是**（有线索时只污点该入口集：0.45 s / 22.28 s 实测） |
| 首次运行是否受益 | 是（若有格式输入） | 否（只省重复） | 是（有线索时） |
| 模块边界 | **越界**：`research/` 持有 libarchive 格式→入口映射 | 不越界 | 不越界：`research/` 只消费显式名单；格式知识留在 automation/请求构造处 |
| 默认路径（无线索） | 空操作或被解释成“不可用”→ 语义回退 | 空操作 | 保守路径，与现状逐字节一致；仅多一个 2048 入口上限 |
| fail-closed | 有回退风险（空集语义） | 不变 | **不变**（§4.3.2(iii) 逐条对照） |
| 可回查 | 中 | 中 | 高：`entry_basis_digest` 进 `taint_digest`，名单进证据 |
| 迁移成本 | 低 | 高（≥400 MiB payload） | 低（digest 变一次，重算一次） |

**为什么 (c) 可行而 (a)/(b) 不行**：(c) 不需要在 `research/` 里硬编码产品知识（避开 (a) 的边界问题），也不依赖“重复付费”这种近零收益（避开 (b) 的覆盖盲区）。它把成本决策放在**已经有格式知识的那一层**，而 `research/` 只增加一个“可选的显式入口集 + 上限 + digest 绑定”，不改变任何既有 fail-closed 分支。

**已知残余问题（必须写进交付说明）**：(c) 只把污点从 96.54 s 压到 0.45–22.28 s；准备期仍 308.9–330.7 s，与 CLI `wall_cap=330 s` 基本持平甚至超出。**(c) 不修预算归属，D2 仍未解决**（§4.4）。

### 4.4 D2 预算归属（已批准、已实施）

**已实施（`e6c571f` / `e40ed6f`）**：`RunBudget.begin_campaign()`；准备期（index build + taint）单独计时、单独硬上界 600 s；超界 fail-closed（`stage="preparation"`、`reason` 前缀 `preparation_budget_exhausted`），不计入 fuzz 的 `wall_cap`；`begin_campaign()` 之后 fuzz 预算从零起算。

原 v2 版本的“准备期独立有界”提案保留在此处作设计依据：`RunBudget.begin_campaign()` 让准备期不占用 fuzz 的 `wall_cap`，准备期另设 `preparation_time_budget_seconds` 硬界（缺省 `max(600, time_budget_seconds)`），超界则不进入 fuzz、返回 `stage="preparation"`、`reason="preparation_budget_exhausted"`。与 (c) 的关系：§4.3.2(ii) 的 548.4 s 上界只有在采用该 600 s 硬界时才自洽；否则 (c) 完成后首次运行仍会撞 `wall_cap`。

## 4.3.5 T4.1 生产者定案：focused-libarchive profile 数据表

**(c) 的接口与消费侧已实现（`3c0bffa` / `e6c571f` / `e40ed6f`），但当时没有生产者，`metadata["taint_entry_names"]` 恒缺失，实测仍走回落链 435 847 条。本节把生产者补完。**

**定案：格式→入口函数映射写进 profile 数据表（`automation/harness_lifecycle.py` 的 `LIFECYCLE_PROFILES`），由 intake 在构造 `Target.metadata` 时写入 `taint_entry_names`；`discovery` 只透传；`research/` 只消费。**

理由（不是"结论先行"）：

1. **知识归属**：格式→入口函数的映射是**格式/产品知识**（"RAR5 的读取入口是 `rar5_read_header` 等"），不是程序事实。AGENTS §4 规定 `research/` 只持有程序事实与假设能力，不得持有具体产品知识；把它放进 `research/` 正是 §4.1 否决 (a) 的同一条理由。
2. **唯一权威位置**：profile 数据表本来就是"选哪些格式、用哪个生命周期、生成什么 harness"的唯一声明处。入口名单放在同一张表里，可以被审阅、被 diff、被测试，不会散落到 CLI 参数、临时 metadata 或各调用点。
3. **不引入双源**：CLI `--taint-entry` 之类等价入口会让"同快照不同入口集"出现两条独立来源，`taint_digest` 会在漂移后误命中；默认不批（§4.3.3 已写）。
4. **可回查**：每一项都带 `source_files`（真实源码文件），测试用正则校验合法 C 符号，杜绝"按格式名猜函数"。

落地约束（实现必须逐条满足）：

- `LifecycleProfile` 新增 `format_entry_names: tuple[FormatEntryNames, ...] = ()`；`FormatEntryNames` 冻结 `format`、`entry_names`、`source_files`。
- `libarchive-focused` 声明 `rar5` / `7z` / `xz` 三格式；入口名只取真实符号：
  - `rar5`: `archive_read_support_format_rar5`, `rar5_bid`, `rar5_read_header`, `rar5_read_data`, `rar5_read_data_skip`, `rar5_cleanup`（`archive_read_support_format_rar5.c`）。
  - `7z`: `archive_read_support_format_7zip`, `archive_read_format_7zip_bid`, `archive_read_format_7zip_read_header`, `archive_read_format_7zip_read_data`, `archive_read_format_7zip_read_data_skip`, `archive_read_format_7zip_cleanup`（`archive_read_support_format_7zip.c`）。
  - `xz`: `archive_read_support_filter_xz`, `xz_bidder_bid`, `xz_bidder_init`, `xz_filter_read`, `xz_filter_close`（`archive_read_support_filter_xz.c`）。
- 生产者函数 `intake_metadata_with_taint_entries(target_path, metadata)`：按 `project_substrings` 匹配 profile，入口名去重保序；无 profile / 无格式表 → **不写入键**（回落链保持不变）；超过 `MAX_TAINT_ENTRY_NAMES` **不截断**，键照常写入，由 research 侧既有 `budget_exhausted:max_entry_names` fail-closed（`paths == ()`）。
- 调用点（intake 边界，共用一个函数，仍是单一生产者）：`automation/cli.py` 的 research `target_metadata`；`api/routes/tasks.py` 的 `Target.metadata`。
- `discovery.py` 已读 `metadata.get("taint_entry_names")` → `build_sync_program_index`（`e40ed6f`），本 T4.1 不再改 `discovery` 的消费语义。

## 5. focus_plan：D3 已落地

实测（465 条路径的 7z + RAR5 口径）：

```text
index(focus entries)=113.46s
taint status=path_found reason='' paths=465 tiers={'write': 415, 'read': 50}
focus status=focus_unavailable reason='taint_summary:path_found_no_focusable_sink' applied=0 functions=0
top5 (tier_rank, function, path_id, tier)=
  (0, 'libarchive.archive_string.archive_string_append', '043e6511eda94314', 'write')
  (0, 'libarchive.archive_string.archive_string_append', '0b9725d35be6f291', 'write')
  (0, 'libarchive.archive_string.archive_string_append', '0fe5943f3b5f5b8d', 'write')
  (0, 'libarchive.archive_string.archive_string_append', '1201ee727d335bf3', 'write')
  (0, 'libarchive.archive_string.archive_string_append', '15cd45942e07027f', 'write')
```

根因：`SinkRef.function` 是声明侧的限定名（含 `.`），`function.isidentifier()` 恒为 `False` → 全部 `rejected_function_name` → `functions=()` → `path_found_no_focusable_sink`。

**已修（`792ef8d`）**：`fuzz/focus_plan.py` 的 `_focus_symbol()` 取最后一个 `.` 之后的裸符号再校验、再发 `-focus_function=`；去重键改为裸符号；`path_id` 仍是路径身份。`a.b::g` → `b::g` 仍不合法 → 拒绝并记录。新增 3 个单测（归一、同尾段去重、非法尾段拒绝），`deleted_assert_lines=0`；`tests/unit/fuzz` 226 passed。

## 6. 验证计划（批准后才执行）

定向（(c) 实现时新增）：

```text
python -m pytest tests/research/test_taint_budget.py tests/research/test_taint_index_wiring.py -q
python -m pytest tests/research/test_taint_entry_basis.py -q          # 新增
python -m pytest tests/unit/fuzz/test_focus_plan.py -q
```

必须覆盖：

- 无 `taint_entry_names` → 结果与现状逐字段相等（`status/reason/paths/counters`）；
- 空 list / 非 list / 全空字符串 → 同样视为无线索；
- 同一快照、两个不同入口集 → `taint_digest` 不同，`ensure_taint` 不误命中；
- 显式入口集全解析不到 → `unknown/function_identity_missing`，`paths == ()`；
- 显式入口数 2049 → `budget_exhausted/max_entry_names`，`paths == ()`，且**不是** `no_path`；
- 带 `taint_entry_names` 构造后 `source_facts == ()`，`test_taint_index_wiring` 原有断言不变；
- `budget_exhausted` 往返后仍 `paths == ()`、`reason` 不变。

回归：

```text
python -m pytest tests/research -q
python -m pytest tests/architecture tests/contracts -q
python -m pytest -q
```

真实复算（opt-in，`VULNAGENT_AUD15_REAL_TARGET=1`）：同一 libarchive 工作区分别以“无线索 / 7z+RAR5 / tar”三种请求跑生产入口，记录 `status`、`path_count`、`taint_digest`、耗时，并与 §4 的 435 847 / 465 / 105 671 逐一比对；有线索的 `path_count` 必须复现实测值。

门禁：`deleted_assert_lines == 0`；常量重钉在提交正文单列旧/新值；显式路径提交，不 amend，不 `git add -A`/`-u`；不拉镜像、不联网。

## 7. T4.1 实施与真实端到端（2026-11-05）

### 7.1 代码

- `8314024`：`harness_lifecycle.py` 的 `FormatEntryNames` / `format_entry_names`（rar5、7z、xz 三格式，共 17 个真实符号 + `source_files`）；`intake_metadata_with_taint_entries()`；`cli.py` research metadata 与 `api/routes/tasks.py` 两个 intake 调用点。`research/` 零新增格式知识。
- 新增 `tests/unit/test_intake_taint_entry_names.py` 3 条：①每格式入口非空、合法 C 符号、有源码文件；②intake 写入后 `build_sync_program_index` 冻结为 `index.taint_entry_basis`；③空表/未声明格式 → 键不出现（`notes.txt`、`mujs-1.3.0`）。
- 定向回归：`tests/research + tests/architecture + tests/contracts` = **689 passed, 1 skipped**（138.71 s）。

### 7.2 真实端到端（唯一一次，`--profile research`，target=libarchive 03b4260 工作区，未 `--execute`）

`task.json` 已证明生产者生效：`target.metadata.taint_entry_names` 为上述 17 个符号。

`stages["preparation"]`（来自 `evidence.json` 的 preparation 记录）：

```json
{
  "stage": "preparation",
  "status": "prepared",
  "elapsed_seconds": 247.51,
  "wall_cap_seconds": 600.0,
  "charged_to_fuzz_cap": false,
  "fuzz_budget_available_seconds": 308.9999962002039
}
```

污点（`stage=taint`）：

```json
{
  "status": "budget_exhausted",
  "reason": "taint_budget_exhausted:max_paths_per_source",
  "path_count": 155250,
  "truncated": true,
  "taint_digest": "f6c9952e2f6f00192b503036d6ebebb544c294d0b13e0669396492beed0b1fb6",
  "counters": {"functions_analyzed": 657, "unresolved_entry_names": 0},
  "caps": {"max_paths_per_source": 131072, "max_total_paths": 1048576}
}
```

对照：

| 项 | 无线索（本轮之前） | 有生产者（本轮） | 判定 |
|---|---|---|---|
| path_count | 435 847 | **155 250（被 `max_paths_per_source=131 072` 截断）** | 已下降，但**未到 spec 预期的 465** |
| 污点 status | `path_found` | `budget_exhausted` | **未达预期**，按用户要求如实记录、不调常数 |
| preparation | 404.98 s | **247.51 s** | < 600 s，且 `charged_to_fuzz_cap=false` |
| fuzz 预算 | 0（被准备期吃光） | **309 s** | 非零，D2 生效 |

**结论：T4.1 生产者已接通（入口集确实进入索引），D2 的“准备期不计入 fuzz 预算”也验证通过；但入口集本身仍触发 `max_paths_per_source`，path_count 未降到 465。按用户指令“`budget_exhausted` 如实写出并停，不许调数字凑通过”，本轮不修、不重跑。**

### 7.3 遗留

1. **全 declared 场景仍昂贵**：690 条声明入口仍会产生 435 847 路径；本轮 3 格式 17 入口也触发 131 072/源上限（计数 155 250 为截断值，真实可达更多）。
2. **2048 上限是否会被真实数据打穿**：当前 17 条，远低于 2048；只有 profile 数据表被扩到数百格式时才可能触及。届时 research 侧按 `max_entry_names` fail-closed（`paths == ()`），不会静默截断。
3. ~~Task 级 deadline 仍是独立约束~~ **已修（`2384e81`）**：`create_task_execution_identity` 在 research 任务上新增可选 `preparation_budget_seconds=600`，`deadline_at = started + 600 + requested`；总上界有限且写死为 `600 + wall_cap`。未采用“`begin_campaign()` 重锚 deadline”，因为那会改写已持久化的身份，破坏 checkpoint 恢复/校验；只需消费者透传字段即可。`discovery` 的身份校验、`fuzz_agent` 的 envelope 白名单与 campaign 快照校验同步更新。fail-closed 不变：准备期超 600 仍由 Discovery 阻断，campaign 超 `wall_cap` 仍由 `RunBudget` 阻断，非 research 任务的 deadline 完全不变。
4. 入口列表选择的是“注册 API + 下游 reader 入口”；若后续要把 path_count 收到 465 量级，需要单独批准“只保留注册 API”或按格式进一步收窄，不在本 T 内调。

## 8. A/B：API 级入口 vs 注册回调（2026-11-05，同一进程/同一 ProgramMap/同一 caps）

同一目标（libarchive 03b4260）、`TaintCaps()` 默认（`max_paths_per_source=131 072`、`max_total_paths=1 048 576`），一次 parse（42.71 s），同一进程内两次索引构建。符号与注册点逐项对照：

| 符号 | 真实注册点（file:line） | A（现任 profile 17） | B（注册回调 20） |
|---|---|---|---|
| `archive_read_support_format_rar5` | `archive_read_support_format_rar5.c:4672` | ✅ | — |
| `rar5_bid` | `:4675` | ✅ | ✅ |
| `rar5_options` | `:4676` | — | ✅ |
| `rar5_read_header` | `:4677` | ✅ | ✅ |
| `rar5_read_data` | `:4678` | ✅ | ✅ |
| `rar5_read_data_skip` | `:4679` | ✅ | ✅ |
| `rar5_seek_data` | `:4680` | — | ✅ |
| `rar5_cleanup` | `:4681` | ✅ | ✅ |
| `rar5_capabilities` | `:4682` | — | ✅ |
| `rar5_has_encrypted_entries` | `:4683` | — | ✅ |
| `archive_read_support_format_7zip` | `archive_read_support_format_7zip.c:504` | ✅ | — |
| `archive_read_format_7zip_bid` | `:507` | ✅ | ✅ |
| `archive_read_format_7zip_read_header` | `:509` | ✅ | ✅ |
| `archive_read_format_7zip_read_data` | `:510` | ✅ | ✅ |
| `archive_read_format_7zip_read_data_skip` | `:511` | ✅ | ✅ |
| `archive_read_format_7zip_cleanup` | `:513` | ✅ | ✅ |
| `archive_read_support_format_7zip_capabilities` | `:514` | — | ✅ |
| `archive_read_format_7zip_has_encrypted_entries` | `:515` | — | ✅ |
| `archive_read_support_filter_xz` | `archive_read_support_filter_xz.c:109-110` | ✅ | — |
| `xz_bidder_bid` | `:109` | ✅ | ✅ |
| `xz_bidder_init` | `:110` | ✅ | ✅ |
| `xz_filter_read` | `:459` | ✅ | ✅ |
| `xz_filter_close` | `:460` | ✅ | ✅ |

（7z 的 `.options` 在 `:508` 传 `NULL`，不是注册回调，故不入 B；两批共 23 个不同符号，A=17、B=20。）

三臂结果：

| 臂 | 入口集合 | status | path_count | truncated | 耗时 |
|---|---|---|---|---|---|
| A | 现任 profile 17 项（3 个注册 API + 14 个回调） | `budget_exhausted:max_paths_per_source` | **155 250** | true | 170.39 s |
| B | 20 个注册回调（3 格式注册结构体的非 NULL 字段） | `budget_exhausted:max_paths_per_source` | **154 500** | true | 177.08 s |
| C（诊断） | 仅 2 个注册 API：`archive_read_support_format_7zip`、`archive_read_support_format_rar5` | `path_found` | **465** | false | 98.96 s |

**因果解释**：A/B 只差 750 条（<0.5%），说明扇出与是否保留注册 API 无关。扇出发生在 reader 回调 `rar5_read_header/rar5_read_data`、`archive_read_format_7zip_read_header/read_data`，它们进入共享解码/工具代码，扩散到与格式无关的下游；而注册 API 只把函数指针写入结构体、不调用 reader，因此单独运行时可达面极窄（C=465）。此前“7z+RAR5 465”的取法就是 C 的两个注册 API，**不是“已注册回调”**。

**判据执行**：按用户写死的判据——B 臂 `truncated=true` 且量级 15 万（非数百到数千）→ **保持 A，不改 profile 数据表**，如实记录“API 级入口必然扇出”。

**拍板 1（2026-11-05，最终）：保持 A，不换 C。** C 的 465 条只覆盖“注册 API → 写函数指针”，路径不携带真实数据流到 sink，对定向 fuzz 没有指导价值；代价小 ≠ 有用。A 的扇出是真实的跨过程数据流，正是 focus 需要的输入。**禁止为数字好看换成 C**。

**拍板 2：进而必须解决截断。** `truncated=true` 会让 `focus_plan` 走 `_unavailable(summary,"budget_exhausted")`（`fuzz/focus_plan.py:197-201`），等于 focus 永久关闭。瓶颈是 `max_paths_per_source` 被单源打穿，不是总量（155 250 远低于 1 048 576）。按定值规则重测，见 §9。

## 9. 单源预算重测与新默认值（2026-11-05）

无界测量（17 入口集，七个 cap 全 `1 << 31`，外部 120 s 硬超时）：

```
caps={"max_functions": 2147483648, ... , "max_global_flows": 2147483648}
parse_seconds=45.42
TIMEOUT_AFTER_120s
```

- 结果：**无法完成测量**。120 s 到点时 taint 已运行约 74.6 s，逐源日志（`C:\tmp\aud18_unbounded_sources.jsonl`）**0 行**——没有任何入口源完成，因此既无单源峰值也无总量峰值。
- 按用户规则采用已知下界×2：实测在 131 072 处 `truncated`，取 **262 144（2**18）**。注释与本节保留原句：`cap 取已知下界×2，非完整测量，依据为实测 truncated 于 131 072`。
- 这是保守上调，不是凑数；**必须标注为下界推导**。

新默认值表：

| cap | 旧默认 | 新默认 | 依据 |
|---|---|---|---|
| `max_functions` | 4096 | 4096 | 实测峰值 1 133（2×→2**12） |
| `max_steps_per_function` | 4 194 304 | 4 194 304 | 实测峰值 1 176 553（2×→2**22） |
| `max_summary_depth` | 16 | 16 | 实测峰值 7（2×→2**4） |
| `max_paths_per_source` | 131 072 | **262 144** | **下界推导**：无界测量超时，131 072 处实测 truncated → 2× = 2**18 |
| `max_total_paths` | 1 048 576 | 1 048 576 | 实测峰值 435 847（2×→2**20） |
| `max_path_len` | 32 | 32 | 实测峰值 16（2×→2**5） |
| `max_global_flows` | 262 144 | 262 144 | 实测峰值 67 440（2×→2**18） |

`max_total_paths` 不动；`budget_exhausted ⇒ paths == ()` 与 `truncated=true` 语义不动。既有断言唯一变更：`tests/research/test_taint_budget.py` 的 `_CALIBRATION` 原把 `max_paths_per_source` 的旧默认 131 072 作为期望值，现拆到 `_LOWER_BOUND_CALIBRATION` 并新增 2× 下界断言；`test_taint_real_libarchive_optin.py` 的默认值 pin 同步为 262 144（附下界推导注释）。

## 10. 验收端到端（2026-11-05，`--profile research --execute`，代码 `2482853`）

任务 `task-e1a98eb6-067b-4ed0-83d4-edb6eeab4b8a`，`started_at=10:33:05Z`，`deadline_at=10:48:35Z`（= 330 + 600），产物 `artifacts/aud18_t42_e2e`。

**三件事的真实结果：**

| 验收项 | 结果 | 证据 |
|---|---|---|
| Task 路由到 FuzzAgent | ✅ 达成 | `route_history=["planner","fuzz","report"]`；`termination=build_failed`，无 `task_deadline_expired_before_agent_route` |
| 污点 `truncated=false` / `path_found` | ❌ 未达成 | `status=budget_exhausted`、`truncated=true`、`path_count=155 250`（与 A 臂相同），`reason=taint_budget_exhausted:**max_steps_per_function**` |
| fuzz 真实执行量与 cov | ❌ 0 执行 | `executions=0`、`probes=0`、`crashes=0`；harness build 11.46 s 后 `exit_code=1`，`verdict=build_failed` |

**deadline 分账已验证生效**：preparation `elapsed_seconds=265.371`（<600）、`charged_to_fuzz_cap=false`、`fuzz_budget_available_seconds≈330.0`——campaign 拿到了完整 `wall_cap`，说明 `2384e81` 的预留额真实起作用。

**截断的归因已变化**：`caps.max_paths_per_source=262 144` 后不再由单源路径上限截断，改为 `max_steps_per_function=4 194 304` 被单函数重扫耗尽（`counters.steps=4 242` 仅统计完成源）。也就是说 2× 下界只把瓶颈从路径预算搬到了扫描预算，`truncated` 仍为 true，`focus_plan` 仍 `_unavailable`。**下一步若继续上调 `max_steps_per_function`，同样只能按下界×2（4 194 304 → 8 388 608 = 2**23）并标注下界推导**，需用户批准；`max_global_flows=255 200/262 144` 也已接近上限，需一起评估。

**fuzz 未真跑的卡点（引擎真实输出）**：

```
== cmake configure ==
-- The C compiler identification is Clang 18.1.3
-- Could NOT find ZLIB ... BZip2 ... LibLZMA ... LIBB2 ... LZ4 ... ZSTD
-- Configuring incomplete, errors occurred!

CMake Error at CMakeLists.txt:51 (FILE):
  FILE STRINGS file "/workspace/src/build/version" cannot be read.
CMake Error at CMakeLists.txt:328 (INCLUDE):
  INCLUDE could not find requested file: CheckFileOffsetBits
...
CMake Error at CMakeLists.txt:733 (CHECK_HEADER_DIRENT):
  Unknown CMake command "CHECK_HEADER_DIRENT".
```

卡点在**工作区是裁剪过的源码树**：缺 `build/version`、缺 `cmake/` 模块（`CheckFileOffsetBits` 等），且容器内无 zlib/bzip2/lzma/lz4/zstd。不是时间预算问题——build 只用了 11.46 s，campaign 仍有约 243 s 可用。原始日志：`.vulnagent-runner-logs/1cd40182f6d0476b961e3a58f6c2d0b4/{stdout,stderr}.bin`。

## 11. 格式作用域污点（2026-11-05，代码 `228bac9`）

### 11.1 拍板与做法

用户明确不批继续抬 `max_steps_per_function` / `max_global_flows`（“打地鼠”：单函数 400 万步说明全量路径枚举不适合真实规模，且准备期逼近 600 s）。改用 profile 已存的 `source_files` 收窄**格式作用域**：

- 新增构造期参数 `taint_scope_files`，由 `harness_lifecycle.py` 的 profile 数据表 `source_files` 带入；与 `taint_entry_names` **同一来源、同一生产者**（`intake_metadata_with_taint_entries` 写入 `Target.metadata`，`discovery.py` 已有透传点加一个键 `taint_scope_files`）。
- `build_taint_summary` 只分析**定义在 scope 文件内**的函数；作用域外函数不产事实、不产路径。跨过程摘要仍按既有 SCC 顺序，只是在 scope 子集上做。sink 本来就在格式解析器内（`memcpy`、分配、长度换算），共享工具代码留在作用域外。
- 不变量：位置不动（`source_facts` 释放前，仍在 `index_from_ingest_and_map`）；入口仍是构造期参数；`taint_digest` 的输入纳入 `scope_basis_digest`——同一快照、不同作用域必须不同 digest，否则 `ensure_taint` 会误命中。`ProgramIndex.taint_scope_files` 与 `taint_entry_basis` 一样冻结，`source_facts` 释放后仍可复算锚点。
- **不调任何 cap**。

### 11.2 fail-closed 六条对照

| 条件 | 行为 | 关键字段 |
|---|---|---|
| `taint_scope_files` 键不出现 / `None` | 历史整程序投影，逐字段不变 | `scope_files=()`、`scope_basis_digest=""`、digest 与旧算法一致 |
| 显式空 list | **fail-closed**，不静默放行 | `status=unavailable`、`reason=taint_scope_empty`、`truncated=true`、`paths=()` |
| scope 内一个函数都没匹配到 | **fail-closed** | `status=unavailable`、`reason=taint_scope_files_missing`、`counters.scope_files_missing`、`paths=()` |
| 任一 scope 文件在快照中不存在 | **fail-closed**（含部分缺失，不单独分析剩余文件） | 同上 |
| 任一 cap 命中 | 既有语义不变 | `status=budget_exhausted`、`reason=taint_budget_exhausted:<counter>`、`truncated=true`、`paths=()`；`scope_files` 仍保留 |
| scope 有效但入口解析不到 | 既有语义不变 | `status=unknown`、`reason=function_identity_missing`、`paths=()` |

“作用域解析不到”分支显式实现为 `defined_files`（`function_ranges` ∪ 事实 `file`）与 scope 的差集检查，不跳过。

### 11.3 真实同进程对照（`C:\tmp\aud18_scope_probe.py`）

同一进程、同一 `ProgramMap`、同一 `TaintCaps()`（全部默认值，未抬 cap），一次 parse 51.22 s；17 个入口符号全部定义在三个 scope 文件内（`entries_outside_scope=[]`，三文件均存在）。

| 臂 | status | reason | path_count | truncated | 耗时 |
|---|---|---|---|---|---|
| A 无 scope | `budget_exhausted` | `max_steps_per_function` | **155 250** | true | 204.60 s |
| S 17 入口 + 3 文件 scope | **`path_found`** | `""` | **53 639** | **false** | **136.68 s** |

S 臂 counters：`functions_analyzed=169`、`scope_defined_functions=187`、`steps=217`、`global_flows=45 447`、`unresolved_entry_names=0`。准备期口径 = parse 51.22 s + scope 污点 136.68 s ≈ **187.9 s**。

### 11.4 判据结论

写死判据：**若 scope 后 `truncated=false` 且准备期 < 480 s → 成立**。

- `truncated=false`、`path_found`、准备期 ≈187.9 s < 480 s → **成立**。
- 继续保留 17 入口（A 的数据流语义），只通过作用域收窄解决截断；没有为数字换 C，也没有上调任何 cap。

### 11.5 遗留

1. 本结论来自同进程探针（一次 parse + 两臂索引），**不是** `--execute` 端到端；fuzz 仍 0 执行（`build_failed`，裁剪源码树/依赖缺失），该线单独修。
2. 作用域外共享工具代码不再产路径：若真实数据流必须经过作用域外函数，该路径会缺失。这是“按格式收窄”的已知代价，报告只把它当 lead，不作判定。
3. 若后续 profile 需要按格式分别生效（当前为三格式并集），可把 `taint_scope_files` 拆成每格式一次构造；需单独批准。

## 12. 有界路径样本与 distinct sink 汇总（2026-11-05，代码 `d422449`）

`taint_summary.json` 只有计数，报告无法回查“哪条路径落在哪一行”。本轮只补齐**可回查的样本**与**聚合视图**，不改变污点算法、不抬 cap、不跑全量。

### 12.1 A：有界路径样本（`taint_paths_sample.json`）

- 常量 `MAX_TAINT_PATH_SAMPLE_PER_TIER = 200`（`research/taint.py`）。依据：真实 run 的 `write=51 607`、`read=2 032`，每 tier 200 使证据文件 ≤400 行（约 40 KB），人能读完且仍指认具体 `source -> sink`。**这是样本，不是全量**。
- 取法：按 tier 分组，tier 名升序（`read` 在前、`write` 在后），组内按 `path_id` 升序取前 N。确定性、可复算。
- 每条字段：`path_id`、`source_symbol`、`sink_symbol`、`sink_name`、`sink_location`（`file:line`）、`sink_tier`、`path_len`、`confidence`。
- 顶层同时写 `sampled_of_total`（`"400/53639"`）与 `sample_digest`（`sha256`，覆盖 `taint_digest` + 全部样本行，规范化 JSON）；总数仍以 `taint_summary.json` 为准。
- fail-closed：样本生成/落盘失败**不让 run 失败**；`stages["taint"]` 追加 `sample_status="failed"` 与 `sample_reason`（截断 200 字符）；`taint_summary.json` 与 `record("taint", ...)` 照常执行。成功路径不新增 stage 键，避免改动既有 stage 键集断言。
- 5 条测试（`tests/research/test_taint_path_sample.py`）：每 tier 上限与 `sampled_of_total`、`sample_digest` 可复算、默认上限有界、失败只标 stage、成功落盘。

### 12.2 真实 run（不带 `--execute`）

| 项 | 值 |
|---|---|
| out dir | `artifacts/aud18_scope_e2e_sample_2026-11-05` |
| run_id | `9c761706c9164f488933` |
| `status` / `truncated` / `path_count` | `path_found` / `false` / 53 639 |
| `scope_defined_functions` | 187 |
| `taint_digest` | `95583d410c8ce6b519a04d48ee954db29c5c81dec8a082413ffbe3f37c837b09` |
| 样本 | `per_tier=200`、`sampled=400`、`total=53639`、`sampled_of_total="400/53639"` |
| `sample_digest` | `c850b45e05a0f65c889253af2094493c6c7e1a1a63254a7e6a7c2b187454952a` |

本 run 的 snapshot 为 `snap-5efc66086e5b`，与上一 run（`snap-1bb3340b1b83`、digest `62be9b…`）不同——工作区被另一条线改动；路径数与 counters 不变。

### 12.3 B：distinct sink 汇总（`artifacts/aud18_sinks_2026-11-05/sinks.md`）

从该 run 冻结的 `ProgramIndex.taint_entry_basis` / `taint_scope_files` 重算，校验重算 digest 与落盘 `taint_summary.json` 相同后聚合。聚合键 = 终点 `file:line` + 终点函数 + `sink_tier`。

| 类别 | 分组数 | 路径数 |
|---|---|---|
| `unguarded` | **0** | **0** |
| `unknown` | 50 | 4 071 |
| `guarded` | 67 | 49 568 |
| 合计 | 117 | 53 639 |

- `unknown` 的高位条目几乎全是分配/释放（`free`/`calloc`/`malloc`/`realloc`），它们是 `write` 层计数但不是索引型 sink；按“不许猜”的口径不能写成 `guarded`。
- 唯一“索引/拷贝写入但本地无断言”的是 `setup_decode_folder` `7zip.c:4200`（158 条）；随后由 `audit.md` 点 2 复核为 `guarded`（断言 A 及前提 P1-P9 均有代码依据）。
- 结论：本轮**没有可指认的越界写/读落点**；`riscv_Convert:4693` 属 `guarded`（见 §12.4）。该表不改变任何漏洞状态。
- **读法**：本表是 lead 生成器，不是结论。**53 639 条路径 ≠ 53 639 个漏洞**；`unguarded=0` 表示“静态上未见可疑越界点”，不表示“没有漏洞”，也不表示这些路径已被运行时验证。

### 12.4 C：`riscv_Convert` 只读核查（**有检查**）

冻结工作区 `artifacts/research/workspaces/9c761706c9164f488933/workspace/src/libarchive/archive_read_support_format_7zip.c`：

- `4666-4668`：`if (size < 8) return 0;` 然后 `size -= 8;`。
- `4671`：`for (i = 0; i <= size; i += 2)` → `i` 最大 `原size - 8`（奇数时为 `原size - 9`），故 `i + 3 <= 原size - 5`，`buf[i+3]` 写入在 `[0, 原size)` 内。
- 同分支另有 `4688/4690/4693`（写 `i+1/i+2/i+3`）；AUIPC 分支 `4702-4704`（读 `i+1..i+3`）、`4708`/`4730`（读 `i+4..i+7`）、`4738-4739`（写 `i..i+7`），在 `i <= 原size-8` 下均不越界。
- `buf` 的来路：`decompress` 在 `2057-2058` 调用 `riscv_Convert(zip, buff, *outbytes)`；`buff` 由 `extract_pack_stream` 的 `3741-3744` 给出——`buff_out = uncompressed_buffer + uncompressed_buffer_bytes_remaining`，`bytes_out = uncompressed_buffer_size - uncompressed_buffer_bytes_remaining`。分配在 `3667-3678`（`malloc(UBUFF_SIZE=64 KiB 或 align_size(minimum))`），扩容在 `3701-3708`（`realloc`）；`uncompressed_buffer_bytes_remaining` 不超过 `uncompressed_buffer_size`（`3771-3772`）。
- 结论：**有检查**（函数内 `size -= 8` + `i <= size` 保证写入上界，调用方保证 `size` 是从 `buf` 到分配末尾的可用长度）。

### 12.5 遗留

1. 样本只覆盖每 tier 前 200 条（按 `path_id`），不能代表全部 53 639 条分布；全量仍只在 `taint_summary.json` 的计数里。
2. `sinks.md` 的 `guarded/unknown/attacker` 是静态人工判定，绑定这一份 snapshot；工作区变更后需重算，不能跨 snapshot 复用。
3. `4200` 已按 `audit.md` 点 2 的断言 A 复核为 `guarded`；若 `extract_pack_stream` / `get_uncompressed_data` 被另一条线改动，P3-P6 需重算，不能沿用。
4. `dist_cache_touch` 的 `q[idx]` 已按 `audit.md` 点 1 复核：`rar5.c:280` 定长 4、`rar5.c:3521` 分支夹在 `[0,3]` → **有界**；不再是 unknown。

### 12.6 单点复核（`artifacts/aud18_sink_audit_2026-11-05/audit.md`）

只读，不改代码，不跑 `--execute`。结论两条均为**有界**，不产生静态候选，不进台账。

- 点 1 `dist_cache_touch`（`rar5.c:851`，污点组 `854/856`）：`num` ← `decode_number(&ld)`（`3351`，`uint16_t`，`ld` 大小 306）；分支 `3369 / 3387 / 3502 / 3509 / 3519` 全部排除后只剩 `num ∈ {258..261}`，故 `idx = num - 258 ∈ [0,3]`；`q` 是 `int dist_cache[4]`（`280`）。攻击者可决定“取哪个槽”，但不能越出 `[0,3]`。
- 点 2 `7zip.c:4200`：可证伪断言 **A**：`s[i]_k + bytes_k ≤ A_i`（`A_i` = `4178` malloc 大小），等价 `Σ bytes ≤ A_i`。前提 P1-P9（分配大小、非负、字段只减、每轮先归零再产出、产出被 `folder_outbytes_remaining` 截断、消费等于剩余、`bytes≥0`、`s[3]={0}`、`i<3`）逐项有代码依据，故 `guarded`。
- 该结论是静态结论，未运行时验证；`extract_pack_stream` / `get_uncompressed_data` 变更后必须重算。


