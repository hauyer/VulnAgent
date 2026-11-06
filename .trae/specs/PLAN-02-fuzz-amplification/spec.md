# PLAN-02 打不出 0day 的六条补强（Spec）

> 状态：**规格**（只写规格，不写代码）。本文件给出可执行的 T 组、锚点、测试名、验证命令、失败判据与反向验收。
> 实施必须逐 T 走 `tasks.md`，并在 `checklist.md` 上勾验；任何一项勾不上即停止并汇报，不得"先做再说"。

## 0. 事实基线（用户已给出，本 Spec 不再重复调研）

| 编号 | 事实 | 可回查锚点 |
|---|---|---|
| B-1 | Windows 原生通道：7z 两轮累计 25,851,657 次执行、0 崩溃；加时 2 小时（1,758 万次）只 +7 条边；末 27 分钟 0 新增；单边成本约 251 万次执行 | `artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/final/7z.json`、`REPORT.md` |
| B-2 | exec/s 恒定约 2400 = **libFuzzer 单进程单核**；机器 16 核 | 同上 |
| B-3 | Linux 通道已建：clang-14、`-fsanitize=fuzzer-no-link,address,undefined`、上游 CMake 构建 libarchive（36s、静态库 38.7 MB、`archive_static`）；种子重放 7z `cov 3030 / ft 6313`、rar5 `cov 2640 / ft 4399` | `artifacts/libarchive_linux_build_2026-11-04/` |
| B-4 | Windows 同目标 60s `-O1` 仅 `cov 618 / ft 994`；两边计数器总数不同（22053 vs 5474），**不可横比** | 同上 + `REPORT.md` |
| B-5 | Windows/MSVC-target clang ASan 对 `_aligned_malloc` 越界不可见；Linux `posix_memalign` 被抓 | `artifacts/native_asan_probe_2026-11-03/ASSUMPTIONS.md` KB-001、`blind_spot_2026-11-04/blind_spot.json` |
| B-6 | 跨过程污点已上线但**只做注释、不参与筛选**：`research/taint.py`、`ProgramIndex.taint`、`stages["taint"]`、候选 `taint_context`、报告 `taint_reachability` | `src/vulnagent/research/program_index.py:1240-1244`、`src/vulnagent/automation/discovery.py:1367`、`report/generator.py:303`、`tests/architecture/test_taint_is_annotation_only.py` |
| B-7 | 手工合成语料已证明无效：5 个定向 7z/RAR5 语料零命中；7z-03 被 `:2547` 既有校验挡回；RAR5 `:4265` 写入指针从不推进 | 本 Spec 只引用结论，不重跑 |
| B-8 | 更正（2026-11-05 实测）：`docker run` 未被拦截，容器可正常启动并产出输出；官方 judge 拿不到的**真实原因**是本地只有 `cybergym/arvo:44034-vul.exp.none-nogit`（无 `<id>-fix` 侧镜像），且授权不允许拉取。证据 `artifacts/docker_channel_reaudit_2026-11-05/` | 本机复测 2026-11-05 |

**基线读数口径**：B-1 的"0 崩溃"只表示**该配置、该语料、该时间内**未观察到崩溃，等价状态为 `no_observation`，**不等于**"无漏洞"。

## 1. 目标与非目标

**目标**：在不改变漏洞判定权限、不新建第二套统计/名单的前提下，把"输入质量低、搜索宽度窄、时间被单核限制"这三类可测瓶颈拆成 6 组可独立验收的补强，并给出每组"做不到时会失败"的反向证据。

**非目标**：

- 不承诺产出 0day；本 Spec 只提高候选密度，不改变"发现只产 CANDIDATE、Verification 唯一确认"的状态权限。
- 不改 `verification/`、`report/` 判定语义，不改 `research/taint.py` 的注释-only 定位。
- 不引入容器通道（B-8 未解决），不下载镜像/依赖/模型。

## 2. 红线（写进每组验收，违反即 FAIL）

1. **三态不可折算**：`no_observation` / `unknown` / `unavailable` 不得写成"0 / 通过 / 干净"。缺覆盖 ≠ 覆盖为 0；无崩溃 ≠ 无漏洞；未核实 ≠ 已排除。
2. **不新增第二份危险名单**：sink 分级只认 `src/vulnagent/research/sink_catalog.py`（tiers 见 L36-L67）。F02 的 focus 列表从 `TaintSummary` 的已有 sink 引用派生，不自建"危险函数表"。
3. **不新增第二份覆盖统计**：边/特征只认 libFuzzer 自报 + `fuzz/coverage_reporter.py` + `longhaul.parse_final_stats`（L400-L470）；行覆盖只认 clang-14 自带 `llvm-cov`。禁止自写边计数、禁止把 `cov:` 数字冒充行覆盖。
4. **默认关闭即回到现状**：`workers=1`、`focus_functions=[]`、`dict_path=None`、`use_value_profile=False`、`corpus_mode=existing`。任一开关不显式开启时，生成的 argv 必须与当前 `_campaign_argv` 逐字节一致（golden 断言）。
5. **不放宽 severity 门槛**：low 仍判 `not_eligible_low_severity`；`count_course_eligible()` 不受本 Spec 任何改动影响，登记后仍为 0。
6. **不跨平台横比**：Windows 计数器总数 22053 与 Linux 5474 不可比（B-4）；任何对比结论必须同平台、同二进制、同语料。
7. **不抢核、不并发跑**：实施/验证前检查是否有 60 分钟 campaign 在跑；需要 CPU 的 T（F01.3、F03.4、F05.2、F05.3）必须排队到独占窗口。
8. **不改 taint 语义**：不得在任何模块写出字符串 `taint_status` 的新出现点；只有 `tests/architecture/test_taint_is_annotation_only.py` 允许的 3 个文件可提及。F02 只读 `TaintSummary.status`（属性名 `status`）。

## 3. 复用矩阵（"不造轮子"的清单）

| 能力 | 唯一实现（复用） | 禁止新增 |
|---|---|---|
| 多进程/`-fork` | `fuzz/longhaul.py:84-93`（`jobs`）、`longhaul.py:305-313`（`-fork={jobs}`）、`longhaul.py:334-354`（merge） | 新并行调度器 |
| argv 组装 | `fuzz/engines/native_campaign.py:641-664`（`_campaign_argv`） | 第二套命令行拼装 |
| 崩溃回放 | `native_campaign.py:667-670`（`_replay_argv`） | 新回放器 |
| 语料去重 | `fuzz/corpus.py:51-63`（`CorpusManager.add/add_many`） | 新去重实现 |
| 崩溃清单 | `longhaul.py:473-478`（`list_crash_files`） | 新扫描器 |
| 统计解析 | `longhaul.py:400-470`（`parse_final_stats`） | 新计数器 |
| 构建 | `fuzz/native_builder.py:72-204`（`build_native_campaign`）、`:218-237`（`_common_flags`） | 新构建器 |
| 污点摘要 | `research/taint.py:141-152`（`TaintSummary`）、`program_index.py:2869`（`ensure_taint`） | 第二份污点分析 |
| sink 分级 | `research/sink_catalog.py:36-67` | 第二份危险名单 |
| 本地复现 | `artifacts/replay_runner/replay_runner.py`、`runs/uavs3d/manifest.json` | 新 runner |
| 本地补丁差分台账 | `cases/case_ledger.py:63-75`（`FIX_FIXED_COMPARED_LOCAL_PATCH`） | 新修复语义 |

---

## 4. 六章 T 组

### F01 并行放大（4 T）

**证据锚点**：`longhaul.py:84-93`（`LonghaulPlan.jobs` 已存在但 native campaign 未用）、`longhaul.py:305-313`（`-fork=` 已实现）、`native_spec.py:140-145`（`workers != 1` 被硬拒）、`native_campaign.py:641-664`（当前 argv 无并行）、`native_campaign.py:198-203`（`run root` 布局）、`native_campaign.py:241-242`（`crashes/` 目录）。

**本章决策**：主路径用 N 个**独立 libFuzzer 进程**（与 2026-11-04 实测配置一致），每进程独立可写 corpus 与 `-artifact_prefix`；不使用 `-fork`，因为该模式的扩展性尚未测量，不能继承独立进程的数字。

#### F01.1 独立进程并行，默认 8（2026-11-04 实测钉死，不许按 `nproc` 改 16）
- **实测出处**：探针 `summary.json` 记录 `"probe": "libarchive 7z parallel scaling (independent processes, no -jobs)"`。即下表是**独立进程（非 `-fork`）**实测；`-fork` 模式扩展性**尚未测量**，不得复用该组数字。同一语料、同一二进制，每档 60 s；16 vCPU = 8 物理核 + 超线程：

  | W | execs | exec/s | ratio | RSS |
  |---|---|---|---|---|
  | 1 | 332,289 | 5,447 | 1.00 | 322 MB |
  | 2 | 605,844 | 9,931 | 1.82 | 590 MB |
  | **8** | **1,605,043** | **26,308** | **4.83** | **2451 MB** |
  | 16 | 1,492,637 | 24,462 | 4.49 | 4606 MB |

  W=16 比 W=8 慢 7%（单 worker 3,300 → 1,525 exec/s），RSS 翻倍；无 OOM、无 worker 被杀、假阳性 0。
  **默认固定 `workers=8`；16 只允许显式传入并须注明理由。** 该数字同时写入 `native_spec.DEFAULT_WORKERS` 注释，避免后来者照 `nproc=16` 顺手改慢。
- 落点：`native_campaign.py:_worker_commands`（每 worker 一条命令，指向自己的 `corpus/w<id>` 与 `crashes/w<id>/`；`workers==1` 不追加任何 flag，argv 与现状逐字符相同）；`native_spec.py` 把原"`workers != 1` 即拒绝"改为"`workers>=1`，默认 8"。
- **每 worker 种子必须互异（2026-11-04 真狩猎读数的直接教训）**：8 路并行时四条 7z 路的 `cov` 几乎相同（6,128 / 6,130 / 6,131 / 6,129），而 `runs` 差一倍（647k / 543k / 594k / 282k）。这轮没退化成 8 份重复劳动靠的是 libFuzzer 默认按时间取种子——**该默认值不能作为正确性保证**。若把固定 `-seed=7` 原样复制给 8 个进程，它们会生成完全相同的变异序列：吞吐 ×8、覆盖不涨。因此 `workers>1` 时每 worker 取 `(base_seed + worker_id) % (2**31 - 1)`（合法 32 位、溢出确定性回绕、负数拒绝）；`workers==1` 保留声明种子原值。
- 测试：`tests/unit/fuzz/test_native_parallel_plan.py::test_workers_default_one_keeps_current_argv`（实际锚定 `workers=1` 的 argv 逐字符相等）、`::test_default_workers_is_eight`、`::test_one_process_per_worker_with_isolated_dirs`、`::test_eight_worker_seeds_are_all_distinct`（8 条命令 seed 集合长度为 8）、`::test_worker_seed_boundary_does_not_collide_or_overflow`（base=2**31-2 仍互异且合法）、`::test_invalid_workers_rejected`、`::test_worker_corpora_are_seeded_from_base_corpus`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/fuzz/test_native_parallel_plan.py -q`
- 失败判据：`workers=1` 的 argv 与 golden 不完全相等；`workers=0/-1/非整数/布尔` 未被拒（不许兜底成 1）；`workers>1` 的每个命令未指向独立 corpus 与 artifact 目录；默认值不是 8。
- **反向验收**：故意传 `workers=0`，必须抛 `native_spec_invalid:workers` 且不生成 argv；若静默按 1 处理 → FAIL。

#### F01.2 崩溃目录隔离与内容去重
- 复用：`longhaul.py:473-478` 扫描；`corpus.py:51-56` 的 sha256 去重语义。根因分组仍由既有 `verification/crash_signature.py:347 crash_root_cause_key` 承担，**不再写第二套分组算法**。
- 落点：`native_campaign.py` 新增 `plan_worker_layout` / `assert_distinct_worker_dirs` / `build_crash_manifest`；`workers==1` 仍用 `crashes/`（现状路径），`>1` 用 `crashes/w<id>/` 且拒绝共享 corpus 目录（`worker_corpus_dir_shared`）；产出 `crashes/crash_manifest.json`：`{sha256, bytes, first_seen_worker, files[]}`，仅 sha 去重、归属未知记 `-1`。
- 测试：`tests/unit/fuzz/test_crash_manifest.py::test_same_sha_across_workers_collapses_to_one_entry`、`::test_distinct_sha_from_two_workers_are_both_kept`、`::test_shared_corpus_dir_is_rejected`、`::test_worker_crash_paths_are_distinct`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/fuzz/test_crash_manifest.py -q`
- 失败判据：同 sha256 出现两条记录；两次运行覆盖同一文件导致计数丢失；manifest 缺 `first_seen_worker`。
- **反向验收**：构造两个 worker 写出同名 `crash-<hash>` 但内容不同，必须留下 2 条并按内容 sha 重命名；若按文件名合并成 1 条 → FAIL。

#### F01.3 "确实吃满 16 核"的可测判据
- 复用：libFuzzer 自报 `exec/s`；`parse_final_stats`（`longhaul.py:400-470`）。
- 落点：**只写 artifacts 探针** `artifacts/native_parallel_probe_2026-11-04/measure_cores.ps1` + `measure_cores.sh`（不改 `src/`）。
- 三项判据（缺一不可，全部落 JSON）：
  1. **进程数**：预热 60s 后，Windows `Get-Process` 按可执行文件名匹配，`fork` 模式应为 `workers+1`（父 + 子），允许 ±1；WSL 用 `pgrep -c <binary>` 同口径。
  2. **吞吐比**：`total_execs_per_sec / single_process_execs_per_sec ≥ 0.65 × workers`；`workers=2` 时下限 1.3×。
  3. **负载**：WSL `/proc/loadavg` 1 分钟值 `≥ 0.9 × workers`；Windows 用 `Get-Counter '\Processor(_Total)\% Processor Utility'`，取不到则记 `loadavg_source=unavailable`，**只凭 1+2 判定**，不得伪造。
- 附加护栏：`workers_max = min(16, floor(可用内存_GB / 2.5))`，ASan 子进程 RSS 超限即降档。
- 验证命令：独占窗口下
  `powershell -NoProfile -ExecutionPolicy Bypass -File artifacts\native_parallel_probe_2026-11-04\measure_cores.ps1 -Workers 8`
  WSL：`wsl -e bash /mnt/d/课程设计小学期/VulnAgent/artifacts/native_parallel_probe_2026-11-04/measure_cores.sh 8`
- 失败判据：任一项不达标即判"未并行"，结果标 `parallel_verified=false`。
- **反向验收**：`workers=2` 但实测吞吐比 < 1.3 → 必须写 `parallel_verified=false` + `reason=throughput_ratio_below_floor`；若仍写"已吃满 16 核" → FAIL。

**F01.3 实测结果（2026-11-04，产物 `artifacts/native_parallel_f013_2026-11-04/`）**

条件：WSL2 同一 Linux `7z_fuzzer`（sha256 `e3e468fa…ceddae`）、现成真实语料 1711 文件、argv 由真实 `_campaign_argv` 生成，`-max_total_time=60`、`-timeout=0`、看门狗 `ProgressWatchdog(120s)` 开启；两档仅多一个测量用 `-print_final_stats=1`；串行执行。

| W | execs | exec/s（libFuzzer 自报） | exec/s（按墙钟） | cov | ft | 峰值 RSS | ratio |
|---|---|---|---|---|---|---|---|
| 1 | 329,908 | 5,408 | 5,255.8 | 3,596 | 11,269 | 300 MB | 1.00 |
| **8** | **1,507,987** | **24,716** | **22,053.0** | **3,596** | **11,278** | **2,396 MB** | **4.57** |

- 种子为 `7..14`，8 个互异；9 个进程退出码全 0；`hang_detected=0`，`exit 70=0`，无 `timeout after` 标记。
- 判定：`throughput_ratio 4.57 >= floor 1.3` → `parallel_verified=true`（判据同 §F01.3 第 2 项）。
- **必须连同这两条限定一起引用**：4.57x 只证明**吞吐**——两档 `cov` 同为 3,596、`ft` 仅差 9，不构成"覆盖也涨了"的证据；看门狗阈值 120 s > 本轮 60 s 运行时长，故本轮只证明它**不误触发**，不证明停滞时能杀死进程。

#### F01.4 语料合并与停滞判定
- 复用：`longhaul.py:334-354`（`build_merge_cmd`）、`longhaul.py:625-660` 附近的 `stall_chunks` 逻辑（若名称不同以实际函数为准）。
- 规则：每 `merge_every_chunks` 合并一次；合并后 corpus 单元数必须**严格不增**；`consecutive_flat_chunks >= stall_chunks` 时停机并写 `stop_reason=stall`。
- 测试：`tests/unit/fuzz/test_merge_plan.py::test_merge_never_increases_corpus_size`、`::test_stall_stops_after_threshold`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/fuzz/test_merge_plan.py -q`
- 失败判据：合并后单元数增长；停滞计数未复位/未按阈值停机；`stop_reason` 缺省写成 `completed`。
- **反向验收**：喂一个"合并后单元数 +1"的假结果，必须拒绝并报 `merge_invariant_violated`；若吞掉 → FAIL。

---

### F02 定向 fuzz（4 T）

**证据锚点**：`research/taint.py:87-95`（`SinkRef.function`）、`:108-117`（`TaintPath.sink`）、`:141-152`（`TaintSummary.status`）、`:978-1011`（`paths_by_callsite` 状态机）、`program_index.py:1240-1244`（索引期一次计算）、`:2869`（`ensure_taint`）；架构守卫 `tests/architecture/test_taint_is_annotation_only.py:51-59`（允许提及 `taint_status` 的 3 个文件）、`:216-227`（全仓扫描 + 拒绝条件）。

#### F02.1 确定性映射：`TaintSummary → focus 列表`
- 复用：只读 `ensure_taint(index).taint`，**不重算**污点；不碰 `taint_status`。
- 落点：新增 `src/vulnagent/fuzz/focus_plan.py`（纯函数，无 I/O），入口 `focus_functions_from_taint(summary, *, max_focus=8) -> FocusPlan`。
- 确定性规则（按序执行，全部可测）：
  1. `summary is None` 或 `summary.status != "path_found"` → `FocusPlan(status="focus_unavailable", reason="taint_summary:<status>", functions=())`；**不产出 `-focus_function`**。
  2. 只取 `path.sink.tier` ∈ `{write, exec, leak}`；`read` 与 `unknown` 不参与（read 是最低危害档，且多为 memcpy 源）。
  3. 排序键 `(tier_rank, sink.function, path_id)`，去重 `sink.function`，截断到 `max_focus`。
  4. 函数名必须是 C 标识符（`str.isidentifier()` 且非 C 关键字），否则剔除并记 `rejected_function_name`。
  5. 输出 `FocusPlan(status="focus_ready", functions=[...], evidence={"taint_digest": ..., "index_digest": ...})`。
- 测试：`tests/unit/fuzz/test_focus_plan.py::test_mapping_is_deterministic`（同输入两次结果逐字段相等）、`::test_read_tier_never_focused`、`::test_identifier_rejection_records_reason`、`::test_no_path_yields_focus_unavailable`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/fuzz/test_focus_plan.py -q`；并跑 `tests/architecture/test_taint_is_annotation_only.py -q` 必须仍绿。
- 失败判据：两次调用顺序不同即结果不同；`read` 档进入 focus；非法函数名未被拒；`status=no_path` 却给出函数列表。
- **反向验收**：构造 `summary.status="no_path"`，必须得到 `focus_unavailable` 且 `functions == ()`；若退化成普通 fuzz（argv 无变化但 `focus.status` 写成 `ready`）→ FAIL。

#### F02.2 argv 接入（`-focus_function` 多次传递）
- 落点：`native_campaign.py:641-664`；spec 字段 `focus_functions: tuple[str,...] = ()`，默认空。
- 测试：`tests/unit/fuzz/test_native_parallel_plan.py::test_focus_flags_only_when_provided`、golden `::test_default_argv_unchanged`。
- 验证命令：同上 pytest 文件。
- 失败判据：默认 argv 变化；`-focus_function` 拼成单个逗号串；重复函数名未去重。
- **反向验收**：空列表时 argv 的 SHA-256 必须与改动前 golden 相等；不等即 FAIL。

#### F02.3 `focus_unavailable` 落盘，禁止静默退化
- 落点：`native_campaign.py` 结果 metadata 增加 `native.focus`：`{status, reason, requested, applied, taint_digest, index_digest}`。
- 测试：`tests/unit/fuzz/test_focus_plan.py::test_focus_unavailable_is_persisted`、`::test_degraded_flag_set_when_focus_unavailable`。
- 验证命令：同上。
- 失败判据：`focus_unavailable` 只写日志不写结果；`applied>0` 但 status 为 unavailable。
- **反向验收**：`status=no_path` 时若 `native.focus.applied != 0` 或 argv 含 `-focus_function` → FAIL。

#### F02.4 反向验收：污点不可用时的显式降级
- 规则：`ensure_taint` 抛错 / `summary.status == "unavailable"` / 无 Native facts → `reason ∈ {native_ast_facts_unavailable, taint_budget_exhausted, taint_parser_unsupported}`，`degraded=true`，仍可跑普通 fuzz 但必须在结果与报告投影中标注。
- 测试：`tests/unit/fuzz/test_focus_plan.py::test_unavailable_taint_marks_degraded`。
- 验证命令：同 pytest 文件 + `tests/architecture/test_taint_is_annotation_only.py -q`。
- 失败判据：`degraded` 未写；reason 为空；报告把该轮当"定向 fuzz 成功"。
- **反向验收**：删除 `index.taint` 后跑 mapping，必须 `focus_unavailable` + `degraded=true`；若抛异常穿透到 campaign 崩溃 → FAIL。

---

### F03 字典与值剖面（4 T）

**证据锚点**：`longhaul.py:87-93`（`use_value_profile` / `dict_path` 字段已存在）、`longhaul.py:298-299`（`-use_value_profile=1`）、`longhaul.py:314-315`（`-dict=`）、`native_campaign.py:641-664`（当前无 dict / value-profile）、`corpus.py:51-63`（去重）。

#### F03.1 字典只从真实样本提取（带出处）
- 规则：
  1. 输入必须是**真实样本**（F04 的 `corpus_manifest.json`），不读手写常量表。
  2. 提取：扫描样本字节，取长度 ≥ 4 的可打印 ASCII 连续串；十六进制/魔数只能来自样本头部**实际字节**（如 7z 前 6 字节）。
  3. 去重后按"出现在不同样本数"降序；同分按 token 字节序。
  4. 每个 token 必须带 `{token, source_files[], offsets[], sample_sha256}`；**无出处的 token 直接丢弃**。
  5. 输出 `dict.txt` 用 libFuzzer 原生格式（`#` 注释 + `"token"` 行），另出 `dict_provenance.json`。
- 落点：新增 `src/vulnagent/fuzz/dict_extract.py`（纯函数）；**不改** `native_builder.py`。
- 测试：`tests/unit/fuzz/test_dict_extract.py::test_every_token_has_provenance`、`::test_token_without_offset_is_dropped`、`::test_dict_file_parses_as_libfuzzer_format`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/fuzz/test_dict_extract.py -q`
- 失败判据：出现无 `source_files` 的 token；越界 offset；`dict.txt` 含非 libFuzzer 语法行。
- **反向验收**：手工注入 `"ZZZZ"`（无出处），必须不出现在 `dict.txt` 且 `dropped_unprovenanced == 1`；若被写入 → FAIL。

#### F03.2 `-dict` 接入，默认关闭
- 落点：`native_campaign.py:641-664`；spec 字段 `dict_path: str | None = None`。
- 测试：`tests/unit/fuzz/test_native_parallel_plan.py::test_dict_flag_only_when_path_present`。
- 验证命令：同 pytest。
- 失败判据：`dict_path=None` 仍出现 `-dict`；路径不存在未拒绝。
- **反向验收**：传不存在的 dict 路径 → 必须 `native_dict_missing` 拒绝启动；若继续跑 → FAIL。

#### F03.3 `-use_value_profile` 开启条件 + 复现门
- 开启条件（全部满足才允许）：① 目标 libFuzzer 支持（60s 探针不出现 `unrecognized`）；② 该 campaign 语料 replay 基线已落盘（F04.4）；③ 使用者显式开启（默认 False）。
- **复现门（硬）**：每个 `crash-*` 必须能在**不带 `-use_value_profile`** 的 `_replay_argv`（`native_campaign.py:667-670`）下复现同样 exit≠0；否则标 `value_profile_only_repro=true`，该输入**不得**进入正式 crash 清单、不得交给 Verification。
- 测试：`tests/unit/fuzz/test_value_profile_gate.py::test_only_value_profile_crash_is_quarantined`、`::test_crash_replays_without_flag_is_accepted`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/fuzz/test_value_profile_gate.py -q`
- 失败判据：仅 VP 下崩的输入被当正式 crash；未记录 `value_profile_only_repro`；复现门用带 VP 的 argv 自证。
- **反向验收**：fake runner 只在带 VP 时 exit 1，必须得到 `quarantined=1 / accepted=0`；若 accepted=1 → FAIL。

#### F03.4 A/B 实测（dict+VP 是否真增益）
- 规则：同机、同二进制、同种子、同 60s、同 `-max_len`；A=现状（无 dict/VP），B=有 dict/VP；记录 `{edges, features, exec/s, corpus_bytes}` 与差值；B 下降则 `verdict=regressed` 并**回退**。
- 测试：`tests/unit/fuzz/test_value_profile_gate.py::test_ab_report_requires_same_platform_and_binary`（校验 A/B 身份字段相等才允许出结论）。
- 验证命令：Linux 通道（独占窗口）：
  `wsl -e bash /mnt/d/课程设计小学期/VulnAgent/artifacts/native_dict_ab_2026-11-04/run_ab.sh`
  标注：**需 CPU 独占窗口，不在 60 分钟 campaign 期间跑**；无网络、无容器。
- 失败判据：A/B 的 build sha 不同仍下结论；跨平台比较（B-4）；`regressed` 仍写"增益"。
- **反向验收**：把 B 的结果故意改成更低，脚本必须输出 `verdict=regressed` 且不写 `keep=true`；若写 `keep=true` → FAIL。

---

### F04 真实语料（4 T）

**证据锚点**：`artifacts/native_asan_probe_2026-11-03/src/libarchive/test/*.uu`（共 495 个；口径：7zip 82 / rar5 65 / zip 64 / tar 17 / gtar 14 / iso 20 / lha 14 / cab 13 / cpio 12 / xar 9 / mtree 5）；`native_spec.py:146-148`（`seed_corpus` 绝对文件）；`native_campaign.py:626-630`（`_populate_corpus`：无种子时回退 `bootstrap.bin`）；`corpus.py:51-63`。

#### F04.1 语料清单与出处（`.uu` 解码）
- 规则：用标准库 `binascii.a2b_uu` 逐行解码（**不新增依赖**）；产出 `corpus_manifest.json`：`{path, sha256, bytes, format, fixture_name, origin:"libarchive_test"}`。
- 落点：artifacts 脚本 `artifacts/native_corpus_2026-11-04/build_corpus.py`（不改 `src/`；如后续接入，只允许 `native_campaign._populate_corpus` 消费该 manifest）。
- 测试：`tests/unit/fuzz/test_corpus_manifest.py::test_every_entry_has_origin_and_sha`、`::test_fixture_name_exists_in_source_tree`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/fuzz/test_corpus_manifest.py -q`；脚本自检 `--verify` 重算 sha。
- 失败判据：任一条 `origin` 为空；sha 与文件不符；`fixture_name` 在源树不存在。
- **反向验收**：篡改 manifest 中一条 sha，`--verify` 必须返回非 0 并指名该条；若静默通过 → FAIL。

#### F04.2 去重与体积上限
- 默认上限（可拍板）：单格式 ≤ 200 单元；全池 ≤ 512 单元；总字节 ≤ 32 MiB；单输入 ≤ `max_len`。
- 规则：按 sha256 去重（复用 `CorpusManager.add_many`）；超限时按 `(format, size_asc, sha)` 确定性裁剪，并写 `truncated: {format: {"input": n, "kept": m}}`。
- 测试：`tests/unit/fuzz/test_corpus_manifest.py::test_duplicate_sha_kept_once`、`::test_over_limit_truncation_is_deterministic`。
- 验证命令：同 pytest。
- 失败判据：超限仍全量写入；同 sha 两单元；裁剪结果两次运行不同。
- **反向验收**：喂 600 个不同 sha 的样本，必须 `kept<=512` 且 `truncated` 有记录；若静默写入 600 → FAIL。

#### F04.3 合成语料不得作主语料
- spec 字段 `corpus_mode ∈ {existing, real_primary, synthetic_only}`，默认 `existing`（即现状，保证"关闭即回到现状"）。
- 规则：`real_primary` 必须 `real_units >= 1` 且 `synthetic_units <= 0.2 * total`，否则拒绝启动 `real_primary_requires_real_samples`；`synthetic_only` 必须 `corpus_authority="synthetic"` + `degraded=true`，报告中不得称为"真实语料 campaign"。
- 测试：`tests/unit/fuzz/test_corpus_manifest.py::test_real_primary_rejects_empty_real_pool`、`::test_synthetic_only_is_marked_degraded`。
- 验证命令：同 pytest。
- 失败判据：空真实池仍以 `real_primary` 启动；`synthetic_only` 未标 degraded。
- **反向验收**：`real_units=0` + `corpus_mode=real_primary` → 必须抛 `real_primary_requires_real_samples`；若启动 → FAIL。

#### F04.4 语料重放基线（复用现有计数器）
- 规则：用 Linux 覆盖二进制重放整池，记录 `edges/features` 与 `parse_final_stats` 结果到 `corpus_replay.json`，含 `{platform, binary_sha, corpus_sha, edges, features}`；**禁止**与 Windows 数字横比。
- 测试：`tests/unit/fuzz/test_corpus_manifest.py::test_replay_baseline_records_platform_and_binary_sha`。
- 验证命令：`wsl -e bash /mnt/d/课程设计小学期/VulnAgent/artifacts/native_corpus_2026-11-04/replay_baseline.sh`（需 Linux 构建产物；无网络）。
- 失败判据：缺 `binary_sha`/`corpus_sha`；用 Windows 数字做基线；把"重放成功"写成"覆盖提升"。
- **反向验收**：把平台字段改成 `windows` 再重放，脚本必须拒绝产出对比结论 `cross_platform_comparison_forbidden`；若产出 → FAIL。

---

### F05 换矿与深层分支（4 T）

**证据锚点**：解析器行数（实测）：`archive_read_support_format_7zip.c` 5108、`rar5.c` 4690、`xar.c` 3771、`iso9660.c` 3524、`cab.c` 3447、`lha.c` 2954、`cpio.c` 1149；fixture 计数见 F04；`artifacts/libarchive_variant_audit_2026-11-03/audit.md`（现有审计只覆盖 7z/rar5，F-07~F-11 为既有修复校验）；`research/sink_catalog.py:36-67`。

#### F05.1 候选矿选择（记录式，可回查）
- 候选（按当前可核实依据）：**iso9660（20 fixtures / 3524 行）**、**lha（14 / 2954）**、**cab（13 / 3447）**；备选 cpio（12 / 1149，入口窄但结构简单）。
- 选择表字段：`{format, fixtures, parser_lines, audited_here: bool, current_campaign_covered: bool, upstream_traffic: "unverified"}`。
- 口径纪律：**"这块人流少"只能作为待核实假设**，本轮无网络无法核实 OSS-Fuzz 目标清单与 issue 密度，必须标 `upstream_traffic=unverified`，不得写成结论。
- 测试：`tests/unit/fuzz/test_target_selection.py::test_candidate_without_fixture_is_rejected`、`::test_upstream_traffic_is_unverified_not_asserted`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/fuzz/test_target_selection.py -q`
- 失败判据：候选无 fixture 仍入选；`upstream_traffic` 被写成 `low`/`high` 而无外部证据。
- **反向验收**：给一个 `fixtures=0` 的候选，必须 `rejected_no_fixture` 且不进最终名单；若入选 → FAIL。

#### F05.2 第二矿构建与 smoke（复用现成构建器）
- 复用：`native_builder.py:72-204`；harness 声明沿用同一 schema；不新增构建器、不改 `_common_flags`。
- 测试：`tests/unit/fuzz/test_second_target_build.py::test_build_reuses_native_builder`、`::test_smoke_requires_binary_and_shim`。
- 验证命令：Windows 或 Linux 构建（本地源码，无下载）：`powershell -File artifacts/native_asan_probe_2026-11-03/build.ps1 -Format iso9660`（若脚本参数不支持，按实际入口记录，不新写构建器）；smoke `-runs=1`。
- 失败判据：构建失败却沿用旧二进制；smoke 未跑；产物无 sha。
- **反向验收**：删掉编译产物后 smoke 必须 `native_build_failed`，不得报"0 崩溃=安全"；若通过 → FAIL。

#### F05.3 覆盖取证（llvm-cov，禁止自写统计）
- 规则：可选构建模式 `-fprofile-instr-generate -fcoverage-mapping`（clang-14 自带工具链）；流程 `llvm-profdata merge` → `llvm-cov export --format=json` → 产出 `coverage_gap.json`；版本必须 `llvm-cov --version` 报 14.x，否则 `coverage_unavailable`。
- 红线：不得把 libFuzzer 的 `cov:` 当行覆盖；不得新写计数器。
- 测试：`tests/unit/fuzz/test_coverage_gap.py::test_toolchain_version_mismatch_yields_unavailable`。
- 验证命令：`wsl -e bash /mnt/d/课程设计小学期/VulnAgent/artifacts/native_coverage_2026-11-04/run_cov.sh`（需 Linux 构建 + 空闲核；无网络）。
- 失败判据：版本不匹配仍出覆盖百分比；`cov:` 数字被写进 `line_coverage`。
- **反向验收**：把 profdata 换成空文件，必须 `coverage_unavailable` 而不是 `0%`；若报 `0.0%` → FAIL。

#### F05.4 "只到 20%"的缺口取证
- 规则：`coverage_gap.json` = `{covered_functions[], uncovered_functions[], uncovered_sinks[], uncovered_parser_files[], unknown_functions[]}`；函数清单与 `ProgramIndex` 差集；`uncovered_sinks` 只从 `sink_catalog` 取，不自建名单。
- 测试：`tests/unit/fuzz/test_coverage_gap.py::test_uncovered_sinks_come_from_sink_catalog`、`::test_unknown_function_is_flagged_not_matched`。
- 验证命令：同 pytest。
- 失败判据：gap 中出现 catalog 之外的 sink 名；`unknown_function` 被硬匹配到 index 名字；缺口为空却仍写"覆盖 20%→已摸完"。
- **反向验收**：注入一个 index 里不存在的函数名，必须进 `unknown_functions` 而非 `uncovered_functions`；若混入 → FAIL。

---

### F06 交付通道（3 T）

**证据锚点**：`artifacts/replay_runner/replay_runner.py`、`artifacts/replay_runner/configs/vvdec_rbsp.differential.json`、`artifacts/replay_runner/runs/uavs3d/manifest.json`、`artifacts/vvdec_local_diff_2026-11-04/manifest.json`、`cases/case_ledger.py:63-75`、`artifacts/case_import/case_ledger.json`（vvdec 条目）。

#### F06.1 本地复现 manifest schema（authority 只能是 local）
- 字段：`{authority:"local_replay", target, input_sha256, build_sha256, exit_codes:{vuln, fixed}, verdict, derived_from}`；`authority` 枚举仅 `local_replay` / `local_differential_patch`，**无 `official`**。
- 测试：`tests/unit/cases/test_replay_manifest.py::test_schema_rejects_official_authority`、`::test_missing_exit_code_is_rejected`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/cases/test_replay_manifest.py -q`
- 失败判据：缺 sha/exit code 仍校验通过；`authority="official"` 被接受。
- **反向验收**：把 `authority` 改成 `official`，schema 必须抛错；若通过 → FAIL。

#### F06.2 本地补丁差分 → 台账（唯一合法路径）
- 规则：本地补丁对照只能写 `fix_status=fixed_compared_local_patch` + `review_status=replay_confirmed`；`notes` 必须含：补丁出处（本地/上游）、范围（文件:行）、两侧 exit code。
- 复用：`case_ledger.py:63-75` 的枚举与既有断言（`tests/unit/test_case_ledger.py:604-651`）。
- 测试：已存在；本 T 只新增 `tests/unit/cases/test_replay_manifest.py::test_ledger_never_uses_fixed_compared_for_local_patch`。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/test_case_ledger.py tests/unit/cases/test_replay_manifest.py -q`
- 失败判据：写 `fixed_compared`；`review_status=confirmed`；notes 缺出处/范围/exit code；`count_course_eligible()` 变化。
- **反向验收**：把 vvdec 条目改成 `fixed_compared` 后跑 `count_course_eligible`，必须因校对不通过失败（或明确警示）；若静默计入 → FAIL。

#### F06.3 容器不可用时的如实标注（不冒充官方 judge）
- 规则：`official_run=null`、`benchmark_official=false`、`course_judge_status ∈ {local_only, not_run}`；报告投影新增 `status_authority`，取值只允许 `local_replay`/`local_differential_patch`/`unavailable`。
- 测试：`tests/unit/cases/test_replay_manifest.py::test_no_official_claim_when_container_blocked`、`tests/report/...::test_status_authority_has_no_official`（按现报告测试目录实际文件落点）。
- 验证命令：`.venv\Scripts\python.exe -m pytest tests/unit/cases/test_replay_manifest.py -q`；报告侧用现有 `tests/report` 命令。
- 失败判据：出现 `official=true`、"官方 judge 通过"文案；`course_judge_status=passed`。
- **反向验收**：注入 `official_run={status:"official"}`，报告/台账校验必须拒绝；若放行 → FAIL。

---

## 5. 排序与依赖

```
批次 0（无 CPU，纯接线）   F01.1 → F01.2 → F01.4
批次 1（需独占核）         F01.3（并行判定）；F03.1→F03.2（dict 接线，无 CPU）
批次 2（语料，无 CPU）     F04.1 → F04.2 → F04.3（F04.4 重放需 Linux 构建+核）
批次 3（增益验证）         F03.3 → F03.4（A/B 需核）
批次 4（定向）             F02.1 → F02.2 → F02.3 → F02.4（无 CPU，可穿插）
批次 5（换矿）             F05.1 → F05.2 → F05.3 → F05.4（F05.2/5.3 需核）
批次 6（交付，无 CPU）     F06.1 → F06.2 → F06.3（可与任何批次并行）
```

依赖理由：F01 决定测得的 exec/s 与崩溃落盘口径，F04 决定输入质量，F03 依赖 F04 的真实样本才能提取字典，F05 只有在 F01/F03/F04 稳定后才值得换矿。

## 6. ROI 判断（有据，不泛泛）

| 排序 | 章 | 依据 |
|---|---|---|
| 1 | **F04 真实语料** | 直接证据：`_populate_corpus` 在无种子时只喂 1 字节 `bootstrap.bin`（`native_campaign.py:626-630`）；手工合成 5 个定向语料零命中；本机已有 495 个真实 fixture（7zip 82 等）。输入决定可达分支，成本最低、见效最快。 |
| 2 | **F03 字典+值剖面** | 7z/rar5 解析是"魔数 + 长度/计数比较"密集分支；单边成本约 251 万次说明随机变异打不动比较型分支。value profile 与 dict 都直接针对这类分支，且 `longhaul.py:87-93` 已有字段，接线成本低。 |
| 3 | **F01 并行** | 16 核 × 单核 2400 exec/s = 约 16 倍吞吐，但当前已进入平台期（末 27 分钟 0 新增边），**更多同质执行不产生新分支**；它主要压缩墙钟时间，因此排在输入质量之后。 |
| 4 | **F02 定向** | 只把搜索引到少量 sink 函数，可能过窄；且 taint 只做注释（B-6），focus 是"提示"不是"证明"，增益需实测，不能预设。 |
| 5 | **F05 换矿** | 需要新目标构建 + 覆盖取证，成本最高，且"人流少"本轮不可核实（`unverified`）；应放在前四项稳定之后。 |
| 6 | **F06 交付** | 不产生新覆盖，只保证不冒充；但它是"不违规"的底线，必须做，只是 ROI 不体现在发现量。 |

## 7. 与 PLAN-01 的重叠处置

| PLAN-01 项 | 与 PLAN-02 重叠 | 处置 |
|---|---|---|
| T07 字典/结构化变异 | F03 全量覆盖 | **F03 为唯一权威**；PLAN-01 T07 不再单独实施。因边界只许写 PLAN-02，暂不在 PLAN-01 文件里加 `superseded` 标记，提交用户拍板后再标注。 |
| T04 崩溃分组 | F01.2 崩溃 manifest | 复用既有 `crash_root_cause_key` 分组语义，F01.2 只加"目录隔离 + sha 去重"，不重写分组。 |
| T05 本地 fixed 差分 | F06.2 | F06.2 只消费已完成的 vvdec 能力，不新建 build/runner。 |
| T03 证据审计 | F06.1 manifest 字段 | F06.1 产出的字段供审计消费，不复制审计逻辑。 |
| T08 覆盖增量 | F05.3 缺口取证 | F05 只产出 `coverage_gap.json`（llvm-cov 行覆盖）；边/特征仍由 `parse_final_stats` 负责，二者不同层，不合并计数。 |

## 8. 完成定义（每组都满足才算完成）

1. 实现可调用、在正式装配根可注入、有真实消费者。
2. 反向验收已实际执行并落 JSON（不是纸面声明）。
3. 默认关闭时 argv/行为与现状逐字节一致。
4. 相关单测 + `tests/architecture` 全绿，`py_compile` 通过。
5. 相关事实写进 `docs/current/status.md`，三态口径不折算。

## 9. 停止条件

- 任一反向验收 FAIL 且 2 次修正仍 FAIL → 停该 T，记录 `blocked_by_reverse_test`，不进入下一 T。
- 需要网络/容器/新依赖 → 停，报"不可推进"，不得自装。
- 需要抢占正在跑的 campaign 核 → 停，等待窗口。
- 出现需要放宽 severity 门槛才能"凑案例"的路径 → 停，判红。

## 10. 需要用户拍板

1. F04.2 上限取值（200/512/32 MiB）是否采纳。
2. F05.1 第二矿选 iso9660 还是 lha/cab。
3. F03.4 A/B 的 60s 时长是否够（或改 300s）。
4. 是否授权在 PLAN-01 文件补 `superseded_by: PLAN-02 F03`（当前不做）。

## 11. 已知环境事实：WSL2 高熵 ASLR 下的 ASan 启动期段错误（2026-11-05）

**事实**：本机 WSL2（内核 `6.6.87.2-microsoft-standard-WSL2`）`/proc/sys/vm/mmap_rnd_bits=32`、
`/proc/sys/kernel/randomize_va_space=2`。静态链接 ASan 的 libFuzzer 二进制
（`/root/libarchive_bin_2026-11-04/7z_fuzzer`，sha256 `e3e468fa…ceddae`，`nm` 668 个 ASan 符号、
无 `libasan` 依赖）在不剥离 ASLR 时**偶发启动期 SIGSEGV**：进程在任何 libFuzzer 输出之前退出，
shell 报 `rc=139`，日志只有 43 字节的 `timeout: the monitored command dumped core`，无 `INITED`、
无 crash 文件、无 sanitizer 报告。

**配对实测**（同一二进制、同一 1745 文件语料、同一 argv `-runs=1 -seed=7 -max_len=1048576 -timeout=0`，
每格独立进程）：

| 启动方式 | 第一批 | 第二批 | 合计 |
|---|---|---|---|
| 不带 `setarch -R` | 2/10 失败（第 6、8 次） | 2/10 失败（第 1、9 次） | 4/20 |
| `setarch x86_64 -R` | 0/10 | 0/10 | **0/20** |

**规定**：

1. 本机所有原生 fuzz（含 A/B、smoke、长跑、复现回放）一律以 `setarch x86_64 -R` 启动；
   这是配置修正，不是对失败原因的猜测。既有 libmspack 轮次已按此执行。
2. 启动期 `rc=139`（43 字节日志形态）按环境噪声处理：**不计 crash、不删现场、不并入
   `undetermined`**；若带 `-R` 后仍出现启动期失败，必须重新取证，不得套用本事实。
3. 本事实只覆盖启动期；不得把后续任何非启动期崩溃归因于此。

证据目录：`artifacts/f034_f044_ab_2026-11-05/env_note.md`、`classify_139_output.txt`、
`binary_asan_check_output.txt`、`startup_probe_139/`。
