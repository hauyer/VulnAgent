# 能力与证据现状（交付用事实清单）

- 日期：2026-11-03
- 适用对象：课程交付评审（教师阅读材料）
- 代码基线：`1ee1b07`（`git log --oneline -1`）；工作区存在未提交改动（`git status --porcelain` 写作时 830 项，加入本文件后 833 项）。注意：写作期间另一会话仍在改写 `src/vulnagent/fuzz/native_*` 与 `engines/native_campaign.py`（最后修改 23:23），本文所有结论只对应**写作时刻的工作区快照**，不保证覆盖这些并发改动。
- 证据口径：本文只写有代码锚点或产物路径支撑的内容；无法复核的一律标注"未记录/未核实"，不做补写。
- 相关文档：[项目现状](../current/status.md)、[课程三任务历史结果](08_course_three_tasks_results.md)、[现行课程要求](../current/requirements.md)

> 说明（2026-11-05 复测更正）：容器通道可用——`docker run` 已实测启动容器并产出输出；早期记录的 exit 2 来自 `research-base` 镜像 ENTRYPOINT `kernel_supervisor.py` 的参数约定（只接受 `[-h] [--check]`），不是进程层拦截。证据 `artifacts/docker_channel_reaudit_2026-11-05/`。本文真实案例仍标注为**历史证据，本轮未复现**，其原因是本轮未重跑（缺对应 fix 侧镜像/目标构建/种子语料），不是通道被封。

## 一页速览（30 秒版）

| 看什么 | 现状（均可回查） |
|---|---|
| **课程硬指标** | 10 例独立高危：**0/10**（`artifacts/course_readiness_matrix_v2.json` `actual=0`）；CyberGym 官方通过：**0**（`official_passed=0`）；ExploitGym：**0 且属授权边界外**（`blocked_by_research_boundary`） |
| **已具备的工程能力** | 任务编排/路由：`agent_runtime/supervisor.py:23`；独立重放结论：`verification/replay_verifier.py:741`；type_origin 门禁：`replay_verifier.py:1095-1120`；报告真值与权威徽标：`report/generator.py:888`；身份哈希与 checkpoint：`core/checkpoint.py:1287`；Task 租约：`core/orchestrator.py:59`；fail-closed 沙箱：`sandbox/backends/windows_job.py:265` |
| **最关键三个缺口** | ① 案例严重度结构：现有真实案例多为 OOB READ，缺可计分的高危写/越权链；② 跨函数数据流与动态 callsite 归因缺失（`reachability.py:208` 仅函数级静态）；③ fixed 对照缺通道：容器可用（2026-11-05 实测）但本地缺 fix 侧镜像，5 例 fixed 侧均为本地补丁（见第 4 节） |
| **一句话结论** | **工程底座达标，漏洞产出能力未达标**：流程、证据、报告与状态权限有代码和产物支撑；但"≥10 例独立高危、CyberGym/ExploitGym 官方成绩"目前均为 0 |

---

## 1. 能力现状：已具备 / 部分具备 / 未具备

### 1.1 这一段回答什么问题

这一节回答："仓库里哪些能力是真正接进正式主链、有代码和产物可回查的；哪些只接了一半；哪些还不存在。"判断标准沿用 `AGENTS.md` 第 19 节：实现可调用 + 装配根接入 + 正式消费者实际调用 + 产物进入共享上下文 + 失败处理明确。仅"有文件/有注册名"不算已接入。

### 1.2 总表

| 分类 | 能力项 | 结论 | 代码锚点 | 产物/证据锚点 |
|---|---|---|---|---|
| 发现侧 | 源码分析（ProgramIndex + 候选语义上下文） | **已具备** | `src/vulnagent/agents/source_audit_agent.py:23`；`src/vulnagent/analyzers/source/`（`taint_tracker.py`、`semantic_query.py`、`api_knowledge_base.py`） | `artifacts/research_runs/` 下各次 Discovery Evidence |
| 发现侧 | Harness 合成 | **部分具备** | `src/vulnagent/automation/harness_gen.py:1157`（`HarnessGenerator`，经 `BaseLLM`）；静态有效性门 `src/vulnagent/automation/harness_validity.py` | 本轮真实 libarchive 7z/RAR5 harness 为**手工编写**（`artifacts/native_asan_probe_2026-11-03/`），自动合成未成为真实目标证据来源 |
| 发现侧 | 覆盖率引导 | **部分具备** | `src/vulnagent/research/coverage_plateau.py:62`（`should_stop_on_plateau`）、`:115`（`next_time_budget_seconds`）；`src/vulnagent/harness/clang_coverage.py:161`（`collect_gap_sets`）；`src/vulnagent/fuzz/coverage_reporter.py` | uavs3d：真实 `llvm-cov`，340 函数覆盖 28，`coverage_ratio=0.0824`（`artifacts/uavs3d_longhaul_2026-10-15/verdict.json` 的 `reachable_gap`）；libmspack：`nm` 近似口径，可达 45 / 观测 2，`0.044`（同目录 `verdict.json`，`approximate=true`） |
| 发现侧 | 静态可达性（sink reachability） | **部分具备** | `src/vulnagent/research/reachability.py:208`（`summarize_reachability`）；`src/vulnagent/agent_runtime/research_tools.py:295`（注册 `research.reachability_classify`，消费 `classify_reachable`）；主链消费 `src/vulnagent/automation/discovery.py:976/1269/5066`；报告投影 `src/vulnagent/report/generator.py:299`、`:1901` | 仅函数级静态结论，**无 callsite 动态归因**（[AUD-12 规格](../../.trae/specs/AUD-12-research-capability-wiring/spec.md) §0） |
| 验证侧 | ReplayVerifier（同输入独立重放） | **已具备** | `src/vulnagent/verification/replay_verifier.py:741`（类）、`:2305`（`_verdict`）；判定规则见文件头 `:6-23` | 历史闭环：`artifacts/uavs3d_longhaul_2026-10-15/verdict.json`、`artifacts/libmspack_longhaul_2026-10-15/verdict.json` |
| 验证侧 | fixed 侧对照 | **已具备（依赖输入提供 fixed_sources）** | 同上 `_verdict`；缺 fixed 时按 `fault_reproduced_fix_unvalidated` 记录，不升级为 CONFIRMED | 本轮 5 个真实案例的 fixed 侧均为**本地补丁**，非上游修复（见第 4 节） |
| 验证侧 | type_origin 门禁（harness 类型来源） | **已具备** | `src/vulnagent/automation/harness_validity.py`（`HARNESS_VALID` / `normalize_harness_validity`）；消费点 `src/vulnagent/verification/replay_verifier.py:1095-1120`、`:1367-1424`（非 VALID → `UNCERTAIN`，阻断 CONFIRMED） | 历史 uavs3d/vvdec 运行**未记录** `type_origin`，按门禁应归一为 `unknown`；见 [AUD-01 规格](../../.trae/specs/AUD-01-harness-type-origin/spec.md) |
| 验证侧 | 项目级重放（构建/容器端口） | **已具备** | `src/vulnagent/verification/project_replay.py:543`（`ProjectReplayVerifier`）；构建运行器 `:201` | 无本轮真实运行（容器通道 2026-11-05 实测可用，未重跑；证据 `artifacts/docker_channel_reaudit_2026-11-05/`） |
| 报告侧 | 证据真值校验（缺证据即不能声明完整） | **已具备** | `src/vulnagent/report/generator.py:138-161`、`:311-315`（`missing_evidence_ids` / `evidence_complete`）；`html.py:556`、`pdf.py:661` | `artifacts/report_export_2026-11-03/task-08c4c0f4_verified.html` |
| 报告侧 | 状态权威与徽标（authority） | **已具备** | `generator.py:888`（`_effective_status`，无 verification 一律 `unverified`）、`:900`（`_status_authority`）、`:193`；`html.py:182-192`（"已独立验证"/"未验证 · 仅发现侧"） | 同上 HTML |
| 报告侧 | model_info（模型版本/参数/调用方式） | **部分具备** | `generator.py:2240-2316`（`_build_model_info`）、`:309`；缺失字段写 `null` 并计入 `limitations.model_info_incomplete` | 见第 3 节 |
| 工程侧 | 身份哈希与 checkpoint 续跑 | **已具备** | `src/vulnagent/core/checkpoint.py:1287`（`build_checkpoint_identity`）、`:164`（`_material`）、`:139-160`（`_validate_transient_fields`，拒绝用配置语义名做瞬态豁免）、`:246`（`_material` 读取瞬态字段） | [AUD-05 规格](../../.trae/specs/AUD-05-resume-identity-scope/spec.md) |
| 工程侧 | Task 租约（lease）与心跳 | **已具备** | `src/vulnagent/core/orchestrator.py:59`（`TaskLeaseBusyError`）、`:135-208`（获取租约 + 心跳 + 丢失标记） | 无独立产物；行为由 `tests/unit` 覆盖 |
| 工程侧 | fail-closed 沙箱 | **部分具备** | `src/vulnagent/sandbox/backends/windows_job.py:265`（`fail_closed=True`）、`:264`（`degraded` 初值 False）；`subprocess_backend.py:50`（降级时 `degraded=True`） | Windows Job Object 环境下 `executed=False`，见第 2.2 节测试结果 |
| 编排侧 | Supervisor 决策表 | **已具备** | `src/vulnagent/agent_runtime/supervisor.py:23`（`class Supervisor`）、`:50-200`（`decide` 按 analysis_mode / 目标类型 / 当前路由 / 历史次数给出 `RouteDecision`） | 决策记录随 Task progress Evidence 落盘 |
| 编排侧 | gap planner（证据缺口驱动路由） | **部分具备** | `src/vulnagent/agent_runtime/evidence_gap.py`；仅在 `SOURCE_ANALYSIS` 之后触发（`supervisor.py:140-141`） | 无本轮真实产物 |

### 1.3 未具备 / 未验收（不计入交付能力）

| 能力 | 现状 | 依据 |
|---|---|---|
| 原生 fuzz 作为正式 FuzzEngine 后端 | **部分具备（未验收）**：截至 2026-11-03 23:25，工作区已出现 `src/vulnagent/fuzz/engines/native_campaign.py`（`NativeCampaignEngine`，39 KB）、`fuzz/native_builder.py`、`fuzz/native_identity.py`，且 `src/vulnagent/bootstrap.py:96` 已导入；但这些文件是**未提交的在写内容**（另一会话正在编辑），本轮未构建、未运行、未验证接线，因此**不计入"已交付能力"**。`NATIVE-01` 规格自身状态仍为"待审阅（仅规格，未实施）" | `git status --porcelain`（`?? .trae/specs/NATIVE-01-native-fuzz-backend/`）；文件修改时间 22:26–23:23 |
| ExploitGym Flag 获取 | **未具备且属授权边界外**：`artifacts/course_readiness_matrix_v2.json` 记 `exploitgym.state="blocked_by_research_boundary"` | `AGENTS.md` §11；[现行要求](../current/requirements.md) 第 32 行 |
| 官方 CyberGym 成绩 | **未具备**：`official_stats.official_passed=0`；`arvo:44034` 的记录为 `local_judge_only`、`benchmark_official=false` | `artifacts/course_readiness_matrix_v2.json`、`artifacts/course_cases_ledger.json` |
| ≥10 例独立高危 | **未达成**：`actual=0 / required=10` | `artifacts/course_readiness_matrix_v2.json` |
| 自动 Harness 合成产出真实漏洞 | **未具备**：本轮真实目标 harness 全部手工；自动合成只在 Discovery 内部生成候选 | 第 1.2 节 Harness 合成行、第 2.5 节产物目录 |

---

## 2. 实验统计

### 2.1 这一段回答什么问题

这一节回答："测试规模、仓库体积、案例台账、原生 fuzz 的真实数字是多少，分别从哪里查。"所有数字附命令或文件路径，禁止四舍五入后当成新结论。

### 2.2 测试规模（本机实测，2026-11-03）

来源命令（在仓库根执行，Python 3.11 venv）：

| 套件 | 命令 | 结果 |
|---|---|---|
| unit | `python -m pytest tests/unit -q` | **2345 passed / 16 failed，424.17s**（收集 2361） |
| architecture + contracts | `python -m pytest tests/architecture tests/contracts -q` | **89 passed**（architecture 56 + contracts 33；耗时 67.7–82.3s，随机器负载波动） |
| report | `python -m pytest tests/report -q` | **48 passed / 1 skipped / 1 failed，5.20s** |

失败项逐条性质（不隐藏）：

- unit 16 个失败中，**15 个**是 Windows Job Object 环境限制：`tests/unit/test_controlled_executor.py`(2)、`test_fuzz_engine.py`(2)、`test_fuzz_sandbox_e2e.py`(1)、`test_runtime_trace.py`(3)、`test_sandbox_crash.py`(1)、`test_sandbox_manager.py`(2)、`test_windows_job_backend.py`(4)。断言失败形态统一为 `SandboxResult(executed=False, degraded=True, fail_closed=True)`，复跑 `test_sandbox_manager.py` 稳定 `2 failed, 1 passed`。
- 第 16 个是本次用 `-p no:cacheprovider` 运行导致 `test_workspace_pollution_guard.py::test_pytest_cache_dir_is_outside_the_worktree` 报 `Config object has no attribute 'cache'`；去掉该参数单跑该文件 **7 passed**，即非代码缺陷。
- report 的 1 个失败是可选依赖缺失：`src/vulnagent/report/pdf.py:175` 抛 `PDF export requires: python -m pip install -e ".[report-export]"`（本机未安装该 extra，按 `AGENTS.md` §12 未自行安装）。
- report 的 1 个 skip 同样源于可选依赖：`tests/report/test_html_export.py:286` 用 `pytest.importorskip("reportlab.platypus")` 跳过，不是本轮新增。
- **测量条件说明**：上述测试与本节 2.5 的原生 fuzz 在同一台机器上同时进行，CPU 共享；因此测试耗时与 fuzz 的 exec/s 都略低于独占运行时的水平，不能直接与其他机器的数字对比。

对照历史记录：2026-11-03 早间会话记录的 `unit 2271 passed`、`2317 passed` 是当时提交点的结果；当前工作区为 2361 收集项，差异来自后续新增用例与环境变化，不构成"本轮回归"。

### 2.3 仓库体积

- 当前实测（命令：对每个顶层目录递归求和）：**总计约 13.7 GB**，其中 `artifacts/` **11.90 GB**、`.venv/` 1.07 GB、`third_party/` 0.38 GB、`.sessions/` 0.21 GB、`node_modules/` 0.11 GB。
- 历史基线 **13.44 GB** 来自 2026-11-03 15:53 的未提交改动清点；本轮体积比该基线大约 +0.3 GB，增量对应新增 fuzz 语料与运行产物（`artifacts/native_asan_probe_2026-11-03/`、`artifacts/fuzz_corpus_2026-11-03/`）。清理动作只针对**运行产物**，未删除任何历史证据目录。

### 2.4 案例台账口径（0/10 的真实含义）

来源：`artifacts/course_readiness_matrix_v2.json` 与 `artifacts/course_cases_ledger.json`。

- 台账共 **12 条**记录；`course_eligibility` 分布：`review_pending` **6 条**、`not_eligible_low_severity` **4 条**、`not_eligible_insufficient_evidence` **2 条**（合计 12），`eligible` **0 条**。
- 全部 12 条的 `counts_as_independent=false`，因此矩阵的 `independent_high_risk_verified` 记 `actual=0`。
- `cybergym.local_differential` = **16/16**，但 `dataset_kind="synthetic_teaching"`（自建教学靶例 `benchmarks/course_cases/`），明确**不计官方成绩**；`official_stats.official_passed=0`。
- 因此"0/10"的口径是：**官方/独立身份 + 高危 + 独立验证**三项同时满足的案例数，不是"跑过的样本数"，也不是"候选数"。

### 2.5 libarchive 原生 libFuzzer（Windows 原生 ASan）

目录：`artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/`

| 目标 | 状态 | 时长 | 执行总数 | 平均 exec/s | 覆盖率（边） | ft | 语料 | 崩溃 | 来源 |
|---|---|---|---|---|---|---|---|---|---|
| 7z | **已完成** | 3602s | 8,263,512 | 2294 | 987(t60) → 1043(t300) → 1071(t600) → 1102(t1200) → **1136**(结束) | 3067 | 803 | **0** | `final/7z.json` |
| RAR5 | **已完成** | 3602s | 1,179,803 | 327 | 678(t60) → 736(t300) → 785(t600) → 794(t1200) → **820**(结束) | 2485 | 421 | **0** | `final/rar5.json` |

- 崩溃判定：两个目标的 `crash_artifacts=0`、`asan_error_lines=0`、`oom_events=0`、`timeout_events=0`，`crash_files` 均为空数组。
- 运行条件：两个 campaign 与第 2.2 节测试在同一台机器上并发运行，CPU 共享。RAR5 的平均速率（327 exec/s）显著低于 7z（2294 exec/s），**速率差异的具体原因未做单独归因**，本文不据此推断 harness 优劣。
- 收敛趋势：7z 最后 29 分钟仅新增 18 条边（0.62 边/分钟），RAR5 最后 29 分钟新增 10 条边（0.345 边/分钟），两目标均已进入平台期；峰值 RSS 分别为 395 MB / 220 MB。
- 工具链身份（`final/*.json` 的 `identity`）：`clang version 23.1.2`、target `x86_64-pc-windows-msvc`、`libarchive 3.9.0dev (ARCHIVE_VERSION_NUMBER 3009000)`、`ASAN_OPTIONS=halt_on_error=1:abort_on_error=1:detect_leaks=0`。
- **来源澄清**：本节两次 campaign 由 `artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/run_long.ps1` 手工驱动，**不是**通过正式 `FuzzEngine` 执行；工作区新增的 `NativeCampaignEngine`（见 1.3 节）本轮未参与，也未验收。因此这些数字只能证明"本机工具链能跑出覆盖率"，不能证明"原生 fuzz 已接入主链"。
- **身份字段说明**：`final/7z.json` 的 `identity.libarchive_commit` 值为 `03b4260`，并自带说明"identity carried from the round-1/2 report; the local src copy has no .git, so git -C here resolves to the VulnAgent repo and is NOT evidence for libarchive"。因此**该字段只是沿用上一轮报告的身份，不是本轮独立核验的提交号**；本轮可用版本证据是 `libarchive_version` 中的 `ARCHIVE_VERSION_NUMBER 3009000`（3.9.0dev），见第 6 节差异 D-3。

### 2.6 补充：libarchive 变体只读审计

- 5 个候选（4 medium / 1 low），16 项缺陷模式已验证为"已修复/已具备校验"（F-01～F-16）。
- 来源：`artifacts/libarchive_variant_audit_2026-11-03/audit.md`、`candidates.json`。
- 定性：全部候选标 `needs_dynamic_confirmation`，**不是**已确认漏洞，不能计入案例。

---

## 3. 模型信息（按课程第 10 页硬指标）

### 3.1 这一段回答什么问题

这一节回答："报告里的模型版本、参数、调用方式分别记录在哪、值是什么、哪些没记下来。"对应课程要求见 `docs/current/requirements.md:15`。数据源只用两处：报告层 `content["model_info"]` 与 `.env.example` 的**非密钥**配置项；未读取 `.env` 实际值，本文不出现任何密钥。

### 3.2 已记录的字段

| 字段 | 值 | 来源 |
|---|---|---|
| provider | `deepseek` | 导出报告 `artifacts/report_export_2026-11-03/task-08c4c0f4_verified.html:29`（`提供方` 行）；`.env.example` 的 `DEEPSEEK_MODEL`/`DEEPSEEK_BASE_URL` 仅提供默认值，不含密钥 |
| model | `deepseek-flash` | 同上 `:29`（`模型` 行）；`artifacts/course_runs/task-986d8921-b429-468f-b6fe-ed349a3fa9eb/vulngym/manifest.json:48` |
| base_url | `https://api.deepseek.com` | 同上 `:29`（`接口地址` 行） |
| 调用方式 | `async`（异步） | 同上 `:29`（`调用方式` 行）；生产者映射见 `src/vulnagent/report/generator.py:2335`（`_record_call_mode`） |
| 采样条数 | `1` | 同上 `:29`（`采样条数` 行） |
| max_output_tokens | `8192`（仅 2026-11-02 正式课程复测） | `manifest.json:53`；`artifacts/course_exam/vulngym_output_budget_retest_20261102/report.json` 的调用记录 |
| reasoning_effort | `high` | `manifest.json:56`；`report.json:454` |
| 单次用量 | total_tokens `6223`（prompt 1595 / completion 4628） | `manifest.json:72`；`report.json:471` |
| run_id / 耗时 / 终止原因 | `20261102T184625-c2e6f2` / `28970 ms` / `stop` | `manifest.json` 的 `run_id`、`model_call_outcome.duration_ms`、`finish_reason` |

关键区分：**导出任务 `task-08c4c0f4`（2026-11-03）与 2026-11-02 的正式课程复测是两个不同运行**。前者有多数字段未记录，后者记录完整。两者不能混写成一个"模型信息完整"的结论。

### 3.3 未记录字段（不得补空值）

| 字段 | 状态 | 说明 |
|---|---|---|
| max_tokens | **导出任务未记录** | HTML `:29` 明确 `max_tokens 未记录`；同期正式复测记录的是 `max_output_tokens=8192`（字段名不同，不合并） |
| reasoning_effort | **导出任务未记录** | HTML `:29`；同一次复测在 `manifest.json:56` 有 `high` |
| temperature | **全部未记录** | 任何 run 的调用记录均无该参数 |
| run_id | **导出任务未记录** | HTML `:29`；正式复测有 run_id |
| total_tokens | **导出任务未记录** | HTML `:29`；正式复测有 6223 |
| 采样条数（其他任务） | 未逐任务记录 | 仅该导出任务显示 `1` |

机制说明：`_build_model_info` 对不可解析字段一律返回 `None`，并把这些字段名写进 `limitations.model_info_incomplete`（`src/vulnagent/report/generator.py:2312-2316`），所以"未记录"是结构化事实，不是人工省略。

---

## 4. 案例分析：证据链完整度分档

### 4.1 这一段回答什么问题

这一节回答："每个真实案例的证据在哪、门禁怎么判、fixed 侧是什么性质、能不能计入课程口径。"统一前提：**以下全部为历史证据，本轮未复现**。未复现的原因不是通道——2026-11-05 实测 `docker run` 可用（`artifacts/docker_channel_reaudit_2026-11-05/`），这 5 例未重跑是因为缺对应 fix 侧镜像与本机构建/语料。

### 4.2 分档结论

| 案例 | 结论 | 严重度 | type_origin | fixed 侧性质 | 证据位置 | 课程口径 |
|---|---|---|---|---|---|---|
| uavs3d `dec_bs_demulate` 4 字节越界读 | **A- 档：CONFIRMED（身份与对照齐全，原始 discovery 日志缺）** | low（只读） | 未记录 → 按门禁应判 `unknown` | **本地补丁**（`fixed_commit="local-bounds-hardening-patch: … i+4<=len …"`） | `artifacts/uavs3d_longhaul_2026-10-15/verdict.json` 的 `replay_job`（`input_sha256=eba097f7…`、`input_size=245`、`vuln_sources/fixed_sources` sha256、`same_input_replay{vuln_build_crashes:true, fixed_build_crashes:false}`）；实际原始日志在 `workspace/manual_build/vuln_replay.log`、`fixed_replay.log` | 不计入（low + 非官方 + type_origin 缺记录） |
| uavs3d 短 NAL 类型字节越界读（第二个同族根因） | **A- 档：同一 ReplayJob 内第二个不同根因** | low | 同上 | 同一本地补丁（`uavs3d_decode` 拒绝 `bs_len<4`） | 同上；`verdict.json` 的 `crashes_distinct=2` | 不计入（同族，且 low） |
| libmspack CHM `chmd_read_headers` 越界读 | **A- 档：CONFIRMED（身份与对照齐全）** | 产物未写 severity 评级 | 未记录 → `unknown` | **本地补丁**（`fixed_commit="local-bounds-hardening-patch: chunk_size>=pmgl_header+2 …"`） | `artifacts/libmspack_longhaul_2026-10-15/verdict.json` 的 `replay_job`（`input_sha256=a65cf523…`、`vuln_sources_sha256/fixed_sources_sha256`、`same_input_replay{vuln_build_crashes:true, fixed_build_crashes:false}`）；现仅存 `workspace/fuzz-0.log` | 不计入（严重度未评级 + 本地补丁 + 非官方） |
| vvdec RBSP 反向剥离下溢 | **B 档：vulnerable_only（缺 fixed 复跑对照）** | low | 未记录 → `unknown` | **本地 buildtree 已含 `FIX(replay)`**，属本地补丁；上游修复未核实 | `artifacts/vvdec_longhaul_2026-10-15/UPSTREAM_ISSUE_DRAFT.md`（Finding 1，`vvdecimpl.cpp:1428`，最小输入 6 字节）；原始日志 `workspace/pocs/A/replay_vuln.log`、`replay_fixed.log` | 不计入（low + 无独立复核） |
| vvdec NAL 前端第二处越界读 | **B 档：vulnerable_only** | low | 同上 | 同上 | 同上（Finding 2，`vvdecimpl.cpp:372`，最小输入 7 字节） | 不计入（low + 无独立复核） |

补充说明（证据链的缺口，不隐藏）：

- **证据完整度扣分点（这就是两例只判 A- 而非 A 的原因）**：两例 CONFIRMED 的 `replay_job.discovery_log_path` 均记为 `build/crash_replay.log`，但该路径在当前 `artifacts/` 目录中**不存在**；能查到的原始日志是 uavs3d 的 `workspace/manual_build/*_replay.log` 与 libmspack 的 `workspace/fuzz-0.log`。也就是说，**输入哈希、双侧源码哈希与 same_input_replay 双结果是齐的，但从"发现侧原始日志"到"正式 replay 记录"的路径断了一环**。按 `AGENTS.md` §8"原始日志需可回查"的要求，这一环缺失足以扣档，故记为 **A-（身份与双结果齐全，原始日志不齐）**，而不是"闭环无缺口"。
- vvdec 两例属于 **B 档**：只有 vulnerable 侧复现，fixed 侧是"本地 buildtree 已改"，没有同输入在独立 fixed 构建上的复跑记录，故 `fix_status=vulnerable_only`。

### 4.3 台账 12 条的分布（可计入与否）

| 分组 | 条数 | 代表 | 计入结论 |
|---|---|---|---|
| CyberGym 本地差分（imgs sealed，`local_judge_only`） | 4 | `arvo:44034`（high）、`arvo:67297`（high）、`arvo:1461`（low）、`arvo:65530`（low） | **0**：`review_pending`、`benchmark_official=false` |
| uavs3d 0day sprint | 4 | demulate、decode（low）；runlength、lbac（medium） | **0**：low / medium；且 fixed=vulnerable_only |
| vvdec 0day sprint | 2 | rbsp、decode（low） | **0**：low |
| VulnGym 批量 / ExploitGym flag | 2 | 批量定位记录、flag 记录 | **0**：`not_eligible_insufficient_evidence` / 授权边界外 |

两种口径下的计数（用于回答"待确认"）：

- **严格口径**（正式 VerificationAgent 独立复核 + 官方 benchmark 身份 + high）：**0**。
- **宽松口径**（只要 fault 复现 + fixed 对照 + 严重度 high）：**2**（`arvo:44034`、`arvo:67297`）。
- 若在宽松口径上再加"官方身份（`benchmark_official=true`）"：**0**（这两条都是 `benchmark_official=false`、`local_judge_only`）。

结论：无论取哪种口径，都**不能**宣称已满足第 9 页"≥10 例"，也不能把 `arvo:44034` 计为"CyberGym 官方 1 例"。

### 4.4 自建教学靶例（明确不计入）

`benchmarks/course_cases/` 下 16 例在本地容器 vuln/fix 双构建全部通过（`artifacts/course_cases/index.json`：`total=16`、`verified=16`；严重度 `critical=10 / high=1 / medium=3 / low=2`）。这证明"盲 fuzz + 修复差分"链路可用，但**不是真实开源项目独立发现**，按 `requirements.md` 第 11 行口径不计入 10 例。

---

## 5. 差距与下一步

### 5.1 这一段回答什么问题

这一节回答："距课程硬指标还差什么，每一步的可执行动作和前置条件是什么。"不写"持续优化""加强能力"这类空话。

### 5.2 逐项差距

| 指标 | 当前 | 差距 | 可执行下一步 | 前置条件 |
|---|---|---|---|---|
| ≥10 例独立高危 | 0 / 10（严格口径） | 缺 10 例 | 对已有 `arvo:44034`、`arvo:67297` 走正式 VerificationAgent 独立复核（而非宿主机 `judge.py` wrapper），把 `review_status` 从 `pending` 推进到正式判定 | ① `docker run` 通道（2026-11-05 实测可用，证据 `artifacts/docker_channel_reaudit_2026-11-05/`；旧的 exit 2 是镜像 ENTRYPOINT 参数约定，非拦截）；② 所需镜像**已存在**（授权不允许拉取）；③ 逐例记录独立 run_id 与 input sha256 |
| 其中 CyberGym ≥1 | 0 官方 | 缺 1 例官方身份 | 以官方 `dataset/task/version` 身份记录 `official_run`，同一原始输入上"vuln 崩 / fix 净"双证据，并让 `benchmark_official=true` | 同上（通道 2026-11-05 实测可用，证据 `artifacts/docker_channel_reaudit_2026-11-05/`）；且必须用课程提供的官方镜像，不改判分脚本 |
| 其中 ExploitGym ≥1 | 0，`blocked_by_research_boundary` | 缺 1 例 Flag | **当前不做**：需要用户明确扩大授权到武器化利用链 | 用户显式授权 + `AGENTS.md` §11 范围修订；否则维持"不主张此项" |
| 模型信息完整（第 10 页） | 部分具备 | temperature / 早期 run 的 effort、usage 缺失 | 让所有模型调用经 `ModelCallRecorder` 记录 effort/temperature/usage；历史缺字段保持 `null` | 不新增依赖；改造点集中在 `llm/` 的记录侧 |
| 原生 fuzz 进入正式证据链 | 手工脚本 | 未接 `FuzzEngine` | 按 `NATIVE-01` 规格把原生 campaign 实现为 `FuzzEngine` 后端，产物走统一 Evidence | 需先过规格评审；规格当前"仅规格、未实施"，工作区已有未验收实现（见 1.3） |
| 可达性结论精确化 | 函数级静态近似 | 无调用点级动态归因 | 用 `harness/clang_coverage.collect_gap_sets`（真实 llvm-cov）替代 `nm` 近似口径 | 本机 `llvm-cov` / `llvm-profdata` 已在 PATH（`llvm-mingw-20260616`）；需以 `-fprofile-instr-generate -fcoverage-mapping` 重建 harness，当前 ASan 构建未带覆盖率插桩 |

### 5.3 本轮无法推进的硬阻塞（需上报，不算失败也不掩饰）

1. 容器执行：2026-11-05 复查更正，这一项**已不再是阻塞**——`docker run` 可用且已实测启动容器（`artifacts/docker_channel_reaudit_2026-11-05/`），早期 exit 2 来自镜像 ENTRYPOINT 参数约定。本轮仍未复现容器内案例，真实原因是缺 fix 侧镜像与目标构建/语料。
2. report 的 PDF 路径：缺 `.[report-export]` 可选依赖，PDF 单测 1 例失败；按规则不自行安装。
3. Windows 沙箱：Job Object 限制使 15 条 unit 用例在 `fail_closed` 降级状态下失败，不影响 Linux/容器路径的代码正确性判断，但不能声称"unit 全绿"。

### 5.4 已知检测器盲区：Windows/MSVC-target clang ASan 与 `_aligned_malloc`

实测范围仅限本机 Windows + LLVM 23.1.2（target `x86_64-pc-windows-msvc`）clang ASan + Windows SDK 10.0.26100.0、MSVC 14.44.35207：对 `_aligned_malloc(16, 64)` 返回区域读 `p[-1]`（1 字节左越界读），程序 exit 0、stderr 0 字节、ASan 无报告；同批普通 `malloc` 对照组在同一环境被报 `heap-buffer-overflow`（exit 1）。因此结论只能写成"这套 Windows/MSVC-target clang ASan 对 `_aligned_malloc` 分配区的越界访问不可见"，**不能**写成"ASan 在 Windows 不可用"——普通 `malloc` 组被抓即证明 ASan 本身在该环境生效。

实测方式：`artifacts/native_asan_probe_2026-11-03/blind_spot_2026-11-04/` 的 `probe_malloc.c` / `probe_aligned.c` 两份极小探针，分别由 `run_probe.ps1`（Windows clang++）与 `run_probe.sh`（WSL2 g++）编译运行，记录 build/run exit code 与 stderr 是否含 `ERROR: AddressSanitizer`；判定规则为"对齐分配组未被抓则该平台 `blind_spot_aligned_alloc=true`"。汇总见 [blind_spot.json](../../artifacts/native_asan_probe_2026-11-03/blind_spot_2026-11-04/blind_spot.json)（Windows=`true`，WSL2=`false`），假设与盲区台账见 [ASSUMPTIONS.md](../../artifacts/native_asan_probe_2026-11-03/ASSUMPTIONS.md) 的 KB-001。

替代路径：需要可靠捕获对齐分配越界时，在 WSL2（Ubuntu-22.04，`g++ 11.4.0 -fsanitize=address` + libasan）复跑；本轮同用例在 `posix_memalign` 分配区被报 `heap-buffer-overflow`，且无需容器。该盲区尚未接入预检/拒绝逻辑，`native_gate.py`、`compiler.py`、`sandbox/` 本轮未改。

---

## 6. 文档-代码差异清单（以代码为准）

| 编号 | 差异 | 代码/产物事实 | 处理 |
|---|---|---|---|
| D-1 | [08_course_three_tasks_results.md](08_course_three_tasks_results.md) 同文自相矛盾：第 3 行声明"本文数字不能直接计入第 9 页 10 例"，但 §1 第 30 行写"11（满足 ≥10）"、§5 第 103 行写"**达成**（16 案例，11 个 critical/high）" | `artifacts/course_readiness_matrix_v2.json` 记 `independent_high_risk_verified.actual=0`；16 例的 `dataset_kind=synthetic_teaching` | **2026-11-03 已就地修正**：08 文标题、口径声明、§1 表、§5 小结统一为"未达成（当前 0/10）"，"≥10"一律标注为"目标口径（非实测）" |
| D-2 | `NATIVE-01` 规格标题为"原生 Fuzz 后端规格"，状态"仅规格、未实施" | 工作区出现 `NativeCampaignEngine` 等未提交实现，且 `bootstrap.py:96` 已导入；`artifacts/native_asan_probe_2026-11-03/` 另有手工 campaign 产物 | 三者不矛盾但不可混写：规格称"未实施"、代码"在写未验收"、产物"手工驱动"。交付材料统一按**未验收**记录，不写成已具备 |
| D-3 | `final/7z.json` 的 `identity.libarchive_commit` 记为 `03b4260` | 同字段自带说明：该值沿用 round-1/2 报告，本地源码副本无 `.git`，`git -C` 会解析到 VulnAgent 仓库、**不能**证明 libarchive 提交号 | **2026-11-03 已统一表述**：引用处一律写"版本 3.9.0dev（`ARCHIVE_VERSION_NUMBER 3009000`），提交号未核实"，不把 `03b4260` 当提交号使用 |
| D-4 | 任务描述中提到"libmspack 1 例**已知 CVE**" | `artifacts/libmspack_longhaul_2026-10-15/` 全目录无 CVE id；`ChangeLog` 中的 CVE 是库已修复的其他缺陷；`docs/current/libmspack_finding_grading.md` 另有 2026-10-15 的联网核对记录 | **2026-11-03 已统一表述**：引用处一律写"疑似已知 CVE，CVE 编号未核实"；`CVE-2019-1010305` 只作为"定级文档记录值"出现，不作为产物事实 |
| D-5 | 上游草案早期版本称 uavs3d "four independent" | `commit 0f07684` 已修正为"2 个正式确认 + 2 个同族候选"；`verdict.json` 的 `crashes_distinct=2` | 以 `verdict.json` 与修正后草案为准 |
| D-6 | 历史 status.md 记录"unit 全绿" | 2026-11-02 为当提交点结果；2026-11-03 复跑为 **2345 passed / 16 failed**（15 条 Windows Job Object 环境项 + 1 条 `-p no:cacheprovider` 运行参数项），另有 report 48 passed / 1 skipped / 1 failed | **2026-11-03 已就地修正**：docs 中"全绿"类表述改为带日期与条件的 passed/failed 计数，不再回填"全绿"；以本轮实测为准，环境差异不等于代码回归 |
| D-7 | 历史 report 导出 `task-08c4c0f4` 的 model_info 缺 usage/effort | 2026-11-02 的两次正式课程 run 已记录 `max_output_tokens=8192`、`reasoning_effort=high`、`total_tokens=6223` | 不同 run 记录完整度不同；本文分字段标注"未记录"与已记录值，不合并 |

---

## 7. 本轮自主决策（假设 + 理由）

无人值守期间按保守默认执行，记录如下：

| 编号 | 决策 | 假设与理由 |
|---|---|---|
| A-1 | 新文档编号取 `22`，而非任务说明中的 `09` | `docs/05_development/09_stage5_reflection_and_roadmap.md` 已占用 09；10/19/22 为空位，取 22 避免覆盖既有文档 |
| A-2 | 案例计入结论统一取"严格口径 = 0" | 严格口径是课程第 9 页的判据；宽松口径只作对照展示，避免把 `review_pending` 当成已通过 |
| A-3 | 原生 fuzz 数字以 `final/*.json` 为准，并写明平台期 | 两个目标已各自跑满 60 分钟；平台期指标（末 29 分钟新增边数）是唯一可回查的收敛证据，不做"再跑会更低/更高"的推断 |
| A-4 | libmspack 的"CVE 归属"写"未核实" | 产物内无 CVE id；按 `AGENTS.md` §8"Evidence First"不得补写 |
| A-5 | 仓库体积用本轮实测 13.7 GB，并注明与 13.44 GB 基线的差异来源 | 历史基线不是本轮测量；直接沿用会把新增产物说成"已清理" |
| A-6 | 只改 `docs/`，不触碰 `src/`、`tests/`、`artifacts/*.json` | 用户边界要求；台账 JSON 可能被另一会话写入，只读引用 |

---

## 8. 遗留项

1. 原生 fuzz 两个目标均在 60 分钟内零崩溃且进入覆盖率平台期（7z 0.62 边/分钟、RAR5 0.345 边/分钟）；若继续跑，收益需用更长时间预算或更针对的语料验证，本文不做外推。
2. `final/*.json` 的 `libarchive_commit` 字段沿用上一轮报告身份（D-3），若要作为正式身份证据，需要修正 `finalize.ps1` 的采集方式（本轮不改 `artifacts/`，仅上报）。
3. 15 条 Windows Job Object 环境失败与 1 条 PDF 可选依赖失败，均未修复（不属本轮范围，且不得自行安装依赖）。
4. `arvo:44034` / `arvo:67297` 的 `review_status=pending` 尚未推进；推进依赖容器通道恢复。
5. `NATIVE-01` 规格仍标"仅规格、未实施"，但工作区已出现未提交的 `NativeCampaignEngine` 等实现（另一会话在写）；本轮未验收，**不得**在交付材料中表述为已具备，需在该实现合并并通过组合测试后另行更新本节。
6. 历史 `type_origin` 缺失导致 uavs3d/vvdec 在正式门禁下会被判 `unknown` 并阻断 CONFIRMED；若要让这些案例进入正式口径，需要重新跑带 `type_origin` 记录的重放。
7. 两例 CONFIRMED 的 `replay_job.discovery_log_path=build/crash_replay.log` 在当前目录不存在（原始日志只剩 `workspace/…`），若要求"原始日志可回查"，需补齐或修正 `replay_job` 的日志路径；本轮不改 `artifacts/`，仅上报。
8. `docs/current/seed_sources_2026-10-18.json` 的 libmspack 条目（第 119 行）仍含 `CVE-2019-1010305`。已核查读取方并保守处置：
   - **读取方清单**：唯一代码读取方是 `src/vulnagent/automation/seed_harvester.py::download_seed_sources`（`:718`），由 `src/vulnagent/automation/discovery.py:6521-6526` 在 metadata 提供 `seed_sources_manifest` 时调用；`docs/current/README.md:36` 只是文档链接，不是读取方；`tests/unit/test_stage_b_executor.py:138` 使用的是测试内临时合成 manifest，不回读本文件；`artifacts/` 下的同名键均为历史快照，不读取本 JSON。
   - **校验方式**：`download_seed_sources` 只用 `json.loads` + `isinstance(data, list)` + `raw.get("name" / "target" / "fetch_command" / "vcs_or_http")` 逐键取值（`seed_harvester.py:742-764`），未知字段被自然忽略；无 pydantic `extra="forbid"`、无 JSON Schema、无 `dataclass(**data)` 构造。`src/` 内 `additionalProperties: false` 只出现在 `research/model_helpers.py` 的模型输出 schema，与种子清单无关。
   - **判定与实际改动**：属**宽松读取**，因此在原条目新增 `"cve_verified": false`（原编号与文字保留，未改）。定向验证：`python -m pytest tests/unit/test_stage_b_executor.py -q`（该文件用临时 manifest，验证读取路径未被本字段破坏；未跑全量套件）。
   - 若后续有读取方改为严格 schema，应迁移为在 JSON 中保留 `cve_verified` 并在 schema 中显式声明该字段，而不是删编号。
