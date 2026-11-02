# 主链集成修复验证记录

日期：2026-10-19。分支 `feature/0day-harness`。本文件按增量追加；每段记录改了什么、门禁结果、剩余缺口。

> 后续源码复核补充：请同时阅读[10 月 19 日后续开发指导](course_development_guide_2026-10-19.md)。在当前工作区，仍发现改善版本/快照注册、Longhaul 分块身份与恢复、验证预算耗尽分支、ReplayJob legal inputs、builder 的 `build_flags` 返回后不可达代码、CasePack 将 Task ID 当 Run ID、报告失败/异常终态，以及全量门禁原始日志与文档数字不一致等问题。下方各增量说明的是改动记录，不代表这些路径已在当前完整源码中全部闭合。

## 增量 1（P0）：统一 EpisodeRecord 和候选汇总

### 改了什么（`src/vulnagent/automation/discovery.py`）

1. 新增不可变 `EpisodeRecord` frozen dataclass（`src/vulnagent/automation/discovery.py:306`）与 `_seal_episode_record()`（:357）：把动作块刚跑完的 active `rounds/`、`crashes/` 复制封存到 `workspace/episodes/<episode_id>/{rounds,crashes}`，记录 episode_id/attempt_id（新单调身份）、harness_version、build_id（harness_sha256+build log tail 的 sha256[:16]）、log_name_pattern（`round`/`chunk`）、真实崩溃列表、RunVerdict、耗时、覆盖状态。
2. 每个动作立即封存（不再等末尾统一读 active 目录）：
   - 初始轮 `_seal_block(ep1, "initial", ep1_version)`（:1276）；
   - 改善块按接受/拒绝 `_seal_block(ep2, "improve_accepted"|"improve_rejected", imp_version)`（:1674）；
   - probe 块 `_seal_block(after_ep, "probe", ...)`（:1752）；
   - 同构建 fuzz 块 `_seal_block(new_ep, "fuzz", ...)`（:1826）；
   - Longhaul 按 chunk 构造记录，`log_name_pattern="chunk"`，崩溃按 `c.episode_id == r.episode_id` 过滤（:2026）——修复了 Longhaul 写 `chunk_{i}.log` 而 hand-off 找 `round_{i}.log` 的错配。
3. 候选宇宙重写（:2161 起）：删除 crash_dir_map/crash_version_map/crashes_by_name/fp_by_name/representatives 等旧结构，改为 `crash_units = [(rec, crash) for rec in episode_records for c in rec.crashes]`——遍历全部封存记录、只追加、不从末尾 active 目录重建早期证据。日志路径按 `rec.log_name_pattern` 解析（`round_{i}.log` 或 `chunk_{i}.log`）；harness_version/build_id/log_sha256 全部来自记录本身。
4. P0 改善重试冲突修复（:1527、:1595）：改善版本号改为单调递增 `next_imp_version`。旧逻辑 `imp_version = active_version + 1` 在一次改善被拒后复用同一 `harness-v1/` 目录，而快照目录 `mkdir(exist_ok=False)`——被拒绝的候选目录直接挡住下一次重试（FileExistsError）。现在每次尝试都拥有全新版本目录。
5. 身份测试 `tests/unit/test_identity_discovery_cross_version.py`：manifest 断言改为 glob `episodes/*/crashes/`（封存后崩溃输入不再落在 `ws/crashes-v*`）。

### 新增测试

- `tests/unit/test_episode_records.py`：用真 `AutomationDiscoveryEngine` + 伪造 runner/LLM/verifier 跑闭环。
  - `test_initial_and_accepted_improvement_both_crashes_reach_verifier`：初始轮崩溃 + 接受的改善块崩溃 → 2 条封存记录、2 条不同帧日志、2 个 verifier 输入；重复文件名 `round_0.log` 不互相覆盖。
  - `test_later_block_crash_enters_candidate_universe`：初始轮干净、第一次改善被拒、后续块各自在新帧崩溃 → 后期块崩溃必须进入 verifier 输入（修复前被丢弃），每条封存日志可回查、不被覆盖。

### 门禁结果

- `pytest tests/contracts -q`：27 passed。
- `pytest tests/architecture -q`：23 passed。
- 全量 `pytest -q`：2832 passed, 3 skipped, 6 failed。
  - 其中 1 个失败是本增量新测试的顺序敏感断言（episode id 随机 hex 导致 sorted 目录顺序不确定），已改为与顺序无关断言后 2 passed。
  - 其余 5 个失败经 `git stash` 对照验证为**既有失败**（与本次改动无关）：
    - `tests/unit/test_r9_run_identity_wiring.py::test_executed_records_r9_identity`：pyproject 配置 `--basetemp=.pytest-tmp` 在仓库 git 工作树内，导致临时 target 被 `collect_target_identity` 识别为"已知 commit"；暂存我的改动后同样失败。
    - `tests/integration/test_replay_evidence_persistence.py`（2 例）、`test_replay_job_formal_e2e.py::test_formal_auto_replay_job_closed_loop_on_c119`、`test_research_service_connectivity.py`：verification 投影 `confirmed`→`uncertain`，暂存 discovery.py 后同样失败，属工作区其他未提交 WIP 所致。

### 缺口

- 上述 5 个既有失败不在本增量范围，未修；增量 2/3 会继续动反馈与验证口径，届时需复查这些集成测试是否随增量 3 的 oracle 修复自然转绿。

## 增量 2（P1）：修复反馈、预算与恢复

### 改了什么

1. **每个动作返回自己的新 Observation**（`automation/discovery.py`）：
   - `_probe_seed`：无论是否崩溃，只要 `after_ep` 成功，就 `_refresh_layers()` 并返回 `_make_obs(after_ep)`；异常时用单调时钟结算实测耗时（旧代码 settle 0 秒）。
   - `_fuzz_same_build`：同上，正常覆盖增长后不再返回旧 `_make_obs(episode)`；异常用 `time.monotonic()` 差值结算。
   - 新增 `_refresh_layers()`：从当前 provider profile 重算 `recompute_layers(...)` 并回灌外层 `layers`——`_collect_coverage` 不再丢弃 provider 返回值，`recompute_layers` 在 turn 循环内有了生产消费者。
2. **假设-callsite 绑定**（`research/hypothesis_generator.py:327`）：`evidence_refs` 的 `callsite_id` 由循环遗留变量 `sid` 改为 `ref.stable_callsite_id`，每条假设绑定准确 callsite。
3. **reserve 诚实结算**：初始 build（:912）、改善 build（:1618）、minimize（:2369）、verify（:2514）的 reserve 返回值全部接入：granted<=0 时不执行（build 直接 failed；minimize 记 skipped；verify 记 `deferred/budget_exhausted`），runner 超时取 `min(请求, granted)`。
4. **模型生成前余额门禁**（`discovery.py` 改善路径）：`task_budget.available<=0` 时拒绝 `client.generate`，记 `skipped_budget`。
5. **决策轨迹增量持久化 + 全局顺序号**（`research/decision_trace.py`）：`record()` 后立即 flush 到 `persist_path`（discovery 中绑定 `workspace/decision_trace.json`），中途退出不丢轨迹；`adopt()` 把被并入的步骤按 `len(self)+1` 重排，不再产生重复 seq。

### 新增测试

- `tests/unit/test_increment2_feedback_budget.py`：
  - `test_evidence_refs_bind_accurate_callsite_not_loop_leftover`：三条 evidence_ref 的 callsite_id 互异且与各自 callsite 一致。
  - `test_trace_adopt_keeps_global_unique_sequence`：adopt 后 seq 全局唯一。
  - `test_trace_flushes_incrementally`：record 后文件立即存在。

### 缺口

- Longhaul resume 的 chunk 状态投影：chunk 结果自带 `status/reason`（failed chunk 保留独立状态），EpisodeRecord 直接沿用 `r.status`，未再做统一 CLEAN 投影；resume 路径本身已校验 target/build/harness/corpus hash（`longhaul_campaign.py`），未再扩展。

## 增量 3（P1）：贯通功能 oracle 与报告约束

### 改了什么

1. **BehaviorOracle fail-closed**（`verification/behavior_oracle.py:414`）：`exit_code` oracle 不再默认 `[0]`——未声明 `allowed_codes` 直接 `ValueError`（调用方按 unknown 处理），"固定进程退出 0"不再自动确认修复。
2. **PoV 不再进 oracle 观察**（`verification/replay_verifier.py:999`）：oracle suite 的 observations 只含声明的 legal samples，fixed-pov 仅作崩溃复现检查。
3. **独立门**（replay_verifier.py:1069）：`fix_confirmed=True` 要求 **oracle PASS on legal samples** 且 **`legitimacy.fix_validated`（kind==FIX_GENUINE）** 两条件同时成立；`FIX_CANNOT_TELL` 不再因"不是伪修复"被提升；unknown/cannot_tell 保持 `fix_confirmed=None`。
4. **oracle 配置透传**（`automation/discovery.py:2476`）：目标 `metadata["behavior_oracles"]` 写入 `candidate_metadata["replay_context"]["behavior_oracles"]`，随 ReplayJob 到独立 runner。
5. **CasePack 强校验上报告路径**（`report/generator.py`）：`_case_pack_block` 在导出前对每个包执行 `validate_case_pack_or_raise`（路径/hash/证据身份），失败标记 `validated=False` 并列问题；`case_pack_complete_count` 改为从"通过强校验 + 结构完整"的包聚合，不再只看 metadata 字符串。
6. **失败不残留完成结论**（`core/orchestrator.py:158`）：执行失败 `_mark_failed` 后同步把内嵌报告快照重绑到 failed 任务状态。

### 新增测试

- `tests/unit/test_increment3_oracle_report.py`：未声明 codes 的 exit_code oracle 构造即失败；空 oracle suite 为 unknown；非法退出码判 FAIL；`FIX_CANNOT_TELL` 不 `fix_validated`。

### 缺口

- `agents/verification_agent.py` 中 severity_assessment 与 finding.severity 的口径统一未单独改字段（报告侧 severity 分布已只读验证边界 sealed 的 assessment，不再从标题重判）。

## 最终门禁（增量 1+2+3 合并后）

- `pytest tests/contracts -q`：27 passed。
- `pytest tests/architecture -q`：23 passed。
- 全量 `pytest -q`：**2840 passed, 3 skipped, 5 failed**。
- 5 个失败全部为既有环境问题（与本次三个增量无关，已用 `git stash` 对照确认）：
  - `tests/unit/test_r9_run_identity_wiring.py::test_executed_records_r9_identity`：pyproject `--basetemp=.pytest-tmp` 在仓库 git 工作树内，临时 target 被识别为已知 commit；
  - `tests/integration/test_replay_evidence_persistence.py`（2 例）、`test_replay_job_formal_e2e.py::test_formal_auto_replay_job_closed_loop_on_c119`、`test_research_service_connectivity.py`：verification 投影 `confirmed`→`uncertain`，工作区其他未提交 WIP 所致。
- 本任务未做：旧 verdict 字符串 → CONFIRMED 的数据导入（增量 4 范围）。

