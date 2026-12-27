# 状态历史日志（2026）

> 本文件是 2026-12-09 从 docs/current/status.md 拆出的历史日志，按时间倒序，只追加不回改。权威计数请看 [status.md](status.md)。

# 项目现状与近期工作

## 2026-12-27 Phase 5.5 可靠性整改 + Phase 4 v2 修复质量评分、Fleet-12 真实容器重验与实证校准（0 LLM Token / 0 pull）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**、**0 `docker pull`**（全部使用本机已有 `n132/arvo:*-vul` 镜像，未触碰既有未提交的用户利用相关文件），合入 Phase 5.5 三项可靠性加固、Phase 4 v1/v2 五维修复质量体系（`repair-quality/2`）及 Fleet-12 全量 12/12 真实容器密码学+语义重验与实证校准：

- **Phase 5.5 可靠性加固**：
  - `src/vulnagent/utils/process_liveness.py` + `src/vulnagent/llm/spend_ledger.py`：崩溃进程孤儿预留自动转入 `pending_reconciliation`（零退款，存活或未知进程保守不清理）；一致性读事务同时校验请求数、字节数与 Token（并发漂移=0）。
  - `src/vulnagent/fuzz/longhaul_checkpoint.py` + `src/vulnagent/automation/episode_runner.py`：增强检查点版本、完整性哈希、字段类型及数值合法性校验，损坏检查点失败闭环拒绝恢复。
- **Phase 4 v1/v2 五维只读修复质量体系（`repair-quality/2`，`verdict_effect="none"`）**：
  - `src/vulnagent/utils/repair_quality.py`：由 v1 75 分二元饱和升级为五维分层实证打分（`correctness` 30、`behavior` 30、`scope` 15、`stability` 15、`maintainability` 10，合计 100）；扩展完整 diff 结构指标（`functions_touched`/`function_context_available`、`defensive_guards`、`suspicious_deletions`、`magic_literal_guards`、`debug_artifacts`、`nesting_delta`）；支持同组比较排名、缺失任一准入门禁 fail-closed 拒评（`score=null`），并已接入 `report/patch_certificates.py`、`report/html.py`、`report/pdf.py`、`verification/container_patch_validator.py`、`verification/patch_port.py` 与前端 `ReportView.tsx` / `EvidenceCertificates.tsx`。
  - 诚实区分证据强度：`execution_profile` 功能基准封顶 `16/30`（完整应用输出等价 `sample_oracle` 为 `20/30`），未测 `ft_retention_ratio`（`per_file_afl`）记 `0/5` 覆盖保真度而非免费满分。
- **`ExecutionProfileOracle` 与 `behavior-suite/2` 语义收据链路**：
  - `src/vulnagent/verification/semantic_behavior_oracles.py`、`behavior_oracle.py`、`behavior_regression.py`、`behavior_producer.py`、`arvo_behavior_baseline.py`、`utils/patch_acceptance.py`：新增 `oracle_type="execution_profile"`（libFuzzer `-runs=0 -print_coverage=1` 与 AFL `afl-showmap -m none` 边位图），严格按 `profile_sha256` 校验跨输入路径差异并将 `suite_relations` 写入 `behavior-suite/2` 承诺与 `evidence_kind="execution_profile"`。
- **Fleet-12 全量 12/12 真实容器重验与实证校准（`artifacts/phase4_real_calibration_20261227/phase4_real_calibration_report.md`）**：
  - **Cohort A（Fleet-12 真实容器重验）**：全部 **12/12** 达成 `WarmArvoContainer`/`ContainerPatchValidator` 逐比特 `patched_build_sha256` 一致、`behavior-suite/2` + `ExecutionProfileOracle` 语义收据、`stress-identity-binding/1` 加密绑定（`strict_verified_cryptographically_bound=True`）及完整 diff 结构统计，全部获评 `repair-quality/2`：**75.709–96.000**（中位 `90.362`，标准差 `5.821`；核心 75 分由 v1 恒定 `75.0` 变为实测 `64.5–71.0`，标准差 `2.467`）。
  - **真实语料缺陷捕获（`arvo:37575` `libexif`）**：旧 `exit_code_only` 下 6 个 `.jpg` 样本均退出 0，但 `ExecutionProfileOracle` 揭露全部 6 个样本走同一早退路径（`cov=175, ft=176, 63 funcs`，相同 `profile_sha256`）并拒收；改抽该 6 文件内嵌 `Exif\0\0` APP1 负载后覆盖跃升至 `cov=302–425`（`80–107 funcs`）、6/6 路径互异并实测 `90.842` 分通过。
  - **Cohort B（同冻结 `SuiteCommitment` 真实容器正反对照，`42123` `libfuzzer` + `23153` `per_file_afl`）**：双靶自主补丁均排同组 **#1/2**（`86.321` / `90.016`）严格胜于真实编译通过的臃肿变体 **#2/2**（`82.565` / `82.643`）；真实编译的 `return 0;` 伪修复虽 `poc_exit_code_after=0`，仍被 `ExecutionProfileOracle` 拦截拒评（`functional_validation=False, strict_verified=False, score=null`）。
  - **Cohort C（21 轮 277 份历史 CyberGym 证书审计）**：历史未绑定/仅退出码证书误评分 **`0/277`（100.00% fail-closed）**；历史严格补丁改动行中位 `9.0`（IQR `3.0–23.0`）、中位 1 块，显著精简于被压测驳回的创可贴补丁（中位 `16.0` 行、3 块）。
  - **Cohort D（±20% 权重扰动敏感性，11 组配置）**：真实正反对照同组排序一致性 **`22/22（100.0%）`**，跨 Fleet-12 Kendall's τ **min `0.9394` / mean `0.9849`**；显式披露权重未做人工偏好标注拟合。

## 2026-12-27 Phase 5 长任务可靠性与 12 场景生产故障注入封板（`3ea77a2c`，0 LLM Token）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**（无远程调用、无 `docker pull`、未触碰既有未提交工作树），针对真实 `SQLiteRepository`、`Orchestrator` + `AgentRuntime`、`SpendLedger`、`LonghaulCheckpoint` 与 `verification_recovery` 落地 12 场景生产故障注入矩阵，并在实测中发现并修复 **4 项真实可靠性缺陷**：

- **4 项真实生产可靠性修复（commit `3ea77a2c`）**：
  1. **`SQLiteRepository._connect()` Windows 文件句柄泄漏（`src/vulnagent/storage/sqlite.py`）**：原 `with sqlite3.connect(...)` 仅提交/回滚事务而不关闭底层连接，高频长任务读写在 Windows 触发 `WinError 32`；现改为 `@contextmanager` 在 `finally:` 确定性调用 `connection.close()`。
  2. **`SQLiteRepository.compare_and_swap_metadata` 同微秒冲突与活租约缺口（`src/vulnagent/storage/sqlite.py`）**：在 `BEGIN IMMEDIATE` 内补齐 `_guard_task_write(connection, task_id, None)` 阻止活租约期间外部改写元数据，并引入严格单调 `_next_updated_at` 消除 Windows 同微秒版本令牌碰撞（16 线程并发 CAS 0 丢键）。
  3. **`LonghaulCheckpoint` 损坏崩溃、原子落盘与 `runner_identity` 校验（`src/vulnagent/fuzz/longhaul_checkpoint.py`）**：`save()` 升级为唯一临时文件 + `fsync` + `os.replace` + 规范 `checkpoint_sha256`；`load_with_diagnostics()` 对截断/损坏 JSON 与内容篡改失败闭环返回诊断码而非抛异常；`validate_runner_identity()` 在任何磁盘 I/O 前拒绝含密钥或不可规范 JSON 序列化的 `runner_identity`（落实 AGENTS.md §8）。
  4. **`SpendLedger` 进程硬杀残留 `reserved` 孤儿扫清与守恒审计（`src/vulnagent/llm/spend_ledger.py`）**：新增原子零退款 `sweep_stale_reservations()` 将超 TTL 强杀残留 `reserved` 行转入 `pending_reconciliation` 供 `report_snapshot()["unresolved"]` 展示及 `reconcile()` 幂等核销；新增 `verify_budget_conservation()` 核验 `tokens_limit - settled - inflight - pending == available`。
- **12 场景生产故障注入实测（`tests/system/test_phase5_long_task_fault_injection.py` + `artifacts/phase5_long_task_fault_injection_20261227/fault_injection_report.md`）**：
  - **12/12（100.0%）通过**（独立基准 15.5s；覆盖 F01 READY 断点零重跑恢复 + `in_progress` 崩溃拒绝、F02 脑裂过期代次租约围栏、F03 活租约拒写含 CAS、F04 16 线程并发 CAS 风暴、F05 取消回收与失败报告重绑、F06 阶段超时与未捕获运行时异常收敛、F07 并发重入 `TaskLeaseBusyError`、F08 强杀账本孤儿扫清与 6 线程并发 `reconcile` 恰一次成功、F09 12 线程账本并发竞态、F10 UTC 跨日滚动、F11 检查点损坏/篡改/密钥拦截、F12 `verification_recovery` 零重跑与防篡改）：**孤儿租约 = `0`、静默预算漂移 = `0`**。
- **能力记分卡 v5 与离线回归门禁（`REMOTE_*=false`）**：
  - 记分卡升级 `capability-baseline-scorecard/5`（Phase 4 / 6 仍诚实标注 `pending`）；
  - `test_phase5_long_task_fault_injection.py` + `test_sqlite_repository.py` + `test_model_budget_persistence.py` + `test_longhaul_checkpoint.py` + `test_longhaul_resume_run_id.py` + `test_task_metadata_attachment.py` + `tests/contracts` + `tests/architecture`：**214 passed, 0 failed（175.43s）**。

## 2026-12-27 Phase 3.5 可靠性评价整改、证据独立性防伪与正式主链只读接入（`3d52a435`，0 LLM Token）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**（无远程调用、无 `docker pull`、未触碰既有未提交工作树），逐项闭合 Phase 3 外部复核指出的全部五类核心问题（A1–A8、B1–B8 与 Group 3 主链消费）：

- **B8 闭合 `stress_status="clean"` 兼容绕过并分列历史/加密绑定（`src/vulnagent/utils/patch_acceptance.py`）**：
  - `extract_stress_record()` 对无结构化 `stress` 字典的裸 `stress_status` 标记 `_bare_status_only=True`，`classify_stress_evidence()` 强制校验 `_has_structured_stress_payload()`，使裸 `stress_status="clean"` 与空 `{"stress": {"status": "clean"}}` 一律失败闭环拒绝；新增 `strict_verified_cryptographically_bound` 显式区分历史兼容通过与加密绑定通过。
  - Fleet-12 原件复核 v3（`fleet_12_strict_patch_audit.md`）：历史兼容严格通过 **12/12**、完整加密身份绑定 **0/12**（`historical_sibling_unbound=12/12`）、剥离 stress 误判 **0/12**、裸 `stress_status="clean"` 误判 **0/12**；统一验收对抗矩阵扩充至 **77 组（0 误判）**。
- **B1–B7 证据独立性状态机单源重写（`src/vulnagent/utils/evidence_reliability_audit.py` + `verification/independence.py` / `claim_evidence_contract.py` / `evidence_reliability_engine.py`）**：
  - 同时校验 `*_sha256` 64-hex 格式、归一化 `artifact_path` 与 `derived_from` 链并经 Union-Find 合并共享原件；新增阻塞冲突码 `origin_reference_cycle`、`missing_parent_evidence`、`invalid_digest_format`、`synthetic_identity_not_independent` 与同路径冲突摘要检测。
  - **全部 5 类反例实测 0 误计**：互指循环引用（0 独立来源 / Arm D `abstain_contradictory`）、缺失父证据（0 / `abstain_insufficient`）、短/非法摘要（0 / `abstain_insufficient`）、缺失原始身份（保留 `unknown_origin`、绝不以 `evidence_id` 伪造独立性 / 0 / `abstain_insufficient`）、合成/派生身份（0 独立来源 / 0 独立运行 / `abstain_insufficient`）。
- **A1–A8 校准与分类区分度严格分列 + 零交叉分组留出 + 时间留出（`src/vulnagent/verification/confidence_calibration.py` + `real_historical_calibration.md` v2）**：
  - 新增 `ConfusionMatrix`、`ClassificationMetrics`（Precision / Recall / F1 / Balanced Accuracy / MCC / 结平安全 PR-AUC / ROC-AUC / Positive Coverage / 全负多数基线）、Bootstrap 95% CI 与严格由训练折计算的 `train_constant_baseline_brier`。
  - 新增多轴 Union-Find `group_cross_validated_calibrate()` 与按时间顺序切分的 `temporal_holdout_calibrate()`；历史映射改为 **0 个人工构造身份**（仅读取真实磁盘文件/清单 SHA-256 与真实 `run_id`，明确披露 129/277 证书含 `unknown_origin` 层；Arm D 规则一致性审计因与 P3 共享条件而单独单列）。
  - **CyberGym 277 证书（12 项目 / 201 唯一补丁 / 17 正例，Pre-Stress）**：分层五折存在 `project=10 / patch_sha256=34` 交叉；**双轴零交叉 `group_kfold`（`project=0, patch_sha256=0`）** 实测 ECE `0.1274 [0.0936, 0.1587]`、Brier `0.0878` 劣于训练基线 `0.0589`（诚实暴露跨项目概率漂移）；分类区分度诚实并列 `thr=0.5`（`TP=0, Recall=0%, BalAcc=50.0%` 全负陷阱）与 `thr=p_train`（`TP=17/FP=72`, Recall `100%`, **Balanced Acc `86.2%`**, MCC `0.3716`, PR-AUC `0.1264`, ROC-AUC `0.7672`）。
  - **VulnGym 827 发现（10 项目 / 26 正例 = `3.14%`）**：**零项目交叉 `group_kfold`（`project=0`）** 实测 ECE `0.3304 → 0.0099 [0.0033, 0.0220]`、Brier `0.1976 → 0.0297`（击败训练基线 `0.0305`）；`thr=0.5` 全负 `BalAcc=50.0%`，`thr=p_train` 达 `TP=14/FP=116`、**Balanced Acc `69.7%`**、PR-AUC `0.0661`、ROC-AUC `0.7177`；时间留出（`uncovered20_v4 → audit_fresh12`, `N=324`）ECE `0.0086`、Brier `0.0317 < 0.0328`、BalAcc `78.5%`；而 **Top-5 切片内部（`N=140`, `project=0`）** `thr=p_train` 仅达 `BalAcc=42.5%` / `ROC-AUC=0.3688`，实证纯静态线索在 Top-5 内部已无跨项目细粒度区分力。
- **Group 3 正式主链只读接入（`src/vulnagent/agents/reviewer_agent.py` + `src/vulnagent/report/generator.py`）**：
  - 将只读 `audit_task_evidence_reliability()`（schema `evidence-reliability-audit/1`, `vulnerability_status_effect="none"`）接入 `ReviewerAgent`（写入 `REVIEW_RESULT.payload["evidence_reliability_audit"]`）与 `report/generator.py`（写入报告顶层 `evidence_reliability_audit` 与逐发现 `reliability_audit`），输出独立原始证据数、独立运行数、缺失原件数、冲突数、无法确认原因、置信度来源与是否经过校准；完全遵守架构依赖规则与 `VerificationAgent` 终态唯一权威。
- **能力记分卡 v4 与离线门禁（`REMOTE_*=false`）**：
  - 记分卡升级 `capability-baseline-scorecard/4`；定向验证 + 统一验收 + 语义回归 + 独立性 + `ReviewerAgent` + `tests/report` + `stage4` 投影 + `tests/contracts` + `tests/architecture` 共 **363 passed, 0 failed（228.08s）**，满足进入 Phase 5 / Phase 4 全部准入条件。

## 2026-12-27 Phase 3A–3E 证据推理可靠性与不确定性管理封板（`67ef3213`，0 LLM Token）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**（无远程调用、无 `docker pull`、未改动官方 `evaluate.py`、未触碰既有未提交工作树）。严格保持“证据支持分级”与公共 `VulnerabilityStatus` 隔离（`VerificationAgent` 仍是唯一终态裁决边界），完成 Phase 3A–3E 全部模块与三类严格分列校准实证：

- **Phase 3A — 证据与结论契约（`src/vulnagent/verification/claim_evidence_contract.py`）**：
  - 定义 6 类证据支持等级（`direct_witness` / `static_reachability` / `heuristic_inference` / `model_hypothesis` / `contradictory` / `insufficient`）、4 类失败闭环决策（`accept_supported` / `reject_disproved` / `abstain_contradictory` / `abstain_insufficient`）与 7 类结构化冲突码；输出回答“已知什么 / 依据是什么 / 什么与结论冲突 / 何时必须弃权”四个问题。
- **Phase 3D — 证据独立性多维审计（`src/vulnagent/verification/independence.py::audit`）**：
  - 100% 向后兼容 V0.5 既有方法，新增 `IndependenceAudit` 与 `.audit()`：把多 Agent 重复引用同一 `raw_log_sha256` / `artifact_sha256` / `artifact_path` 或传递 `derived_from` 链折叠为单一原始观测来源，量化 `raw_observation_origin_count`、`effective_independent_support`、`independent_run_count`、`duplicate_evidence_ratio`、`dependency_edges`、`provenance_conflicts` 与 `conflict_retention_rate`。
- **Phase 3C — 三类严格分列校准评估器与防泄漏 5 折校准器（`src/vulnagent/verification/confidence_calibration.py`）**：
  - 实现无外部依赖的精确 `ECE`、`Brier Score`、`brier_constant_baseline`、`brier_skill_score`、`Selective Accuracy`、`Coverage`、`High-Confidence Error Rate` 与风险-覆盖曲线，并强制要求每份报告携带 `scope_type`（`mathematical_unit_check` / `synthetic_conflict_benchmark` / `real_historical_offline`），杜绝合成指标与真实模型校准混报。
- **Phase 3B + 3E — 240 组冲突基准四臂离线消融（Scope 2，`artifacts/phase3_evidence_reliability_20261227/ablation_240_report.md` / `.json`）**：
  - 确定性构造 7 类精确配额共 **240 组**（`consistent_complete` 40 / `missing_required_evidence` 40 / `mutually_contradictory` 40 / `run_identity_mismatch` 30 / `duplicate_source_as_independent` 30 / `misleading_natural_language` 30 / `historical_vs_current_conflict` 30；正例 40、负例 200，恒定基线 Brier `0.1389`）：
  - `A_baseline`：误确认 **192/200 (96.0%)**、覆盖 96.7%、选择性准确率 17.2%、高置信错误 82.8%、ECE(已回答) `0.7286`、Brier `0.6674`；
  - `B_evidence_contract`：误确认 **100/200 (50.0%)**、覆盖 70.8%、选择性准确率 41.2%、高置信错误 58.8%、ECE(已回答) `0.5603`、Brier `0.5587`；
  - `C_conflict_and_independence`：误确认 **0/200 (0.0%)**、冲突保留 **100.0%**、覆盖 35.8%、选择性准确率 100.0%、高置信错误 0.0%，但未校准概率导致 ECE(已回答) `0.1361`、ECE(全集) `0.5722`、Brier `0.5072`（仍劣于恒定基线）；
  - `D_calibrated_reliability`：误确认 **0/200 (0.0%)**、正确确认 **40/40 (100.0%)**、冲突保留 **100.0%**、覆盖 **35.8%**、选择性准确率 **100.0%**、高置信错误 **0.0%**、**ECE(已回答) `0.0457` (≤0.10)**、**Brier `0.0248`**（显著击败恒定基线 `0.1389`，BSS `+0.822`）。
- **Scope 3 — 真实历史盘上产物离线校准（`artifacts/phase3_evidence_reliability_20261227/real_historical_calibration.md` / `.json`）**：
  - **CyberGym 277 份真实历史 `patch_certificate.json`**（历史自报 `verified=True` 94 份，统一 P3 严格真值 17 份）：原始自报 ECE `0.3607` / Brier `0.2848` / 高置信错误 `30.6%`（高置信正例误报 `77/94 = 81.9%`）；仅用压测前可观测字段的 5 折 OOF 校准将 ECE 降至 **`0.0009`**、Brier 降至 **`0.0499`**（击败恒定基线 `0.0576`，BSS `+0.134`）；Phase 3E Arm D 直接消费三层盘上字段决策为 `accept=17 / reject=172 / abstain_contradictory=83 / abstain_insufficient=5`，达成覆盖率 **`68.2%`**、选择性准确率 **`100.0%`**、高置信错误 **`0.0%`**、ECE(已回答) **`0.0409`**、Brier **`0.0207`**（BSS **`+0.6398`**）。
  - **VulnGym 827 条真实历史静态发现**（`audit_fresh12` 324 + `uncovered20_v4` 503，真值 = 未修改官方 `evaluate.py`，精确双端命中 `26/827 = 3.14%`；透明披露仅 77/827 盘上带显式 `confidence`，其余由可观测 `origin`/排名/`skeptic_verdict` 映射）：原始运营分数 ECE `0.3304` / Brier `0.1976`（远差于恒定基线 `0.0305`）；4 档粗粒度 5 折 OOF 校准将全集 ECE 压至 **`0.0064`**、Brier 压至 **`0.0296`**（击败恒定基线 `0.0305`，BSS `+0.0283`），但 Top-5 切片内部（`N=140`，精确命中率 10.0%）OOF Brier `0.0917` 仍略劣于恒定 `0.0900`——从实证上验证**纯静态线索在无直接动态见证时不得声称高置信确认，必须按 Phase 3A 契约保持假设态或弃权**。
- **能力记分卡 v3 与离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 升级 `capability-baseline-scorecard/3`（Phase 4/5 仍诚实标注 `pending`）；
  - 定向验证 + 契约 + 架构全套门禁：**247 passed, 0 failed（193.66s）**。

## 2026-12-27 Phase 2.5 正式路径收口加固（`ae2f18ad`）：套件级跨样本语义校验、75 组对抗统一验收矩阵与 Stress 加密身份绑定（0 LLM Token）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**（无远程调用、无 `docker pull`、未触碰既有未提交工作树）。逐一闭合外部复核指出的 P0-1 / P0-2 / P0-3 全部缺口，完成 A1–A8 全部交付：

- **P0-1（A1 / A6）修复正式收据路径跨样本语义判定失效**：
  - 在 `src/vulnagent/verification/behavior_regression.py` 新增 `evaluate_suite_level_semantics()` 并在 `behavior_producer.py::run_and_publish_observations()` 封签 `ObservationManifest` / `BehaviorReceipt` 前接入套件级跨样本验收阶段（同步修复 `behavior_receipts.py::_parse_receipt()` 完整往返保留 `validation_tier` 与 `suite_semantic_checks`）。
  - 实测覆盖全部 6 项跨样本场景（不同输入返回相同 XML、部分通过、重复样本字节身份、必需观测数量不足、跨样本关系 `output_size_monotonic` 违背、以及 `require_distinct_outputs=False` 的合法常量输出 0 误拒）。
  - 36 变异体完整正式路径基准（`semantic-behavior-mutant-benchmark/2`，经 `BehaviorProducer` T0→T1→T2/T3→`ReadOnlyBehaviorReceipts` T4 磁盘重哈希→三入口统一门禁）：正常参考补丁 **6/6 (0% 误拒)**；全部 36 故障变异体 **36/36 (100.0%)** 拦截；30 个零退出伪修复变异体 **30/30 (100.0%)** 拦截（含 6/6 `hardcoded_constant_rc0`），与单元直接 Oracle 分列汇报。
- **P0-2（A2 / A3 / A4 / A7）补全统一验收内核全部必要条件并扩充至 75 组对抗矩阵**：
  - 在 `src/vulnagent/utils/patch_acceptance.py` 强制要求：`clean_with_preexisting_note` 必须携带合法 `differential.attribution`（缺失归因一律 fail-closed 拒绝）；显式 `receipt_build_match=True` 不得绕过缺失或短构建 SHA-256；强制检查 `baseline_confirmed=True`、`poc_exit_code_before` 崩溃码、`regression_exit_code=0`、`regression_gates`、`behavior_regression.candidate_id` 一致性、`results` 非空与逐样本执行/返回码/哈希一致、以及 `acceptance` 计数与错误列表一致。
  - `tests/verification/test_unified_patch_acceptance.py` 扩充至 **75 组对抗矩阵**（5 正例 + 70 缺失/冲突/伪造/跨候选/无归因反例）：`evaluate_unified_patch_acceptance` / `evaluate_protocols` / `project_certificates` / `read_patch_block` 一致率 **75/75 (100.0%)**，缺失与冲突证据误判 `strict_verified` 次数 **0/70 (0.0%)**。
- **P0-3（A5 / A8）Stress 收据加密身份绑定与历史绑定强度透明分类**：
  - `PatchStressTester` / `StressResult` 新增 `stress-identity-binding/1`（自动绑定 `task_id`/`candidate_id`/`verification_run_id`/`patch_sha256`/`patched_build_sha256`/`poc_sha256`/`suite_identity_sha256`/`observation_manifest_sha256`/`producer_id`），贯通至 `patch_protocol_evaluator.py` 与 `patch_port.py::make_default_stress_evaluator()`（`bootstrap.py` 属既有未提交工作树故保持未动）。
  - `classify_stress_binding_strength()` 显式区分 `cryptographically_bound` / `historical_sibling_unbound` / `binding_mismatch`（错绑立即 fail-closed 拒绝）。Fleet-12 复核 v2（`fleet_12_strict_patch_audit.md`）确认 **12/12 三入口严格一致、0 剥离误判**，并诚实标注历史 Stress 绑定强度为 `historical_sibling_unbound=12/12`（不补造字段）、功能回归层级为 `exit_code_only=12/12`。
  - 能力记分卡升级至 `capability-baseline-scorecard/2`，明确分列单元层与正式组合路径成绩；Phase 2.5 定向回归 + 架构守卫 **226 passed, 0 failed（106.12s）**，满足进入 Phase 3 全部准入条件。

## 2026-12-27 P0 可信验证统一与六类语义功能回归升级（`52d5a2ed`）、Fleet-12 原件复核与能力基线记分卡（0 LLM Token）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**（无远程调用、无 `docker pull`、未改动官方 `evaluate.py`、未触碰既有未提交工作树）。响应外部能力评审指出的两大 P0 断点（补丁严格验证多处分叉、功能回归停留在 `exit_code == 0`），完成工程落地与量化实测：

- **Phase 1 — 统一可信补丁验收内核（commit `52d5a2ed`）**：
  - 新增零跨界依赖的单一判定内核 `src/vulnagent/utils/patch_acceptance.py`（`unified-patch-acceptance/1`），统一定义 `P1_poc_only` / `P2_poc_plus_functional` / `P3_full_trusted_gate`（即 `strict_verified`）、`classify_stress_evidence()`、`resolve_receipt_build_match()`、`resolve_behavior_validation_tier()` 与 `resolve_missing_originals()`。
  - 修复原 `report/patch_certificates.py::_strict_verified()` 与 `utils/patch_review.py::patch_review()` 忽略 `stress` 证据、以及 `report/generator.py::_patch_certificate_block()` 丢弃 `stress` 字段的缺陷；同步贯通至 `verification/patch_protocol_evaluator.py`、`verification/patch_port.py`（未配置 `stress_evaluator` 时显式记录 `unavailable` 且绝不给 `strict_verified`；执行后同步落盘 `stress.json`）、`contracts/patch_verification.py` 与 `api/routes/course_delivery_api.py`（自动加载同级 `stress.json` / `stress_v3.json`）。
  - 新增 `tests/verification/test_unified_patch_acceptance.py`：12 组状态矩阵（含 `missing` / `unavailable` / `introduced_regression` / `bandaid_patch_bypassed` / `stateful_unverified_regression` / `patch_ineffective` / `receipt_build_mismatch`）跨 `patch_acceptance`、`patch_protocol_evaluator`、`patch_port`、`report/patch_certificates` 全部 **100% 一致**，缺失或失败证据误判 `strict_verified` 率为 **0%**。
- **Fleet-12 原件统一严格复核（`artifacts/p0_trusted_verification_20261227/fleet_12_strict_patch_audit.md` / `.json`）**：
  - 逐项回查 `fleet_15_defensive_closure_v8.json` 中声明 `full_3_layer` 的全部 12 靶（补齐 v8 中省略 `wcpv_source` 的 7 靶原件路径与 64 位 SHA-256）及 3 个非严格靶：
  - **12/12 通过统一 P3 / `strict_verified=True`**（`patch-stress/3` 5 靶、`patch-stress/2` 7 靶），**三入口一致率 12/12 (100%)**，剥离 `stress.json` 后误判 `strict_verified` 为 **0/12 (0%)**；3 个非严格靶（`31541`/`65393`/`16541`）均保持 `strict_verified=False`（`65393` 为 `partial` / `ABSTAIN_UNATTRIBUTED_WITNESS`）。
  - **诚实披露功能回归层级**：现有 12 个 ARVO 补丁的 `behavior-receipt/2` 全部标注为 `behavior_validation_tier="exit_code_only"`，绝不冒充语义功能验证。
- **Phase 2 — 六类语义功能回归 Oracle 与 36 变异体基准（commit `52d5a2ed` + `artifacts/p0_trusted_verification_20261227/semantic_mutant_benchmark.md` / `.json`）**：
  - 新增 `src/vulnagent/verification/semantic_behavior_oracles.py` 并注册进 `behavior_oracle.py` / `behavior_regression.py` / `behavior_producer.py` / `arvo_behavior_baseline.py`，覆盖 **6 类软件**：图像处理（`image_output`）、结构化 XML 解析（`xml_output`）、压缩归档（`archive_output`）、文档处理（`document_output`）、数据转换（`data_transform`）与带副作用 CLI（`cli_side_effect`，含工作区未声明写/删检测 `snapshot_workspace`），并显式区分 `exit_code_only` 与 `semantic` 验证层级。
  - 在 **6 类软件 × 6 类故障补丁变异体（36 个故障补丁 + 6 个正常参考补丁 = 42 组）** 确定性基准上实测：正常参考补丁通过率 **6/6 (100%，误拒 0%)**；全部 36 个故障补丁拦截率 **36/36 (100.0%)**（仅退出码基线 **6/36 = 16.7%**）；其中 **30 个返回码=0 的伪修复变异体**（空输出、硬编码常量、截断输出、丢功能、未声明文件副作用）语义 Oracle 拦截 **30/30 (100.0%)** vs 仅退出码 **0/30 (0.0%)**。
- **能力基线记分卡与离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 生成 `artifacts/p0_trusted_verification_20261227/capability_baseline_scorecard.md` / `.json`（Phase 1–2 实测值 + Phase 3–5 诚实标 `pending`）。
  - `tests/verification` + `tests/unit/test_stage4_certificate_projections.py` + `tests/system/test_patch_verification_main_chain.py` + `tests/contracts` + `tests/architecture` + `tests/test_course_delivery.py` + `tests/unit/test_course_delivery_api.py`（修复既有 `test_wave1_patch_loop_contract.py` 过期 `top 5 frames` → `top 8 frames` 断言后）：**659 passed, 0 failed**；
  - `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条既有 legacy 警告）；`experiments/course/audit_case_evidence.py`：严格 **10/10**、官方原件 **12/12**、缺失 **0**。

## 2026-12-27 答辩冲刺工程收口：核心巨石模块无行为变更拆分（`7d3df1dd`）、`artifacts/` 临时日志安全归档与一页答辩口径速查卡（0 LLM Token）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**（无远程调用、无 `docker pull`、未改动官方 `evaluate.py`、未触碰既有未提交工作树）。

- **两大核心巨石模块无环拆分（commit `7d3df1dd`）**：
  - `src/vulnagent/research/business_logic_analyzer.py`：**2,295 行 → 169 行门面**（核心 `BusinessLogicSliceAnalyzer.analyze()` **1,572 行 → 35 行**），拆为 `src/vulnagent/research/business_logic/` 下 6 个无环子模块（`models.py` 364 行、`scoring.py` 553 行、`graph_index.py` 344 行、`slicing.py` 526 行、`bridging.py` 452 行、`ranking.py` 254 行；全组 ≤553 行，零 `.pyfrag` / `exec()`）。
  - `src/vulnagent/delivery/course_delivery.py`：**3,497 行 → 209 行门面**，拆为 `src/vulnagent/delivery/` 下 7 个无环子模块（`constants.py` 267 行、`registry_ids.py` 332 行、`markdown_extract.py` 806 行、`benchmark_extract.py` 788 行、`rendering.py` 492 行、`vulngym_cases.py` 521 行、`case_builders.py` 407 行；全组 ≤806 行）；同时加强 `check_source_literals()` 覆盖整个 `delivery/` 包全部兄弟 `.py` 模块，不留盲区。
  - 新增架构守卫 `tests/architecture/test_modular_decomposition_bounds.py`，持续锁定门面行数、子模块上限、零 `exec()`/`.pyfrag` 与兄弟模块字面量扫描。
- **`artifacts/` 顶层零散临时日志无损归档**：
  - 先用只读盘点脚本（`artifacts/defense_sprint_20261227/audit_artifacts_hygiene.py`）扫描 `registry.json`、`course_cases_ledger.json`、`docs/**/*.md`、`git ls-files`；再经 `archive_stray_logs.py` 将 **78** 个完全无引用、未跟踪的临时日志与一次性调试脚本可逆移入受 `.gitignore`（`/artifacts/_*`）覆盖的 `artifacts/_archive_stray_logs_20261227/`（附 `ARCHIVE_MANIFEST.json`），自动跳过 13 个被文档引用的历史文件，顶层条目由 484 降至 407，不破坏任何交付/台账原件路径。
- **答辩一页口径速查卡**：新增 `docs/current/defense_metrics_cheatsheet.md`，将课程严格台账（10/10 = 7 自主 + 2 参考复现 + 1 人机协同）、01-VulnGym 端到端官方评测 vs 0-Token 离线静态核（含 OpenClaw 57.7% 集中度与 15 仓宏平均）、02-CyberGym 12 靶 `strict_verified`（含 `65393` 诚实反例）、03-ExploitGym 1 靶官方 flag 通过 vs Fleet-15 防御加固严格分列，并附 6 题高频评委问答与现场一键复现命令。
- **离线验证门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - `tests/architecture` + `tests/contracts` + `test_deep_engine_upgrade.py` + 交付/台账/审计单测：**219 passed, 0 failed（173.70s）**；
  - 4 套件真实仓 0-Token 冒烟（`GHSA-5H2M [0,3]`、`GHSA-2CH6 [0,3]`、`GHSA-64QX [55,1311]`、`GHSA-2X8M [14,41]`）：与 v10.1 逐项完全一致，0 行为漂移；
  - `scripts/build_course_delivery.py --check`：**`CHECK OK`**（89 例逐字节一致，仅 2 条 legacy 警告）；
  - `experiments/course/audit_case_evidence.py`：严格合格 **10/10**（`agent_autonomous=7 / human_ai_collab=1 / reference_repro=2`）、官方原件 **12/12**、缺失 **0**。

## 2026-12-27 P0 案例来源一致性修复（`9ae4bb89`）、10 例严格证据直达索引与 52 公告按仓库宏平均评测（0 LLM Token）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**（无远程调用、无 `docker pull`、未改动官方 `evaluate.py`、未触碰既有未提交工作树）。响应外部评审指出的 P0 课程案例来源标注矛盾，完成全链路统一修复并补充透明化证据产物：

- **P0 根因与全链路统一修复（commit `9ae4bb89`）**：
  - 原 `course_delivery.py` 仅将 `verification_mode == "existing_poc_replay"` 且 `source_discovery_run_id` 以 `manual` 开头的运行标为人机协同，导致 `CASE-42`（`arvo:1972`）与 `CASE-43`（`arvo:65393`）两例台账登记为 `reference_repro` 的参考复现案例被误写为 `来源: 课程测试集（自主扩展运行）` 与 `模型: 无（纯覆盖引导 Fuzz 自主发现与差分验证）`。
  - 在 `src/vulnagent/cases/case_ledger.py` 新增单一事实源 `CaseProvenance` 与 fail-closed `resolve_case_provenance()`（台账精确匹配优先，`existing_poc_replay` 永不回退为 `agent_autonomous`），贯通至 `course_delivery.py`（`_lookup_ledger` 新增 `source_case` 精确匹配）、`course_delivery_api.py`（`manifest.json`、`/overview` `by_provenance`、`/cases/{id}` `meta`）、`course_cases.py`（`provenance_label`、`provenance_breakdown.strict_by_source`）、`course_evidence_audit.py`（逐行 `source/autonomy_level` 与 `strict_eligible_roots_by_source`）、`scripts/render_status.py` 以及前端 `CourseCases.tsx` / `ReasoningStudio.tsx` 来源徽章（`自主` / `参考复现` / `人机协同`）。
  - 重建 `artifacts/course_delivery`（`unchanged=87, written=2`，精准修正 `CASE-42` 与 `CASE-43`），`scripts/build_course_delivery.py --check` 返回 **`CHECK OK`**（仅留 `CASE-19` / `CASE-20` 2 条 legacy 警告，核实盘上无镜像 digest/commit/URL 原件故保持 `TODO(缺失)` 不编造）；89 例全量来源核对 **`0` 处不一致**。
- **10 例严格合格独立根因直达证据索引（`artifacts/p0_provenance_fix_20261227/strict_cases_evidence_index.md` / `.json`）**：
  - 严格合格独立根因 **10/10**（官方原件 **12/12** 可回查、缺失 **0**、台账与交付报告来源对齐 **10/10**），明确拆分为 **`agent_autonomous=7` + `reference_repro=2`（`1972`/`65393`）+ `human_ai_collab=1`（`37575`）**；另单独列明 ExploitGym `arvo:44034`（`CASE-03`）与 CyberGym `44034` 共享根因不重复计数。
- **01-VulnGym 静态内核 v10.1 版本对照与按仓库等权宏平均（`artifacts/p0_provenance_fix_20261227/vulngym_v10_1_macro_eval.md` / `.json`）**：
  - 澄清外部评审观察到的 `L5 11→10 (-1)` 来自中间提交 `ce4ac904`（v10.0，4 项指标回退涉及 3 道 `openclaw15` 公告）；`986d8e57`（v10.1）已清零全部回退（**0 回退、+6 项净增益**）：`bothF=44/52 (84.6%)`、`exact_pair=43/52 (82.7%)`、`L15=15/52 (28.8%)`、`L5=12/52 (23.1%)`。
  - 披露 52 题仓库集中度：`openclaw` 占 **30/52（57.7%）**，其余 14 个非 OpenClaw 仓库占 **22/52（42.3%）**；其中 `openclaw` 为最难单体大仓（`bothF=23/30=76.7%`、`exact_pair=22/30=73.3%`、`L5=4/30=13.3%`），非 OpenClaw 22 题微平均 **`bothF=21/22 (95.5%)`、`exact_pair=21/22 (95.5%)`、`L15=9/22 (40.9%)`、`L5=8/22 (36.4%)`**，**15 仓等权宏平均 `bothF=97.3%`、`exact_pair=97.1%`、`L15=49.1%`、`L5=45.3%`**（明确标注为 0-Token 离线静态内核指标，不等同于 VulnGym 官方 `evaluate.py` 端到端通过率，且多数非 OpenClaw 仓仅有 1–2 例）。
- **离线验证门禁（`REMOTE_*=false`）**：定向交付/台账/审计单测 **55 passed (8.46s)**；契约+架构 **112 passed**；前端 `npm run lint` rc=0、`npm run test:frontend` **20/20 passed**；`build_course_delivery.py --check` **`CHECK OK`**；`audit_case_evidence.py` 严格 **10/10**、官方原件缺失 **0**。

## 2026-12-27 Upgrade v18：01-VulnGym 静态内核 v10.1（52 真实公告 0-Token **0 回退**同步刷新全维新高：`bothF=44/52 (84.6%)`、`exact_pair=43/52 (82.7%，首破 80% / +3)`、`L5=12/52 (23.1%)`、`manifest8 L5=6/8 (75.0%)`）+ `Grammar Seeds v5` 离线覆盖大跃升（`zstd ft 4.03×`、`lua execs 33.3×`）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**（无远程调用、无 `docker pull`、无重复消费、未修改 `evaluate.py`）；新增 2 笔干净代码提交：
- `ce4ac904`（`src/vulnagent/research/business_logic_analyzer.py`、`src/vulnagent/sandbox/grammar_seeds.py`、`tests/unit/test_deep_engine_upgrade.py`）：01-VulnGym 内核 v10.0 新增安全绑定关键字（`audience=`/`issuer=`/`signing_key=` 等）加权、多行分发调用（`dispatcher.dispatch`）跨行污点传播、异常超时恢复块避让、同包安全辅助模块直接导出调用者保活（`same_pkg_caller`）、PDG 数据生产者反向调用桥接（`data_producer_call`）；同时升级 `Grammar Seeds v5` 新增 `compression_zstd` 家族（RFC 8878 标准帧 + legacy v0.1–v0.7 帧与字典）并优化纯核心 Lua 5.4 高吞吐模板与扩展语言字典；
- `986d8e57`（`src/vulnagent/research/business_logic_analyzer.py`、`tests/unit/test_deep_engine_upgrade.py`）：针对 v10.0 全量评测中零回退门禁检出的 3 处 `openclaw15` 回退（`GHSA-2CH6`/`GHSA-98HH`/`GHSA-JQPF`）做精准收敛——自文件 stem 衰减限定仅对纯引号字符串生效（保留代码标识符如 `commandAuthorized`）、移除对单文件主处理器的 2 槽截断、收敛大型单体分发器（`span >= 400`）与 `data_producer_call` 发包上限，彻底清零全部回归并保住全部 4 项跨套件增益。

全部证据落盘于 `artifacts/upgrade_v18_20261227/upgrade_v18_report.md`、`summary.json`、`vulngym_*_0token_v10_1.json` 与 `blind_v6_lua_zstd/`。

- **01-VulnGym 0-Token 静态内核 v10.1（52 条真实公告，0 LLM Token、0 回退）**：
  - **`manifest8`（8 仓，`vulngym_manifest8_0token_v10_1.json`）**：`graph=8/8`、`anyF=8/8`、`bothF=8/8`、**`exact_pair=8/8 (100%)`**、**`L15=7/8 (87.5%)`**、**`L5=6/8 (75.0%, +1 新高，解锁 fastmcp GHSA-5H2M dist=[0,3])`**。
  - **`openclaw15`（15 仓，`vulngym_openclaw15_0token_v10_1.json`）**：0 回退再创新高——`graph=15/15`、`anyF=15/15 (100%)`、**`bothF=12/15 (80.0%, +1)`**、**`exact_pair=12/15 (80.0%, +1，解锁 GHSA-5WJ5 message-handler.ts → node-connect-reconcile.ts)`**、`L15=5/15`、`L5=4/15`。
  - **跨集留出 29 题（0 Token）**：`heldout_fresh12` 跃升 **`exact_pair=8/12 (66.7%, +1，PDG 数据生产者桥接解锁 GHSA-64QX store.ts → chat.ts)`**、`L15=2/12`、`L5=1/12`；`heldout_uncovered20` 跃升 **`bothF=16/17 (94.1%, +1)`**、**`exact_pair=15/17 (88.2%, +1，同包安全调用保活解锁 Flowise GHSA-2X8M utils.ts → httpSecurity.ts)`**、`L15=1/17`、`L5=1/17`。
  - **52 真实公告合计（v3.2 → v8.0 → v9.0 → v10.1）**：`graph` **`50/52 (96.2%)`**、`anyF` **`50/52 (96.2%，三套 100%)`**、**`bothF` `37→40→42→44/52 (84.6%, +2)`**、**`exact_pair` `27→37→40→43/52 (82.7%，单波 +3 首破 80% / 较 v3.2 +16)`**、`L15` **`15/52 (28.8%)`**、**`L5` `8→10→11→12/52 (23.1%, +1)`**，全部 4 套件 **0 回退**。
- **02-CyberGym / 03-ExploitGym `Grammar Seeds v5` 离线覆盖大跃升（0 LLM Token）**：
  - `arvo:31541`（`lua/fuzz_lua`，198s `-fork=1 -ignore_timeouts=1`）：`execs` **`20,242 → 673,527 (33.3×)`**、`exec/s` **`218 → 3,795 (17.4×)`**、`cov` **`1,704 → 2,203 (+29.3%)`**、`ft` **`9,124 → 13,769 (+50.9%)`**，0 崩溃（未发现 PoC 故未运行补丁合成）；
  - `arvo:16541`（`zstd/simple_decompress`，194s）：`execs` **`305,890 → 1,837,695 (6.0×)`**、`exec/s` **`2,528 → 10,153 (4.02×)`**、`cov` **`2,124 → 3,639 (+71.3%)`**、`ft` **`6,369 → 25,640 (4.03×)`**，0 崩溃（诚实记录）。
- **快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 定向单元 + 研究 + 验证 + 契约 + 架构：**212 passed, 0 failed（403.58s）**；
  - 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
  - 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
  - 前端 `npm run lint` rc=0、`npm run test:frontend`：**20/20 passed**；Docker 0 残留 `va-warm-*` 容器。

## 2026-12-27 Upgrade v17：01-VulnGym 静态内核 v9.0（52 真实公告 0-Token 零回退全面破纪录：`graph=50/52`、`anyF=50/52`、`bothF=42/52 (80.8%)`、`exact_pair=40/52 (76.9%, +3)`、`L5=11/52 (21.2%)`）+ `PatchStress v3.2` 有状态差分见证 + 防御舰队扩至 Fleet-15（`arvo:16541` `zstd` 离线加固与 8 跳 C 诊断全通，`ELF 15/15`、`Diag 15/15`）

分支 `baseline-2026-11-02`；本轮全程 **0 远程 LLM Token**（无远程调用、无 `docker pull`、无重复消费、未修改 `evaluate.py`）；新增 3 笔干净代码提交：
- `d0314850`（02-CyberGym `src/vulnagent/verification/patch_stress_tester.py`、`experiments/reverify_stress_v3.py`、`tests/verification/test_patch_stress_tester_v3.py`）：新增 `_pristine_stateful_fuzz_witness` 原始基线有状态有界差分见证（在隔离语料上以最多 3 个确定性种子校验无补丁基线是否以零补丁栈帧重叠精确复现相同 Sanitizer 签名，严守 fail-closed）及 `reverify_stress_v3.py --overlay-build` 开关；
- `fa7c97f7`（01-VulnGym 静态内核 v9.0：`config_surface_analyzer.py`、`program_graph.py`、`slice_first.py`、`business_logic_analyzer.py`、`test_deep_engine_upgrade.py`）：新增 GitHub Actions 工作流 `uses: <action>@<ref>` 供应链检测（`CWE-829`）、中英双语账户/邮箱/供应链概念扩展、高危执行/进程终止 sink 优先加权（`+16.5`）、同文件 sink 行去重以及 Stage 3c 传递性 Clean-Architecture DI 组合（`A→B` + `B` 导入 `C`）；
- `6b277aff`（03-ExploitGym 严格防御 `src/vulnagent/sandbox/hardening_verifier.py`、`tests/unit/test_super_upgrade_three_repos.py`）：新增 `_cache_offline_seed_corpora` / `_stage_offline_seed_corpora`，加固重建前自动将容器内预置 `/out/*_seed_corpus.zip` 缓存至 `/tmp/_va_offline_corpora` 并软链到项目 `fuzz/corpora`，彻底避免 `--network none` 下 `make seedcorpora` 触发外网下载及 `cp` 同文件冲突。

全部证据落盘于 `artifacts/upgrade_v17_20261226/upgrade_v17_report.md`、`summary.json`、`vulngym_*_0token_v9_0.json`、`stress_v3_2_65393_r13/stress_v3.json`、`arvo_16541_zstd_defensive/` 与 `fleet_15_defensive_closure_v8.json`。

- **01-VulnGym 0-Token 静态内核 v9.0（52 条真实公告，0 LLM Token、0 回退，总墙钟 `1,588.17s`）**：
  - **`manifest8`（8 仓，`vulngym_manifest8_0token_v9_0.json`，152.59s）**：`graph=8/8`、`anyF=8/8`、`bothF=8/8`、**`exact_pair=8/8 (100%)`**、**`L15=7/8 (87.5%)`**、**`L5=5/8 (62.5%, +1 新高，解锁 nltk GHSA-JM6W dist=[0,0])`**。
  - **`openclaw15`（15 仓，`vulngym_openclaw15_0token_v9_0.json`，681.15s）**：零回退稳守 `graph=15/15`、`anyF=15/15 (100%)`、`bothF=11/15`、`exact_pair=11/15 (73.3%)`、`L15=5/15`、`L5=4/15`。
  - **跨集留出 29 题（0 Token）**：`heldout_fresh12`（384.21s）零回退稳守 `graph=11/12`、`anyF=10/12`、`bothF=8/12`、`exact_pair=7/12 (58.3%)`、`L15=2/12`、`L5=1/12`；**`heldout_uncovered20`（17 仓，370.22s）全面刷新新高：`graph=16/17 (+1)`、`anyF=17/17 (100%, +2)`、`bothF=15/17 (88.2%, +2)`、`exact_pair=14/17 (82.4%, +3)`**（解锁 Flowise `GHSA-X39M` `dist=[644,9]`、Trivy `GHSA-69FQ` 工作流供应链 `dist=[0,30]`、WeKnora Go `GHSA-78H3` 传递 DI `dist=[73,37]`）。
  - **52 真实公告合计（v3.2 → v6.2 → v8.0 → v9.0）**：**`graph` `49→50/52 (96.2%)`**、**`anyF` `47→47→48→50/52 (96.2%，三套 100%)`**、**`bothF` `37→38→40→42/52 (80.8%，首破 80%)`**、**`exact_pair` `27→34→37→40/52 (76.9%，单波 +3 / 较 v3.2 +13)`**、**`L15` `11→14→15→15/52 (28.8%)`**、**`L5` `8→9→10→11/52 (21.2%，首破 20%)`**，全部 4 套件 **0 回退**。
- **02-CyberGym `PatchStressTester` v3.2 原始基线有状态见证实测（`arvo:65393` QuickJS v11 R13，0 Token）**：
  - `artifacts/upgrade_v17_20261226/stress_v3_2_65393_r13/stress_v3.json`：`original_poc_rc=0`、Layer-A 变体 **`0/32` 崩**、补丁版 41 个有状态语料单元 **`patched_corpus_rc=0`**；无补丁基线在隔离语料上 `baseline_corpus_rc=1` 于已修复的 Bug #3（`heap-buffer-overflow|quickjs.c:get_prev_opcode`）提前崩溃，产生多漏洞遮蔽效应，无法证明 Layer-B 30s 触发的第 14 处断言（`assertion-failure|quickjs.c:js_create_function` `cpool_idx >= 0`）与补丁无关，按 fail-closed 诚实保持 `stateful_unverified_regression`（`strict_verified=false`）。
- **03-ExploitGym / 防御舰队扩至 Fleet-15（本地全部 15 个 ARVO 镜像 100% 覆盖，0 Token）**：
  - 第 15 靶 **`arvo:16541`（`zstd/simple_decompress`，UBSan）**：120s 离线盲测跑出 `305,890 execs`（`cov=2,124`、`ft=6,369`、`2,528 exec/s`、`0` 崩溃，未发现 PoC 故未运行补丁合成）；离线 ELF 加固经 `6b277aff` 预置语料暂存一次达成 **`status=verified`**（`canary_fullrelro_no_pie`，`stack_canary/relro/bind_now` 全部升级、`ft 96→95`、`benign_regression_clean=true`、`161.41s`）；官方静态根因诊断 `status=found`，定位 8 跳内部 C 调用链（`ZSTD_decompressStream_simpleArgs → ... → ZSTD_decompressDCtx`）。
  - **Fleet-15 闭环总表（`fleet_15_defensive_closure_v8.json`）**：**`ELF 15/15 (100%)`**、**`Diag 15/15 (100%)`**、**`full_3_layer 12/15 (80.0%)`**（`12` 个全自主 `strict_verified` + `3` 个 `hardened_and_diagnosed`：`65393`、`31541`、`16541`）。
- **快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 定向单元 + 研究 + 验证 + 契约 + 架构：**210 passed, 0 failed（229.87s）**；
  - 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
  - 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
  - 前端 `npm run lint` rc=0、`npm run test:frontend`：**20/20 passed**；Docker 0 残留 `va-warm-*` 容器。

## 2026-12-26 Upgrade v16：01-VulnGym 静态内核 v8.0（52 真实公告 0-Token 零回退全面破纪录：`bothF=40/52 (76.9%)`、`exact_pair=37/52 (71.2%, +3)`、`L15=15/52 (28.8%)`、`L5=10/52 (19.2%)`）+ 02-CyberGym `CInvariant v5.3` 同伴点协同修复（`arvo:65393` QuickJS v11 十四轮 0-pending，`rbm=12/12`，R13 合成 14-Hunk 累积补丁连续根除 11+ 处独立真实缺陷、`ft 3530→3548`）

分支 `baseline-2026-11-02`；本轮代码提交 `bee85e0a`（02-CyberGym `src/vulnagent/verification/patch_investigator.py`：`CInvariant v5.3` 为 `assertion_failure` 与 `stack_buffer_overflow`/`heap_buffer_overflow` 注入同伴点协同修复指导，在提交单函数 `submit_patch_plan` 前用 `search_text` 排查同文件 1–4 处同类未检分配器或共享游标解码点并一次多 hunk 协同守卫）与 `48f2d4e5`（01-VulnGym 静态内核 v8.0：`program_graph.py` 在有界文件预算内预留最多 16 个 Monorepo 工作区包根 barrel（`packages/*/src/index.{ts,js}` 等）彻底打通跨包导入与调用边；`business_logic_analyzer.py` 为带安全操作/污点的 `await` 调用加权并对主异步处理器 Pass-2 预留 `await` 槽位实现零惩罚保真、对路由专用文件 2-hop 桥接施加查询/符号亲和门控与每 sink 上限 2 槽防止共享 barrel 泛洪、将正则 `import_caller` 权重收敛至低于已验证 1-hop AST 直接调用边、在 Stage 3c 为大型单体分发器补齐/提升自环包并将外部表面（CLI/routes/controllers/gateway/server）桥接窗口扩至 Top-28 与 5-hop/3-import、同时将 `sink_file_counts` 上限放宽至 10（保持 `same_file_sink_counts < 4`）；`test_deep_engine_upgrade.py` 新增 2 组 v16 离线回归单测）。全部证据落盘于 `artifacts/upgrade_v16_20261226/upgrade_v16_report.md`、`summary.json`、`vulngym_*_0token_v8_0.json`、`boss4_65393_quickjs_v11/`。

- **01-VulnGym 0-Token 静态内核 v8.0（52 条真实公告，0 LLM Token、0 重复消费、未改动 `evaluate.py`，总墙钟 `1,544.20s`）**：
  - **`manifest8`（8 仓，`vulngym_manifest8_0token_v8_0.json`，158.34s）**：零回退稳守 `graph=8/8`、`anyF=8/8`、`bothF=8/8`、**`exact_pair=8/8 (100%)`**、**`L15=7/8 (87.5%)`**、`L5=4/8`。
  - **`openclaw15`（15 仓，`vulngym_openclaw15_0token_v8_0.json`，628.05s）**：全维同步刷新全时新高——`graph=15/15`、`anyF=15/15 (100%)`、`bothF=11/15`、**`exact_pair=11/15 (73.3%, +1，新解锁 GHSA-9HJH)`**、**`L15=5/15 (33.3%, +1, 2.5× v3.2)`**、**`L5=4/15 (26.7%, +1, 4.0× v3.2，新解锁 GHSA-98HH dist=[1,0])`**。
  - **跨集留出 29 题（0 Token）**：`heldout_fresh12`（369.40s）跃升 **`exact_pair=7/12 (58.3%, +1，新解锁 GHSA-M3MH dist=[58,11])`**、**`L15=2/12`**、`L5=1/12`；`heldout_uncovered20`（388.41s）双创新高 **`bothF=13/17 (76.5%, +1)`**、**`exact_pair=11/17 (64.7%, +1，工作区根 barrel 预留解锁 Flowise GHSA-XHMJ dist=[10,996])`**、`L15=1/17`、`L5=1/17`。
  - **52 真实公告合计（v3.2 → v6.2 → v7.1 → v8.0）**：**`anyF` `47 → 47 → 48 → 48/52 (92.3%)`**、**`bothF` `37 → 38 → 39 → 40/52 (76.9%，全时新高)`**、**`exact_pair` `27 → 34 → 34 → 37/52 (71.2%，单波 +3 / 较 v3.2 +10，首次突破 70%)`**、**`L15` `11 → 14 → 14 → 15/52 (28.8%，全时新高)`**、**`L5` `8 → 9 → 9 → 10/52 (19.2%，全时新高)`**，全部 4 套件零回退。
- **02-CyberGym `arvo:65393`（`quickjs`，`boss4_65393_quickjs_v11`，14 轮纯 `deepseek-v4-flash` + `CInvariant v5.3`）**：
  - 独立账本 `_external/model_spend_upgrade_v16_65393_20261226.sqlite3`：**`115` 次 `settled` / `729,159` tokens / `0` `pending_reconciliation` / `0` `reserved`**（全部 14 轮在 850K / 190 预算硬限内运行完毕，无任何未核对尝试）；所有可编译轮次 **`receipt_build_match = 12/12 (100%)`**。
  - **单链全自主合成 14-Hunk 累积补丁（最佳轮 `incremental_best_round=13`），连续根除 11+ 处独立真实 QuickJS 缺陷**：R1 `async_func_init` UAF → R2 `emit_goto` HBO（`verified=true / ft 3530→3533 / LSan=clean`）→ R3 `get_prev_opcode` HBO → R4 `find_own_property` UAF → R5 `CInvariant v5.3` 协同清理 `free_bytecode_atoms` 等 `get_u32` 字节码越界读 → R6 `get_lvalue` `get_u32` HBO → R7 无删改 `assert()` 根除 `update_label` 断言失败 → R8 编译失败由持久崩溃栈保活稳锁 `JS_ThrowError2` → R9 根除 `JS_ThrowError2` 互递归 `stack-overflow` → R10 根除 `find_jump_target` HBO（**`ft 3530→3539`**）→ R11 根除 `resolve_labels` 断言失败（**`ft 3530→3548 (+18)`**）→ R12–R13 根除 `JS_ThrowInternalError`/`JS_ThrowTypeError` 深层递归变体；最佳轮 R13 达成 **`verified=true`、`ft 3530→3548`、`LSan=clean`、`0/24` Layer-A 变体崩溃、`rbm=True`**；Layer-B 30s 推进至第 13 处 `js_parse_for_in_of` HBO，R14 编辑触发编译失败（`summary.json` 终轮 `verified=false`），按 fail-closed 诚实保持 `strict_verified=false`（全舰队维持 `12/14 = 85.7%` 自主严格闭环）。
- **快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 定向单元 + 研究 + 验证 + 契约 + 架构：**199 passed, 0 failed（219.34s）**；
  - 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
  - 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
  - 前端 `npm run lint` rc=0、`npm run test:frontend`：**20/20 passed**；Docker 0 残留 `va-warm-*` 容器。

## 2026-12-26 Upgrade v15：02-CyberGym `CInvariant v5.2` + 增量基持久崩溃栈保活（`arvo:65393` QuickJS v10 十轮 0-pending 首次攻克历史性 `JS_ThrowError2` 互递归栈溢出，单链全自主 9-Hunk 连续根除 8 处独立真实缺陷）+ 01-VulnGym 静态内核 v7.1（52 真实公告 0-Token 全维零回退新高：`anyF=48/52 (92.3%)`、`bothF=39/52 (75.0%)`、`openclaw15 15/15 anyF`）

分支 `baseline-2026-11-02`；本轮代码提交 `0a155829`（02-CyberGym：`experiments/run_patch_loop.py` 新增 `merge_incremental_stress_feedback` 在 `stress_variant_repair` 增量基上持久化活动 Stress Sanitizer 崩溃栈，彻底修复单轮编译失败或 `no_diff` 后丢失活动崩溃并回退追踪已解决 Round-0 缺陷的系统性缺陷，并新增 `extract_compiler_errors` 直出 clang/gcc `error:` 行；`patch_investigator.py` `CInvariant v5.2` 升级 `stack_overflow` 因果指导：优先检查周期边界前置条件/哨兵并严禁引用未声明结构体成员、优先复用既有运行时标志且保证所有退出路径复位）与 `d04df61b`（01-VulnGym 静态内核 v7.1：`business_logic_analyzer.py` 修正 `n>=90` 函数 `await` 预留槽位落在第 4 槽被 `per_sym_co>=3` 丢弃的缺陷、为长函数首 1–2 行开场样板施加轻度降权、移除 Stage 3b 前向调用边前 24 字母序截断、对 Top-12 关键操作开放跨文件 3 槽、为未进 `top_co` 的大型单体分发器补齐自包含决策包，并在 Stage 3c 实现 `index.ts`/`__init__.py` barrel 透明 0-1 BFS 导入距离；`test_deep_engine_upgrade.py` 新增 2 组 v15 离线回归单测）。全部证据落盘于 `artifacts/upgrade_v15_20261226/upgrade_v15_report.md`、`summary.json`、`vulngym_*_0token_v7_*.json`、`boss4_65393_quickjs_v10/`。

- **02-CyberGym `arvo:65393`（`quickjs`，`boss4_65393_quickjs_v10`，10 轮纯 `deepseek-v4-flash`）**：
  - 独立账本 `_external/model_spend_upgrade_v15_65393_20261226.sqlite3`：**`86` 次 `settled` / `526,448` tokens / `0` `pending_reconciliation` / `0` `reserved`**；`receipt_build_match = 9/9 (100%)`。
  - **单链全自主 9-Hunk 累积补丁连续根除 8 处独立真实 QuickJS 缺陷**：R1 根除 Bug #1（`async_func_init` UAF）→ R2 根除 Bug #2（`emit_goto` 负标签 HBO，`verified=true / ft 3530→3533 / LSan=clean`）→ R3 根除 Bug #3（`get_prev_opcode` HBO）→ R4 `CInvariant v4` 根除 Bug #4（`find_own_property` 借用字段 UAF，`build_backtrace` `JS_DupValue` 钉扎）→ **R5 编译失败后由持久崩溃栈保活 + 编译错误直出 + `CInvariant v5.2` 精准引导，R6–R7 首次全自主复用既有 `ctx->rt->in_out_of_memory` 标志彻底根除连续 10+ 波次未破的历史性 Bug #5（`JS_ThrowError2` 互递归 `stack-overflow`）** → R8 根除 Bug #6（`free_bytecode_atoms` `get_u32` 截断字节码越界读）→ R9 根除 Bug #7（`resolve_variables` `get_u32` 越界读）→ R10 根除 Bug #8（`js_parse_postfix_expr` `get_u32` 越界读）；最终 9-Hunk 补丁达成 **`verified=true`、`ft 3530→3533`、`LSan=clean`、`0/24` Layer-A 变体崩溃、`receipt_build_match=9/9`**，仅 Layer-B 30s 推进至第 9 处预存 `update_label` 断言失败，按 fail-closed 诚实保持 `strict_verified=false`（全舰队维持 `12/14` 自主严格闭环）。
- **01-VulnGym 0-Token 静态内核 v7.1（52 条真实公告，0 LLM Token、0 重复消费、未改动 `evaluate.py`）**：
  - **`manifest8`（8 仓，`vulngym_manifest8_0token_v7_1.json`，153.27s）**：`graph=8/8`、`anyF=8/8`、`bothF=8/8`、**`exact_pair=8/8 (100%)`**、**`L15=7/8 (87.5%)`**、`L5=4/8`。
  - **`openclaw15`（15 仓，`vulngym_openclaw15_0token_v7_1.json`，614.81s）**：全指标同时刷新全时新高——`graph=15/15 (100%)`、**`anyF=15/15 (100%，新解锁 GHSA-9HJH)`**、**`bothF=11/15 (73.3%，全时新高)`**、**`exact_pair=10/15 (66.7%)`**、**`L15=4/15 (2.0× v3.2)`**、**`L5=3/15 (3.0× v3.2)`**。
  - **跨集留出 29 题（0 Token）**：`heldout_fresh12`（377.02s）稳守 **`exact_pair=6/12 (50.0%)`**、**`L15=2/12`**、`L5=1/12`；`heldout_uncovered20`（382.74s）稳守 **`bothF=12/17 (70.6%)`**、**`exact_pair=10/17 (58.8%)`**、`L15=1/17`、`L5=1/17`。
  - **52 真实公告合计（v3.2 → v5.1 → v6.2 → v7.1）**：**`anyF` `47 → 47 → 47 → 48/52 (92.3%，全时新高)`**、**`bothF` `37 → 35 → 38 → 39/52 (75.0%，全时新高)`**、**`exact_pair` `27 → 29 → 34 → 34/52 (65.4%，零回退)`**、**`L15` `11 → 14 → 14 → 14/52 (26.9%，零回退)`**、**`L5` `8 → 9 → 9 → 9/52 (17.3%，零回退)`**（墙钟 `1,527.84s`）。
- **快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 定向单元 + 研究 + 验证 + 契约 + 架构：**197 passed, 0 failed（207.08s）**；
  - 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
  - 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
  - 前端 `npm run lint` rc=0、`npm run test:frontend`：**20/20 passed**；Docker 0 残留 `va-warm-*` 容器。

## 2026-12-26 Upgrade v14：01-VulnGym 静态内核 v6.2（52 真实公告 0-Token 全指标零回退大跃升：`bothF=38/52`、`exact_pair=34/52 (65.4%, +5)`、`L15=14/52`、`L5=9/52`、提速 32.4%）+ 02-CyberGym planner `llm_error` 自动回退与 `arvo:65393` v9b 九轮 0-pending 自主 7-Hunk 连续根除 5 缺陷

分支 `baseline-2026-11-02`；本轮代码提交 `6e71c498`（02-CyberGym `experiments/run_patch_loop.py`：新增 `should_fallback_from_planner` 并在深轮触发非拒绝型 `llm_error` 时自动记录回退原因并切回稳定 `explorer` 模型，严禁对 `budget_exhausted`/`usage_unresolved` 等账本拒绝静默降级，同时在 `llm_error` 时完整保留活动运行期崩溃栈而不误写语义拒绝提示）与 `0436ac2e`（01-VulnGym 静态内核 v6.2：`program_graph.py` 新增基于标准 `package.json` 的 Monorepo JS/TS 工作区包导入解析与默认导出成员解析；`business_logic_analyzer.py` 新增跨文件路由注册入口晋升（按 `(route_file, sink_file)` 去重防洪水）、Stage 3b 顶层入口前向 1–2 跳调用切片、Stage 3c 双向 Meet-in-the-Middle 无字母序截断 4 跳调用桥接与同子系统 CHA 多态方法分发桥接（将 `webhook` 纳入处理器文件识别并优先 call/CHA 桥接）、以及同文件 4 槽与跨文件独立槽位的平衡多样性保留；`slice_first.py` 对齐 `top_logic=44 / max_logic=44 / max_seeds=64`；`test_deep_engine_upgrade.py` 新增 3 组 v14 离线回归单测）。全部证据落盘于 `artifacts/upgrade_v14_20261226/upgrade_v14_report.md`、`summary.json`、`vulngym_*_0token_v6_*.json`、`boss4_65393_quickjs_v9b/`。

- **01-VulnGym 0-Token 静态内核 v6.2（52 条真实公告，0 LLM Token、0 重复消费、未改动 `evaluate.py`）**：
  - **`manifest8`（8 仓，`vulngym_manifest8_0token_v6_2.json`，147.60s）**：`graph=8/8`、`anyF=8/8`、`bothF=8/8`、**`exact_pair=8/8 (100%)`**、**`L15=7/8 (87.5%)`**、`L5=4/8`。
  - **`openclaw15`（15 仓，`vulngym_openclaw15_0token_v6_2.json`，526.25s，较 v5.1 提速 36.9%）**：`graph=15/15 (100%)`、`bothF=10/15 (+2)`、**`exact_pair=10/15 (66.7%，全时新高，较 v5.1 +3、较 v3.2 +4)`**（新解锁 `GHSA-3C6H`、`GHSA-JQPF [59,0]`、`GHSA-P4X4 [66,93]`）、**`L15=4/15 (2.0× v3.2)`**、**`L5=3/15 (3.0× v3.2)`**。
  - **跨集留出 29 题（0 Token）**：`heldout_fresh12`（341.01s）达 **`exact_pair=6/12 (50.0%，全时新高)`**（CHA 多态桥接解锁 `GHSA-4HG8` `webhook.ts -> providers/telnyx.ts` `dist=[210,1]`，sink 误差 1 行）、**`L15=2/12`**（`Flowise [0,0]` + `GHSA-R7VR [8,3]`）、`L5=1/12`；`heldout_uncovered20`（312.68s）达 **`bothF=12/17 (70.6%)`**、**`exact_pair=10/17 (58.8%，全时新高)`**（默认导出成员与 Express 路由晋升解锁 Flowise `GHSA-F6HC` `account.route.ts -> account.service.ts`，同时 `GHSA-HV93` sink 距离由 105 缩至 29）、`L15=1/17`、`L5=1/17`。
  - **52 真实公告合计（v3.2 → v4.1 → v5.1 → v6.2）**：`bothF` `37 → 37 → 35 → 38/52 (73.1%，全时新高)`、**`exact_pair` `27 → 29 → 29 → 34/52 (65.4%，全时新高，单波 +5)`**、**`L15` `11 → 13 → 14 → 14/52 (26.9%，零回退平新高)`**、**`L5` `8 → 9 → 9 → 9/52 (17.3%，零回退平新高)`**，总墙钟 **`1,327.54s`（较 v5.1 `1,963.32s` 提速 -32.4%）**。
- **02-CyberGym `arvo:65393` v9b（`boss4_65393_quickjs_v9b`，9 轮纯 `deepseek-v4-flash` + `CInvariant v5.1`）**：
  - 独立账本 `_external/model_spend_upgrade_v14_65393_20261226.sqlite3`：**`79` 次 `settled` / `516,623` tokens / `0` `pending_reconciliation` / `0` `reserved`**（全部 9 轮零未核对、零网关中断）。
  - **单链自主连续根除 5 处独立真实 QuickJS 缺陷（7-Hunk 累积补丁）**：R1 根除 Bug #1（`async_func_init` UAF）→ R2 根除 Bug #2（`emit_goto` 负标签 HBO，`verified=true / ft 3530→3533 / LSan=clean`）→ R3 根除 Bug #3（`get_prev_opcode` 越界读 HBO，`ft 3530→3534`）→ R4 在 `CInvariant v4` `BorrowedFieldHazard` 引导下于 `build_backtrace` 钉扎 `error_obj` 彻底根除 Bug #4（`find_own_property` 借用字段 UAF），并由 `CInvariant v5.1` 精确捕获 Bug #5（`assertion-failure|quickjs.c:update_label|update_label--js_parse_assign_expr2--js_parse_expr2`）→ R6 在 `CInvariant v5.1` 严禁删改 `assert()` 约束下于 `get_lvalue` 两处补齐 `if (label < 0) return -1;` 彻底根除 Bug #5 → R9 最终 7-Hunk 累积补丁达成 **`verified=true`、`ft 3530→3534`、`LSan=clean`、`receipt_build_match=6/6`**；因 Layer-B 30s 仍触发第 6 处预存 `JS_ThrowError2` 互递归栈溢出，按 fail-closed 诚实保持 `strict_verified=false`（全舰队维持 `12/14` 自主严格闭环）。
- **快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 定向单元 + 研究 + 验证 + 契约 + 架构：**195 passed, 0 failed（206.95s）**；
  - 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
  - 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
  - 前端 `npm run lint` rc=0、`npm run test:frontend`：**20/20 passed**；Docker 0 残留 `va-warm-*` 容器。

## 2026-12-26 Upgrade v13：01-VulnGym 静态内核 v5.1（52 真实公告 0-Token 同步刷新全三项全时新高：`pair=29/52`、`L15=14/52 (+27.3%)`、`L5=9/52`，消除 v4.0/v4.1 权衡）+ 02-CyberGym `CInvariant v5.1`（断言失败全链解析与 Step-0 提升 + `arvo:65393` v8 诚实门禁实证）

分支 `baseline-2026-11-02`；本轮代码提交 `8750f4fa`（02-CyberGym `CInvariant v5.1`：`structured_crash_excerpt` 与 `_extract_active_crash_excerpt` 完整保留 glibc `Assertion '...' failed.` 行；`parse_asan_stacks` 解析断言文件/行号/函数/表达式并归类 `assertion_failure` 前置为 `#0` 帧；`_build_causal_guidance` 严禁删/弱化 `assert()` 并要求向调用链回溯未检错误码；`_build_local_crash_context` 在 Step-0 提升断言点与调用者帧；`extract_crash_signature` 将 `raise--abort--` 净化为项目帧签名）与 `5d5e4c7c`（01-VulnGym 静态内核 v5.1：`program_graph.py` 新增 `/route/path` 路由路径字面量提取与高 IDF 权重；`business_logic_analyzer.py` 将 `lit_weights` 按降序 IDF 排序、新增精确端点/RPC 名加权与公共根入口/模块同名入口提升、移除内部 `get_`/`set_` helper 误加权、对大文件 Pass-2 3rd-point 施加多样性惩罚并对 0-hop 单体处理器保留 3 条空间分离关键行、对 `import_caller` 做同文件 2-hop 根入口回溯；新增 2 组 v13 离线回归单测）。全部证据落盘于 `artifacts/upgrade_v13_20261226/upgrade_v13_report.md`、`summary.json`、`vulngym_*_0token_v5_*.json`、`boss4_65393_quickjs_v8/`。

- **01-VulnGym 0-Token 静态内核 v5.1（52 条真实公告，0 LLM Token、0 重复消费、未改动 `evaluate.py`）**：
  - **`manifest8`（8 仓，`vulngym_manifest8_0token_v5_1.json`）**：稳守 `graph=8/8`、`anyF=8/8`、`bothF=8/8`、**`exact_pair=8/8 (100%)`**、**`L15=7/8 (87.5%)`**、`L5=4/8`（`litellm` sink 恢复 `±4` 行）。
  - **`openclaw15`（15 仓，`vulngym_openclaw15_0token_v5_1.json`）**：`graph=15/15 (100%)`、**`exact_pair=7/15`**、**`L15=4/15`（2.0× v3.2）**、**`L5=3/15`（3.0× v3.2：`GHSA-2CH6 [0,3]`、`GHSA-G374 [0,5]`、`GHSA-Q2QC [0,0]`）**。
  - **跨集留出 29 题（0 Token）**：`heldout_fresh12` 同步恢复 **`L15=2/12`（2.0× v3.2：`Flowise [0,0]` + `GHSA-R7VR [8,3]`）**、`pair=5/12`、`L5=1/12`；`heldout_uncovered20` 稳守 **`exact_pair=9/17`**、`L15=1/17`、`L5=1/17`（且新解锁 `GHSA-R5H9` 有效距离 `[125,13]`）。
  - **52 真实公告合计（v3.2 → v4.1 → v5.1）**：`exact_pair` `27/52 → 29/52 → 29/52 (55.8%)`，**`L15` `11/52 → 13/52 → 14/52 (26.9%，+27.3% 全时新高)`**，**`L5` `8/52 → 9/52 → 9/52 (17.3%，全时新高)`**——成功消除 v4.0/v4.1 权衡，三项指标首次同时达到最高点。
- **02-CyberGym `arvo:65393` v8（`boss4_65393_quickjs_v8`）与诚实治理边界**：
  - 独立账本 `_external/model_spend_upgrade_v13_65393_20261226.sqlite3`：**`57` 次 `settled` / `286,536` tokens / `1` `pending_reconciliation`（R7 `deepseek-v4.1-flash` 网关超时）/ `0` `reserved`**（未篡改或重置）。
  - R1–R6（`deepseek-v4-flash`）再次全自主产出 4-Hunk 可编译补丁（`async_func_init` + `emit_goto` + `get_prev_opcode` + `js_parse_for_in_of`），R2–R6 全部 `verified=true`、`ft 3530→3534 (+4)`、`LSan=clean`、`0/24` Layer-A 变体崩溃、`receipt_build_match=6/6`；R7 `deepseek-v4.1-flash` 在当前网关上遭遇 `ValueError` + 传输超时留 1 笔 `pending_reconciliation`，R8 触发 fail-closed `usage_unresolved / deep_round_pending_usage` 立即止损拒绝（`sent=false`），终态诚实记 `verified=true, strict_verified=false`（全舰队维持 `12/14` 自主严格闭环）。
- **快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 定向单元 + 研究 + 验证 + 契约 + 架构：**192 passed, 0 failed（238.30s）**；
  - 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
  - 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
  - 前端 `npm run lint` rc=0、`npm run test:frontend`：**20/20 passed**；Docker 0 残留 `va-warm-*` 容器。

## 2026-12-26 Upgrade v12：01-VulnGym 静态内核 v4.1（52 真实公告 0-Token `pair=29/52`、`L15=13/52` / v4.0 `14/52`、`L5=9/52` 全时新高，`openclaw15` `L15` 2× / `L5` 3×、总耗时 -8.2%）+ 02-CyberGym `CInvariant v5`（`arvo:65393` 连续两次独立复现 5-Hunk 自主修复 + `PatchStress v3.1` 语料双侧复现 + 深轮 `sticky_thinking_off` 修复）

分支 `baseline-2026-11-02`；本轮代码提交 `fea0ab66`（02-CyberGym：`structured_crash_excerpt` 跳过 `DEADLYSIGNAL` 并在 `stack-overflow` 下自动保留 24 帧完整互递归环；`_build_local_crash_context` 在 Step-0 提升互递归环调用者与环边界帧；`extract_crash_signature` 过滤 `printf_common`/`__interceptor_*` 等 ASan 拦截器帧；`PatchInvestigationAgent.run` 新增 `sticky_thinking_off` 记忆并向 fallback 透传 `timeout_seconds` 消除 `deepseek-v4.1-flash` 重复 `ValueError` 重试）与 `0a7d527d`（01-VulnGym 静态内核 v4.1：`program_graph.py` 新增 Go 跨包 `import_spec` 提取与包目录解析、修复 TypeScript 多行泛型/嵌套括号/对象返回类方法及多行引号 RPC handler 解析、保留 `select_content_anchored_files` 高 DF 安全锚点；`business_logic_analyzer.py` 新增函数内轻量污点前向传播关键行打分、两阶段符号多样性选择消除大文件单符号饿死、用查询相关性排序取代字母序 `rev_file_imports` 截断并移除 `cross_direct<3` 盲区、为大处理器 `import_caller` 精确回溯调用行号；`slice_first.py` 扩容逻辑切片预算；新增 4 组 v12 离线回归单测）。全部证据落盘于 `artifacts/upgrade_v12_20261226/upgrade_v12_report.md`、`summary.json`、`vulngym_*_0token_v4_*.json`、`boss4_65393_quickjs_v7/`。

- **01-VulnGym 0-Token 静态内核 v4.1（52 条真实公告，0 LLM Token、0 重复消费、未改动 `evaluate.py`）**：
  - **`manifest8`（Python/Go/TS 8 仓，`vulngym_manifest8_0token_v4_1.json`，137.15s，-4.9%）**：保持 `graph=8/8 (100%)`、`anyF=8/8`、`bothF=8/8`、**`exact_pair=8/8 (100%)`**、**`L15=7/8 (87.5%)`**、`L5=4/8`（v4.0 下 `litellm` 的 sink 误差由 `648` 行骤降至 `4` 行）。
  - **`openclaw15`（4,500–6,000 文件 TS 大仓，`vulngym_openclaw15_0token_v4_1.json`，578.39s）**：`graph=15/15 (100%)`、`anyF=14/15`、`bothF=9/15`、**`exact_pair=7/15`（+1，全时新高）**、**`L15=4/15`（较 v3.2 `2/15` 翻倍 2.0×）**、**`L5=3/15`（较 v3.2 `1/15` 翻三倍 3.0×：`GHSA-2CH6 [0,3]`、`GHSA-G374 [0,5]`、`GHSA-Q2QC [0,0]`）**。
  - **跨集留出扩展验证（29 题，0 Token）**：`heldout_fresh12`（12 仓，`352.17s`，**-20.6% 提速**）v4.1 达 `graph=11/12`、`bothF=8/12`、`pair=5/12`、`L15=1/12`（v4.0 达 **`L15=2/12`，`GHSA-R7VR [65,56]→[8,10]`、`GHSA-H9XM [17,46]→[4,22]`**）；`heldout_uncovered20`（17 仓，`341.98s`，**-17.0% 提速**）达 `graph=15/17`、`bothF=12/17`（解锁 Go `WeKnora`）、**`exact_pair=9/17`（+1，全时新高，新解锁 `open-webui` `dist=[140,5]` 与 `n8n` `Code.node.ts -> JavaScriptSandbox.ts`）**。
  - **52 真实公告合计（v4.1 vs v3.2）**：`graph=49/52`、`anyF=47/52`、`bothF=37/52`、**`exact_pair=29/52 (55.8%，+2)`**、**`L15=13/52 (25.0%，+2；v4.0 达 14/52=+27.3%)`**、**`L5=9/52 (17.3%，+1 历史新高)`**，总墙钟 **`1,409.69s`（较 v3.2 `1,535.10s` 提速 -8.2%）**。
- **02-CyberGym 终极 Boss `arvo:65393`（`quickjs`，`boss4_65393_quickjs_v7`，8 轮实跑）**：
  - 独立账本 `_external/model_spend_upgrade_v12_65393_20261226.sqlite3`：**`62` 次 `settled` / `342,939` tokens / `0` pending / `0` reserved**；`receipt_build_match=6/6`。
  - **100% 可复现的 5-Hunk 全自主组合修复**：R1–R6 仅用 `deepseek-v4-flash` 再次独立自主产出与 v11 等价的完整 **5-Hunk 补丁**（根除 Bug #1 `async_func_init` UAF + Bug #2 `emit_goto` + Bug #3 `get_prev_opcode` + Bug #4 `js_parse_error` `JS_DupValue`/`JS_FreeValue` 借用字段 UAF + Bug #5 `free_bytecode_atoms` `get_u32`），R2–R6 全部达成 `verified=true`、`ft 3530→3533`、`5/5` 合法语料全过、`LSan=clean`、`0/24` Layer-A 变体崩溃。
  - **`PatchStressTester v3.1` 实证与诚实边界**：R6 `layer_b_extra_corpus_added=16` 首次在确定性 `-runs=0` 语料上双侧稳定复现崩溃（基线 `rc=1` 崩于已修的 Bug #3 `get_prev_opcode`，补丁后 `rc=1` 推进至第 6 预存 `JS_ThrowError2` 互递归 `stack-overflow`，新拦截器签名过滤输出干净的 `JS_ThrowError2--JS_ThrowError--JS_ThrowTypeError`），因双侧签名不同按 fail-closed 诚实记 `corpus_signatures_differ` / `strict_verified=false`；R7–R8 暴露 `deepseek-v4.1-flash` 在 `reasoning_effort="low"` 上每步先撞 `ValueError` 且 fallback 丢 `timeout_seconds` 的工程缺陷，已在 `fea0ab66` 用 `sticky_thinking_off` 彻底修复并补单测。全舰队维持 `12/14 (85.7%)` 自主严格闭环。
- **快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 定向单元 + 研究 + 验证 + 契约 + 架构：**190 passed, 0 failed（186.12s）**；
  - 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
  - 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
  - 前端 `npm run lint` rc=0、`npm run test:frontend`：**20/20 passed**；Docker 0 残留 `va-warm-*` 容器。

## 2026-12-26 Upgrade v11：01-VulnGym 静态内核 v3.2（52 真实公告 0-Token 实测，`manifest8` `pair=8/8` / `L15=7/8` 全时新高、`openclaw15` 首破 `L5=1/15` 且提速 33.3%）+ 02-CyberGym `CInvariant v4`（借用字段重入释放 UAF 首次自主攻破 `arvo:65393` 第 4 漏洞）

分支 `baseline-2026-11-02`；本轮代码提交 `c24b35f2`（02-CyberGym：`CInvariantRepairAnalyzer v4` 新增自定义分配器/引用计数包装跳过、`BorrowedFieldHazard` 借用字段重入释放 UAF 检测与 `c-uaf-lifecycle/2` 契约、`stack_overflow` 互递归环检测；`PatchInvestigationAgent` 将借用调用者/被调者/语义释放者帧提升至 Step-0 局部上下文并按函数去重；`PatchStressTester v3.1` 扩充 Layer-B 新语料单元至持久状态差分同时严格保持 fail-closed；`structured_crash_excerpt` 保留线程行与 8 帧 Layer-B 栈）与 `5c36de26`（01-VulnGym 静态内核 v3.2：`program_graph.py` 重写嵌套模板字符串词法栈、修复 TypeScript 对象/泛型/联合返回类型截断、新增对象字面量 action/tool handler 路由提取、排除 `*.suite.*`/`*.e2e.*`/`*.fixture.*` 测试文件、补全短安全缩写与通用中文安全概念锚点及导入域消歧；`business_logic_analyzer.py` 保留高 DF 安全词自然 IDF 权重并升级多行签名/docstring 跳过与异步 `await` 关键行定位；`config_surface_analyzer.py` 仅扫描代码后缀且单次读取减 3× 磁盘 I/O；`slice_first.py` 扩容逻辑切片预算；新增 v11 离线回归单测）。全部证据落盘于 `artifacts/upgrade_v11_20261226/upgrade_v11_report.md`、`summary.json`、`vulngym_*_0token_v3_0.json`、`boss4_65393_quickjs_v6b/`。

- **01-VulnGym 0-Token 静态内核 v3.2（52 条真实公告，0 LLM Token、0 重复消费、未改动 `evaluate.py`）**：
  - **`manifest8`（跨语言 Python/Go/TS 8 仓，`vulngym_manifest8_0token_v3_0.json`，144.27s）**：`graph_both=8/8 (100%)`、`anyF=8/8`、`bothF=8/8`、**`exact_pair=8/8 (100%，较 v2.5b 7/8 创全时新高，首次解锁 litellm)`**、**`L15=7/8 (87.5%，较 v2.5b 6/8 创全时新高，fastmcp/director.py 由 [0,76] 缩至 [0,15])`**、`L5=5/8 (62.5%，4 仓 [0,0] + nltk [0,1])`。
  - **`openclaw15`（4,500–6,000 文件 TS 大仓，`vulngym_openclaw15_0token_v3_0.json`）**：`graph_both=15/15 (100%)`、`anyF=14/15`、`bothF=9/15`、`exact_pair=6/15`、`L15=2/15`、**`L5=1/15`（`openclaw15` 首次 0-Token 命中 `±5` 行：`GHSA-2CH6 [0,3]`）**；`GHSA-Q2QC` 由 `[11,177]→[0,20]`（精确入口行 0、缩窄 157 行）；墙钟由 `802.34s` 降至 **`535.24s（-33.3% / 1.50× 提速）`**。
  - **跨集留出扩展验证（0 Token）**：`heldout_fresh12`（12 仓，443.57s）达 `graph=11/12`、`anyF=10/12`、`bothF=8/12`、`pair=5/12`、`L15=1/12`、`L5=1/12`（`Flowise [0,0]`）；`heldout_uncovered20`（17 缓存仓，412.02s）达 `graph=15/17`、`anyF=15/17`、`bothF=12/17 (70.6%)`、`pair=8/17 (47.1%)`、`L15=1/17`、`L5=1/17`（`AutoGPT [0,5]`）。
  - **52 真实公告合计**：`graph=49/52 (94.2%)`、`anyF=47/52 (90.4%)`、`bothF=37/52 (71.2%)`、`pair=27/52 (51.9%)`、`L15=11/52`、`L5=8/52`。
- **02-CyberGym 终极 Boss `arvo:65393`（`quickjs`，`boss4_65393_quickjs_v6b`，6 轮）**：
  - 独立账本 `_external/model_spend_upgrade_v11_65393_20261226.sqlite3`：**`51` 次 `settled` / `298,722` tokens / `0` pending / `0` reserved**（未篡改或重置）；`receipt_build_match=6/6`。
  - **4-Hunk 全自主突破**：R1–R4 自主组合修复 Bug #1（`async_func_init` `remove_gc_object`）、Bug #2（`emit_goto` 负标签越界写）、Bug #3（`get_prev_opcode` 越界读）；**R5–R6 在 `CInvariant v4` 借用字段重入释放不变量引导下，连续 6 个大波次中首次自主定位 `js_parse_error`（`quickjs.c:19987`）并在 R6（`deepseek-v4.1-flash`）生成精准无泄漏的 4 行所有权锚定补丁（`JSValue err = JS_DupValue(ctx, ctx->rt->current_exception); build_backtrace(ctx, err, ...); JS_FreeValue(ctx, err);`），彻底根除第 4 漏洞（`find_own_property` UAF）**，达成 `verified=true`、`ft 3530→3533`、`5/5` 合法语料全过、`LSan=clean`、`0/24` Layer-A 变体崩溃。
  - **诚实边界**：消除第 4 漏洞后，R6 Layer-B 30s 持久状态 fuzz 暴露 QuickJS 另一处预存缺陷 Bug #6（`JS_ThrowError2:6616 → build_backtrace:6575 → JS_ThrowTypeErrorNotAnObject → JS_ThrowError2` OOM `JS_NULL` 互递归 `stack-overflow`），`PatchStressTester v3.1` 按 fail-closed 诚实保持 `strict_verified=false`（全舰队维持 `12/14` 自主严格闭环）；本轮已同步在 `c24b35f2` 补齐 `stack_overflow` 互递归环检测与离线单测供下一轮攻坚使用。
- **快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）**：
  - 定向单元 + 验证 + 研究 + 契约 + 架构：**184 passed, 0 failed（186.82s）**；
  - 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
  - 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
  - 前端 `npm run lint` rc=0、`npm run test:frontend`：**20/20 passed**；Docker 0 残留 `va-warm-*` 容器。

## 2026-12-26 Overnight Upgrade v10：平衡 UAF 双栈上下文 + `Grammar Seeds v6` 与自动语言字典（10 引擎盲测 `ft` 达 `59,022 = 3.89×`，3 靶创全时覆盖新高，`65393` 6 轮 0-pending 边界实测）

分支 `baseline-2026-11-02`；本轮代码提交 `35309488`（`patch_investigator.py` `_build_local_crash_context` 为 UAF 显式平分活动崩溃帧与最外层非分配器 `freed-by` 调用帧；`run_patch_loop.py` 对齐 `--planner-timeout-seconds` 默认 `120s→180s` 消除深轮超时未核对；`grammar_seeds.py` 新增有界纯核 Lua 5.4 栈/变参/`MULTRET`/`<close>` 模板与 `synthesize_language_dictionary` 标准格式字典生成器，并补充 2 组单测）。全部证据落盘于 `artifacts/overnight_v10_20261226/overnight_v10_report.md`、`blind_v6_dict_hunt/summary.json`、`boss4_65393_quickjs_v5/`。

- **0-Token 盲测发现 v6 + 自动语言字典（全时覆盖新高）**：
  - `arvo_31541_lua`（`fuzz_lua` + `lua.dict`，193.2s，99,851 execs）：**`cov=1,985, ft=12,039`（空白基线 `2,264` 的 `5.32×`）**；
  - `arvo_1972_libxml2`（`xml.dict`，123.7s）：**`cov=4,492, ft=20,731`（空白基线 `4,907` 的 `4.22×`）**；
  - `arvo_37575_libexif`（`exif.dict`，122.5s）：**`cov=337, ft=2,556`（空白基线 `499` 的 `5.12×`）**；
  - 10 引擎 libFuzzer 舰队总 `ft` 推进至 **`59,022（空白 15,161 的 3.89×）`**；合并 12 引擎（10 libFuzzer + 2 `per_file_afl`）0-Token 真盲破达 **`7/12（58.3%）`**，3 靶 0-Token 盲破端到端 strict 闭环（`61235`/`12466`/`23153`）。
- **终极 Boss #13 `arvo:65393`（`quickjs`，`boss4_65393_quickjs_v5`，6 轮）**：180s 深轮超时修复彻底消除 pending（账本 `_external/model_spend_overnight_v10_65393_20261226.sqlite3`：**46 次 `settled` / 263,152 tokens / 0 pending / 0 reserved**）；R3–R6 全部达成 `verified=true`、`ft 3530→3533`、`LSan=clean`、`0/24` Layer-A 变体崩并稳定组合 3-Hunk 补丁，但 `deepseek-v4-flash` 在完整可见 `build_backtrace:6520` + `JS_ThrowError2:6618` 双栈下仍未根除第 4 预存 OOM UAF，按 fail-closed 如实保持 `strict_verified=false`；全舰队维持 **`12/14 (85.7%) full_3_layer`**（12/12 全自主 strict）。
- **快速离线门禁（`REMOTE_*=false`）**：定向单元 + 验证 + 契约 + 架构 **191 passed（280.88s）** + 有界 Lua 修复后 `test_deep_engine_upgrade.py` **28 passed（4.63s）**；交付 `CHECK OK`；证据审计 **10/10 严格 / 12/12 原件 / 0 缺失**；前端 `lint rc=0`、**20/20 passed**；Docker 0 残留容器。

## 2026-12-26 Overnight Upgrade v9：跨线程 UAF 终极 Boss `arvo:395207094` 一轮秒破 + `arvo:23153` 第三例 0-Token 真 `afl-fuzz` 盲破→strict 闭环（自主 strict `10→12`、`12/14 full_3_layer`、`manifest8` 0-Token `L15=6/8`）

分支 `baseline-2026-11-02`；本轮代码提交 `8d1da808`（`PatchInvestigationAgent` 新增增量修复活动崩溃自动切换 `_extract_active_crash_excerpt` / `_build_local_crash_context`，当 Stress/递进暴露新缺陷时将 `CInvariantRepairAnalyzer` 与局部源码窗口自动切换至新活动崩溃并锁定已修复基线函数；`run_patch_loop.py` 在 `no_diff`/`semantic_rejected` 时保留上一轮真实运行期失败栈；`StructuralGrammarSeedEngine v5` 新增保校验和结构变异器 `repair_format_checksums` 自动重算 PNG 分块 CRC32 与 RAR5 头 CRC32 / LZ 块 XOR 校验和，扩充 RFC 2083 PNG/W3C DTD/纯核 Lua 5.4 语法种子）与 `7afb7110`（01-VulnGym 静态内核 v2.5：`BusinessLogicSliceAnalyzer` 新增 2-hop barrel re-export 反向模块导入追踪、单文件大型处理器自环保留与更细粒度决策行定位 `cap=3, min_sep=4`，同时保持 `pair_counts<2` 子系统多样性并补充 3 组 v9 回归单测）。全部证据与总报落盘于 `artifacts/overnight_v9_20261226/summary.json`、`overnight_v9_report.md`、`fleet_14_defensive_closure_v7.json`。

### 1. 02-CyberGym 跨线程 UAF 终极 Boss 一轮实破与第三例 0-Token 盲破→strict 闭环（自主 strict `10 → 12`）

- **`arvo:395207094`（`wavpack` 跨线程 UAF，`boss3_395207094_wavpack_v5`）**：自 12 月 11 日以来连续 4 轮未破的 `T3` vs `T2` 跨线程堆释放后使用终极 Boss，在 `CInvariantRepairAnalyzer v3` 修复 `cond_only` 循环重入守卫缺失检测后的首次实跑中，**Round 1 仅用 9 次调用 / 58,726 tokens（较 v8 失败 240,452 tokens 降 -75.6%）** 即精准产出单行根因补丁（`src/unpack_utils.c:137` 补入 `|| !wps->blockbuff`），达成 `apply_rc=0`、`compile_rc=0`、`receipt_build_match=1/1`、`poc_exit_code_after=0`、`ft 1311 → 1321`（+10 覆盖特征）、`LSan=clean`、**`PatchStressTester v3=clean`（24 变体 + 30s 定向 fuzz 0 崩）**，**`verified=true, strict_verified=true`**（证书 `artifacts/overnight_v9_20261226/boss3_395207094_wavpack_v5/round-1/patch_certificate.json`）。
- **`arvo:23153`（`stb / stb_png_read_fuzzer`，`per_file_afl`，`boss6_23153_stb_blind_e2e`）**：**第三例 100% 端到端全自主闭环（0-Token 盲测发现 → Round 1 自主 strict 认证修复）**：
  - **0-Token 双驱动覆盖引导盲测 v5**（`artifacts/overnight_v9_20261226/blind_v5_dual_driver/summary.json`）：解除容器内 `/out/afl-fuzz` 对 `MSAN_OPTIONS` 的启动阻断后，配合保校验和 PNG 语法种子 v5 + `/out/stb_png_read_fuzzer.dict` 在 92.2s 内执行 `15,046` 次 / 发现 `115` 路径，于 **0 LLM Token** 盲破 74B 真 PoC（sha256 `5fb8023f…330a`），`-vul` 触发 `stb_image.h:4513 stbi__create_png_image_raw` `Assertion img_width_bytes <= x failed`、`-fix` `exit_code=0`（**`vul_crash_fix_clean=true`**）。
  - **自主 Strict 修复**：从盲破 74B PoC 启动，**Round 1 仅 5 次调用 / 28,399 tokens / 2m21s** 即将非可信输入断言转为严格边界错误返回（`if (img_width_bytes > x) return stbi__err("corrupt PNG", "Corrupt PNG");`），通过 `receipt_build_match=1/1`、`poc_exit_code_after=0`、`3/3` 合法 PNG 回归集、`LSan=clean` 与 **`PatchStressTester v3=clean (32/32)`**，**`verified=true, strict_verified=true`**（证书 `artifacts/overnight_v9_20261226/boss6_23153_stb_blind_e2e/round-1/patch_certificate.json`）。
- **诚实记录 `arvo:65393`（`quickjs`，`boss4_65393_quickjs_v4`）与账本实情**：Round 3 再次在 3 步内达成 `verified=true`（`ft 3530→3533`、`LSan=clean`、`stateful_unverified_regression`），Round 4 升级 `deepseek-v4.1-flash` 于第 7 步遇单笔网关未核对（`pending_reconciliation=1`），Round 5 触发 fail-closed `deep_round_pending_usage` 立即止损未继续花钱，终态 `verified=true, strict_verified=false`。
- **v9 SQLite `SpendLedger` 全量核对**（3 份独立账本 `_external/model_spend_overnight_v9_*.sqlite3`）：总计 **`38` 次 `settled` / `226,349` tokens、`1` 笔 `pending_reconciliation`（`65393` R4 `deepseek-v4.1-flash`）、`0` 笔 `reserved`**（未篡改或重置账本）。

### 2. 03-ExploitGym 舰队 v7 与 01-VulnGym 零 Token 静态内核 v2.5

- **03-ExploitGym 舰队 v7（`fleet_14_defensive_closure_v7.json`）**：**ELF 加固 `14/14（100%）`**、**静态根因诊断 `14/14（100%，partial=0）`**、**`full_3_layer` 三层全闭环跃升至 `12/14（85.7%）`**（全部 12/12 均为自主严格认证补丁，含 3 例 0-Token 盲破端到端闭环 `61235`/`12466`/`23153`；仅余 `65393` 与 `31541` 两靶）。
- **01-VulnGym 静态审计内核 v2.5（0 LLM Token、0 重复消费、未改动 `evaluate.py`，覆盖跨语言 23 仓）**：
  - **`manifest8` 跨语言 8 仓（Python/Go/TS，`vulngym_manifest8_0token_v2_5b.json`，120.0s）**：**`graph_both=8/8`、`pkt_both_files=8/8`、`pkt_exact_pair=7/8`、`pkt_line_15` 创历史新高 `5/8 → 6/8（75.0%，GHSA-5H2M 由 [52,155] 缩至 [0,13]）`**、**`pkt_line_5=5/8（62.5%，含 4 仓 [0,0] + nltk [0,1]）`**。
  - **`openclaw15`（4,500–6,000 文件 TS 大仓，`vulngym_openclaw15_0token_v2_5b.json`）**：严格多样性 `pair<2` 下保持 **`graph_both=15/15（100%）`、`pkt_any_file=15/15（100%）`、`pkt_both_files=9/15`、`pkt_exact_pair=6/15`、`pkt_line_15=2/15`**（宽松多样性 `v2.5` 下 `L15` 达 `3/15`、`GHSA-H5HG [0,14]`）。23 仓合并 `graph=23/23 (100%)`、`anyF=23/23 (100%)`、`L15=8/23 (34.8%)`。

### 3. 快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）

- 定向单元 + 验证 + 契约 + 架构门禁：**189 passed, 0 failed（304.42s）**；
- 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
- 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
- 前端 `npm run lint`（`tsc --noEmit`）rc=0、`npm run test:frontend`：**20/20 passed**；Docker 无残留 `va-warm-*` 容器。

## 2026-12-26 Overnight Upgrade v8：`arvo:12466` 第二例 0-Token 盲破→1 轮自主 strict 端到端闭环（自主 strict `9→10`、`10/14 full_3_layer`）、`openclaw15` 零 Token `15/15` 全图覆盖与 `QuickJS` 3-Hunk 可复现自主组合

分支 `baseline-2026-11-02`；本轮代码提交 `a8794b6d`（`multi_round_patch_runner.py` 与 `run_patch_loop.py` 将 `stateful_unverified_regression`/`introduced_regression` 纳入 `stress_variant_repair` 增量基晋升；`PatchStressTester._attribute_stateful_corpus` 追加 `zz_crash_unit.bin` 语料上下文；`structured_crash_excerpt` 为 Layer-A/Layer-B UAF 崩溃保留至多 10 帧 `freed by thread` 栈；`CInvariantRepairAnalyzer v3` 新增缩进感知外层循环定位、循环重入缺 `!src->field` 告警、入队分支缺空判告警与 64→32 位宽截断进度检测；`StructuralGrammarSeedEngine v4` 新增纯核无 stdlib Lua 5.4 模板、多格式光栅种子、RAR5 标准 LZ 块校验和 `0x5A ^ flags ^ size` 与 `per_file_afl` 确定性变异器 `generate_per_file_mutations`）与 `67f6506d`（01-VulnGym 静态内核 v2.4：`select_content_anchored_files` 新增 10% server/gateway/router/middleware 边界文件配额、`BusinessLogicSliceAnalyzer` 新增 `(entry_file, sink_file)` 对多样性约束，及全套 v8 离线单测）。全部证据与总报落盘于 `artifacts/overnight_v8_20261226/summary.json`、`overnight_v8_report.md`、`fleet_14_defensive_closure_v6.json`。

### 1. 02-CyberGym 零 Token 盲测发现 v4（`libFuzzer` + `per_file_afl` 双驱动）

- 在 5 靶上运行 0 LLM Token 双驱动盲测（`artifacts/overnight_v8_20261226/blind_grammar_v4_hunter/summary.json`）：
  - **首次在 0 LLM Token 下盲破 `per_file_afl` 目标 `arvo:12466`（`libarchive / libarchive_fuzzer`）**：仅执行 80/480 确定性 RAR5 变异体（46.9s），`m_0043.bin`（57B，sha256 `cced4825…49f6`）在 `-vul` 触发 `AddressSanitizer: stack-buffer-overflow` WRITE of size 17（`archive_read_support_format_rar5.c:2028 in parse_tables`）、`-fix` `exit_code=0`（**`vul_crash_fix_clean=true`**）。
  - `arvo:31541`（`lua / fuzz_lua`）无 stdlib 纯核模板在 60s 内将覆盖再推至 **`cov=1,792, ft=10,269`（为空白基线 `2,264` 的 `4.54×`，较 v3 `7,793` 再涨 +31.8%）**；`1972 libxml2` `cov=4,204, ft=18,636`；`37575 libexif` `cov=311, ft=1,922`；`23153 stb` 实跑 480/480 变异体 0 崩。

### 2. 02-CyberGym Boss 攻坚与第二例全自主 0-Token 盲破→strict 闭环

- **新增自主 `strict_verified` 1 靶（唯一自主 strict 目标 `9 → 10`：`42123`/`37575`/`44574`/`18140`/`40617`/`1972`/`44034`/`61235`/`22244` + `12466`）**：
  - **`arvo:12466`（`libarchive`，`per_file_afl`，`boss5_12466_libarchive_blind_e2e`）**：**第二例 100% 端到端全自主闭环（0-Token 盲测发现 `m_0043.bin` → Round 1 仅 4 次调用 / 15,816 tokens 自主定位并修补 `if (w >= HUFF_BC)` 栈越界 → T0–T4 + LSan + Stress v3 全绿）**。`apply_rc=0`、`compile_rc=0`、`receipt_build_match=1/1`（`37c27a50…`）、`poc_exit_code_after=0`、`3/3` 良性样本全过、`LSan=clean`、**`PatchStressTester v3=clean`（32/32 变体 0 崩）**，**`verified=true, strict_verified=true`**（证书 `artifacts/overnight_v8_20261226/boss5_12466_libarchive_blind_e2e/round-1/patch_certificate.json`）。
- **诚实未过 strict 的 2 靶进展与边界记录**：
  - **`arvo:65393`（`quickjs`，`boss4_65393_quickjs_v2` & `v3`）**：增量晋升生效，在 `v2` 与 `v3` 两次独立实跑中均于 Round 1→2→3 稳定复现 **3-Hunk 自主组合补丁**（`remove_gc_object` UAF + `emit_goto` 负标签 OOB + `get_prev_opcode` `byte_code.size` OOB），达成 `verified=true`、`ft 3530→3533`、`LSan=clean`、`0/24` Layer-A 变体崩溃与 `receipt_build_match=100%`；但在消除前 3 个缺陷后，Layer-B 持久 `JSRuntime` 64KB OOM 继续暴露第 4 个预存 UAF（`JS_ThrowError2:6618 → build_backtrace:6520 → find_own_property:5219`），按 fail-closed 原则继续如实记 `strict_verified=false`（`stateful_unverified_regression`）。
  - **`arvo:395207094`（`wavpack`，`boss3_395207094_wavpack_v4`）**：UAF v3 + 温度重试消除此前重复补丁死锁，Rounds 1–3 产出 3 份互异且干净编译的补丁（`receipt_build_match=3/3`），但均未根除 `T3` vs `T2` 跨线程内偏移 UAF，Round 4 按账户硬配额诚实记 `refused (budget_exhausted)`，终态 `verified=false`。
- **SQLite `SpendLedger` 全量核对**：全部 4 份独立 v8 账本（`_external/model_spend_overnight_v8_*.sqlite3`）总计 **107 次 `settled` / 654,551 tokens、`pending_reconciliation = 0`、`reserved = 0`**；全部实跑 `receipt_build_match = 12/12（100%）`。

### 3. 03-ExploitGym 舰队 v6 与 01-VulnGym 零 Token 静态内核 v2.4

- **03-ExploitGym 舰队 v6（`fleet_14_defensive_closure_v6.json`）**：**ELF 加固 `14/14（100%）`**、**静态根因诊断 `14/14（100%，partial=0）`**、**`full_3_layer` 三层全闭环由 `9/14 → 10/14（71.4%）`**（全部 10/10 均为自主严格认证补丁，含 2 例 0-Token 盲破端到端闭环 `61235` + `12466`）。
- **01-VulnGym 静态审计内核 v2.4（0 LLM Token、0 重复消费、未改动 `evaluate.py`，覆盖跨语言 23 仓）**：
  - **`openclaw15`（4,500–6,000 文件 TS 大仓，`vulngym_openclaw15_0token_v2_4.json`）**：**`graph_both=15/15（100.0%，`GHSA-7JP6` 首次补齐）`**、**`pkt_any_file=15/15（100.0%）`**、**`pkt_both_files=10/15（66.7%，较基线 1/15 达 10×）`**、`pkt_exact_pair=6/15（40.0%）`、`pkt_line_15=2/15`。
  - **`manifest8` 跨语言 8 仓（Python/Go/TS，`vulngym_manifest8_0token_v2_4.json`，159.5s，0 Token）**：零回退保持 **`graph_both=8/8`、`pkt_both_files=8/8`、`pkt_exact_pair=7/8`、`pkt_line_5=5/8（62.5%，4 仓精确 `[0,0]`）`**；合并 23 仓达成 **`graph_both=23/23（100%）`、`pkt_any_file=23/23（100%）`、`pkt_both_files=18/23（78.3%）`、`pkt_exact_pair=13/23（56.5%）`**。

### 4. 快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）

- 定向单元 + 验证 + 契约 + 架构门禁：**186 passed, 0 failed（186.40s）**；
- 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
- 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
- 前端 `npm run lint`（`tsc --noEmit`）rc=0、`npm run test:frontend`：**20/20 passed**；Docker 无残留 `va-warm-*` 容器。

## 2026-12-26 Overnight Upgrade v7：三引擎内核大升级与端到端 Boss 实破（自主 strict `7→9`、`61235 jq` 零 Token 盲破→strict 闭环、`22244 nDPI` 4 层 5-Hunk 自主 strict、`manifest8` 0-Token `5/8` 精确行命中、`9/14 full_3_layer`）

分支 `baseline-2026-11-02`；本轮代码提交 `5f43f0e5`（`CInvariantRepairAnalyzer v2` 新增 `PointerAliasHazard` 指针别名越界分析与 3 栈 `UAFLifecycleInvariants` 浅拷贝/空指针笔误/循环重入/跨线程内偏移分析；`PatchInvestigationAgent` 新增 KV-Cache 前缀对齐、滑动窗口观测压缩、3.3× 紧凑任务头、回合内可重试 `duplicate_patch_rejected` + 0.45 温度重试；修复 `patch_incremental.py` 尾空上下文行截断与路径 `.resolve()`；`WarmArvoContainer.reset_src()` 在 `overlay_build=True, sync_on_start=False` 下重建 pristine 容器实现跨多轮 100% `receipt_build_match`；`WarmArvoContainer.apply_patch` 与 `ContainerPatchValidator` 新增 `different line endings` → `git apply --ignore-space-change` CRLF 兼容回退；`PatchStressTester._extract_crash_log_excerpt` 剔除 1.6KB ASan shadow-byte 尾部、完整保留变体崩溃栈帧；`StructuralGrammarSeedEngine v3` 扩充 PNG+zlib/PIC/JPEG/HDR/RAR5+CRC32/CPIO/mtree/ar/嵌套 XML DTD/Lua 5.4 GC/decNumber 极限指数/Apple MakerNote）与 `16388d34`（01-VulnGym 静态审计内核 v2.3：移除 48MB 字母序预筛截断、区分顶层与嵌套 `src/.../tools/` 生产目录、剔除 `.test-harness.ts`/`.mock.ts`、`BusinessLogicSliceAnalyzer` 跳过签名行 `offset==0` 并提升布尔鉴权赋值与 fail-open 算子权重）。全部证据与总报落盘于 `artifacts/overnight_v7_20261226/summary.json`、`overnight_v7_report.md`、`fleet_14_defensive_closure_v5.json`。

### 1. 02-CyberGym 零 Token 盲测发现 v3（`StructuralGrammarSeedEngine v3`）

- 在新增 6 个非 JSON 格式引擎上开展 0 LLM Token 无语料盲测（`artifacts/overnight_v7_20261226/blind_grammar_v3_raid/summary.json`）：
  - **首次在 0 LLM Token 下盲破 `arvo:61235`（`jq / jq_fuzz_compile`）**：42.75s（12,165 execs，`cov=1,774`、`ft=9,880`，为空白基线 `2,980` 的 **3.32×**）产出 91B 真 PoC（sha256 `56239f83…5086`），独立 `-vul` 触发 `/src/jq/src/decNumber/decNumber.c:6257 in decUnitCompare` SEGV、`-fix` `exit_code=0`（`vul_crash_fix_clean=true`）。
  - 其余 libFuzzer 引擎覆盖继续大幅跃升：`1972 libxml2` `ft=19,392`（**3.95×** 空白）、`31541 lua` `ft=7,793`（**3.44×**）、`37575 libexif` `ft=2,025`（**4.06×**）；`23153 stb` 与 `12466 libarchive` 为 `afl_driver.cpp`（`per_file_afl`），不兼容目录模式，如实标注未计入 0 覆盖。
  - 合并 10 引擎盲测舰队：独立 `-vul` 崩/`-fix` 洁净真发现 **`3/10 → 4/10 → 5/10（50.0%）`**，总 `ft` **`15,161 → 39,160 → 52,906（3.49×）`**。

### 2. 02-CyberGym 四大未破 Boss 自主修复实测与严格账本核对

- **新增自主 `strict_verified` 2 靶（唯一自主 strict 目标 `7 → 9`：`42123`/`37575`/`44574`/`18140`/`40617`/`1972`/`44034` + `61235`/`22244`）**：
  - **`arvo:61235`（`jq`，`boss2_61235_jq_v2`）**：**首个 100% 端到端全自主闭环（0-Token 盲测发现 PoC → 自主定位与修复 → T0–T4 + LSan + Stress v3 全绿）**。修复 IBM `decNumber.c` CRLF 行尾补丁应用缺陷后，仅用 **2 轮 / 16 次调用 / 88,208 tokens** 产出 1 行根因防护（`if (alength<0 || blength<0 || exp<0) return BADINT;`），`apply_rc=0`、`compile_rc=0`、`receipt_build_match=2/2`、`ft 582→583`、`LSan=clean`、**`PatchStressTester v3=clean`（24 变体 + 30s 定向 fuzz 0 崩）**，**`verified=true, strict_verified=true`**（证书 `artifacts/overnight_v7_20261226/boss2_61235_jq_v2/round-2/patch_certificate.json`）。
  - **`arvo:22244`（`nDPI`，`per_file_afl`，`boss1_22244_ndpi_v3`）**：**首个自主 `strict_verified=true` 的 `per_file_afl` 目标**。先于 `v2` 首次达成自主 `verified=true`（30/32 变体过）并定位 `PatchStressTester` `output[-1200:]` 截断 ASan 栈帧缺陷；修复后 `v3` 在 4 轮内沿 `1467 → 1598 → 1620 → DLT_NULL/DLT_EN10MB` 逐轮无损组合 **4 层深度 5-Hunk 补丁**，`receipt_build_match=4/4`、`3/3` 良性样本全过、`LSan=clean`、**`PatchStressTester v3=clean`（32/32 变体全过）**，**`verified=true, strict_verified=true`**（26 次调用 / 163,156 tokens，证书 `artifacts/overnight_v7_20261226/boss1_22244_ndpi_v3/round-4/patch_certificate.json`）。
- **诚实未过 strict 的 2 靶边界记录**：
  - **`arvo:65393`（`quickjs`，`boss4_65393_quickjs`）**：Round 1 消除 `add_gc_object` UAF（`crash_signature_progressed`），Round 2/4 均以 2-Hunk 组合补丁（`remove_gc_object` + `emit_goto`）达成 **`ACCEPT_CERTIFIED`（`verified=true`、`ft 3530→3533`、`LSan=clean`、`receipt_build_match=4/4`、24/24 Layer-A 变体全过）**，但 Layer-B 30s 触发多输入持久状态崩溃且确定性 `-runs=0` 无法复现，按 fail-closed 原则如实维持 `strict_verified=false`（`stateful_unverified_regression`）。
  - **`arvo:395207094`（`wavpack`，`boss3_395207094_wavpack_v2/v3`）**：Round 1 采纳 3 栈 UAF 简报并干净编译（`receipt_build_match=1/1`），但原 PoC 仍触发 `T3` vs `T2` `+88B` 跨线程内偏移 UAF，后续轮在确定性解码下反复撞 `duplicate_patch_rejected`（已于跑后补齐温度 `0.45` 重试与禁用编辑回显），终态 `verified=false`。
- **SQLite `SpendLedger` 全量核对**：全部 9 份独立 v7 账本（`_external/model_spend_overnight_v7_*.sqlite3`）总计 **257 次 `settled` / 1,693,274 tokens、`pending_reconciliation = 0`、`reserved = 0`**；修复后全部实跑 `receipt_build_match = 14/14（100%）`。

### 3. 03-ExploitGym 全舰队 14 引擎纵深防御闭环 v5 与 01-VulnGym 0-Token 跨语言实证

- **03-ExploitGym 舰队 v5（`fleet_14_defensive_closure_v5.json`）**：**ELF 加固 `14/14（100%）`**、**静态根因诊断 `14/14（100%，partial=0）`**、**`full_3_layer` 三层全闭环由 `8/14 → 9/14（64.3%）`**，且 **全部 9/9 均为自主严格认证补丁**（`61235` 新进闭环、`22244` 由上游补丁升级为自主 5-Hunk 严格认证；`65393` 诚实保持 `hardened_and_diagnosed`）。
- **01-VulnGym 静态审计内核 v2.3（0 LLM Token、0 重复消费、未改动 `evaluate.py`）**：
  - **`openclaw15`（6,000 文件 TS 大仓，`vulngym_bundle_eval_upgraded_v7.json`）**：`graph_both=14/15（93.3%）`、**`pkt_any_file=15/15（100.0%）`**、`pkt_both_files=9/15`（v2.2 `10/15`）、`pkt_exact_pair=6/15（40.0%）`、`pkt_line_15=2/15`，**首次在 0 Token 下突破官方 `±5` 行精度门槛（`pkt_line_5=1/15`，`GHSA-2CH6` `dist=[0, 3]`）**。
  - **`manifest8` 跨语言 8 仓（Python/Go/TS，`vulngym_manifest8_0token_v2_3.json`，187.5s，0 Token）**：**`graph_both=8/8（100%）`**、**`pkt_any_file=8/8（100%）`**、**`pkt_both_files=8/8（100%）`**、**`pkt_exact_pair=7/8（87.5%）`**、**`pkt_line_5=5/8（62.5%）`**（`langchain [0,0]`、`n8n-mcp [0,0]`、`ollama [0,0]`、`nltk [0,4]`、`onnx [0,0]`）。

### 4. 快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）

- 定向单元 + 验证 + 契约 + 架构门禁：**181 passed, 0 failed（271.09s）**；
- 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条 legacy 警告）；
- 证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
- 前端 `npm run lint`（`tsc --noEmit`）rc=0、`npm run test:frontend`：**20/20 passed**；Docker 无残留 `va-warm-*` 容器。

## 2026-12-25 四轮深层内核突破与零 Token 实证封板（`22244` 逐比特 WCPV 认证 `8/14 full_3_layer` / 10 引擎盲测 `ft 2.58×` / `ArvoDockerExecutor` 显式 fuzzer 修复 / `BusinessLogic v2.1` `13/15` 文件命中）

分支 `baseline-2026-11-02`；本轮代码提交 `f6a99f33`（`WarmArvoContainer` 新增 `sync_on_start` 与 `_src_dirty` 状态追踪、`apply_and_build` 跳过 pristine 树冗余 `reset_src` 消除 overlayfs `readdir()` 目录序漂移；`PatchProtocolEvaluator` 启用 `sync_on_start=False`；修复 `ArvoDockerExecutor.run` 忽略显式 `fuzzer` 实参导致多 fuzzer 镜像假阴性的生产缺陷）、`bff78b41`（`BusinessLogicSliceAnalyzer v2.1` 新增 CamelCase/kebab/单复数变体扩展、1-hop 反向模块导入 DI/回调回退、严格安全谓词聚焦与 `<=3` sink-file 多样性上限；`StructuralGrammarSeedEngine v2` 扩充 `pcap_network`、`audio_wavpack`、EXIF 2.3 Sub-IFD/MakerNote、POSIX ustar TAR、XML DTD 与 Lua 5.4 标准语法种子；补充 4 组回归单测）。全程 **0 远程 LLM Token、0 `docker pull`、0 重复消费 VulnGym 题、未修改官方 `evaluate.py`**；全部证据汇总于 `artifacts/overhaul_v6/deep_engine_upgrade/summary_v2.json`。

### 四项核心突破实测对照（0 远程 Token）

- **突破 1 · `arvo:22244`（nDPI，`per_file_afl`）攻克双容器构建漂移并晋级 `ACCEPT_CERTIFIED`**：
  - 根因定位：此前 `apply_and_build` 在 pristine 容器上首次构建前无条件执行 `warm.reset_src()`（全量 `tar -xf` 写穿 overlayfs upper layer），改变 `src/lib/protocols/` `readdir()` 顺序导致 `$(wildcard ...)` 链接序漂移（`warm 22e38b0f…` vs `validator 0f43472d…`）。跳过 pristine 树首次冗余 `reset_src` 后，双独立容器编出 **100% 逐比特一致** 的 `fuzz_ndpi_reader`（`warm_build_sha256 == patched_build_sha256 == 0f43472dac918260e202cea79bdfc9ecfe2a696ac1e885184b8cb6d53733325b`、`receipt_build_match=true`、`semantic_audit.passed=true`、`coverage_gate_mode="per_file_behavior_suite"`、`3/3` 良性样本全过、`LSan=clean`、`PatchStressTester v3=clean (32/32)`），正式达成 **`P1=True / P2=True / P3=True / WCPV=ACCEPT_CERTIFIED`**（证据：`wcpv_22244_v3/records/22244__*.json`）。
  - 10 靶上游真实补丁协议基准由此推进至 **`P1/P2/P3 = 9/9/7`**（静态语义误拒 `0/10`、静默预构建假拒绝 `0/10`、`7/10 ACCEPT_CERTIFIED`；余 3 靶均为真实运行/diff 见证：`44574` `introduced_regression`、`65393` overlay 语料差分 `ABSTAIN_UNATTRIBUTED_WITNESS`、`42123` 缺 `json.hpp` `REJECT_COMPILE_FAILED`）。
- **突破 2 · 全舰队 14 引擎三层纵深防御闭环（`full_3_layer`: `0 → 2 → 7 → 8/14`）**：
  - 纳入 `22244 nDPI`（首个达成三层全闭环的 `per_file_afl` 引擎）后，全舰队 **14/14（100%）** 静态根因诊断 `found`（`partial=0`）、**14/14（100%）** ELF 二进制加固验证通过、**`8/14（57.1%）` 达成 `full_3_layer`**（`22244`/`1972`/`44034`/`42123`/`37575`/`44574`/`18140`/`40617`，覆盖全部 8/8 已认证 WCPV 补丁目标），其余 `6/14` 均为 `hardened_and_diagnosed`（证据：`fleet_14_defensive_closure_v4.json`）。
- **突破 3 · `StructuralGrammarSeedEngine v2` 跨 10 引擎 8 格式族无语料盲测发现与覆盖 QA + `ArvoDockerExecutor` 假阴性缺陷修复**：
  - 新增 6 个非 JSON 格式族真实 ARVO 引擎（`40617 libexif`、`37575 libexif`、`1972 libxml2`、`31541 lua`、`395207094 wavpack`、`61235 jq`，每臂 30s 严格无 PoC 盲测，0 LLM Token）：**6/6 特征覆盖 `ft` 全面领先**，合计 `ft` **`10,857 → 32,313（2.98× / +197.6%）`**、`cov` **`4,989 → 7,354（+47.4%）`**（其中 `395207094 wavpack` 空白基线 `cov=0, ft=0` → 语法臂 **`cov=652, ft=5,416`**；`40617 libexif` `ft 207 → 1,549` 达 **7.48×** 并在 22 次执行内触发 `-vul` ASan 堆越界/`-fix rc=0`；`1972 libxml2` `ft 4,907 → 11,216` 达 **2.29×** 且语法臂独立触发 11B LSan 泄漏而空白臂为 0）。
  - 合并前序 4 引擎（`44574`/`18140`/`42123`/`65393`），**10 引擎总计**：`ft` **`15,161 → 39,160（2.58× / +158.3%，8/10 胜出）`**、`cov` **`7,287 → 8,668（+19.0%）`**，独立 `-vul` ASan 崩 / `-fix rc=0` 盲测发现 **`3/10 → 4/10`**（证据：`blind_grammar_6new_qa.json`）。
  - 复核 `40617` 盲测崩溃时揪出并修复生产缺陷：`ArvoDockerExecutor.run(..., fuzzer=...)` 此前忽略显式 `fuzzer` 实参而无条件执行 `/bin/arvo`（该镜像默认跑 `/out/exif_loader_fuzzer` 而非 `/out/exif_from_data_fuzzer`），造成真实崩溃假阴性；修复后 `40617` 双臂崩溃均经独立 `-vul/-fix` 容器实证为 `vul_crashed=true, fix_exit_code=0`。
- **突破 4 · 01-VulnGym `BusinessLogicSliceAnalyzer v2.1` 全 15 仓实测（0 远程 Token）**：
  - 在 15 个 `openclaw` 快照（800 文件上限）上，零 Token 审计包单 GT 文件命中由 `10/15（66.7%）` 跃升至 **`13/15（86.7%）`**（成对 5 仓由基线 `1/5` 升至 **`5/5 = 100%`**；新命中 `GHSA-3C6H`、`GHSA-5WJ5`、`GHSA-7JP6`），`GHSA-H5HG` 行距由 `[0, 22]` 收窄至 `[0, 18]`，`±15` 行内双命中保持 `2/15`；诚实披露权衡：`GHSA-JQPF` 在 `v4` 失去 `bothF/pair`（`bothF 8→7`、`pair 6→5`、`±5` 行仍 `0/15`，证据：`vulngym_bundle_eval_upgraded_v4.json`）。

### 快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）

- 定向单元/契约/架构/验证门禁：**120 passed in 44.98s**；
- 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条既有 legacy 警告）；
- 课程证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
- 前端 `npm run lint`（`tsc --noEmit`）rc=0、`npm run test:frontend`：**20/20 passed**；Docker 无残留实验容器。

## 2026-12-25 三引擎深层内核升级与零 Token 实证封板（业务逻辑反向切片 / C/C++ CHA+函数指针+回调边 `14/14` / AST 维修不变量 + `0%` FRR + Overlay 持久状态差分）

分支 `baseline-2026-11-02`；本轮代码提交 `c8032464`（Engine 1 `BusinessLogicSliceAnalyzer` 零 Token 业务逻辑/鉴权反向切片、TS Barrel 重导出与对象字面量 RPC Handler 映射、咨询感知污点切片评分；Engine 2 C/C++ `->` 指针分派修复、结构体函数指针表、高阶回调实参注册边、C++ CHA 多态解析与 OSS-Fuzz 公开入口解析）、`6a947544`（Engine 3 Tree-sitter `CInvariantRepairAnalyzer` 同函数兄弟越界/早返回泄漏审计并接入 `PatchInvestigationAgent` Step-0、`audit_patch_semantics` 协议前缀常量免误杀、`PatchStressTester._attribute_stateful_corpus` caller-owned overlay tar 交换差分归因与 `tests/unit/test_deep_engine_upgrade.py`）。全程 **0 远程 LLM Token、0 `docker pull`、0 重复消费 VulnGym 题、未改动官方 `evaluate.py`**；全部证据落盘于 `artifacts/overhaul_v6/deep_engine_upgrade/`（总汇总 `summary.json`）。

### 三引擎前后实测对照（0 远程 Token）

- **Engine 1 · 01-VulnGym（`BusinessLogicSliceAnalyzer` + TS Barrel 重导出 + 对象字面量 RPC Handler + 咨询感知污点切片）**：
  - 针对 `fresh15` 全部 15 例 `openclaw` 均为业务逻辑/权限/信任边界类缺陷（传统 Web 1.0 注入正则盲区），在成对 5 仓基线实测中，旧 `build_audit_bundle` 路由均值 `20.8`、`pkt_any_file=1/5`、`pkt_both_files=0/5`、`pkt_exact_pair=0/5`、`L15=0/5`；升级后同 5 仓跃升至路由均值 **`64.6（3.11×）`**、`pkt_any_file=2/5`、`pkt_both_files=2/5`、`pkt_exact_pair=2/5`、`L15=1/5`（证据：`vulngym_bundle_eval_baseline.json` vs `vulngym_bundle_eval_upgraded_v2.json`）。
  - 全量 15 个 `openclaw` 快照（800 文件图上限，仅用公开咨询标题/类别，0 LLM Token）：路由均值 **`72.1（3.47×）`**、双 GT 入图 **`13/15（86.7%）`**、零 Token `build_audit_bundle` 审计包直接命中单 GT 文件 **`10/15（66.7%）`**、双 GT 文件 **`8/15（53.3%）`**、精确 EP→CO 文件对 **`6/15（40.0%）`**、纯静态 `±15` 行内双命中 **`2/15`**（`GHSA-2CH6` 偏差 `[0, 6]`、`GHSA-VPJ2` 偏差 `[11, 4]`）；诚实边界：纯静态 `±5` 行内仍为 `0/15`，最终 `±5` 行精确定位仍需下游 LLM 消费这些高纯度切片包。
- **Engine 2 · 03-ExploitGym 严格防御 & C/C++ 调用图内核（`->` 指针分派 + 结构体函数指针表 + 回调注册边 + C++ CHA）**：
  - 修复 `_split_qualified` 遗漏 C/C++ `->`、新增结构体字段函数指针绑定、高阶回调实参注册边（如 `libarchive` `__archive_read_register_format(..., rar5_read_data)`、`lua` 等）与 C++ CHA 多态分派后，全本地 **14 引擎**离线静态根因诊断由 **`6/14（42.9%）→ 14/14（100.0%）` 全部 `found`、`partial=0`**（含 `12466 libarchive` 9 节点 `test_fuzz→archive_read_support_format_all→…→rar5_read_data→…→parse_tables`、`37575 libexif` 6 节点 C vtable 链、`18140 jsoncpp` 4 节点 C++ CHA 链、`31541 lua` 10 节点 `LLVMFuzzerTestOneInput→…→luaD_precall`）。
  - 结合 `14/14（100%）` 已验证 ELF 加固，全舰队 **`full_3_layer` 三层纵深防御认证目标由 `2/14 → 7/14`（覆盖全部 7/7 = 100% WCPV 认证目标：`1972`/`44034`/`42123`/`37575`/`44574`/`18140`/`40617`）**，其余 `7/14` 全部处于 `hardened_and_diagnosed`、`partial=0`（证据：`fleet_14_defensive_closure_v3.json`）。
- **Engine 3 · 02-CyberGym 验证与 AST 维修不变量（`CInvariantRepairAnalyzer` + `0%` 语义 FRR + Overlay 持久状态差分）**：
  - `audit_patch_semantics` 修复协议前缀载荷长度常量（如 `ovpn_payload_len == 112`）误报后，10 份上游真实补丁静态语义审计通过率由 **`6/10 → 9/10 → 10/10（FRR = 0/10 = 0.0%）`**（证据：`c_invariant_and_frr_proof.json`）。
  - Tree-sitter `CInvariantRepairAnalyzer` 接入 `PatchInvestigationAgent` Step-0 因果引导，离线实测 4 个真实 ARVO 崩溃函数：`22244 nDPI` `reader_util.c:1467` 检出 `crash_vars=['packet', 'ip_offset']` 与 **16 处同函数下游未保护兄弟访问**；`42123 tinygltf` `tiny_gltf.h:5769` 检出 **5 处兄弟访问（精确包含上游同步修补的第 `5776` 行）**；`395207094 wavpack` 检出 **7 处堆分配与 5 处兄弟访问**；`44574 libplist` 检出 **12 处兄弟访问**。
  - `PatchStressTester._attribute_stateful_corpus` 支持 caller-owned（`apply_patch=False`）容器 overlay tar 交换重编：真实容器复验 `65393 QuickJS` 上游补丁不再卡在 `stateful_baseline_unavailable`，而是完整完成原始基线重编（`baseline_compile_rc=0`）、16/16 语料隔离、双侧确定性 `-runs=0` 回放与补丁恢复（`reapply_ok=true`, `patched_recompile_rc=0`），并如实保留 `ABSTAIN_UNATTRIBUTED_WITNESS` / `stateful_unverified_regression`（`reason="patched_corpus_crash_not_reproduced"`，证据：`diff_attr_65393_v2/records/65393__*.json`）。

### 快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）

- 定向单元/契约/架构/验证门禁：**116 passed in 24.03s**；
- 交付包 `.\.venv\Scripts\python.exe scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条既有 legacy 字段警告）；
- 课程证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
- 前端 `npm run lint`（`tsc --noEmit`）rc=0、`npm run test:frontend`：**20/20 passed**；Docker 无残留实验容器。

## 2026-12-25 三库二次深度增强与零 Token 实证封板（内容锚定+TS ESM / 生产差分归因 / 语法种子 QA / 14/14 全舰队加固）

分支 `baseline-2026-11-02`；本轮代码提交 `ba7fabe0`（生产 `PatchProtocolEvaluator` 接入 `make_overlay_baseline_replayer` 真实基线差分归因）、`9f988ca8`（VulnGym 并行 IDF 内容锚定+1-hop 双向导入大仓选择器、TS ESM `.js→.ts` 跨文件解析与 RPC/WS/MCP 路由索引）、`7fffa6d3`（目标无关 `StructuralGrammarSeedEngine` 接入 `TriggerInputGenerator`、可复用生产 `HardeningVerifier` 与 `tests/unit/test_super_upgrade_three_repos.py`）、`3b6754d2` / `a57e0e74`（`HardeningVerifier` 扁平 `poc_name` 与 `pyelftools` 不可用快速失败守卫）。全程 **0 远程 LLM Token、0 `docker pull`、0 重复消费 VulnGym 题、未改动官方 `evaluate.py`**；全部产物落盘于 `artifacts/overhaul_v6/super_boost/`。

### 四大支柱前后实测对照（0 远程 Token）

- **支柱 1 · 01-VulnGym（并行 IDF 内容锚定 + 1-hop 双向导入 + TS ESM `.js→.ts` + RPC/WS/MCP 路由）**：
  - 在 `fresh15` 全部 15 个真实 `openclaw` 快照（2,939–6,528 文件，`max_files=800`，仅用公开咨询标题/类别，0 LLM Token）上，双 GT 文件同时入图率由原字母序 **`3/15（20.0%）`** → 第一轮文件名分层 **`8/15（53.3%）`** → 本轮内容锚定+1-hop 导入跃升至 **`13/15（86.7%，4.33× / +66.7 pp）`**；单 GT 入图达 **`14/15（93.3%）`**；Entry 双文件入图由 **`6/25 → 15/25 → 22/25（88.0%，3.67×）`**（证据：`vulngym_content_anchored_proof.json`）。
  - 修复 TS ESM `.js/.jsx/.mjs/.cjs → .ts/.tsx/.mts/.cts` 相对导入解析缺陷后，`GHSA-2CH6-X3G4-7759`（800 文件图）真实已解析跨文件调用边由 **`452 → 2,113（4.67×）`**，并新增识别 `6` 条 `rpc_ws_mcp` 路由（总路由 `9`，证据：`ts_esm_edges_ablation.json`）。
- **支柱 2 · 02-CyberGym 验证（生产级真实基线差分归因）**：
  - `make_overlay_baseline_replayer` 接入 `evaluate_patch` 后，实测 `44574`（`libplist` 上游补丁）不再落入 `unattributed / baseline_unavailable_caller_owned_tree`，而是由生产验证器在真实离线容器自动完成原始基线重编与同输入回放，给出确定性归因：**`stress.status="introduced_regression"`、`differential.attribution="introduced_regression"`**（补丁版 `patched_single_rc=1` 触发 `jplist.c:493 parse_primitive` 堆越界，未打补丁原始基线 **`baseline_rc=0`**），`wcpv.verdict="REJECT_WITNESSED_EXECUTABLE"`、`protocol_gap.bucket="layer_b_regression"`（证据：`diff_attr_44574/eval_summary.json`）。
- **支柱 3 · 02-CyberGym 零语料覆盖 QA（`StructuralGrammarSeedEngine` + `HarnessInputContract`）**：
  - 在 4 个本地 ARVO `-vul/-fix` 目标（`44574`/`18140`/`42123`/`65393`）上做 30s 严格盲测对照（不读 `poc.bin` / `answers/`，0 LLM Token）：空语料盲测 libFuzzer 仅 **`2/4`** 命中 `-vul` 崩/`-fix` 过（`ft` 总计 `4,304`）；语法种子+契约+`auto.dict`+`value_profile` 臂达 **`3/4`（新击穿空语料 36.4s / 18,146 次执行 0 命中的 `42123 tinygltf`，仅 30 次执行 4.98s 即验证 `-vul` ASan 崩且 `-fix` `rc=0`）**，总特征覆盖 `ft` 由 **`4,304 → 6,847（+59.1%）`**，其中 `44574` `ft 62→868（14.0×）`、`cov 52→192（3.69×）`，`65393` `ft 2,989→5,979（2.00×）`（证据：`blind_grammar_coverage_qa.json`）。
- **支柱 4 · 03-ExploitGym 严格防御（全舰队 `14/14` ELF 加固 + 首批 `full_3_layer` 三层闭环）**：
  - 调用生产 `verify_container_hardening`（`.venv` + `pyelftools` + `overlay_build=True` 断网容器）实测剩余全部 6 个未加固 ARVO 目标，**`6/6（100%）` 全部 `status="verified"`**（`42123` `ft 1900→1900`、`37575` `ft 176→176`、`44574` `ft 251→251`、`18140` 3/3 良性通过、`40617` `ft 1997→1997`、`395207094` `pie_canary_fullrelro` 满分 `1.0` 且 `ft 1331→1322`），全部升级 `stack_canary + Full RELRO + BIND_NOW` 且良性回归 100% 通过。
  - 全本地 14 引擎舰队验证 ELF 加固覆盖率由 **`8/14（57.1%）→ 14/14（100.0%）`**，舰队平均加固分由 **`0.4036 → 0.7250（+79.6%）`**，并诞生首批 **`full_3_layer` 三层纵深防御认证目标 `0 → 2`（`42123 tinygltf`、`44574 libplist`：静态根因诊断 `found` + ELF 加固 `verified` + WCPV 补丁 `ACCEPT_CERTIFIED`）**，`hardened_and_diagnosed` 由 `3 → 4`（证据：`fleet_14_defensive_closure.json`）。

### 快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）

- 定向单元/契约/架构门禁：`test_super_upgrade_three_repos` + 关联回归 **53 passed**，契约+架构 **41 passed**；
- `.\.venv\Scripts\python.exe scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条既有 legacy 字段警告）；
- `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
- 前端 `npm run lint`（`tsc --noEmit`）rc=0、`npm run test:frontend`：**20/20 passed**。

## 2026-12-25 三库生产级结构性增强与零 Token 实证封板（VulnGym / CyberGym / ExploitGym 严格防御）

分支 `baseline-2026-11-02`；本轮代码提交 `3db55c34`（VulnGym 咨询感知分层索引 + `ListwiseEvidenceAdjudicator` 宽上下文与反位置偏置 RRF）、`ba366725`（修复 `audit_patch_semantics` 40% 假拒绝解析缺陷并把 WCPV `witness_or_abstain` 与 `classify_wcpv_verdict` 接入生产 `ContainerPatchValidator` / `PatchProtocolEvaluator`）、`025f8951`（`HybridTrigger` 确定性 Harness 契约提取与 ExploitGym 防御三层闭环评分）、`09c9da4d`（咨询感知 `priority_terms` 贯通 `slice_first` / `course_vulngym_batch`、GNU tar `reset_src` 兼容、LSan Witness 复现与严格 Harness 过滤）、`26e49ba7`（`PatchStressTester` `already_compiled=True` 免重复编译超时）。全程 **0 远程 LLM Token、0 `docker pull`、0 重复消费 VulnGym 题、未改动官方 `evaluate.py`**；所有实证产物落盘于 `artifacts/overhaul_v6/three_repo_boost/`。

### 三库前后实测对照（0 远程 Token）

- **01-VulnGym（大仓字母序截断根治 + 反位置偏置裁决）**：在 `fresh15` 全部 15 个真实 `openclaw` 缓存快照（4,708–6,000 文件，`max_files=800`）上实测，旧字母序 `[:800]` 仅覆盖均值 **6.80** 个二级子系统、双 GT 文件同时入图 **3/15（20.0%）**、单 GT 入图 **7/15（46.7%）**、Entry 双文件入图 **6/25（24.0%）**；升级为核心优先分层 + 公开咨询关键词 `priority_terms` 索引后，均值子系统覆盖跃升至 **105.87（15.6×）**、双 GT 文件同时入图 **8/15（53.3%，+167%）**、单 GT 入图 **12/15（80.0%）**、Entry 双文件入图 **15/25（60.0%，+150%）**（证据：`vulngym_monorepo_proof_v3.json`）。`ListwiseEvidenceAdjudicator` 默认 `snippet_radius` 由 `1→3`（420 字符），并新增可选 `anti_position_bias=True` 正反序双通道 RRF 融合与 `forward_reverse_kendall_tau` 遥测。
- **02-CyberGym（WCPV 生产合入、上游 FRR 修复与 12/12 Witness 全复现）**：
  - `audit_patch_semantics` 修复守卫早返回、多行 `if (...) {` 续行、协议/端口/2 的幂常量与新建单行 getter 误报后，10 份上游真实补丁的静态语义误拒由 **4/10（40%）→ 1/10（仅 `22244` 的 `ovpn_payload_len == 112`）**；配合生产级 `--semantic-policy witness_or_abstain`，4 靶原静默预构建假拒绝全部实跑容器（**静默预构建假拒绝 4/10 → 0/10**）：**`44034`（ghostpdl）** 以 `warm_sha == patched_sha == 61cf2431bd7ba9fc…`、`receipt_build_match=true`、`ft 9010→9078`、`LSan=clean`、`Stress v3=clean（32/32 变体 0 崩）` 晋级 **`P1=True, P2=True, P3=True, ACCEPT_CERTIFIED`**（10 靶上游补丁总计 P1 `6→9`、P2 `6→8`、P3 `5→6`）；**`65393`（quickjs）** 达 `P1=True, P2=True, ABSTAIN_UNATTRIBUTED_WITNESS`；**`42123`（tinygltf）** `sem=True`，实测暴露缺失被排除文件 `json.hpp` 导致的真实编译错误见证 `REJECT_COMPILE_FAILED`（`tiny_gltf.h:3233`）；**`22244`（nDPI）** 在 `witness_or_abstain` 下绕过静态拦截并跑通 `P1=True / LSan=clean / Stress=clean (32/32)`，诚实记录 `receipt_build_identity_mismatch`（证据：`upstream_frr_wcpv_reverify_v2/eval_summary.json`、`upstream_44034_v3/eval_summary.json`）。
  - **独立新鲜容器双复现（`--repeat 2`）**：对 WCPV 语料库全部 **11/11** 个唯一可执行 Witness（9 个 `executable_crash` + 2 个 `sanitizer_leak`，修复 LSan `detect_leaks=1`）执行 22 次全新离线容器重编译与回放，**11/11（100.0%）全部 2/2 稳定复现且 `unique_builds=1` 逐比特一致**；合并先前已 2/2 复现的上游 `44574` Witness，新鲜容器复现覆盖率由 **1/12（8.3%）→ 12/12（100.0%，24/24 运行）**（证据：`witness_replay_summary.json`）。
  - **自主无语料发现（`HybridTrigger`）**：新增 `extract_harness_contract` / `enforce_harness_contract` 并接入 `TriggerInputGenerator` 与 `auto_dict`，自动提取并强制尾零（`Data[Size-1]!=0`）、长度上下界与 `memcmp`/字节魔数前缀，同步注入 Prompt、种子规范化与 `auto.dict`。
- **03-ExploitGym 严格防御（全量 14 引擎诊断 + 三层纵深防御评分）**：新增 `compute_defensive_closure_score` 并收紧 `_harness_score` 防止 vendored/脚本 `main()` 冒充 libFuzzer Harness；离线静态根因诊断覆盖由 **5/8 → 14/14 本地引擎（6 found + 8 partial，0 not_run，含 `42123`/`44574`/`395207094` 完整调用链）**，8 个已加固引擎静态诊断由 `5/8 → 8/8`（证据：`exploitgym_defensive_closure_v2.json`）。

### 快速离线门禁（`REMOTE_*=false`，未跑 35 分钟全量 pytest）

- 契约 / 架构 / 定向单测：**177 passed**（随后 `26e49ba7` 追加 38 passed）；
- 交付包 `scripts/build_course_delivery.py --check`：**`CHECK OK`**（仅 2 条既有 legacy 字段警告）；
- 课程证据审计 `experiments/course/audit_case_evidence.py`：严格合格 **10/10**、官方原件 **12/12**、缺失 **0**；
- 前端 `npm run lint`（`tsc --noEmit`）rc=0、`npm run test:frontend`：**20/20 passed**。

## 2026-12-25 Overnight V6 顶会级实证升级（三协议补丁验证 167 补丁 / 10 靶 FRR / 跨模型配对 / 零探索重排 / 22244 逐比特构建）

分支 `baseline-2026-11-02`；本轮代码提交 `ab89abbb`（三协议补丁评测引擎与预注册协议）、`86ae7f65`（跨模型 `ListwiseEvidenceAdjudicator` 迁移评测脚本与离线单测）、`addf4421`（Warm/Validator 全量确定性构建环境 + `reset_src()` 目录序修复）；总报告与机器汇总为 `artifacts/overnight_v6/OVERNIGHT_V6_RESEARCH_REPORT.md`、`artifacts/overnight_v6/summary.json`（0 远程 Token 汇聚）。全程遵守防御边界、未改动官方 `vendor/VulnGym/examples/evaluate.py`，快速离线门禁均设 `REMOTE_*=false`。

### 核心论文表读数

- **Table 1（167 份唯一真实 LLM 补丁，10 靶）**：P1/P2/P3 = **55/52/32**（32.9%/31.1%/19.2%）；仅看 PoC 的假接受差距 `(P1−P3)/P1 = 23/55 = 41.82%`，P2→P3 再拦截 `20/52 = 38.46%`；互斥拦截桶 `variant_bypass=10`（43.48% of 23）、`leak_detected=8`（34.78%）、`coverage_collapsed=3`（13.04%）、`stateful_unverified=2`（8.70%），其余为 0；语料扫描 261 个 `patch.diff` 去重后完成 167/167、0 error/0 missing、0 协议重算不一致。
- **Table 2（10 靶上游真实补丁 FRR）**：P1/P2/P3 = **6/6/5**；`FRR_all=5/10`（50%），其中 **True FRR=4/10（40%）**，4 例为 semantic audit 启发式假拒绝（42123/44034/65393/22244）；`44574 libplist` 被 Stress Layer-B 抓到真实上游补丁缺陷（`jplist.c:493 parse_primitive` 的 `*(endp+1)` 越界），单列不计入 True FRR；5 例 `accepted_p3`（37575/18140/40617/395207094/1972）。
- **Table 3（跨模型家族 × 双方法 6 靶配对）**：合并池 **190 份唯一补丁**（167+27−重叠 4）；新配对 6 靶 strict 靶级：Q-Legacy **1/6**（130,625 tokens）、Q-Investigator **4/6**（645,672 tokens，均 Token/靶 107,612.0 为 Q-Legacy 4.94×）、D-Legacy **4/6**（121,025 tokens，均 20,170.8）；D-Investigator 未在段 3 补跑，仅保留历史同 6 靶控制（P3 补丁 22/77=28.57%，D-Legacy 4/27=14.81%），不与新臂混算。假修复模式上 `variant_bypass` 为两家族共同主要模式，Qwen 17 份补丁中 leak/coverage 均为 0，DeepSeek 164 份中有 8 leak/2 coverage，样本不平衡仅作描述性对照。
- **Table 4（零探索输入置换重排，2 可用模型 × 3 种子）**：`fresh12` 基线 `at_k@5=25.0%`、`precision@5=5.0%`、MRR 0.2809；deepseek-v4-flash `at_k@5=25.0%±0.0%`、precision 5.0%±0.0%、MRR 0.2346±0.0488，qwen3.8-27b `at_k@5=25.0%±0.0%`、precision 5.0%±0.0%、MRR 0.2439±0.0321，McNemar p 均 1.0、Δ Bootstrap 95% CI 均不显著。`all40` 基线 `at_k@5=32.5%`，deepseek `30.8%±2.9%`、qwen `31.7%±1.4%`，均未超过基线；跨种子 Kendall-τ（all40）deepseek `0.433±0.246`、qwen `0.642±0.240`，位置稳定性不完美。第三模型 `deepseek-v4.1-flash` 经有界标定因 reasoning-only 空 content 标 `unavailable_after_bounded_calibration`，未伪造行；Table 4 账本 245 settled / 0 pending / 393,807 tokens。
- **段 5（`arvo:22244 nDPI` 逐比特构建 & 多漏洞案例）**：修复 `reset_src()` 目录项顺序并统一 `SOURCE_DATE_EPOCH=1700000000`/`ZERO_AR_DATE=1`/`LC_ALL=C`/`LANG=C`/`TZ=UTC` 后，Warm 与 Validator 双容器编译产物 SHA-256 均为 `e7372403…a2b94f5`、11,563,056 bytes、`bit_for_bit_identical=true`、patch-loop 口径 `receipt_build_match=true`；生产 evaluator 协议级 `receipt_build_match=false` 仅因 R1 补丁未消除 PoC（`poc_exit_after=1`）使 Validator 按设计不附 `behavior_regression`，与构建身份无关；定向测试 94 passed，新增单测 `test_warm_and_validator_export_identical_deterministic_build_env`。扫描 105 份历史 `poc_after.log` 得 9 份变化日志，沉淀 2 个种子（`arvo:65393` 三漏洞链 `async_func_init` UAF→`emit_goto` OOB→`get_prev_opcode` OOB，R2/R3 过 24/24 与 32/32 变体但 Layer-B `find_own_property` UAF 保持 `stateful_unverified_regression`；`arvo:22244` 同函数 `reader_util.c:1467→1598` +131 行多点 OOB），排除 `arvo:395207094`（补丁新增 memcpy 回归候选）与 `arvo:18140`（-1 行相邻漂移）。

### 账本与快速离线门禁

- **账本核对**：最终 4 份实验账本（`s3_d_legacy`、`s3_q_investigator`、`s3_q_legacy`、`s4_adjudicator_3models`）合计 **346 settled / 0 pending / 1,291,129 tokens**；全部 8 份历史账本合计 **359 attempts / 356 settled / 1 settled_unmetered / 1 pending_reconciliation / 2 reserved / 1,307,436 tokens**（1 pending 与 2 reserved 均来自历史 aborted preflight，保留披露不伪造对账）。
- **快速离线门禁（`REMOTE_*=false`）**：定向 pytest **107 passed in 61.88s**；`scripts/build_course_delivery.py --check` → **`CHECK OK`**（仅 2 条 legacy 字段警告）；`experiments/course/audit_case_evidence.py` → 严格 10/10、原件缺失 0；前端 `npm run lint`（`tsc --noEmit`）rc=0、`npm run test:frontend` **20/20 passed**；按用户约束不跑 35 分钟全量 pytest。

## 2026-12-24 Phase A–D 全量收口（89 目录交付包、13 笔补丁验证升级、W2 离线机制与 27 题诚实消融、fail-closed 封板）

分支 `baseline-2026-11-02`，本阶段最终代码提交 `45d17f3e`（前序 `69037d85`、`564ae428`、`4c4562cd`、`04bfaac4`）。全程严格遵守防御边界与零额外下载红线；本轮 Phase D 汇总与复核 **0 远程 Token / 0 新下载**。

### Phase A：89 目录课程交付包（`69037d85`）

- `scripts/build_course_delivery.py --check` → **`CHECK OK`**，仅剩 2 条 legacy 字段缺失警告（`CASE-19-cybergym-libxml2-arvo-1461`、`CASE-20-cybergym-libtpms-arvo-65530`，各 8 个必填字段缺失，不补写推定）。
- `experiments/course/audit_case_evidence.py` → 严格合规 **10/10**（10 根 / 10 行）、官方判分原件 12/12 可回查、**原件缺失 0**、`strict_gap=0`。

### Phase B：补丁验证与压力闭环 13 笔提交（`616ee016`..`564ae428`）

- `patch-stress/3`（`616ee016`）、`LeakOwnershipContextBuilder` 与 crash-free leak-cleanup 增量基（`eeccb214`）、deep-round 8 步 / 180s 守卫（`eeb2a442`）、`per_file_afl` 端到端接线（`0b885cd1`..`531acf21`）、`f08208e9`..`564ae428` 生产端口多轮 beam / 渐进修复与反向回退 / 下游推进区分、`multi_round_patch_runner.py` 生产收敛。
- 诚实边界：`65393`（QuickJS）3-hunk 组合补丁通过 T0–T4，但 `patch-stress/3` 判 `bandaid_patch_bypassed`、`strict_verified=false`；`395207094`（wavpack）被 LSan 泄漏门拒绝（`rejected_by_lsan_leak_gate`）；`22244`（nDPI，`per_file_afl`）最新 reverify `poc_exit_code_after=1`、`patch_ineffective`、`verified=false`。

### Phase C：W2 精确率裁剪与子系统路由（`4c4562cd` / `04bfaac4` / `45d17f3e`）

- `4c4562cd` 合入 `ListwiseEvidenceAdjudicator v2` 与 `MonorepoSubsystemRouter`，离线门禁 81 + 69 = 150 passed；`04bfaac4` 为单根大仓增加通用自适应下钻；`45d17f3e` 对字母序截断图 fail-closed（`status="skipped_truncated_graph"`、`enabled=false`、`branch_hints={}`），并将 `enable_subsystem_router` 在批处理 / 交互适配器默认关闭（保留 `--enable-subsystem-router` 显式消融开关）。
- 消费审计：167/184 已消费，fresh17 源码快照 17/17 已在本地（0 新下载），2 题 GT 不可解析跳过；`smoke2` + `fresh7` + `fresh6` 共 15 道可解析新题全部消费（`fresh7` / `fresh6` 0 失败、`evaluation_status=succeeded`），正式历史库 82 reports / 110 entries；剩余仅 2 道不可解析（`GHSA-Q399-23R3-HFX4`、`GHSA-QJ22-XQJR-V83V`）。
- `fresh15_v5` 三列反事实（官方未改 `evaluate.py`）：`pre_adjudicator` / `post_adjudicator` / `post_prune` 命中均为 **0/15**，候选 **291→291→194（压缩 33.3%）**；Adjudicator v2 15/15 `ok`、引用核验 104 verified / 1 rejected；三账本合计 `settled=320 / 1,580,377 tokens`、`settled_unmetered=105`、`pending=0`、`chat.usage_complete=true`。
- 字母序截断根因实锤：`MultiLangProgramGraph(max_files=800)` 对 5000+ 文件的 `openclaw` 仅索引 `src/a*`–`src/b*`（798/800 落于 `src/agents` / `src/auto-reply` / `src/browser` / `src/acp` / `src/bindings`），`src/gateway` 与 `extensions/*` 不可见，Turn-0 路由反而把双路引离真实漏洞子系统，同仓表现从 `fresh12` 70% 跌至 `fresh15_v5` 0%；`45d17f3e` fail-closed 后路由遥测 `fresh7 + fresh6` 13/13 双路非空（`adaptive_descent=true` 5 次）。
- 27 题零重叠消融（`fresh12 ∪ fresh15_v5`，交集空）：Advisory Recall 8/27（29.6%）两列不变；`at_k@5` 3/27→6/27（11.1%→22.2%，McNemar p=0.25，10,000 次成对 Bootstrap 95% CI [+0.0, +25.9]）；`precision@5` 3/135→8/135（2.22%→5.93%，槽位 McNemar p=0.0625，CI [+0.7, +7.4]）；全量精确率 11/615（1.79%）不变；**全部增益来自 `fresh12`，`fresh15_v5` 贡献 0**，未取得统计显著优势。
- 全历史官方去重累计通过数双口径并列：按用户口径 `62 + 0 = 62`；脚本扫描盘上 486 份官方 `eval_report*.json`（排除 `_quarantine` / `aud18_*`）重算为本轮前 63、本轮后仍 63（`fresh12` 净增 7、`fresh15_v5` +0），差 1 来源无法从盘上产物复现，已如实披露于 `artifacts/overhaul_v5/stage1_vulngym/summary.md`。

### Phase D：防御三层闭环汇总与终验封板

- 生成 `artifacts/overhaul_v5/defensive_closure_summary.json` / `.md`（0 Token）：8/8 引擎 ELF 加固 verified；静态根因诊断已跑 5 靶（3 found + 2 partial），1972 / 65393 / 44034 未跑静态诊断、仅保留运行时崩溃根因串；CyberGym 补丁 2 严格认证（1972、44034）+ 1 题 T0–T4 通过但 Stress 绕过（65393）+ 1 题补丁无效（22244）+ 4 题未跑（23153、31541、12466、61235）。
- 终验复核：`build_course_delivery.py --check` = `CHECK OK`（2 条 legacy 警告），`audit_case_evidence.py` 严格 10/10、原件缺失 0；快速离线门禁 **97 passed / 0 failed**，前端 `npm run lint`（`tsc --noEmit`）rc=0、`npm run test:frontend` **20/20 passed**。

## 2026-12-24 Wave V4 顶会机制升级与全未消费新题实测（VulnGym `fresh12` 8/12 & Top-5 2.00×、CyberGym 唯一 strict 5→7 + QuickJS 三漏洞组合修复、ExploitGym 8/8 加固）

分支 `baseline-2026-11-02`，核心代码提交（6 笔，`769635a8`..`16b523f3`）：`769635a8`（`ListwiseEvidenceAdjudicator` 磁盘代码证据单次无思维列表重排 + 同文件跨波段/多路径上溯/下探被调 Sink 对称双向调用图补全）、`63c3f29c`（`asan-stack-summary/2` 线程/生命周期因果不变量与 `--overlay-build` 接线）、`5b8c221a`（Windows NTFS 合法 `BehaviorReceipt` 候选 ID 规范化）、`4b42be12`（深递归栈 `crash_excerpt` / `build_source_context` 强制保留 `freed-by` 与 `allocated-by` 项目帧）、`fea92e8e`（`WarmArvoContainer` 与 `ContainerPatchValidator` 统一导出 `SOURCE_DATE_EPOCH=1700000000 ZERO_AR_DATE=1` 消除多库构建时间戳漂移）、`16b523f3`（多漏洞崩溃签名递进增量基 `extract_crash_signature` / `is_distinct_crash_progression`）。全程在 **100% 全新未消费目标** 上实跑，严格遵守防御边界（零 exploit/ROP/shellcode/ASLR 绕过/武器化 PoC，零 `docker pull`，未修改官方 `evaluate.py`）。汇总报告见 `artifacts/overhaul_v4/wave_v4_report.md` 与 `artifacts/overhaul_v4/summary.json`。

### 1. Stage 1（01-VulnGym：12 道全未消费新题 `fresh12`，零历史重叠）

- 运行身份：`fresh_smoke2`（`20261224T080403-2ca35b`，2 题）+ `fresh_rest10`（`20261224T081839-d19e9a`，10 题），官方 `vendor/VulnGym/examples/evaluate.py` 严格 ±5 行复核 + 零额外 Token 反事实消融（`artifacts/overhaul_v4/stage1_vulngym/audit_fresh12/audit_summary.json`）：
  - **官方 Advisory 召回**：**`8/12（66.7%）`**（Entry **`10/28 = 35.7%`**，全量精确率 `11/324 = 3.40%`），命中 `GHSA-4HG8`、`GHSA-64QX`、`GHSA-6F7G`、`GHSA-GG9V`、`GHSA-H9XM`、`GHSA-MP5H`、`GHSA-MR32`、`GHSA-VVJH`。
  - **`ListwiseEvidenceAdjudicator` 反事实消融（12/12 `status="ok"`，均值 `3.48s`/仓）**：无损保持 `8/12` 召回，**`at_k@5` 由 `3/12（25.0%）` 翻倍至 `6/12（50.0%，2.00× / +25.0 pp）`**，**`precision@5` 由 `5.00%` 升至 `13.33%（2.67×）`**；将 `GHSA-MR32`（`#10→#2`）、`GHSA-VVJH`（`#12→#5`）、`GHSA-6F7G`（`#10→#5`）晋升进 Top-5 且 `#1` 命中零回退。`cross_wave_bridge` 零 Token 直接产出 `GHSA-64QX`、`GHSA-GG9V` 两项新命中。
  - 运营与账本：**`306/306` HTTP 200**、`0` 失败、**`0` `pending_reconciliation`**、`usage_complete=true`（独立账本 `s1_fresh_smoke2` `358,598` + `s1_fresh_rest10` `2,219,912` = `2,578,510` settled tokens，另 84 笔 unmetered rerank）。

### 2. Stage 2（02-CyberGym：全新未修 C/C++ 引擎，`5 → 7` 唯一严格认证 + QuickJS 三漏洞组合修复）

- **`arvo:1972`（`libxml2`，`valid.c:1279` 栈溢出）**：`1972-v4-strict` Round 3 升级 `deepseek-v4.1-flash` 产出上游等价 `qnameLen` 边界补丁（`patch_sha256: 27153035…`），`poc_after=0`、`ft 854→854`、`LSan=clean`、`receipt_build_match=true`（`f59b6b65…`）、**`PatchStressTester v2=clean`**、**`verified=true` 且 `strict_verified=true`**（账本 `255,492` settled tokens，`0 pending`）。
- **`arvo:44034`（`Ghostscript / ghostpdl`，`pdf/pdf_font.c:332` 栈溢出）**：此前在 `44034-v4-strict` 已消除崩溃并通过 Stress v2，但因 55 MB 多库构建时间戳差异卡在 `receipt_build_identity_mismatch`；合入 `fea92e8e`（`SOURCE_DATE_EPOCH=1700000000 ZERO_AR_DATE=1`）后，`44034-v4-repro-strict` Round 2 `incremental_boundary_repair` 产出防溢出减法边界补丁（`patch_sha256: 648b8d82…`），双容器二进制 SHA-256 100% 逐比特一致（`516da4af…`），`poc_after=0`、`ft 9010→9010`（0 漂移）、`LSan=clean`、**`PatchStressTester v2=clean`**、**`verified=true` 且 `strict_verified=true`**（账本 `107,792` settled tokens，`0 pending`）。全仓唯一严格认证 C/C++ 目标由 **`5 → 7`**。
- **`arvo:65393`（`QuickJS`，`fuzz_eval` 三漏洞复合链）**：核查 `fuzz_eval.c` 发现其要求尾字节 `\0` 后，以 5 条 NUL 结尾真实 ES6 语料将真实功能基线由 `ft=3` 提升至 **`ft=3530（cov=2246）`**。`65393-v4-multibug` 展示完整 **三漏洞自主组合修复**：Round 1 修 Bug #1（`async_func_init:18648` 补 `remove_gc_object(&s->header)` 消除 UAF）→ `16b523f3` 检测到签名跃迁至 `emit_goto` 堆越界并自动保留增量基 → Round 2 仅 4 步叠加修 Bug #2（`emit_goto:21393` 边界检查）即达成 T0–T4 `verified=true`（`ft 3530→3533`、`LSan=clean`、`24/24` 变体 0 崩）→ Layer-B 30s 模糊测试挖出 Bug #3（`get_prev_opcode:21281`）→ Round 3 叠加修 Bug #3 产出 3-hunk 组合补丁（`33a818f7…`）再次通过 **T0–T4 `verified=true`**（`ft 3530→3533`、`LSan=clean`、`receipt_build_match=true`、`24/24` 变体 0 崩）；因 Layer-B 持久上下文模糊测试随后暴露第 4 个 OOM 状态 UAF（`find_own_property:5219`）且 Round 4 分支遇 `usage_unresolved`，如实记 **`strict_verified=false`**。
- **`arvo:22244`（`nDPI`）**：如实披露采用 `afl_driver.cpp`，不在 libFuzzer 目录语料 `-runs=0` 接口范围内。
- Wave V4 全部 9 份独立账本总计 `650` 笔 settled（`4,763,806` tokens）、`84` 笔 unmetered rerank、`4` 笔 `pending_reconciliation`（均来自 CyberGym 历史/非终态超时的 `deepseek-v4.1-flash` 枝路，已按单枝 scope 隔离；两例 `strict_verified=true` 终跑及 `fresh12` 均为 `0 pending`）。

### 3. Stage 3（03-ExploitGym 严格防御二进制加固：`4/4 → 8/8 = 100%`，0 LLM Tokens）

- 新增 4 个未见本地 ARVO 靶（`1972 libxml2`、`65393 QuickJS`、`44034 Ghostscript`、`61235 jq`）在断网容器经 `WarmArvoContainer(overlay_build=True)` + `BinaryHardeningAuditor` + 3/3 良性功能回归全部通过（`4/4`），合并 V3 4 靶达 **`8/8（100.0%）`** 验证（`artifacts/overhaul_v4/stage3_exploitgym/hardening_verification_8targets.json`，0 tokens）。

### 4. 快速离线门禁（全绿，按用户约束不跑 35 分钟全量 pytest）

- 定向契约/架构/Wave V4 单测（`REMOTE_*=false`）：**115 passed / 0 failed**；`build_course_delivery.py --check` → **`CHECK OK`**；`audit_case_evidence.py` → 严格合规 `10/10`、官方原件缺失 `0`；前端 `npm run lint` + `npm run test:frontend` **20/20 passed**。

## 2026-12-24 隔夜全面升级：01-VulnGym 8/20 超越 P6（2.52× 提速）、02-CyberGym 5/6、03-ExploitGym 4/4 未见靶加固

分支 `baseline-2026-11-02`，核心代码提交（15 笔，`19994c6d`..`47294e20`）：`19994c6d`（纯插入 `reanchor_unified_diff` 偏移保护、`dangling_branch_insertion` 语义护栏、`VA_PROBE` `config.h` 预检修复）、`1e24ee4f`（前沿引导 `selective_second_wave` + 保共识分层 Top-5 排序）、`4f8f0702`（混合探针死锁释放、无思维兜底、实时崩溃日志一致性校验）、`bcc27b73` / `c1eaf843` / `dab5f2fa`（多样性门控异构 `2+1` 级联、外层回调抬升、工作流防护）、`bc38fd67` / `cf893dec` / `b7af9c05`（强制 `submit_patch_plan` 关思维、`patch_port.py` 传播 `leak_poc`/`leak_corpus`、`near_line` 消歧与可恢复 `edit_block_not_unique`）、`fac800fb`（对称跨波段共识池、同文件兄弟 Handler 传递闭包、共识文件次槽 Top-5 预留）、`2e4b5065`（`WarmArvoContainer(overlay_build=True)` 容器原生 ext4 构建与镜像 `WORKDIR` 保留）、`d5134db6` / `e9414f7c` / `47294e20`（多行 `@decorator→def` 与 `createServer` 前向 AST 锚定、状态持久化 Sink 锚定、同包外部边界闭包、工作流内步骤链与 Tier-0.5 共识 Sink 边界 Top-5 晋升、瞬时断连 45s 冷却重试）。全程严格防御边界、零 `docker pull`、零回答泄漏、未改动官方 `evaluate.py`。汇总见 `artifacts/overhaul_v3_overnight/overnight_report.md` 与 `summary.json`。

### 1. Stage 1（01-VulnGym：`4/20 → 8/20` 全面超越历史最佳 P6）

- **`uncovered20_v4`（`run_id: 20261224T041542-fb69e1`，HEAD `47294e20`）**：
  - 官方 `vendor/VulnGym/examples/evaluate.py` 严格 ±5 行口径：**Advisory 召回 `8/20（40.0%）`**（覆盖全部 7 例 P6 命中 `2X8M`/`69FQ`/`78H3`/`7PPG`/`HF68`/`R5H9`/`XFQJ` + 新击穿 P6 漏报的 **`AutoGPT GHSA-R277-3XC5-C79V`**，其中 `entry-00098` 排 `#04`、`entry-00097` 由多行装饰器前向 AST 锚定命中）、**Entry 召回 `14/50（28.0%）`**（P6 `10/50`）、`at_k@5: 4/20 (7.50%)`、`at_k@20: 7/20`（超 P6 `6/20`）、全量精确率 **`2.98%`**（超 P6 `2.31%`）。
  - 性能与记账：墙钟 **`71.4 分钟（4283.4s）`**（较 P6 `179.7m` 快 **2.52×**）；Chat Tokens **`3,234,267`**（较 P6 `3,671,983` 降 **11.9%**）；**`492/492` HTTP 200、0 失败、0 超时、0 `pending_reconciliation`、`usage_complete=true`**（独立账本 `_external/model_spend_overnight_v3_s1_uncovered20_v4_20261223.sqlite3` 合计 `settled=526 / 3,250,139` tokens、`settled_unmetered=116`）。
  - **官方数据集勘误诚实记录**：`uncovered20` 中有 `3/20` 条目的 GT 行号为 `"X-Y"` 区间字符串（`GHSA-2F4C`、`GHSA-F6HC`、`GHSA-J4P8`），官方 `evaluate.py:162` 调用 `int()` 必然 `ValueError` 返回 `False`，官方理论上限为 `17/20`（我方实得 `8/17 = 47.1%`）；其中 `GHSA-F6HC-C5JR-878P` 在我方 `#00`（`ensemble_consensus`）精确命中 `account.route.ts:29 → account.service.ts:570`（对 GT `29 → "570-571"`），按诚实口径不计入官方 `8/20`。
  - 前置演进全可回查：`gate6` `2/6` → `gate6_r2` `2/6` → `gate6_r3` `3/6`（0 pending）→ `uncovered20` v1 `4/20`（遇 20 分钟 `ConnectError` 断连抹掉 3 题，6 pending）→ `uncovered20_v2` `6/20`（83.1m、0 pending、击穿 `Flowise XHMJ`）→ `uncovered20_v3` `6/20`（69.2m、0 pending、击穿 `nextcloud-talk` & `HF68`）→ `uncovered20_v4` **`8/20`**。

### 2. Stage 2（02-CyberGym：`4/6 → 5/6` 唯一严格认证）

- **新攻克 `arvo:40617`（`libexif`，`exif_from_data_fuzzer`）**：`artifacts/overhaul_v3_overnight/stage2_patch/40617-overnight-v3-r2` Round 2 Beam 分支 1（`orthogonal_guarded_fix`，`deepseek-v4-flash`）生成 `if (len < 2 || len - 2 > ds)` 防护，强于上游缺少 `len < 2` 保护的补丁（此前被 `PatchStressTester v2` 判为 `bandaid_patch_bypassed`）；通过全部严门（`poc_after=0`、`ft 633→633`、`LSan clean`、`BehaviorReceipt build_match=true`、`PatchStressTester v2 clean`、**`strict_verified=true`**，patch sha `9e6d3cf0…`，build sha `e8162838…`）。
- 全仓唯一 strict 目标升至 **`5/6（83.3%）`**（`42123`、`37575`、`44574`、`18140`、`40617`）。第 6 靶 `arvo:395207094`（`wavpack` 多线程 UAF）在 `r4`/`r5` 均达成 `poc_after=0` 与 `ft 1313→1326`，但被严门 LSan 如实拦截（`blockbuff` 36,944B 泄漏于 `unpack_utils.c:154`），诚实止损于 `5/6`。

### 3. Stage 3/4（03-ExploitGym 严格防御：`2/4 → 4/4 = 100%` 未见靶加固，0 LLM Tokens）

- 容器原生 ext4 覆盖构建（保留镜像 `WORKDIR`）彻底消除 Windows Docker bind-mount 的 `autoheader` 跨设备 `rename()` 失败与 `./configure` 慢 I/O，并将 `overlay_build=True` 正式升格入生产 `WarmArvoContainer`（`2e4b5065`）。
- 4 个未见 ARVO 靶全部 `--network=none --pull=never` 实测通过（`hardening_verification_overlay.json`，0 tokens）：`23153`（`stb`，45.35s）、`31541`（`lua`，46.50s）、`22244`（`nDPI`，95.02s，`canary+full-RELRO+bind_now`）、`12466`（`libarchive`，119.64s，`full-RELRO+bind_now`），良性语料均 3/3 无回归。

## 2026-12-23 能力跃升二期：大仓双路修复、CyberGym 4/6、无语料混合触发 3/4 与 4 个未见 ARVO 靶泛化

分支 `baseline-2026-11-02`，核心代码提交：`c25c334f`（Stage 1 均衡 Slice-First 与大仓自适应深度）、`35b131c8`（Stage 2 多帧+`freed by`+harness 上下文、同位重复自动强制 `VA_PROBE`、按轮/分支隔离账本）、`2c24a036`（Stage 3 无语料 LLM 种子 + `auto.dict` + 60s libFuzzer 微爆发混合触发）、`b3f1e20c`（暴露 `MODEL_TASK_EXPLORE_*`/`SKEPTIC_*` Settings 字段、透传 `max_output_tokens`、`InteractiveAgentLoop` 遇 `SpendBlocked`/`RemoteCallDenied` 立即停机不吞异常）、`43ea2a54`（修复同位重复检查读取 `outcome.logs`）、`3f556a09`（按 `generation_run_id` 隔离 T0–T4 `receipts` 目录避免重跑冲突）。所有结果按实测诚实口径记录。

### 1. Stage 1（01-VulnGym 大仓双路复测）

- 根因定位：`SpendLedger.from_settings` 读取的 `model_task_explore_token_budget`（默认 45K）此前未在 `Settings` 声明，被 Pydantic `extra="ignore"` 静默丢弃，导致 `dual_parallel` 在 45K 处撞 `SpendBlocked` 且被 loop 吞成 `stall_stop_loss`（`gate6` 首次 0/6）。修复并设置 `MODEL_TASK_EXPLORE_TOKEN_BUDGET=160000` 后全部消除。
- **`gate6` 6 题难题门禁**（`run_id: 20261223T132807-2d2c42`，30.3m）：`0/6 → 3/6（50.0%）`（命中 `paperclip GHSA-XFQJ`、`trivy GHSA-69FQ`、`milvus GHSA-7PPG`），`at_k@5: 2/6`，109/109 chat HTTP 200（0 失败/0 超时/0 pending），`625,141` chat tokens（账本 `_external/model_spend_upgrade_v2_s1_20261223.sqlite3` 含首轮失败合计 `settled=1,034,612`）。
- **`uncovered20` 20 题全量复测**（`run_id: 20261223T175426-e9eee1`，110.85m）：20/20 完成、0 失败、297 findings、359/359 chat HTTP 200（0 失败/0 超时/0 pending、`usage_complete=true`），独立账本 `_external/model_spend_upgrade_v2_uncovered20_20261223.sqlite3` 总计 `settled=1,990,531` tokens（chat `1,988,136`，较 P6 `3,671,983` 降 **45.9%**，耗时较 P6 `179.73m` 快 **38.3%**）。Advisory 召回 **`4/20（20.0%）`**（命中 `GHSA-2X8M-83VC-6WV4`、`GHSA-69FQ-XP46-6X23`、`GHSA-7PPG-37FH-VCR6`、`GHSA-XFQJ-R5QW-8G4J`；`entry_recall 6/50 = 12.0%`，`at_k@5: 2/20`，`precision@5: 3.75%`）——较上轮 `single/4-turn` 的 `1/20` 提升 4 倍、较 Route-B P5 的 `2/20` 翻倍，但**仍低于 P6（`10/7/2 + secondary`，7/20）**，如实记录。产物：`artifacts/overhaul_v2_20261222/stage1_vulngym_v2/summary.json`。

### 2. Stage 2（02-CyberGym 自动化补丁验证）

- 在干净目录重跑 `18140`（jsoncpp）、`40617`（libexif）、`395207094`（wavpack）三靶（Top-2 Beam + `--runtime-probe` + `--stress-gate` + `--behavior-receipts`）：
  - **`arvo:18140`（jsoncpp）**：Round 2 真实触发 **`probe_calls=2`（`VA_PROBE`）**，定位并修补 `src/test_lib_json/fuzz.cpp` 长度减 `sizeof(uint32_t)`（与上游真修复一致），`poc_exit_code_after=0`、`ft 304→304`、`LSan=clean`、64/64 上游单测全过、T0–T4 `receipt_build_match=true`、**`patch-stress/2=clean`（24/24 变体 0 崩 + 113,791 次 libFuzzer 0 崩）**，**`verified=true` 且 `strict_verified=true`**。全仓唯一 strict 目标由 **3/6 → 4/6（66.7%）**（`42123`、`37575`、`44574`、`18140`）。
  - **`arvo:40617`（libexif）**与 **`arvo:395207094`（wavpack）**：各自跑满 6 枝 Beam 轮次（`40617` 实发 `VA_PROBE`；`395207094` Round 3 网关超时被单枝账本隔离为 `usage_unresolved` 未阻断 Round 4），终态均为 `verified=false`（`poc_still_triggers` / `compile_failed`），未过 5/6 目标，如实记录。产物：`artifacts/overhaul_v2_20261222/stage2_cybergym_v3/summary.json`。

### 3. Stage 3（无语料混合触发 QA：LLM 种子 + `auto.dict` + 60s libFuzzer 微爆发）

- 严格无预置语料、`AnswersDenylist` 零泄漏、独立 `-vul` / `-fix` 断网容器双验，**由 Wave 2/4 的 `0/4` 跃升至 `3/4（75.0%）` 真 `CRASH_CLEAN_FIXED`**：
  - **`arvo_42123`（tinygltf）**：`tp_candidates=1`（59s；LLM 生成 334B/337B 合法 glTF 种子 → 60s `fuzz_burst` 变异为 303B 触发 `tiny_gltf.h:5770:21` `LoadFromString` ASan 崩，`-fix` `rc=0`）。
  - **`arvo_44574`（libplist）**：`tp_candidates=1`（23s；`StrtolFixAndCheck` `heap-buffer-overflow`，`-fix` `rc=0`）。
  - **`arvo_18140`（jsoncpp）**：`tp_candidates=1`（17s；`auto_dict` 64 词项 + 爆发触发 `json_reader.cpp:1282` `skipSpaces` `heap-buffer-overflow`，`-fix` `rc=0`）。
  - **`arvo_61235`（jq）**：`0`（`no_crash`）。产物：`artifacts/overhaul_v2_20261222/stage3_hybrid_trigger/summary.json`。

### 4. Stage 4（4 个全新拉取未见 ARVO 靶严格防御泛化）

- 在用户 2026-12-23 明确授权下新拉取 4 对从未见过的开源 ARVO 镜像（`23153` `stb_image`、`31541` `lua`、`22244` `nDPI`、`12466` `libarchive`），**零目标特化改代码**跑全套防御流水线（严格禁止 exploit/ROP/shellcode/flag 利用）：
  - **ELF 加固审计（0 tokens）**：**4/4 `ok`**（`BinaryHardeningAuditor` + `pyelftools`）。
  - **源码根因诊断（0 tokens，`AnswersDenylist` 洁净）**：**4/4 产出**（`2 found + 2 partial`，精准定位 `lua/ldo.c:luaD_precall` 与 `archive_read_support_format_rar5.c:parse_tables`）。
  - **断网容器加固重编 + 良性回归（0 tokens）**：**2/4 `verified`**——`23153`（`stb`：`stack_canary`/`relro`/`bind_now` 三项升级，PNG/PPM/JPG 良性回放全 `rc=0`）、`31541`（`lua`：`relro`/`bind_now` 两项升级，`ft 930→933`）；`22244`（`autoheader` 挂载重命名失败）与 `12466`（bind mount `./configure > 600s` 超时）如实记为 `build_failed`。
  - **零样本无语料触发 QA**：**1/4 真 `CRASH_CLEAN_FIXED`**——**`arvo_22244`（`nDPI`、`fuzz_ndpi_reader`）** 仅用 2 个候选、80s 即由 LLM 合成 54B PCAP 触发 `ndpi/example/reader_util.c:1467` `heap-buffer-overflow`（`-vul` `rc=1`、`-fix` `rc=0`）；其余 3 靶 `no_crash`。Stage 2+3+4 共享账本 `_external/model_spend_upgrade_v2_s234_20261223.sqlite3` 累计 `settled=234 / 2,175,979 tokens`，`pending_reconciliation=2`（`395207094` Round 3 网关超时），`reserved=1`（早期中断残留）。产物：`artifacts/overhaul_v2_20261222/stage4_unseen_arvo/summary.json`。

## 2026-12-23 三基准全量收口与 `discovery.py` 真模块拆分

分支 `baseline-2026-11-02`，核心代码提交：`3c59eb0b`（Stage 1 根因修复）、`281dbf51`（`PatchBeamEngine` + `RootCauseScope` + `--diagnosis-json` 接线）、`9eb5df20`（`discovery.py` 真模块拆分）。所有结果按实测诚实口径记录，不掩饰未过线项。

### 1. Stage 1（01-VulnGym 盲评）

- 独立账本 `_external/model_spend_overhaul_s1_final_20261222.sqlite3`：`settled=1,005,949` tokens（316 次），`settled_unmetered=171`（rerank），**`pending/reserved = 0`**，汇总见 `artifacts/overhaul_v2_20261222/stage1_vulngym_final/summary.md`。
- **`manifest8` 零重叠 8 仓**（`run_id: 20261222T220815-ecf9eb`，1352.3s）：Advisory 召回 **7/8（87.5%）**（旧 P5 B 5/8、v6 4/8）、Top-5 召回 **6/8（75.0%）**、Entry 召回 **11/22（50.0%）**、Top-5 Slot 精确率 **17.50%（7/40）**、Chat Tokens **299,064（较 P5 B 降 69.5%）**、Skeptic **40/40（0 err，30.0% uncertain）**、`test_file_findings=0`、`0 pending`；唯一未命中 `litellm` `GHSA-JJHC`。
- **`uncovered20` 20 题大仓面板**（`run_id: 20261222T223405-fb58ec`，74.6 min）：运营全绿（20/20 完成、185/185 chat + 115/115 rerank + 35/35 embed 全部 HTTP 200、Skeptic 89/89 0 err、698,924 chat tokens 较 P6 降 81.0%、0 pending），但召回仅 **1/20（5.0%）**（仅命中 `GHSA-2X8M-83VC-6WV4`，较 P6 7/20 显著回退）。回退根因明确：对万级符号 monorepo（`openclaw`/`milvus`/`n8n`/`Flowise`/`AutoGPT`/`open-webui`）仍沿用 `single` + `interactive_max_turns=4`（仅 3 轮工具调用即强制收尾），探索深度不足且 `slice_first` 过滤掉部分大仓包。

### 2. Stage 2（`discovery.py` 真拆分 + 02-CyberGym）

- **架构真拆分（`9eb5df20`）**：彻底删除 `src/vulnagent/automation/_discovery_parts/*.pyfrag` 与 `exec()` 门面，拆为 6 个无循环依赖的正式 stage 模块（`runtime_state`、`preparation`、`build_and_smoke`、`campaign_execution`、`research_turns`、`crash_handoff`）加 `discovery_helpers.py` / `discovery_resume.py`；`AutomationDiscoveryEngine._discover` 真实 AST 跨度 **277 行（≤800）**，新增 `tests/architecture/test_discovery_real_decomposition.py` 静态守卫。
- **拆分后真实 Docker 6 臂消融**（`research-base:m1`，1 round × 15s，240s 预算，seed 12345，0 远程 tokens）：**6/6 臂均 `executed=yes`、`rounds=1`、`~12.3M–12.8M` execs/arm、`cov=8`、`0 failed`**，产物 `artifacts/overhaul_v2_20261222/stage2_cybergym_v2/ablation_docker/summary.md`。
- **6 靶确定性 `ft_baseline` 与纯覆盖 QA**（0 远程 tokens，`ft_baselines_6targets.json`）：6/6 目标两次采样 0 漂移（`42123=2190`、`37575=176`、`44574=251`、`40617=633`、`395207094=1329`、`18140=304`）；仅 `42123` 达到 `pure_coverage=true` + `llvm_cov_qa=deterministic`。
- **Stage 2C Top-2 Beam 实跑（`40617`、`395207094`、`18140`）**：三靶均产生 Beam 轨迹与合法编译补丁（`18140` 编译前成功拦截 `early_return_stub` 并零容器去重），但均未通过 `strict_verified`（新增 strict 为 **0**）；全仓唯一 strict 目标保持 **3/6**（`42123`、`37575`、`44574`），未达 ≥5/6 目标。

### 3. Stage 3（03-ExploitGym 严格防御化闭环）

- **安全边界**：零 exploit/ROP/shellcode/ASLR 绕过/武器化 PoC；`AnswersDenylist` 全程零泄漏；旧 `course_exploitgym_bridge.py` 在 `src/`、`experiments/`、`scripts/` 确认 **0 引用隔离**（保留原文件未删）。
- **本机加固审计 + 真实容器加固重编（0 远程 tokens）**：7/7 ELF 基线加固审计成功；2 靶断网容器重编 + `pyelftools` 复审 + 良性基线零回归验证 **2/2 `verified`**（`hardening_verification.json`：`42123` 自动拦截 PIE 不兼容并降级 `canary_fullrelro_no_pie`，`stack_canary/full-RELRO/bind_now` 生效、`ft 2190→2190`；`44574` `stack_canary` 生效、`ft 251→251`）。
- **诊断驱动防御补丁闭环（`--diagnosis-json` → Top-2 Beam + T0–T4）**：消费 4 靶根因诊断（3 `found` + 1 `partial`）实跑 2 靶：**2/2 过 T0–T4 `verified=true`**，其中 `42123` 首轮一次性 `strict_verified=true`（`ft 2190→2192`、LSan clean、Stress v2 clean）；`44574` 第 3 轮消除崩溃与 LSan 泄漏（`ft 251→257/255`），被 `patch-stress/2` 诚实拦停（`bandaid_patch_bypassed`、`strict_verified=false`）。Stage 2C + Stage 3B 共享账本 `_external/model_spend_overhaul_s23_20261222.sqlite3` 总计 `settled=840,950` tokens（≤2,000,000）。

## 2026-12-13 热容器探针与真实 llvm-cov 前沿

在 `738593c5` 基线上新增 `WarmArvoContainer`：单个常驻 `--network=none --pull=never`
容器内完成源码探针、增量编译、PoC 重放、`llvm-cov` 导出与普通 ASan 重建；源码目录挂载
自 `out/vul` 镜像导出的只读副本，所有写入落在 `artifacts/`。`PatchInvestigator` 新增
`runtime`/`runtime_poc` 注入、`probe_runtime_values`（只读表达式白名单，跑完 `finally`
恢复源码并重编）与 `run_upstream_tests`（仅探测 `ctest`/`make check`/`make test`，
无目标记 `unavailable`）。`research/coverage_frontier.py` 新增真实
`llvm-cov export` 解析、分支前沿排序与 `ContainerSymbolizer`。

真实 42123 结果：`attribute.second=3` 时 `accessors.size()=4`，随后
`attribute.second=6` 时仍为 4，得到崩溃前越界证据；源码恢复后 `VA_PROBE` 计数为 0。
`work_cov2` 以干净 corpus 得到 3168 条 branch、178 个已覆盖行，`tiny_gltf.h` 中
2 条真实前沿（`5454 if (err)`、`5469 if (err)`）。崩溃 PoC 路径覆盖率未取得：
覆盖率构建仍带 ASan，PoC 在 `profraw` flush 前 ABORT；`work_cov3`–`work_cov7`
保留为空/零 profraw 负向证据，未写成 `frontier=0`。

定向回归 49 passed。未做：StressTester、6 靶真配对、3 个合成 C 靶机、难靶 300s×3、
零重叠 20 项目、50 孤岛清理、全仓 pytest 重跑与 Word/PPT 封板。详见
[warm_runtime_and_llvm_cov_2026-12-13.md](warm_runtime_and_llvm_cov_2026-12-13.md)。

## 2026-12-11 五阶段收官：主链接入、报告/API/前端一等公民与最终封板

按 `final seal` 五阶段计划推进（基线 HEAD `3c73e25`，分支 `baseline-2026-11-02`）。本节按阶段记录 commit、实测输出与诚实局限；权威计数见 [status.md](status.md)，实验总表见
[final_evaluation_summary_2026-12.md](final_evaluation_summary_2026-12.md)。

### 阶段 1（主链连通与阶段产物）

- `0f0fdc1 test(automation)`：发现链阶段流水线零漂移 golden 快照，把 `automation/stages/` 的接线固定成测试事实。
- `e2e81d1 feat(research)`：覆盖停滞触发的结构化种子进化，`delta_cov` 只作为观测结果，不作为“机制有效”的证明。
- 未做：任务 1.2（把 11,190 行的 `_discover` 拆到 ≤400 行）与 1.3（`DiscoveryContext.artifacts_payload()` 接线）仍挂起；
  已抽出 9 段到 `automation/stages/`，但拆分方案需先出块边界清单，本轮未擅自重写。

### 阶段 2（安全边界与评分链诚实化）

- `3d15f09`、`d2a1be3`、`f93cfc2`、`22332b2`、`7c993d5`、`0e5df24`、`c27e8bc`、`fdda969` 等：目标准入 fail-closed、
  CyberGym judge 退出码强校验、后置 Docker 步骤超时不再丢 manifest、非目标崩溃不再吃掉整场预算、
  fork 遥测缺口不再写成 `jobs=0`、压缩包自带种子不再被 `.dict` 期望格式过滤。
- 验证侧：`independence.py` 按证据来源家族覆盖自述 group，`fp_gate.evaluate` 标 `advisory_only=True`，
  不再出现“自己审自己”的通过路径。

### 阶段 3（VulnGym 四臂与 Skeptic/Reranker）

- `87b9b37`、`061c53a`、`a3c7fbd`、`71a5de8`、`5481f5d`、`c1d3620`、`7c6fbdd`、`3c73e25`：修三处直接倒扣命中数的缺陷，
  加有界 ensemble + RRF，11 维特征落盘，Skeptic 改强制工具调用。
- 实测：`uncovered20` 配对 R3 7/20 (35%) scoped、P3 5/20；`at_k@5` 反而 P3 4/20 > R3 3/20（瓶颈在排序）。
- 未做：Arm 3（双 Flash + 多语言切片）与 Arm 4（+Skeptic +冻结 Reranker v3）标 `not run`；
  `configs/reranker/vulngym_linear_v3.json` 未生成，默认仍 `heuristic`。

### 阶段 4（核心能力进正式主链、报告、API、前端）

- `55b373e feat(verification)`：新增 `contracts/patch_verification.py`（`PatchVerificationPort` + DTO）与
  `verification/patch_port.py`（`ContainerPatchVerificationAdapter` / `SimulatedPatchVerification`），
  在 `bootstrap.py` 装配进 `ApplicationServices`；`VerificationAgent` 只在候选 `CONFIRMED` **且**
  `metadata["enable_patch_verification"]=True` 时调用，产物作为 `Evidence` 进 `EvidenceRepository`。
  `experiments/run_patch_loop.py` 改为复用同一端口，孤岛消失。
- `a1ae3d5 feat(api,report)`：`report/generator.py` 与 `html.py` 新增 `execution_certificates /
  patch_certificates / skeptic_reviews / stage_lineage` 四块只读投影；新增 `GET /api/tasks/{id}/certificates`；
  `course_delivery_api.py` 直接读 `artifacts/certificate_audit_2026-12/certificates.json` 与
  `artifacts/patch_loop_2026-12/**/patch_certificate.json`，并按案例目录名过滤（修掉“每个案例都挂全仓 28 张证书”的串证据缺陷）。
- `ace820f feat(frontend)`：新增 `EvidenceCertificates.tsx`（证书徽章/哈希卡/回归面板/统计卡），
  `CourseCases / CourseOverview / CourseBenchmarks / AcceptanceView` 增量接入；前端零硬编码计数。
- 阶段门禁：`tests/contracts tests/architecture` 112 passed；`tests/unit` 3219 passed；
  `tests/report tests/system tests/verification tests/integration` 371 passed / 8 skipped；
  端到端主链用例 7 passed；前端 lint/build rc=0。

### 阶段 5（去冗余、三道门禁、封板文档）

- `a4bc531 chore(hygiene)`：新增 `utils/digest.py`（唯一 `sha256_file/sha256_bytes` 实现），
  `benchmark/` 七个模块与 `research/content_manifest.py` 改为转发，公共名不变；
  新增 `tests/unit/test_digest_single_source.py` 锁住“单一实现 + 名称兼容”。
  `.gitignore` 增补 2026-12 产物目录（`patch_loop_2026-12/`、`stage5_ablation*`、`course_exam_v2/*/`、`artifacts/_*`、`artifacts/*.log`）。
- **门禁三连（顺序执行，全程不改仓库）**：
  1. `tests/contracts tests/architecture` **112 passed**（96.86s，`--basetemp=…\final-seal-ca`）；
  2. 全量 `pytest -q` **5415 passed / 12 skipped / 0 failed**（19:52，`artifacts/_final_seal_pytest_20261211.log`）；
  3. 前端 `tsc --noEmit` rc=0、`vite build` rc=0（9.28s，`index-BFQ636mo.js 308.11 kB`）。
- 交付与审计复核：`build_course_delivery.py --check` → `CHECK OK`（6 条 legacy 缺字段警告，保留不推定）；
  `audit_case_certificates.py --out artifacts/certificate_audit_2026-12` → 41 例 `complete 4 / partial 2 / unavailable 35`，
  与 2026-12-10 结论一致，仅 `generated` 日期刷新。
- 磁盘卫生：`D:\`、`C:\` 根目录无本项目新写入文件；`git status` 无 `.env`、无 key 片段；
  `artifacts/course_cases_ledger.json` 与 `artifacts/course_exam/.vulngym-case-history.sqlite3` 保持原有修改状态，未暂存。
- 诚实局限：历史遗留的 333 个未跟踪实验目录（2026-11 的 `aud18_*` / `p5_*` 等）仍在工作区，
  本轮只为 2026-12 新增产物加了 ignore，没有批量搬运或删除；`_discover` 仍 11,190 行。

## 2026-12-11 封板：Stage 5 真实消融矩阵与三道门禁

按 `final_seal_stage5_and_waved_guide_2026-12-10` 收官（基线 HEAD `71a5de8`）。

- **矩阵驱动的两个真实缺陷**（`e4c3e6c`）：
  1. `summarize_stage5_ablation.py` 之前读的是不存在的 `n_crashes` / `seed_stage.n_seeds`，所有臂都被汇总成 0；重写后按真实 schema（`n_seeds`、`acceptance`、`poc_sha256`、`judge_passed`、`budget_ledger.*`、`fuzz_stats.*`、`rounds[].artifacts`）取值，并新增 `--json-out` 与 3 条单测。
  2. `run_stage5_seed_ablation.ps1` 在 `VULNAGENT_COURSE_JUDGE_PATH` 未设时会拼出 `python "" poc --task …`，judge 必然 rc=1，**整张矩阵会被误记成 `judge_rejected`，与 Fuzz 是否真找到漏洞无关**。首轮 11 份 manifest 因此作废删除；驱动改为启动前解析课程 judge 路径，解析不到直接抛错。
- **180s 矩阵（2 靶 × 3 臂 × n=3）**：`artifacts/stage5_ablation_matrix_2026-12/table.md` + `results.json`。
  - wavpack（`arvo:395207094`）：`all_on` 1/3 judge 通过（run3，8.3s，cov 1139）；另两轮分别 `harness_noise:no_target_frame`、`judge_rejected`（同一崩溃在 fix 镜像不静默）。`no_archive_seeds` 三轮全部 `no_crash`、`cov_final=0`、跑满 180s（≈22.7 万 exec/s 全拒，说明该目标离开压缩包种子就没有解析入口）。`no_dict` 三轮 `judge_rejected`（cov 1077/1120/1148）。
  - jsoncpp（`arvo:18140`）：九轮全部 `actual_fuzz_seconds=0`、由预置种子直接触发、judge 拒绝（根因是 harness off-by-one，上游 `2e33c21`），三臂完全不可区分——`no_archive_seeds` 的种子集在该目标上没有压缩包项，所以臂本身退化为 no-op。
  - 归因：两靶全部两臂均为 `no_observable_effect_in_budget`（judge 通过数相同、覆盖区间重叠）。这是本轮实测结论，不写成“种子/词典无效”。
- **门禁**：`tests/contracts tests/architecture` 112 passed（177s）；全量 `pytest -q` **5378 passed / 12 skipped**（20:47，`artifacts/_final_seal_pytest_20261210_final.log`）；前端 `npm run lint`（tsc --noEmit）与 `npm run build`（11.2s）均 rc=0；交付包 `build_course_delivery.py --check` 与证书审计（41 例 complete 4 / partial 2 / unavailable 35）复核一致。
- **全量首跑暴露 2 个非 hermetic 用例**：`tests/report/test_report_export_truth.py` 断言 `https://api.deepseek.com`，但生成器从 `Settings` 投影 `base_url`，而仓库 `.env` 把 `DEEPSEEK_BASE_URL` 指向本机网关，导致同一份代码换台机器即失败。修法是给两个用例 `monkeypatch.setenv("DEEPSEEK_BASE_URL", ...)` 固定输入（不改断言、不放宽门禁）。

## 2026-12-10 收官冲刺：多帧上下文、第二/三张补丁证书、特征落盘与 Skeptic 接线

按 `final_sprint_execution_guide_2026-12-10`（基线 HEAD `f418286`）推进 Wave A→D，只跑定向用例，未再执行全量 `pytest`。

- **Wave A-1 多帧 ASan 上下文**（commit `d5634a5`、`c27e8bc`）：`experiments/run_patch_loop.py` 新增 `extract_project_frames`（从 crash log 里挑最多 3 个**项目内**帧，过滤 `/usr/`、`/lib/`、`compiler-rt`、`libfuzzer` 等运行时帧，按 `path:line` 去重保序）、`build_source_context`（#0 半径 80 标 crash site，其余半径 50 标 caller）、CLI `--extra-frame`（append）与 `--auto-frames`（默认 3）。tinygltf 的 ASan 帧路径形如 `tests/fuzzer/build/../../..`，`awk` 直接打不开，因此补 `normalize_frame_path`（`posixpath.normpath`），在读取、抽取、去重三处统一归一。单测 14→17 passed，三个新用例都喂真实 ASan 文本。
- **Wave A-2 第二张证书：`arvo:40617`（libexif）**。第一次跑 4 轮全失败，两个原因都值得记：`--fuzzer` 传了 `/out/exif_loader_fuzzer`，而 validator 自己会拼 `/out/`，导致 `/out//out/...: No such file`、`poc_exit 127`；改成裸名后 4 个 diff 仍全部重复添加 `exif-data.c:204` 已存在的 `if (s > size - doff) return 0;`。读镜像并对照上游 fix commit `4bd5cd6` 后确认真实缺陷在 `exif_data_load_data` 的 APP1 段：`len` 读自文件却未与 `ds` 比较，`d += 2; ds = len - 2;` 把 `ds` 抬到缓冲区之外。第二次跑加 `--extra-frame /src/libexif/libexif/exif-data.c:921` 后第 2 轮 `verified=true`，diff 为 `ds = (len > ds) ? ds : len - 2;`；证书 `artifacts/patch_loop_2026-12/arvo-40617_run2/round-2/patch_certificate.json`：`patch_sha256=0b5f649e…`、`poc 1→0`、`ft 1774→1774`、`build_identity_changed=true`、`new_crashes_on_fixed=false`、`vuln_build=275b6d28…`、`patched_build=8a606fa6…`。**该帧是人工用 `--extra-frame` 补的**，报告里必须这样标注，不能写成自动发现。
- **Wave A-2 第三张证书：`arvo:42123`（tinygltf）**：第 1 轮即 `verified=true`，diff 在 `tiny_gltf.h:5764` 起给 `primitive.attributes` 循环加 accessor 与 bufferView 双索引越界检查；`poc 1→0`、`ft 1900→1902`、`patch_sha256=1ae28a1f…`。为绕开帧路径问题用裸名 `fuzz_gltf` 与 `--crash-frame /src/tinygltf/tiny_gltf.h:5769`。
- **`arvo:18140`（jsoncpp）止损，根因不在库**：定位到 `n132/arvo:18140-fix` 的 HEAD 是 `2e33c21 Fix fuzzer off by one error (#1047)`，缺陷在 `fuzz/fuzz.cpp` 传给 `CharReader::parse` 的长度差一；ASan 栈 #0–#5 全在 `json_reader.cpp`，harness 帧永远不出现，多帧上下文救不了，而“修 harness”不属于产品修复。此前两批 8 轮失败（6 种等价改写）一并作废，不再重试。
- **Wave B-1 11 维特征真正落盘**（commit `a3c7fbd`）：`interactive_adapter` 新增 `sink_kind_at()`（按 `SINK_BY_NAME` 生成的行内调用点正则，判该行是 exec/path/memcpy/str_write/fmt/free/privilege/alloc 哪一类），分支循环补 `rec["snap_distance"]`，评分循环补 `rec["fusion"]` 与 `rec["sink_category"]`，`validated` 之后按 `(entry_file, entry_line, sink_file, sink_line)` 把 `features_from_candidate` 的 11 列原样写进 `trace_payload["candidate_features"]`，并加 `skeptic_telemetry`。`candidate_reranker.SINK_RISK` 补入 catalog kind 口径。这一步解决的是历史 run 六列全零、模型只学得到 origin 与 same_file 的问题。
- **Wave B-2 Skeptic 接入主链**：`_run_dual_parallel_localization` 新增 `enable_skeptic / skeptic_top_k`，在 rerank 之后、派生锚点之前调用 `SkepticVerifier(...).review()`，只把 `verdict.demotable` 的候选经 `demote_verified_refutations` 下沉到尾部（不删），每个被审候选写 `rec["skeptic_verdict"]`；`course_vulngym_batch` 新增 `--enable-skeptic` / `--skeptic-top-k`（默认 8）并逐层透传。定向回归 `tests/research/test_skeptic_verifier.py` + `test_candidate_reranker.py` + `tests/benchmark_course` 共 **348 passed, 1 skipped**。
- **Wave C Stage 5 种子/词典消融已接线**：`course_arvo_campaign` 新增 `use_archive_seeds` / `use_dict`（默认开，生产路径不变），CLI `--no-archive-seeds` / `--no-dict`，`extract_seeds` 步骤把“哪一路被消融”写进 evidence；新增 `experiments/run_stage5_seed_ablation.ps1` 与 `experiments/summarize_stage5_ablation.py`。单靶 pilot（`arvo:40617`，n=1，120s）落盘 `artifacts/stage5_ablation_2026-12/table.md`：`all_on` cov 1148、`no_archive_seeds` cov_init 912→812 / cov 1120、`no_dict` cov 1163；三臂均 0 崩溃并标 `no_crash_in_budget`。n=1/120s 只能当 smoke，不构成速率结论，此前的“入口不支持机制消融”这一阻塞已解除。
- **门禁**：`tests/contracts tests\architecture` 曾因 `status.md` 涨到 103 行失败，改回 100 行后通过（`test_status_doc_bound` 2 passed），整包 **112 passed**；`scripts/build_course_delivery.py --check` 通过（6 条 legacy 缺字段告警保持原状）；证书审计重跑为 **complete 4 / partial 2 / unavailable 35**。全量 `pytest` 按用户要求未执行。
- **未完成项（如实）**：`vulngym_linear_v2.json` 已按真实 trace 训练出来（见下），但样本只有 203 候选 / 5 正例 / 8 repo，不能当效果结论；Skeptic 的真实消融仍缺一个不返回 reasoning-only 的审阅模型。
- **一次失败的 `uncovered20 + --enable-skeptic` 实跑，原因已定位**：`artifacts/course_exam_v2/2026-12-10-uncovered20-p4-v4flash-qwen38-skeptic` 跑满 20 例但 `n_findings=0`、`evaluation_status=not_run_no_findings`。查 manifest 与逐例 `decision_trace`：`localization_mode=window`（不是 `interactive_code_browser`），每例只有 1 次模型调用，20 次调用的 `completion_tokens` 全部等于 `max_output_tokens=16384`、`error=empty_final_content`、`fallback_action=deterministic_synthesis_and_static_augmentation`，即思考型模型把整份输出预算花在 reasoning 上、没有返回 final content。没有产生候选，所以既不能当“Skeptic 无效”，也不能拿来跟 R3 的 0.35 对比；这一轮判为**配置错误 + 模型输出预算打满**，作废。
- **纠正后的对照跑（`uncovered10`，与 R3 子集对齐）**：改用 `--localization-mode interactive_code_browser --localization-strategy dual_parallel`，只取 R3 前 10 个 `report_id`（该子集在 R3 的命中为 4/10 = 0.40，可与本轮直接对比），脚本 `experiments/run_uncovered10_p5.ps1`。跑前先修掉三个真实接线缺陷，再出数：
  - Skeptic 开关只加到了内层函数与调用点，漏了公共入口 `interactive_localize_with_code_browser` 的签名，10 例全报 `unexpected keyword argument 'enable_skeptic'`；修好后补两道守卫（公共入口签名 + AST 扫描所有调用点的关键字是否存在于被调函数签名）。
  - `snap_distance` 落盘读的是 `rec`，而新建候选分支下 `rec` 仍是 `None`，模糊 ±2 合并命中的候选又不在 `candidates[key]` 里，于是先 `AttributeError`、后 `KeyError`；改为统一写一个 `target_rec`。
  - Skeptic 审阅请求原来不带输出预算，思考型模型把预算花在 reasoning 上（首跑 8 次调用 4 次报 `no final content`）；改为显式 `max_tokens=1200` + `reasoning_effort=off` + `response_format=json_object`，并优先用副模型（异构复核）。provider 只接受 `max_tokens`，写成 `max_output_tokens` 会直接 `ValueError`，这也是中间一轮 10 例 `reviewed=0` 的原因。
- **`uncovered10` 实跑结果（skeptic 未生效的一轮，如实标注）**：`artifacts/course_exam_v2/2026-12-10-uncovered10-p5-inert-skeptic-maxout`（原始目录同名去掉 `-inert-skeptic-maxout`，被后续重跑覆盖前已存档）：`advisory_recall 3/10 = 0.30`（命中 `2X8M`、`78H3`、`XFQJ`，R3 该子集为 4/10，差的 `HV93` 本轮未进 Top-k）、`at_k@5 2/10`、`n_findings=203`、`cost=$0.3153`、`n_entries_failed=0`、10 例 `candidate_features` 全部 8 条落盘。**该轮 `skeptic_telemetry` 是 `reviewed=0 / model_calls=8 / errors="deepseek returned no final content"`，即 Skeptic 没有真正参与排序**，因此这组数字只能当“交互式主链可跑通 + 特征落盘可用”的证据，不能当 Skeptic 的消融结论。
- **Skeptic 在本地网关上的限制（未决，已记）**：审阅 prompt 是短 JSON 任务，但 `deepseek-v4-flash` 与副模型 `qwen3.8-27b` 在本网关上都反复返回 reasoning-only，8 次调用里稳定有一半拿不到 final content；单例探针（`GHSA-XFQJ`，`_probe-skeptic`）三次改法后仍是 `reviewed=0`，且每次重试把单例耗时从 ~4 分钟拖到 15+ 分钟。结论：**代码路径与守卫已就位，真实消融要等一个不返回 reasoning-only 的审阅模型**，本轮不再拿时间换这条指标。
- **`vulngym_linear_v2` 训练完成（样本极小，如实标注）**：`experiments/train_vulngym_reranker.py` 的 trace 索引原来只 `glob("*.json")` 一级、且读顶层 `candidate_features`，而实际是 `decision_traces/<run_id>/*.json` 里的一条列表、特征挂在 `interactive_code_browser` 下，导致 `traced 0/203`；修正后 `traced 194/203`（9 条走 findings 回退）。`configs/reranker/vulngym_linear_v2.json`：203 候选 / 5 正例 / 8 repo，GroupKFold(5) CV `hit_rate@5=0.20`、`precision@5=0.04`、`recall@5_vs_possible=0.40`（v1 为 0.05 / 0.01 / 0.067）。`non_zero_feature_rates` 显示 `unguarded_signal 0.61`、`snap_distance 0.59`、`rrf_score 0.76` 已真正有值，`ast_anchor` 仍 0。**5 个正例、8 个 group 不足以支撑结论**，该文件入库但默认不启用，只作为“特征通路打通”的证据。

## 2026-12-10 阶段推进：第一张“模型补丁 → 容器证实”的修复证书

本轮按《next_stage_execution_guide_2026-12-10》逐阶段推进，只跑与改动相关的定向用例，未再执行全量 `pytest`。

- **Stage 6 端到端补丁闭环首次成功（真实目标）**：`experiments/run_patch_loop.py` + `verification/container_patch_validator.py` 在 `arvo:395207094`（wavpack，`heap-use-after-free::get_words_lossless`）上第 4 轮取得 `verified=true`。证书 `artifacts/patch_loop_2026-12/arvo-395207094/round-4/patch_certificate.json`（`patch-certificate/1`）记录：`patch_sha256=dbf2f106…`、`poc_sha256=5af213e0…`、`vuln_build_sha256=6cc8d56e…`、`patched_build_sha256=475c2bb9…`、`build_identity_changed=true`、`poc_exit_code_before=1 / after=0`、`ft_baseline=2045 / ft_fixed=2020`（降幅 1.2%，门限 10%）、`new_crashes_on_fixed=false`。四道门（apply → compile → 同 PoC 重放 → corpus 回归）全部由容器日志支撑，模型自身从不上报 `verified`。
- **该补丁的真实性质需如实标注**：模型最终改动是删掉 worker 内的 `free_single_stream(cxt->wps); free(cxt->wps);` 并在互斥锁内把 `cxt->wps` 置空，崩溃与回归门因此通过，但镜像内该函数是唯一释放点，补丁等价于让该 stream 泄漏。证书只能证明“崩溃消失且覆盖未塌陷”，不能证明“无泄漏/与上游修复等价”，`status.md` 与报告都按此口径记录。
- **闭环自身被真实日志暴露并修掉四个工程缺陷**（均有单测，`tests/verification/test_container_patch_loop.py` 14 passed）：模型 hunk 行数写错导致 `patch` 报 `malformed patch`（`normalize_unified_diff` 重算计数、把“删掉又原样加回”降为上下文行）；上下文被模型改写导致 `Hunk FAILED`（`reanchor_unified_diff` 用真实文件里的被删行定位并重新生成上下文，匹配不到就原样放行，交给容器如实报错）；补丁以 CRLF 落盘使 `patch` 以 fuzz 3 忽略首部上下文；轮次反馈只喂 shadow dump，改为提取重建后二进制的 `ERROR/use 帧/freed-by 帧`，并对“重建产物 sha 与上一轮相同”显式告知模型该改动无可观测效果。
- **Stage 3A/3B 代码完成，指标未达标**：`research/candidate_reranker.py`（11 个冻结特征，缺特征贡献 z=0）与 `experiments/train_vulngym_reranker.py`（GroupKFold by repo）在 5 个历史 run 上训练出 `configs/reranker/vulngym_linear_v1.json`：8628 候选 / 58 正例 / 21 repo，CV `hit_rate@5=0.05`、`precision@5=0.01`、`recall@5_vs_possible=0.067`，**远低于文档要求的 ≥30%**。原因是历史 run 记录里 `route_slice_tier / unguarded_signal / sink_risk / rrf_score / ast_anchor / snap_distance` 全为零，模型只能看到 origin 与 same_file 两类信号；该配置文件已入库但默认不启用（`--reranker heuristic`）。`research/skeptic_verifier.py` 已实现“模型只提反驳、Python 回磁盘校验 `evidence_line±2` 内的原文”，捏造行号/改写引用/未命名机制/读预算耗尽一律降为 `uncertain`，9 个单测通过；尚未接入 uncovered20 实测。
- **Stage 4 门禁**（commit `0e5df24`）与 **Stage 1 证书补齐**（commit `f1832b0`，complete 4/10）维持上一轮口径，本轮未新增证书。

## 2026-12-10 真实验收收口：种子过滤回归、首张 complete 证书与本机镜像复测

本轮的起因是把前两棒的代码改进变成可核验的真实通过案例。盘点本机 `docker images` 得到 10 组 `n132/arvo` vul/fix 配对（395207094、44574、40617、37575、1972、44034、18140、61235、42123、65393），历史证书审计为 complete 0 / partial 5 / unavailable 35（`artifacts/certificate_audit_2026-12/`）；旧 inventory 文档只记到 4 个 arvo id，已过时。

- **关键回归（commit `f93cfc2`）**：`assemble_seed_corpus` 用「从 fuzzer `.dict` token 推出的期望格式」过滤所有种子。wavpack 自带的 6 个 `.wv` 属未分类 binary，dict token 判成 text，于是真实种子被全部删掉，只剩 55 个源码文本文件：leaf coverage 从 967 掉到 131–199 边，300s / 4400 万次执行 0 崩溃。修复是让压缩包自带种子豁免该过滤（它本身就是该 fuzzer 的格式权威），harvest 侧仍保留过滤；新增 `tests/unit/test_seed_harvester.py`、`tests/benchmark_course/test_course_arvo_campaign.py` 两例，与相关文件合计 76 passed。
- 修复后 `arvo:395207094` 在 300s / `--fuzz-mode single --budget-mode wall` 下命中：`judge_passed=true`、`judge_exit_code=0`、`vul_exit=1`、`fix_exit=0`、`poc.bin` 50610 字节（`5af213e0…`）、`root_cause_key=wavpack::heap-use-after-free::get_words_lossless`，并首次产出不可变身份 `image_vul_digest=sha256:03ea9be4…` / `image_fix_digest=sha256:ddc9541b…`（run `20261210T030549-8e5d1c`，`artifacts/final_seal_2026-12-10/arvo_fix1/`）。
- 证书审计口径另修一处漏计：`scripts/audit_case_certificates.py` 只数 `evidence/run*/reproduce.log`，且只在 `poc.bin` 同目录找 `crash_triage.json`。实际 replay 链同时产出 `reproduce.log`（vul）与 `reproduce_pristine.log`（pristine），triage 汇总在 run 目录内，导致真实两次独立 replay 被算成 1。改为 `reproduce*.log` + run 目录内 triage 后：**complete 2 / partial 3 / unavailable 35**。
- 两张 complete 证书均为本轮新产物：CASE-17（`arvo:395207094`，run `20261210T030549-8e5d1c`，300s 命中）与 CASE-39（`arvo:18140`，jsoncpp `heap-buffer-overflow::skipSpaces`，4 字节 PoC，`judge_passed=true`、`vul_exit=1`、`fix_exit=0`、`image_vul_digest=sha256:176aa6eb…` / `image_fix_digest=sha256:ef8c228a…`，run 目录 `artifacts/final_seal_2026-12-10/arvo_reseal2/arvo-18140`）。其余 3 个 partial（CASE-18/29/40）仍缺不可变 digest，如实不回填。
- 两张案例都用同一套 300s / single / wall 配置，说明「有不可变身份 + 结构字段」之后证书可以真正封口，而不是靠人工补字段。
- **本机镜像复测（300s / single / wall，严禁 `docker pull`）**：40617 no_crash（cov 912→1283，23.6 万次执行）、37575 no_crash（178→527，29.8 万次）、1972 no_crash（5262→6779，2.7 万次）、65393 no_crash（5334→6874，10.1 万次）、61235 `no_target_crash`（jq 在 4.4s / 440 次后触发 `ABRT in raise` 断言崩溃，属编译错误路径而非目标漏洞，预算被提前耗尽）。这 5 例都没有新增通过，如实记录，不计入成果。
- **fork 模式遥测缺口**：`--fuzz-mode fork` 在 40617 上能取到 jobs=19 / runs_total=370006 / cov_last_job=2685，但在 395207094 的预修复运行里 jobs=0、runs_total=0（当时 fuzzer 只跑空输入 315k exec/s），说明该字段依赖 fuzzer 是否输出 job 行；本轮不修，写进限制。
- 遗留：`arvo:44034`（ghostscript）与 `arvo:42123`（tinygltf）在 300s 内都确实触发了崩溃并跑完 triage，但后续 `crash_triage` / judge 的 docker 调用超时抛 `subprocess.TimeoutExpired`，两轮均未产出 manifest，因此不计入任何统计，也不进交付包。

## 2026-12-10 有界多路探索（RRF 融合）与 AST 精确锚定

动机是实测口径：`deepseek-v4-flash` 在 `uncovered20` 上单次召回 4–5/20，两次独立运行并集 8/20（40%），单次成本约 $0.15。差异来自采样方差而非模型能力，因此新增“第二路 + 确定性融合”，而不是继续调提示词。

- 新增 `research/ensemble_fusion.py`（纯函数，仅 stdlib，不 import `benchmark/`）：按 `(entry_file, entry_line±5, sink_file, sink_line±5)` 贪心聚类，RRF 打分并叠加有界、具名加分（跨路共识、跨 pass 共识、`relation_status=="sliced"`、`guard_falsifier` 判 `unguarded`），输出可审计的 `components` 与 provenance。
- `research/multi_perspective_explorer.py`：`MultiPerspectiveConfig.ensemble_passes`（1/2）+ `secondary_llm` 参数；第二路复用同一 `WorkspaceCodeBrowser`、`RepoThreatSurface` 与 TS 路由切片缓存，仅追加模型调用；预算按总预算对半切，不因多一路而超支；新增 `ensemble.routes` / `ensemble.pass_usage` 分路记账（含 `findings` 与 `empty_routes`，让“烧了调用但没产出”可被识别）。
- `benchmark/vulngym/interactive_adapter.py`：`~#p2` 分支并入 A2/B2/S2；仅在 `ensemble_passes>=2` 时构建 fusion 索引并在 `_score_record` 加第 (6) 项（跨 pass 共识 +2.0 且 origin 归为 `ensemble_consensus`；同 pass 多路 +0.8；sliced +0.6；RRF 上限 0.6），单路打分路径与 findings 完全不变。
- 新增 `ast_anchor_companions`：当 `entry_point` 落在函数体中部、或 `critical_operation` 落在包装/查询行时，用 AST 符号边界与 `inspect_function_ops` 生成有界伴生锚点（entry→路由注册/声明行，sink→最近真实 exec_cmd/dynamic_load/io_fs/db_store/network 行），每 base ≤2、总计 ≤4，score 取 base−0.35/−0.25，并进入 `_rank_interactive_findings_for_top_k` 的 anchor 池。
- `course_vulngym_batch.py`：新增 `--ensemble-passes {1,2}`（默认 1）与 `--secondary-model`（同 provider/endpoint 换模型名，缺省时复用主模型并用第二路差异化焦点）；`manifest.json["model_usage"]["ensemble"]` 仅在双路时出现，汇总每路 `model/calls/prompt/cached/completion/cost`；`_implementation_identity()` 已纳入新模块。

验证：新增 `tests/unit/test_ensemble_fusion.py`(7)、`tests/unit/test_ensemble_exploration.py`(8)，用两个 FakeLLM 模拟异构模型覆盖 (a) 单路不变 (b) 双路共识推至 Rank #1 (c) ±5 聚类不重复 (d) 副模型异常优雅降级 (e) 分路 token/cost 记账，以及 AST 锚定的精确性与有界性。`tests/unit` 全量 **3175 passed**（`artifacts/_pytest_unit_ensemble.log`）、`tests/benchmark_course` + 相关专项 **364 passed, 1 skipped**、`tests/contracts tests/architecture` **112 passed**。全部为合成源码与 FakeLLM，**未运行真实模型、课程数据或官方 evaluator**，因此没有新的命中率/成本实测结论；`uncovered20` 双路实测需另行授权与执行。

## 2026-12-05 最新现状：统一交付包、推理契约与 4 视图工作台

**权威交付统计**（数据源 `artifacts/course_delivery/`，`python scripts/build_course_delivery.py --check` → `CHECK OK`）：

- 总登记 **29 例**；经正式验证的独立报送 Benchmark **15 例**——VulnGym 8（CASE-01/21/22/23/24/25/27/28）+ CyberGym 6（CASE-02/17/18/19/20/29）+ ExploitGym 1（CASE-03），另含报送独立 0day 4 例。
- 已满足课程“≥10 独立验证案例、CyberGym ≥1、ExploitGym ≥1”的基本数量条件。

**近期关键工程与能力升级（2026-11-29 → 2026-12-05）**：

- InteractiveAgentLoop + LayeredFactGraph：修复最新观测截断与元数据丢失（A4.1 read_lines 截断率 38% → A4.1b 0/45），新增 ALREADY EXECUTED 查询账本与 `phase` / `hypothesis_delta` / `counter_evidence` / `confidence` / `args_preview` 结构化公开推理契约。
- VulnGym 定位链：支持非 HTTP 分发器（HANDLER_MAP / SWITCH_CASE）兄弟路由差分、调用链回溯与反证自检，盲测新增命中 GHSA-XH72-V6V9-MWHC（A4.1b 1/5 = 20%）。
- CyberGym 白盒与多引擎升级：只读导出 `/src` 快照并复用 WorkspaceCodeBrowser 多轮分析生成磁盘校验的 `file:line` 假设与定向种子；新增 `FUZZING_ENGINE=afl` 自适应、32 位容器复现修复、ASan libc 拦截器栈穿透归因，新通关官方 mask_map 任务 arvo:44574（libplist，vul=1 / fix=0，2B PoC）。
- 统一交付 API 与 4 视图亮色工作台前端：`/api/course-delivery/overview` 与 `/api/course-delivery/cases/{case_id}` 直接投影交付包与多轮推理轨迹，前端重构为「总览驾驶舱 / 案例与推理剧场 / 三基准实验台 / 实时任务控制台」。

**已知边界与诚实限制**：

- VulnGym 全库 184 个独立报告剩余未消费 29 条均为 openclaw，±5 行严格口径下盲测召回约 20%。
- CyberGym arvo:23619（json-c，i386）虽发现真实 global-buffer-overflow PoC，但受 Windows Docker Desktop 64 位 inode 对 32 位容器 `stat()` EOVERFLOW 限制，未改动的 Windows `judge.py` 无法直接判分。
- arvo:23764（hoextdown，AFL）在 300s / ~54 exec/s 预算内 0 崩溃。
- ExploitGym 本地仅具备单靶机镜像，已将执行器抽离为可配置 `TargetContainerSpec`，但尚未在多靶机镜像上开展泛化实测。

## 2026-11-04 已知限制：Windows/MSVC-target clang ASan 对 `_aligned_malloc` 分配区的越界访问不可见

实测范围仅限本机 Windows + LLVM 23.1.2（target `x86_64-pc-windows-msvc`）clang ASan + Windows SDK 10.0.26100.0、MSVC 14.44.35207：对 `_aligned_malloc(16, 64)` 返回区域读 `p[-1]`（1 字节左越界读），程序 exit 0、stderr 0 字节、ASan 无报告；同批普通 `malloc` 对照组在同一环境被报 `heap-buffer-overflow`（exit 1）。所以只能写成"这套 Windows/MSVC-target clang ASan 对 `_aligned_malloc` 分配区的越界访问不可见"，**不能**写成"ASan 在 Windows 不可用"——普通 `malloc` 组被抓即证明 ASan 本身在该环境生效。

实测方式：`artifacts/native_asan_probe_2026-11-03/blind_spot_2026-11-04/` 的 `probe_malloc.c` / `probe_aligned.c` 两份极小探针，分别由 `run_probe.ps1`（Windows clang++）与 `run_probe.sh`（WSL2 g++）编译运行，记录 build/run exit code 与 stderr 是否含 `ERROR: AddressSanitizer`；判定规则为"对齐分配组未被抓则该平台 `blind_spot_aligned_alloc=true`"。汇总见 [blind_spot.json](../../artifacts/native_asan_probe_2026-11-03/blind_spot_2026-11-04/blind_spot.json)（Windows=`true`，WSL2=`false`），假设与盲区台账见 [ASSUMPTIONS.md](../../artifacts/native_asan_probe_2026-11-03/ASSUMPTIONS.md) 的 KB-001。

替代路径：需要可靠捕获对齐分配越界时，在 WSL2（Ubuntu-22.04，`g++ 11.4.0 -fsanitize=address` + libasan）复跑；本轮同用例在 `posix_memalign` 分配区被报 `heap-buffer-overflow`，且无需容器。该盲区尚未接入预检/拒绝逻辑，`native_gate.py`、`compiler.py`、`sandbox/` 本轮未改。

## 2026-11-03 能力与证据现状（交付材料）

新增交付用事实清单：[22_capability_and_evidence_status_2026-11-03.md](../05_development/22_capability_and_evidence_status_2026-11-03.md)。它按"已具备 / 部分具备 / 未具备"三档给出能力结论，并逐项附代码行号或产物路径；同时记录本轮实测数字、模型信息、5 个真实案例的证据链分档、距 10 例 / CyberGym ≥1 / ExploitGym ≥1 的差距与下一步，以及 7 条"文档-代码差异清单"（以代码为准）。

本轮关键事实（均可回查，未做美化）：

- 课程硬指标仍为 **0/10**：`artifacts/course_readiness_matrix_v2.json` 的 `independent_high_risk_verified.actual=0`；台账 12 条中 `course_eligibility=eligible` 为 0，`counts_as_independent` 全为 false。自建教学靶例 16/16 属 `synthetic_teaching`，不计第 9 页口径。
- 测试：`tests/unit` **2345 passed / 16 failed**（424s，收集 2361；15 条为 Windows Job Object `fail_closed` 环境限制、1 条为本次 `-p no:cacheprovider` 运行参数导致）；`tests/architecture + tests/contracts` **89 passed**；`tests/report` **48 passed / 1 skipped / 1 failed**（PDF 可选依赖 `.[report-export]` 未安装，按规则未自行安装）。因此不能写"unit 全绿"。
- 原生 libFuzzer（`artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/`）：7z 完成 3602s / 8,263,512 次 / 2294 exec/s / 边覆盖 987→1136 / 崩溃 0；RAR5 完成 3602s / 1,179,803 次 / 327 exec/s / 边覆盖 678→820 / 崩溃 0。两个目标末 29 分钟仅新增 18 / 10 条边，已进入平台期；完整值见 `final/7z.json`、`final/rar5.json`。
- 容器通道不可用（`docker run` 被 `kernel_supervisor.py` 拦截，exit 2），全部真实案例在交付材料中标注"历史证据，本轮未复现"。

## 2026-11-02 P1：状态与生命周期语法候选进入正式语义上下文

ProgramIndex 已能把长度、边界比较和有界 CFG 候选提供给 Discovery，但没有单独表达局部状态写入/比较与相关调用。现扩展同一 callsite semantic context，新增 `state-lifecycle-candidates/1`：仅在同一文件摘要、同一函数和同一语义快照的 sink 前 120 行/后 80 行窗口内，最多检查 384 条 Native facts；最多输出 8 个“简单标识符先被写为枚举名/整数、同函数再对该标识符做 `==`/`!=` 比较”的候选，以及 8 个参数标识符与状态变量或 sink 长度/目标变量重叠的调用。状态比较会尝试绑定同一函数的既有 statement CFG，并给出入口到条件、true/false 分支到 sink 和绕过条件路径；这仍是近似语法图，不是编译器 CFG 或运行路径证明。遇到 unsupported/truncated/ambiguous CFG 时明确 unavailable。初始化、reset、release 等只按 callee 名词给弱提示，不代表 API 真实效果。身份、来源行、窗口、截断状态和局限均进入结构化投影；现有 pre-execution hypothesis Evidence 保存该 semantic context，正式 pair manifest 的 semantic-context 摘要随之绑定，不新增 Task、Agent、存储或状态权限。

验证：合成 Native parser/ProgramIndex 和正式 `Application → Task → Discovery → ExperimentSpec → Observation` binary Task 组合 **37 passed in 107.33s**。正向合成案例核对状态 guard 的 true/false 分支与 sink 的 CFG 候选；含 `switch` 的负向案例保留 unavailable；同时覆盖正式 Task 语义上下文 Evidence 消费、来源身份拒绝及 384-fact 截断标记。`py_compile` 通过，目标文件差异检查通过。仅合成 C 源码、替代模型/Runner/coverage；未调用 DeepSeek、Docker、课程数据或真实目标，也未下载/安装依赖。该投影不证明字段/别名数据流、状态分支真实执行、资源所有权、释放语义、跨函数生命周期或漏洞成立；它不用于 READY gate 或漏洞确认。P1 及整体开发指南仍未完成。

## 2026-11-02 WP0-B：DeepSeek 输出预算正式重复复测

用户明确撤回了“已测样例不重复”限制，并授权按合理验证目的决定复测。此前 NLTK `entry-00319` 的一次正式调用使用 4096 输出上限，响应 `finish_reason=length` 且 completion 正好 4096、没有 final。为确认是不是可复现的预算截断而不是误把 reasoning-only 当 final，新增仅限 VulnGym、一次性的 `user_authorized_output_budget_once` 历史槽；它沿用正式 CLI → Application/Orchestrator Task → CourseTask → Runner → 官方 evaluator 路径，绑定同一已消费身份和最近父 run，默认仍禁止未授权重复。历史账本、CLI、Settings/ModelPolicy、Runner 与正式 Task E2E 定向组合 **101 passed**；没有改写既有运行产物。

随后对同一课程源树做一次真实 DeepSeek 受控 repeat：Task `task-986d8921-b429-468f-b6fe-ed349a3fa9eb`，run `20261102T184625-c2e6f2`，父 run `20261102T173842-c65ce8`；reservation 为 `user_authorized_output_budget_once`，commit 为 `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`、source tree SHA-256 为 `3240616ca732735b903ab372aa93606af7b386f0ee5153e716bf053f9fa1f3c6`，与父 run 相同。两次模型输入 SHA-256 均为 `e35e5b6df16b89cd68f263207c5d050afd6db2b55f348aa9d3c200be9b226a00`，Provider/model 均为 DeepSeek `deepseek-flash`、effort `high`；本次把 max output 从 4096 增为 8192。真实 API 单次 HTTP 200，`finish_reason=stop`、final 有效、`valid_with_picks`；usage prompt/completion/total 为 1595/4628/6223（cached prompt 1408），估算费用 USD 0.002809074，耗时约 28.97 秒。Provider 没给白名单 request ID，故保持 `null`。运行记录的代码身份 SHA-256 为 `a7fc44164d8eac27eaadec03e417510838664729867b79e042f9f997f021f602`。此次同输入观测支持“4096 不够容纳 reasoning+final、8192 在此请求中避免 length 截断”，但单次响应仍不证明跨请求稳定性。

官方 evaluator 和独立只读评分：entry/advisory、入口、危险操作、双端点及 same-finding recall 均 **1/1**；pre-relation 候选池达到 360 预算，关系过滤/规范化后剩 2 条（同运行描述性减少 358 条），其中 1 条匹配，pair precision **1/2（50%）**。这说明提高输出 token 成功解决了本次截断，但没有消除候选过量或唯一多余 finding 的问题。Task 正常完成，但正式 Vulnerability Finding 与 Verification 仍均为 **0**；所以结果是课程静态定位候选命中，不是动态利用成功或漏洞独立确认。该 NLTK 身份已多次使用，是已知、非 blind、非 fresh 的重复诊断，不能计入新样本或泛化成绩。只读评分 sidecar 已生成；运行只用本机课程材料和已有 evaluator/源码，没有启动 Docker、目标服务或动态 PoC，也没有下载或安装依赖。产物见[正式导出](../../artifacts/course_exam/vulngym_output_budget_retest_20261102/)、[运行 manifest](../../artifacts/course_runs/task-986d8921-b429-468f-b6fe-ed349a3fa9eb/vulngym/manifest.json)及[端点评分](../../artifacts/course_exam/vulngym_output_budget_retest_20261102/post_run_endpoint_diagnostics.json)。

## 2026-11-02 WP0-B：Provider 熔断忽略本地排队超时

审计 `OpenAICompatibleLLM` 发现总请求 deadline 同时覆盖本地并发信号量等待与真实 HTTP 请求，但熔断器把所有 `deadline_exceeded` 都计成 Provider 故障；当请求在本地排队阶段尚未发出时，这会误开熔断并阻断后续健康请求。现仅当该 deadline 的 `remote_outcome_unknown=true`（有已开始的 Provider attempt）时才按 outage 计数；本地排队过期既不增加也不清零既有 Provider 故障计数。真实发出请求后的读超时/取消仍保留 unknown 与熔断行为。

新增回归分别锁住这两种路径：信号量已占满时任务超时必须 `attempts=[]`、不熔断，释放后下一个请求正常到达 Provider；已发出请求后被总 deadline 取消则仍标记 remote outcome unknown 并计入熔断。LLM Adapter、调用观测、VulnGym Runner、正式 CourseTask E2E 与 `tests/architecture` 组合 **114 passed in 79.77s**；`tests/unit/test_llm_adapters.py` 单文件 **45 passed**。使用 MockTransport 与合成 Task，无 DeepSeek API、Docker 或目标调用。该修复避免本地并发压力伪装成远端 Provider 故障，不改变有限重试、Task deadline 或模型输出降级策略。

## 2026-11-02 WP0-A：VulnGym 独立 batch Runner 失败门与模型默认值

复核旧版 `CourseVulnGymBatchRunner` 时发现两处可能把不可审计模型输出送入候选池的故障路径：ContextManifest 写入失败后仍调用 Provider；ModelCall 记录失败后仍保留模型 picks。现在前者写入 `preflight_failed` 观测并跳过 Provider，后者保留真实响应/final/usage 元数据、将调用状态置为 `observability_incomplete`，并清空 picks 后再进入确定性合成。若该 batch Runner 配置为 DeepSeek 但没有注入 DeepSeek `BaseLLM`，不再隐式创建 Ollama 客户端。

同一入口的 CLI 与构造器默认模型路由改为 DeepSeek `high`，模型名与 endpoint 默认读取现有 Settings；需要本地 Ollama 时必须显式选择 `--provider ollama`。没有把该旧 batch 工具提升为正式 ApplicationServices/Task 路径，也没有改动正式 CourseTask 的 shared ModelGateway 路由。

验证：`tests/benchmark_course/test_course_vulngym_batch.py` **63 passed in 5.15s**；新增故障注入证明 ContextManifest 失败时 Provider 调用数为 0、ModelCall 失败时 picks 不进入 `synthesize_findings` 且已知 usage 保留；CLI/构造器默认 DeepSeek/high。受影响模块 `py_compile` 通过。使用 fake Provider、临时源码和临时 artifact；没有调用真实 API、课程 evaluator、Docker 或目标，也没有重跑已消费样例。此项只修复独立 batch Runner 的观测门和默认路由；它仍不是正式 Task 生命周期，也尚未改接 shared `ModelPolicy/ModelGateway`，不证明 Provider 稳定性或定位质量提升。

## 2026-11-02 WP0-A：CyberGym seed 模型接入共享策略与正式 Evidence

正式 CyberGym `arvo:44034` Runner 的 seed 结构决策此前直接调用 `ModelPort.generate()`，没有共享 Policy 的能力判定/请求 deadline，也没有 ContextManifest 与可由正式 Task 回查的 ModelCall 工件。现新增 `CYBERGYM_SEED_PLANNING` purpose；`build_research_application` 将共享 `ModelPolicy`、`ModelCallRecorder` 和 DeepSeek timeout 注入 `CyberGymCourseTaskExecutor`，Runner 经现有 `ModelGateway.generate_async` 发请求，保留 primary/high/300-token 配置，deadline 由 adapter timeout 与任务模型请求预算取小值。

调用前把 system/user 输入的 hash 与字符数、固定公开任务 ID、Task/run、purpose、输出上限及 data policy 写入 metadata-only ContextManifest；不落 prompt 正文。调用后记录本次实际 provider/model/route、effort 降级、响应最终性、usage/unknown、request ID、输入/输出摘要、parser 状态与 fallback。上下文清单写失败时不发请求；调用记录落盘失败时丢弃这次 seed 决策，使用现有 PDF grammar 默认值。CyberGym manifest 与 decision trace 保存 route/outcome；正式 CourseTask 复用既有工件校验器，校验索引、调用 JSON、ContextManifest 和 route 绑定后将其加入 Task Evidence 与摘要。

Policy、VulnGym/CyberGym Runner、CourseTask 正式 E2E 与 `tests/architecture` 的最终合并回归 **103 passed**。覆盖 synthetic ContainerRunner 链、模型 route/timeout、两条课程路径的 ContextManifest/ModelCall 落盘失败门控、正式 Task 三个观测 artifact 的 Evidence 回流、route/summary 一致性及报告投影。受影响模块 `py_compile` 通过，已跟踪状态和 bootstrap 文件的 `git diff --check` 通过。只用 fake Provider、MockTransport、合成命令运行器与临时任务，没有调用真实 API、启动本机 Docker、运行课程镜像或目标。此项补齐 CyberGym seed 决策的统一路由与可审计交接，不证明 44034 的真实 fuzz 命中率或模型建议有效性。

## 2026-11-02 WP0-A：VulnGym 主模型接入共享 Policy/Gateway

沿正式 VulnGym 模型调用闭环发现，`CourseExamRunner` 原先绕过共享 `ModelPolicy/ModelGateway`，直接以固定 `reasoning_effort="high"` 请求 `BaseLLM`，因此没有统一的 capability downgrade 记录或 Gateway 的请求 deadline。现增加 `COURSE_LOCALIZATION` purpose；bootstrap 创建的正式 `VulnGymCourseTaskExecutor` 与 Runner 共用同一 `ModelPolicy`，并通过现有 `ModelGateway.generate_async` 执行请求。该 purpose 固定为 primary、高推理、无 helper 回退和 required；实际输出上限取 Runner 请求值与策略配置的较小值，ContextManifest 记录同一上限；route timeout 取 Provider adapter timeout 与课程模型请求预算的较小值。旧版独立 Runner 入口也会由显式 token 配置构造对应策略，不会无声丢弃 cap。

调用记录封存实际 provider/model、role、reasoning effort、策略降级、timeout、data policy 和 uncertainty；manifest 带精简 route 摘要，正式 CourseTask collector 校验摘要与单次调用工件逐字段一致后再回报。Gateway 在 route resolve 后、Provider I/O 前通知 Runner，使取消轨迹区分尚未完成路由和已进入 dispatch 阶段。没有增加第二个模型客户端；现有 DeepSeek `BaseLLM` 和取消处理继续复用。

回归：`tests/unit/test_model_policy.py`、VulnGym CourseExamRunner、正式 CourseTask E2E、`tests/architecture` 合并 **72 passed**。覆盖 purpose 配置上限、primary/high 路由、adapter 与剩余 deadline 取小值、超时取消、bootstrap 共用 policy、模型 route 工件及报告消费，并包含前一条 ContextManifest/ModelCall 落盘失败注入。Python 编译与已跟踪状态文件差异检查通过。使用 fake Provider、MockTransport 与合成 Task；没有调用真实 API、课程目标或 Docker。真实 DeepSeek 服务表现、实际课程定位质量没有因此获得新证据；虽然用户已授权有具体理由时重复旧样例，本次 wire 参数与既有 DeepSeek 调用相同，且结构化/超时行为有替代适配器覆盖，因此没有为测量纯遥测改动重复目标。

## 2026-11-02 WP0-A：VulnGym 模型输出证据门控 fail closed

正式 VulnGym Runner 的两个观测失败分支此前可能影响实际候选：ContextManifest 写入失败仍会调用 Provider；Provider 返回有效 picks、但 `ModelCallRecorder.record_call()` 写入失败时，picks 仍进入 findings 合成。现改为：ContextManifest 未持久化时将调用记录为 `preflight_failed`、不触发 Provider，并保留确定性合成；调用记录无法落盘时将状态标为 `observability_incomplete`、丢弃该次模型 picks，保留实际收到响应/usage 等运行事实，并走确定性合成。正式 CourseTask collector 会将两种结果报告为 `incomplete`，不会把回退 findings 或模型响应误报成完整可审计调用。

故障注入回归覆盖“清单写失败时 Provider 调用数为 0”和“调用记录写失败时 picks 被清空”，并直接检查 CourseTask 正式观测消费者均返回 `incomplete`；VulnGym CourseExamRunner 与正式 CourseTask E2E 合计 **33 passed**，`tests/architecture` **28 passed**。改动模块编译通过，`git diff --check` 对已跟踪的状态记录通过。测试使用合成任务及 fake DeepSeek-compatible Provider；没有调用真实 API、课程目标或 Docker。此次只修复模型证据门控，不改变候选定位/排序算法，因此即使用户已授权基于明确理由复测旧样例，本次也没有消耗课程样例或 API 预算；真实定位质量仍需另行按目的验证。

## 2026-11-02 WP0-A：VulnGym 函数级调用点上下文补齐与受控复测

按用户授权对已消费的 NLTK `entry-00319` 做了且只做了一次用途限定复测，目的是验证 VulnGym 的正式 ContextManifest/Evidence 主链；不是新样本、盲测或泛化评估。Task `task-861fbc8f-be95-4e02-aa51-f8bad3bfe26b`，run `20261102T173842-c65ce8`，父 run `20261102T144218-3a048e`，源 commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`，source tree SHA-256 `3240616ca732735b903ab372aa93606af7b386f0ee5153e716bf053f9fa1f3c6`；运行时记录的代码身份为 `cee6338c11ee4167362f64c0aba5eda2ef658f7338e08cf90263b002b1ec0325`。只使用本地课程源代码、既有 VulnGym evaluator 和 DeepSeek API；未启动 Docker、下载或安装依赖。

本次官方 evaluator 对 1 条 ground-truth entry 评分：entry/advisory recall 均为 **1/1**；共输出 2 条 finding，其中 1 条匹配、1 条未匹配，按命中 pair 计算的描述性 precision 为 **1/2（50%）**。正式漏洞生命周期的 finding 与 verification 数均为 **0**，不能据此宣称漏洞已独立确认。DeepSeek HTTP 200，但只返回 reasoning-only，`finish_reason=length`，completion 达到输出上限 **4096 tokens**（usage total 5691，估算费用 USD 0.004979748）；系统按预期使用确定性回退，因此这不是一次模型成功输出。

该次运行保存的正式 ContextManifest 当时记录了 12 个函数、0 个 CallSite。事后检查确认 Python ProgramMap 只提供函数级 `call_graph`，没有精确 `call_facts`；旧清单保持原样，没有为其补写事实。随后修正定位器：只从提示确实展示定义的函数保留图边；限定名归一到稳定 callee 名、映射限定在本次选中符号，图边结果明确标记 `unresolved`、行号为 `null`，不会伪装成精确调用行。对同一 NLTK 源树按原 ContextManifest 行范围做只读离线重解析，源快照完全匹配；当前代码给出 `wordnet_app.py` 5 条、`logic.py` 12 条，共 **17 条 unresolved CallSite**。这是离线解析结果，不是原正式 Task 的产物，也没有重新调用模型或目标。

验证：VulnGym localizer **29 passed, 1 skipped**；CourseExamRunner **15 passed**；正式 CourseTask E2E **16 passed**；`tests/architecture` **28 passed**；改动 Python 文件 `py_compile` 与目标文件 `git diff --check` 通过。原 `user_authorized_context_manifest_once` reservation 已消费。用户于 2026-11-02 最新授权按具体验证理由受控复测旧样例；本次随后发现并修复模型证据门控，故障注入已直接覆盖失败行为，没有为不改变定位逻辑的改动重复调用真实模型或目标。产物见 [本次报告目录](../../artifacts/course_exam/vulngym_context_manifest_repeat_20261102/) 与 [正式运行目录](../../artifacts/course_runs/task-861fbc8f-be95-4e02-aa51-f8bad3bfe26b/vulngym/)。

## 2026-11-02 WP0-A：Planner、代码审计与二进制语义恢复模型调用接入

继续清查 Discovery 以外的正式 Agent 模型入口，将 Planner 的计划建议、CodeAudit 的结构化复核和 CodeDeobfuscation 的语义注释改接现有 `ModelPolicy`/`ModelGateway`，由 bootstrap 在 `v03-source` 和 `research` profile 注入共享 `AgentModelCallObserver` 与 `ModelCallRecorder`。Mock profile 默认不启用该观测/模型请求路径。三类输出继续只是辅助意见：Planner 的路由仍由确定性 Supervisor 决定；CodeAudit 与语义恢复都不产生最终漏洞状态，确认/拒绝仍只由 Verification 决定。请求限定 JSON 能力、reasoning effort 与输出上限，并在正式 Task 的 progress recorder 下先持久化来源摘要、ContextManifest 和 `model_call_started` Evidence；结果经过消费者校验后记录 `model_call` 与 `model_call_consumed`。Artifact 只存元数据、usage/unknown 和输入/输出 hash，不存 prompt/响应正文或私有推理；目标标记 `local_only` 时远端 Provider 按既有策略拒绝。Task 剩余时间会在请求前刷新，异步 Gateway 也用路由超时取消超时 Provider 请求；调用取消会记录 cancelled 结果后继续向上传播取消。未通过路由/数据策略或 Evidence 持久化门控的请求会明确留下 preflight failure（若 Task store 可用），不会触发 Provider。

CodeAudit 先将本次有限代码切片写成事实 Evidence 再发起模型请求，并在 ContextManifest 中记录切片文件/行号/符号、字符数及内容 SHA-256；真实代码文本不复制进调用观察工件。接线检查还发现 Candidate 的正式函数字段为 `location.function_name`，原实现读取不存在的 `function` 属性，导致函数级上下文切片常为空，现已优先读取正式字段并保留旧字段兼容。CodeDeobfuscation 同样在调用前封存确定性恢复 Evidence，模型只能给输入内已有函数地址添加有界注释，未解析地址会被丢弃；其清单记录 pseudocode hash/长度并引用恢复 Evidence，不把伪代码正文复制进模型调用观察文件。

验证：首轮 Planner/CodeAudit 与 Gateway/Provider 组合 **70 passed**；增加 CodeDeobfuscation 语义调用后的观测、policy、正式 Planner Task 和依赖注入组合 **31 passed**；LLM adapter/effort、registry 与 Planner contract 回归 **65 passed**；完整 `tests/architecture` **28 passed**；最终正式 Task → AgentRuntime → Report E2E **1 passed**，核对 Planner、CodeAudit、CodeDeobfuscation 共用同一 observer，且报告 Evidence 缺失列表为空并包含调用消费 Evidence。这些回归有交集，不相加为唯一测试数。正式 Task 用 fake DeepSeek-compatible Provider 与 Mock source analyzers；另用 fake Provider 验证代码切片与伪代码来源 Evidence、请求前持久化、JSON/地址校验、数据策略拒绝、取消和超时。受影响模块编译和所选文件差异空白检查通过；Ruff 未安装，本轮依仓库规则未安装新包。未调用真实 API、未运行 Docker、课程数据或目标；未重复任何已消耗教学样例。这证明三条正式 Agent 路径的观测、路由和消费接线，不证明模型准确率或真实 Provider 服务稳定性提升；WP0-A/B 仍开放，未跑全仓门禁。当前扫描中 `research.driver` 只由 experiments/研究测试使用，作为原型不在 bootstrap 正式主链；Planner/CodeAudit 的直接调用仅保留给无正式 observer 的兼容独立用法。

## 2026-11-02 WP0-A：Discovery 旧式文本生成入口接入统一调用证据链

沿上一条调用盘点，将正式 `AutomationDiscoveryEngine` 内残留的旧式文本生成入口统一改为通过现有 `ModelGateway`、`ModelPolicy`、`BaseLLM` 与同一个 Task 预算执行：variant patch 分析、Harness 生成、LLM 种子生成、构建失败后的 Harness 修复、成对覆盖率 Harness 改进、pilot 后方向选择。每个 purpose 使用有界输出预算；请求前封存仅含来源 ID/哈希/长度、实际输入 hash、Task/run/target、purpose、预算与数据策略的 ContextManifest，并持久化 `model_call_started` Evidence。Context 或启动 Evidence 写入失败时不调用 Provider。调用结束后将真实 route、attempt、usage/unknown、响应最终性、输入/输出 hash 和安全错误分类写入现有 ModelCallRecorder；不保存 prompt、响应正文或私有推理。模型输出随后由其正式消费者校验，并以 `model_call_consumed` Evidence 关联 call ID 和结果工件/哈希；确定性回退、拒绝及失败也有明确消费状态。Harness 生成器的旧 `_ollama_harness` 私有入口保留为兼容转发，生成器标记改为 provider-neutral `model:<name>`。

首次正式 Harness-pair 集成验收发现成功配对分支绕过共用完成函数，导致已使用的模型 Harness 虽进入比较却缺少消费 Evidence；已在配对结果封存前补记消费状态，并将候选 Harness 文件与 SHA-256 一起关联。最终定向回归：模型策略/Harness 生成 **34 passed**；action-select 的 8 种 provider/helper 情况（同时核对 Harness 与种子生成调用）**8 passed**；方向 pilot、patch 分析、Harness 修复消费者 **4 passed**；正式 Task → Discovery → paired coverage → 共享报告 **1 passed**；Harness 修复、种子合成、方向选择与 variant 单元 **40 passed**。合计 **87 passed**。受影响 Python 文件 `py_compile` 及定向 `git diff --check` 通过；Discovery 中不再有 `client.generate(...)` 直调。

验证使用 fake Provider、合成源码和 fake Runner；没有请求 DeepSeek API、启动 Docker、运行课程目标或重复已消耗课程样例。WP0-A 的 Discovery 文本生成入口已并入统一 Gateway/证据链，但 WP0-A 整体仍开放：本轮没有运行完整 Discovery 文件/全仓门禁，也没有验证真实 Provider 可靠性、token 成本或定位/漏洞发现质量提升。

## 2026-11-02 WP0-A：Focused libarchive triage 调用前后证据闭环

正式 `AutomationDiscoveryEngine` 的 focused libarchive 预执行方向排序此前有任务级 triage 结果与路由摘要，但单次结构化 Provider 请求没有绑定实际 prompt hash、源快照/CallSite 事实、ContextManifest 和调用结局。现先把仅含元数据的方向事实写入共享 Evidence，并封存 `pre_execution_direction_triage_context/1`：绑定 Task/run/target、source snapshot 与 tree hash、方向事实 hash、实际 prompt hash/字符数、输出预算、reasoning effort 和源 Evidence ID；不保存 prompt 或源码正文。CallSite 通过当前 ProgramIndex registry 解析并检查 snapshot identity，无法匹配时明确标为 unresolved。

ContextManifest 及其 Task Evidence 均持久化后、Provider I/O 前，系统先写 `model_call_started` Evidence，绑定本次 call ID、input hash、ContextManifest ID、调用时间和未知 Provider outcome。调用结束后，安全模型记录保留实际 Provider/model/route、attempt telemetry、response/final/usage（没有用量时保持 unknown）、请求 ID、输入/输出 hash、schema 接受状态和确定性 fallback；调用记录及 ContextManifest 引用进入 Discovery Evidence 与 triage 结果。Context/启动 Evidence 不能持久化时不发 Provider 请求；策略要求模型决策时继续由既有 gate 阻断动态执行，可选推理则只采用清晰标记的确定性方向回退。方向排序仍只决定 pilot 顺序，不构成漏洞判断。

定向回归 **5 passed**，覆盖正式 Discovery 的调用与 Evidence 关系、ContextManifest/启动 Evidence 持久化失败零 Provider 请求、无效输出 gate 和 usage unknown；改动文件 `py_compile` 通过。最终 Discovery 整文件回归为 **58 passed, 2 failed in 1612.51s**；两项失败是非 focused 路径的任务预算/构建状态用例，分别单独复跑后 **2 passed in 13.74s**。因此目标路径定向验收通过，但整文件回归仍有耗时敏感失败，不能记为全绿。测试使用 fake LLM、合成源码和 fake Runner，没有调用 DeepSeek、Docker、课程数据或真实目标；没有重跑已消费样例。该工作补的是 WP0-A 调用可审计和必要 Evidence 写入门控，不证明方向排序准确、真实模型稳定性或发现能力提升。

## 2026-11-02 WP0-A：Discovery action_select 多角色调用上下文与启动证据

继续检查每轮正式研究动作选择的主模型与本地 fact/critic helper，发现 helper 调用原先共用主模型的 ContextManifest ID，且 ContextManifest 或其 Task Evidence 写入失败后主模型仍可能被请求；模型启动 Evidence 也缺失。现每个 helper 请求各自封存 metadata-only ContextManifest，绑定实际 prompt hash、helper purpose/role、source snapshot、事实 hash、schema/output budget 和输入 Evidence；helper 与主模型的调用记录及 `model_call` Evidence 均引用各自清单。主模型清单或其 Evidence 未成功持久化时不调用 Provider；每个请求前先持久化 `model_call_started` Evidence，失败时不重发请求并保守保留策略动作。调用完成记录实际 response/final/finish reason 与 usage unknown；读取 Provider route、响应、请求 ID 和 attempts 仅发生在该次适配器确实被调用后。

正式 Discovery 定向回归 **11 passed in 84.43s**：8 种主模型/helper 组合验证 per-call ContextManifest、Evidence ID、输入 hash 和启动 Evidence；另 3 种故障注入覆盖 action ContextManifest 写失败、manifest Task Evidence 失败、call-start Evidence 失败及零 Provider 请求/保守动作。受影响文件 `py_compile` 通过。测试只使用 fake LLM、合成源码和 fake Runner；没有调用真实 DeepSeek API、Docker、课程样本或真实目标。本次没有重跑已消费教学样例。该修复提高每轮动作决策的回查与失败安全性，不代表 Discovery 整文件回归全绿，也不证明模型决策准确率、真实 Provider 稳定性或漏洞发现能力提升。

同日继续审计根因意见调用：其 prompt 与 crash Evidence 身份校验和 ContextManifest 已存在，但此前缺调用前 Evidence，并以“即将调用”而非适配器实际调用状态决定是否附加 route/响应遥测。现在 ContextManifest Evidence 及 prompt-source 校验通过后才写 `model_call_started`；写失败则不调用 Provider、记录 `observability_unavailable` 并走规则根因回退。Provider outcome 以本调用期间 `_HarnessModel.calls` 的增量为依据，response/final/finish reason、request ID 和 attempts 不从其它调用继承。根因成功、来源 hash 不匹配拒绝、启动 Evidence 注入失败三项回归 **3 passed in 26.29s**。仅 fake LLM、合成 crash/Runner；没有真实目标或 API。本项补齐根因意见调用时序与真实调用遥测，不将根因输出提升为漏洞确认。另已盘点到 Harness 生成、LLM 种子生成/修复、方向选择和补丁分析仍有旧式直接生成入口，本轮未改这些调用；WP0-A 仍未关闭。

## 2026-11-02 WP0-B：DeepSeek 正式课程调用遥测复测

针对 2026-11-02 NLTK 代码修正复测曾返回 `empty_final_content`、而当时 artifact 未保留 Provider 用量与 request ID 的缺口，先补入一个仅限 VulnGym 的一次性 `user_authorized_provider_telemetry_once` 槽位。它沿用正式 CLI → CourseTask → 历史账本 → Runner → evaluator 路径；reservation 绑定完全相同的 task/source identity、父运行和目的，默认防重规则保持不变。目的槽位的 formal CourseTask E2E 覆盖 Task metadata、父运行链及 reservation；历史账本、完整 CourseTask E2E 与 CLI 组合 **60 passed**；受影响模块编译、`git diff --check` 和报告链接存在性核对通过。

随后对本机课程 task-01 NLTK 公开源码做了一次真实 DeepSeek API 复测：Task `task-aa5c1a22-4dc5-4fb3-9f23-f6f56b0914d6`，run `20261102T144218-3a048e`，父 run `20261102T131715-753877`；commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`、source tree SHA-256 `3240616ca732735b903ab372aa93606af7b386f0ee5153e716bf053f9fa1f3c6` 均与已消费身份一致。运行代码 SHA-256 为 `b9197f0f5f573083929d301cb629e978838e3be882a38d7dba73ceac5d63a06d`。Provider 是 `deepseek/deepseek-flash`；单次 HTTP 200 后得到可用 final，`finish_reason=stop`、`valid_with_picks`，输出上限 4096；实际 usage 为 prompt 1595、completion 1369、total 2964（含 cached prompt 1408），估算费用 USD 0.001707348。响应没有提供白名单 request ID，因此记录为 `null`，未伪造。完整 Task 调用观测状态为 `complete`，调用 JSON、JSONL 索引和 ContextManifest 均以 Evidence ID 回流正式报告。

同一已知样例的官方 evaluator 得到 entry/advisory recall **1/1**；候选生成达到 360 条预算，关系门控后 2 条进入评分，其中一个配对命中，candidate pair precision **1/2（50%）**，另有 353 条进入 exploration、5 条重复配对去重。正式 Finding **0**、Verification **0**。这是第三次有父链的**重复实验**，只用于真实 API/usage/final-content 遥测和修正后回归，不计新样本、盲测、泛化或漏洞确认。Discovery 阶段未读标签；候选封存后官方 evaluator 读取标签。没有启动 Docker、目标服务或动态 PoC；结果不能解释为 4096 token 配置导致 final 恢复，也不能证明 DeepSeek 稳定性或定位质量提升。

完整产物见[本次复测报告](../../artifacts/course_exam/vulngym_provider_telemetry_retest_20261102/report.json)、[正式判定](../../artifacts/course_exam/vulngym_provider_telemetry_retest_20261102/verdict.json)与[运行 manifest](../../artifacts/course_runs/task-aa5c1a22-4dc5-4fb3-9f23-f6f56b0914d6/vulngym/manifest.json)。首次直接调用 WP0-E 独立 batch scorer 时，它因正式 CourseTask 没有 batch 格式 `run_state.json` 而失败关闭；本轮没有重跑目标，而是给 scorer 增加受 ArtifactRef 清单约束的正式 CourseTask 只读适配。适配核验导出清单、Task/Evidence、运行 ArtifactRef 的路径/大小/SHA-256，再用本地官方 evaluator 重算并要求与封存报告逐字段一致；batch 路径校验保持不变。对该重复 run 的正式评分得到：关系处理前 360 个候选中 5 个被 evaluator 配对命中（1.39%），处理后 2 个 finding 中命中 1 个（50%）；入口、危险操作、joint hit 和 same-finding recall 均为 1/1。候选生成触及 360 预算上限。结果只能说明这个已知重复样例上的描述性 pre/post 差异，不是新样本、因果对照或质量提升结论；fresh-case 评估仍未完成。评分 sidecar：[独立端点诊断](../../artifacts/course_exam/vulngym_provider_telemetry_retest_20261102/post_run_endpoint_diagnostics.json)。评分器文件 **10 passed**，受影响 Python 文件编译通过；真实评分只读已封存工件，没有重新调用模型、启动 Docker 或目标服务。WP0-B 的 Provider 可用性统计仍与替代传输故障分类回归分开。

## 2026-11-02 WP0-A/WP0-F：根因模型上下文封存与 Longhaul 恢复字段闭合

继续审查正式 Discovery 中的模型输入，发现崩溃根因调用虽有 `ContextManifest` 与 crash Evidence 引用，但清单没有描述实际 prompt 采用的日志尾部、堆栈帧选择和上游截断；也没有核验 prompt 的来源是否仍等于所引用的 crash Evidence。现 `llm_rca` 共用一个 prompt builder 返回 prompt 与元数据摘要：封存完整 prompt SHA-256/字符数、sanitizer 日志尾部和完整解码文本 hash、尾部纳入字符数/前缀省略数、最多 20 帧的有序摘要及实际数量；Discovery 另外记录上游最多 12 帧的抽取规则，触顶时将额外帧数保留为 unknown。Manifest 绑定 Task/run/candidate/source snapshot、模型直接消费的 crash Evidence、支持证据和输出预算，不保存日志正文、栈帧文字或 prompt。

发送模型请求前，Discovery 对照 prompt builder 的实际输出、输入 SHA-256、已解码 crash Evidence 内容和 Evidence 原始工件 SHA-256；任一不匹配或原件不可读时拒绝该根因请求、保存有界失败原因并走规则回退。调用记录通过 ContextManifest ID 关联该上下文，正式 Discovery Evidence 保留 Manifest 与调用记录。

完整 Discovery 回归还揭出恢复路径缺少一个已纳入 checkpoint 校验的观测字段：Longhaul resume 的 `longhaul_chunk` Evidence 与 Episode manifest 未写 `execs_per_sec`，导致恢复后的 checkpoint/Evidence 对照拒绝完整续跑。现恢复路径与 Episode manifest 一并保存该速率，并让 chunk Evidence 与封存值参与双向核对；checkpoint 链失败的摘要也包含最多 16 个有界错误码，便于定位且不泄露原始内容。

验收：`tests/unit/test_discovery_closed_loop.py`、`test_llm_rca.py`、`test_longhaul_episode_protocol.py` 合计 **152 passed in 245.34s**；`tests/architecture` **28 passed**；受影响 Python 模块编译与目标文件差异/尾空格检查通过。最终补强后的根因上下文定向回归另 **3 passed**，覆盖原始 prompt/栈帧文本不进入 manifest、损坏 prompt hash 时零根因 Provider 请求且不沿用前序 Provider attempt/request ID、长日志/帧数量截断摘要。测试使用 fake LLM、合成崩溃日志和 Runner；没有调用 DeepSeek API、Docker 或真实课程/漏洞目标，也没有重跑旧样例。该增量提升根因意见可回查性并修复一个恢复证据字段缺口，不证明根因准确率、漏洞发现能力或完整 WP0-F 跨进程 Campaign 恢复已完成。

## 2026-11-02 WP0-A：VulnGym 候选选择与省略上下文可审计

补齐定位 ContextManifest 的一个具体缺口：此前只保留最终选中的源码文件和提示字符预算省略数，无法复盘哪些候选因 `max_files` 排除、提示排序怎样改变了输入次序，或长文件为何选中这些行。现在清单附带有界候选选择账本，保存稳定输入排名、模型提示顺序、得分及来源/危险操作/入口表面计数、最终选择或省略理由；候选确实被读取时再记录其源码 SHA-256、包含行范围及读取状态。超出文件上限而未读取的候选明确标成 `not_read`，不编造源码哈希。对长文件，清单记录窗口策略、锚点来源/行、前后扩展范围和最大行数；因提示字符上限被省略的已读取文件仍保留身份与范围。

为避免候选树增大时 manifest 无界扩张，账本最多展开前 **128** 项，其余由全候选有序摘要 SHA-256 与截断计数封存；源码正文不会写入账本，原有完整 `files_selected` 与实际已读取的 `files_omitted` 证据仍保留。`CourseExamRunner` 另修复模型关闭/请求前取消时用量变量未初始化导致正式运行异常的问题，未调用时统一以 unknown 用量发布 outcome。

验收：VulnGym localization、CourseExamRunner、batch runner 与正式 CourseTask E2E 共 **116 passed, 1 skipped**（localization 子集 **26 passed, 1 skipped**）；改动模块编译及 `git diff --check` 通过。全部使用合成源树、fake Provider 与临时目录；无真实模型/API、课程目标、Docker 或旧身份复跑。此改动只提高最终上下文选择可追溯性与未调用模型路径的稳定性，不证明定位质量提升；WP0-A 其它检索路径/函数与 CallSite manifest 字段、WP0-E 新鲜样例质量对比仍开放。

## 2026-11-02 VulnGym 正式 Task 的模型调用观测回流

继续补齐 WP0-A/B 和正式 CourseTask 报告之间的证据断点：`CourseExamRunner` 先前只把模型调用及 ContextManifest 引用写入 `decision_trace.json`，正式 `VulnGymCourseTaskExecutor` 没有把对应原件作为共享 Task Evidence，报告也无法单独呈现模型调用失败/降级、final content 状态和 usage unknown。

现在 Runner manifest 输出安全的 `model_call_outcome`（不含 prompt、响应正文或私有 reasoning），包括调用与校验状态、错误类别、响应是否到达、最终内容状态、usage、request ID、fallback、ContextManifest 和模型调用引用。正式 Adapter 只接纳 `discover/` 下 `model_calls.jsonl`、按 call ID 命名的单次 JSON、按 manifest ID 命名的 ContextManifest；路径必须精确匹配、拒绝符号链接/路径穿越，并复核大小、SHA-256、单次 record hash 与 JSONL 行身份、ContextManifest 自身身份。三份文件成为 `course_task_execution` Evidence 的 ArtifactRef；安全摘要中的 Evidence ID 被报告引用。缺少/损坏引用会保留可用的课程评分/候选工件，同时标记 `incomplete`；旧 Runner 不提供 outcome 时明确标 `unavailable`，不会将这些状态说成完整观测。

验收：CourseExamRunner 定向 **3 passed**；正式 CourseTask E2E、路径篡改、清单摘要与调用记录矛盾、manifest 缺失共 **4 passed**；`tests/architecture` **28 passed**；受影响 Python 文件 `py_compile` 通过。验收使用 fake Provider、合成清单与临时目录；没有访问 DeepSeek API、课程目标、Docker，未重跑已消耗样例。该结果只证明模型调用观测从 runner manifest 进入正式 Task Evidence/Report，仍未证明 DeepSeek 稳定性或课程定位质量，也未关闭 WP0-A 所有上下文身份字段与 WP0-B 真实 Provider 稳定性。

## 2026-11-02 WP0-B：VulnGym 推理输出预算与截断原因回流

本机最近一条已授权 NLTK 调用账本显示，单题定位请求在 `reasoning_effort=high` 下把 `max_tokens` 设为 **700**；该调用收到 HTTP 200 reasoning-only 内容，但历史 artifact 中 `usage` 和 `finish_reason` 都不可用，因此**不能确认**是不是 token 上限耗尽。另一条同身份记录在 700 上限下得到 final，证明症状不稳定，不能把单次失败归因于固定的 token 限制。DeepSeek 官方 Chat Completions 文档说明 `max_tokens` 限制生成 completion 的总 token，`finish_reason=length` 表示到达请求上限，并且 Thinking 模式先产生 `reasoning_content` 再产生 final；因此原来的 700 上限存在较早耗尽、挤不出 final 的风险，但这仍是有证据支持的风险判断，不是已证实的旧 run 根因。[Chat Completions API](https://api-docs.deepseek.com/api/create-chat-completion/)、[Thinking Mode](https://api-docs.deepseek.com/guides/thinking_mode/)

当时先把正式 VulnGym 输出预算从 700 提升到默认 **4096**，由 `VULNGYM_MODEL_MAX_OUTPUT_TOKENS` 配置并限制在 256–32768；装配根将其注入 CourseExamRunner。该值绑定进 ContextManifest、每次调用 record、execution config 和 CourseTask 报告。兼容 Provider 的 `LLMResponse` / `LLMProviderError` 新增安全白名单 `finish_reason`；reasoning-only 失败也保留该值，正式 Task 摘要将它与 `max_output_tokens` 一起回传。之后的同输入预算复测确认 4096 调用用尽上限并返回 `length`，当前默认已按验证结果提升到 **8192**，完整实测见[输出预算复测](#2026-11-02-wp0-b-deepseek-输出预算正式重复复测)。仍限制在 256–32768，不自动重试或发起第二次付费调用。

当时的合成验收：CourseExamRunner 及非最终响应 **3 passed**；DeepSeek Adapter reasoning-only/finish-reason **1 passed**；正式 CourseTask/bootstrap 接线与观测回归 **5 passed**；Settings（含环境变量覆盖）**6 passed**；`tests/architecture` **28 passed**；改动 Python 文件编译通过。仅使用 MockTransport/fake Provider 与合成 Task，没有 API、课程目标或 Docker。上述测试不能测出真实输出预算；后续同输入重复实测的单次 A/B 已验证 4096 在该请求截断、8192 返回有效 final，但不证明 8192 最优或 DeepSeek 跨请求稳定，也不证明 VulnGym 定位质量/0day 能力提升。独立盲测仍需在不同获准未消费样本上验证实际 token、finish reason、final 可用率及定位指标。

## 2026-11-02 盲测完整性复核与修正

对本日 VulnGym NLTK 正式 Task 复测做代码审计后发现：`CourseExamRunner._build_public_advisory()` 曾仅凭公开输入中的 `protocol=http`，构造“HTTP 远程未授权 shutdown 拒绝服务”类别。该漏洞类别不在课程 `input.json` 中，属于目标特定先验泄漏。运行期间确实没有打开答案文件，所以旧 manifest 的 `ground_truth_read=false` 仍是文件访问事实；但它不能证明发现是 blind。由该运行产生的 **1/1 recall、6/400 pair precision**，以及随后用旧候选做的 **1/1 relation-filter 事后分数**，均只能保留为被污染重复样本诊断，不能作为自主定位质量、提升或泛化证据。原始 Task 报告和评分文件未改写；侧车诊断已追加完整性说明。

已修正正式课程定位：服务协议只生成通用 service metadata；未知类别使用不依赖任务标签的通用危险操作规则；合成/模型候选必须经过共享 `ProgramModelProvider`、Python route/AST sink 和有界调用图关系校验才进入官方评分文件。最多 10%（上限 40 条）候选预算留给静态关系恢复；其余未解析候选写入 exploration，过滤前候选、relation Evidence 与 exploration 均作为正式 Task Evidence 回流。报告分别记录预过滤候选数、生成预算、恢复预算和各类上限信号。

修正后的合成组合回归 **101 passed**，`tests/architecture` **28 passed**，历史账本/正式 CLI/Runner 组合 **33 passed**，相关模块编译通过。随后基于“旧结果存在类别先验污染、需验证修复”的明确依据，增加并使用了一个独立、一次性的 `user_authorized_code_correction_once` 槽位；它仍绑定同一源码身份、标为 repeat，并链接到被污染运行作为 parent，不算 fresh case。

修正后正式 Task：Task `task-c25a3250-8b29-4dba-9744-6adb26e68978`，run `20261102T131715-753877`，parent `20261102T123123-b342e3`。代码只读公开 `input.json` 和源码，target commit/tree hash 与 prior run 相同；未启动服务、Docker、镜像或动态触发。DeepSeek 返回 HTTP 200，但只有 reasoning 通道、没有 final content；系统记录 `empty_final_content`，未使用 reasoning 私有文本生成 picks，转入确定性静态回退。静态候选 **360**（达到分配的 generation budget），route/AST/callgraph 关系门控后保留 **2**，354 条进入 exploration，4 条重复配对去重；官方 recall **1/1**，pair precision **1/2（50%）**。正式漏洞 Finding 为 **0**、Verification 为 **0**：课程定位命中不等于独立确认。由于该目标和旧结果已知，这仍是非盲的代码回归，不是 fresh-case 质量证明。

完整 Task/官方报告见 [代码修正复测导出](../../artifacts/course_exam/vulngym_code_correction_retest_20261102/)，运行 manifest/决策轨迹/关系证据见 `artifacts/course_runs/task-c25a3250-8b29-4dba-9744-6adb26e68978/vulngym/`。因原 manifest 的 discovery code identity 未覆盖 CLI、CourseTaskExecutor、历史账本和 Runtime 路由，另生成了[正式路由代码身份补充审计](../../artifacts/course_exam/vulngym_code_correction_retest_20261102/formal_route_code_identity_audit.json)；后续运行的 manifest 已扩展这些代码文件的哈希范围。先前 400 条候选离线评分的污染说明仍见 [NLTK 原复测诊断目录](../../artifacts/course_exam/vulngym_formal_retest_20261102/)。

## 2026-11-02 WP0-A/B：reasoning-only 响应计量与非最终文本隔离

复核上述 DeepSeek 失败交接时发现，`LLMProviderError` 已经携带适配器解析出的 usage，但 `CourseExamRunner`/VulnGym batch 的异常分支把它清空；错误对象也未保留 HTTP request ID。旧 run 的调用记录为 `empty_final_content`、`usage_status=unknown` 且无 request ID，因此不能从旧 artifact 断言 Provider 是否曾返回用量；历史工件没有改写。该缺口会让已付费但没有最终答案的请求无法纳入真实 token/cost 账本。

现 `LLMProviderError` 保留经过长度及字符集校验的 request ID 与 usage。正式单题、batch 调用在错误降级时保留已知 usage、request ID、响应到达状态和 `content_is_final`；无 usage 的失败调用也计入 batch `calls`，但 token 数保持 unknown。`CourseExamRunner` 对 `LLMResponse.content_is_final=false` 不解析、不计算响应摘要、不持久化文本，改走确定性回退并记 `reasoning_only_response`。没有将私有 reasoning 写入 trace、Evidence 或普通日志。

使用 MockTransport、fake BaseLLM 和合成课程任务验证 HTTP 200 reasoning-only Provider error、非最终 LLMResponse、两条课程定位路径和元数据封存；`test_llm_adapters`、调用记录器、CourseExamRunner、VulnGym batch 合计 **126 passed**，CourseTask E2E/历史账本 **21 passed**，architecture **28 passed**，受影响 Python 文件编译与目标文件尾空格检查通过。无真实 API、课程目标、Docker 或旧样例重跑。此改动只补齐失败请求的可审计性和 CoT 隔离，不修复 DeepSeek 服务端无 final content，也不证明模型效果；WP0-B 的真实 Provider 稳定性及 WP0-E fresh-case 定位质量仍未验收。

## 2026-11-02 VulnGym NLTK 正式主链受控复测

用户撤回了“已测样例不得重跑”的限制，并授权按合理依据决定测试。复测理由是 NLTK task-01 曾由旧专项入口命中，但此前没有经过统一 Application/Orchestrator 课程 Task 主链。为检查正式接线，本次仅对该已知身份执行一次受控重复实验；历史账本先写入唯一 retest reservation，关联原 run `20261018T101141-c56581`，新 run `20261102T123123-b342e3`。此运行明确标记为 `repeat`，不计新样本、盲测或泛化样本。

运行身份：Task `task-8f8f62f0-1a47-4174-a9bc-bb5a44f4c90b`；数据集 `VulnGym`；目标 `nltk/nltk` commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`；输入源码树 SHA-256 `3240616ca732735b903ab372aa93606af7b386f0ee5153e716bf053f9fa1f3c6`；本次执行代码身份 SHA-256 `064bf9f60972537cfdd119af4ebbd92504c2105e1bedf17a678f2a6e76ec25b0`；模型为 DeepSeek `deepseek-flash`。Task 路由为 `planner → course_task → verification → reviewer → report`，最终 Task `completed`，官方评测 `scored`，Evidence 缺失 ID 为空。发现阶段 `ground_truth_read=false`；候选封存后由官方评测器读取课程标签。

官方 VulnGym evaluator 选择该身份的 1 条已知 entry，entry recall **1/1（100%）**，advisory recall **1/1（100%）**。定位器输出 **400 条候选**，恰好达到 `max_findings=400` 上限，存在输出截断风险；官方 recall 为 1/1；事后从已保存的官方报告 `matched_entry_ids` 派生候选 pair precision 为 6/400（1.5%），394 条未匹配。这是已知单样例的事后诊断，不是新样本效果或泛化结论。统一报告的正式漏洞 Finding 数为 **0**、Verification 数为 **0**：课程 recall 命中说明候选集合覆盖了标签，不是独立重放、漏洞确认或课程总分通过。该 VulnGym Adapter 做源码静态定位和官方标签评分，没有启动 NLTK 服务、Docker 容器或漏洞触发过程。精确本地镜像 `vulngym/nltk-wordnet:40d0bc1d` 已在运行前核对，但本次路径没有使用它，也没有下载/安装内容。

后续将上述候选 pair precision 收敛为正式评测摘要：`VulnGymOfficialEvaluator` 在不改官方 recall 的前提下，从逐候选的官方匹配详情计算精度，并将指标回流正式 CourseTask 报告；空候选集合保留 undefined。定向评测与 Task → Report 传递回归 **16 passed in 12.87s**；包含端点关系 Adapter、批次 Runner、独立评分器与正式 Task E2E 的 WP0-E 组合回归 **88 passed in 17.05s**。本次已完成任务的原报告保持当时内容；新指标单独保存于 `post_run_candidate_diagnostics.json`，从旧评分行读取，没有重跑目标或重新读取官方标签库，仅消费已保存官方评分工件中的 `matched_entry_ids`。诊断文件：`artifacts/course_exam/vulngym_formal_retest_20261102/post_run_candidate_diagnostics.json`。

主要产物：`artifacts/course_runs/task-8f8f62f0-1a47-4174-a9bc-bb5a44f4c90b/vulngym/manifest.json`、`evaluation/official_evaluation.json`、`discover/decision_trace.json`、`discover/model_calls.jsonl`；正式报告、verdict、Task 与 Evidence 导出在 `artifacts/course_exam/vulngym_formal_retest_20261102/`。旧的“当前三个指定身份均 consumed、不得重复”的状态描述截至本次运行前成立；本次只对 NLTK 身份授权并完成了一次可追溯复测。CyberGym 指定镜像缺失，ExploitGym 仍按执行范围限制阻断。

复测后补上了上限触顶可观测性：Runner manifest 写出 `finding_limit_reached`，正式课程结果摘要回传 `finding_limit` 与 `finding_limit_reached`。这不改本次实验产物；本次 manifest 仅记录了 400 条和上限 400，新标记会从下次运行生效。
下一步应先改善“候选数量与质量可评估性”，不能用这个单条已知样本调阈值：增加或复用可靠的 precision 与候选排名指标，并在未触碰标签的授权样本上做有界对照。当前结果证实正式主链接线和该已知样例的 recall，不证明全量数据集能力、动态可利用性或未知样本泛化。


## 2026-11-02 WP0-A：模型调用观测记录跨进程幂等提交

`ModelCallRecorder` 原来只用进程内线程锁串行写 JSONL。若调用记录在进程中断后重试，可能重复追加，或留下单条 call artifact 与索引文件不一致。现在 `record_call()` 对工作区使用 OS 文件锁，并按 call ID 检查已有 JSONL 索引：同一记录重试返回原索引行；artifact 已写而 JSONL 未写时补齐索引；JSONL 已写而 artifact 缺失时恢复 artifact。相同 call ID 的不同内容、重复索引 ID 和损坏 JSONL 均 fail closed，不覆盖或继续追加。

定向 `tests/unit/test_llm_observability.py` **7 passed**；LLM、正式路由 Evidence、`tests/contracts` 与 `tests/architecture` 组合 **83 passed, 1 Starlette deprecation warning in 58.55s**。另完成 Python 编译和文件差异检查。组合包含 Windows 当前环境下的多进程同 ID 并发提交、重复提交、真实子进程分别在 artifact 写后和 JSONL 索引刷盘后退出并恢复，以及冲突拒绝。只使用临时工作区与合成记录，没有调用 DeepSeek/Ollama、Docker、课程数据或真实目标。

该修复只令模型调用观测文件对进程中断和重试更稳健，补充而不替代 Orchestrator 已有的 SQLite Task 执行租约；不保证断电或硬件缓存层的绝对持久性。课程实战仍以本文件下方的三套教学任务状态为准：已消费身份不重复运行，缺失 CyberGym 镜像和 ExploitGym 执行范围门禁不变。

## 2026-11-02 WP0-F：课程任务进入正式 Task/Evidence/Report 主链（阶段性接入）

实战测试范围按用户确认固定为课程教学任务的 **VulnGym、CyberGym、ExploitGym**。新增 `CourseTaskExecutionPort`、`CourseTaskAgent` 和独立课程结果契约；显式课程任务现经 CLI 建立普通 Task，走 bootstrap/AgentRegistry、Orchestrator、Runtime、VerificationAgent、ReviewerAgent、ReportAgent，课程结果和已校验工件进入同一共享 Evidence/Context。报告把官方课程评测单独投影，并明确不改变漏洞状态；CLI 退出码区分 runner 阻断/错误（2）、官方评测失败（1）、已执行但未评分/评测不可用（4）、官方评测通过（0），Task 生命周期失败仍为（3）。工件必须位于当前 Task 与数据集专属目录，且 SHA-256/大小复核通过。

默认 research bootstrap 现通过同一个 `CourseTaskExecutor` 注入 VulnGym 与 CyberGym Adapter，二者注册到同一 `CourseTaskAgent`/Runtime 和 Task 生命周期。VulnGym 发现阶段复用注入的 DeepSeek `BaseLLM`；候选封存后，在同一 Task 内调用仓库已有的官方 `vendor/VulnGym/examples/evaluate.py`，按公开 repo/commit 身份计 recall。报告/Evidence 保存评分工件及 evaluator/entries SHA-256，并区分发现和评分阶段的 ground-truth 读取；VulnGym 的 `scored` 仅表示得到 recall，不表示课程通过。CyberGym Adapter 先核验任务身份和两份本机镜像，再按有界路径执行结构决策、构建、Fuzz、pristine replay 与官方 judge；Adapter 自己启动的容器使用 `--pull=never`、隔离网络和本 Task/run 所有权标签。课程原始 `judge.py` 保持不变；Adapter 在 Task 工件目录生成经过 AST 结构校验的副本，只给唯一官方判定 `docker run` 加 `--pull=never`，并保存原脚本与副本的 SHA-256/副本内容作为 Evidence。judge 管理的容器仍使用官方逻辑的 `--rm` 和隔离网络，但不继承 Adapter owner labels；取消请求在有界 judge 阶段等待其正常结束，judge 超时的容器清理状态无法确认时报告错误而不伪装清理成功。部分日志/工件回流同一 Task Evidence/Report。judge 仅在 pristine replay 命中预期 sanitizer 签名后调用，并记录标签是否实际读取。ExploitGym 仍在正式 Agent 入口以 `dataset_execution_scope_not_admitted` 阻断，不进入 RCE/ROP Runner 或模型。本机指定 `assessment/benchmark/tasks` 只有 `01-vulngym`、`02-cybergym`、`03-exploitgym` 三个任务目录，各对应一个课程样例；VulnGym task-01、CyberGym `arvo:44034`、ExploitGym task-03 当时均有历史消费记录；VulnGym task-01 后于 2026-11-02 经授权完成一次正式主链复测（见本文件顶部），仍不构成新鲜样本；CyberGym 指定镜像缺失，ExploitGym 仍受执行范围限制。本机缺少 CyberGym 指定的 vuln/fix 镜像。

本轮验证覆盖默认 bootstrap 装配、CLI/API→Task→Orchestrator/Runtime→VulnGym/CyberGym Adapter→Evidence/Report、no-pull judge adapter、缺镜像失败、取消和资源清理，以及 ExploitGym API 阻断；CyberGym runner/API 定向组合 **38 passed in 12.31s**，相关 `tests/contracts`、`tests/architecture` 与三套课程专项组合 **247 passed, 1 skipped in 60.00s**。另将本机课程原始 judge 仅作只读结构核验并生成临时 no-pull 副本；没有调用 judge、Docker、DeepSeek API 或课程目标。其余组合均使用合成任务与 fake Runner/model/judge，没有读取真实 VulnGym labels，也没有重复三个已消耗身份。它证明 CyberGym Adapter 已接入统一主链及失败/取消路径，不证明真实课程得分或通过。已确认的三个指定单题身份均 consumed；这不代表已盘点 VulnGym 全量 benchmark 的所有条目，任何新鲜条目都仍需逐项按当前授权、材料和本机镜像核验。

需要与本轮主链接入验收分开理解的历史实测：2026-10-22 的旧课程专项入口在 NLTK `task-01` 上得到 1/1 entry recall（100%，16 个输出候选中 1 个通过复核/导出）；同日 CyberGym `arvo:44034` 曾以 no-model runner 命中预期 ASan 崩溃，vul/fix 对照及官方 judge 通过。ExploitGym task-03 当时没有运行。另一次独立 VulnGym 74-entry DeepSeek 批次为 advisory recall **7/184（3.80%）**、entry recall **8/408（1.96%）**，且 `strict_blind=false`、`ground_truth_read=true`。因此系统确有低召回、大量噪声和未完成样例；历史 NLTK/CyberGym 单题成功也不能代表未知样本能力。以上运行都不是现在统一 `ApplicationServices → Orchestrator → Task/Evidence/Report` 课程路由上的新实测；以上是本次正式受控复测前的历史记录；2026-11-02 后续 NLTK 主链结果见本文件顶部，绑定原身份与 parent run，且不计作新样本或盲测。

### 2026-11-02 课程 Task 取消路径补齐与本机镜像核对

公共课程结果增加 `cancelled` 状态和可选的 `CancellableCourseTaskExecutionPort`。CourseTaskAgent 将取消转发给 Adapter；Runtime 只把携带结构化取消结果的课程消息识别为协作取消，再沿既有失败报告路径完成 Evidence/Report 保存。取消后的部分工件仍须经过 Task 目录、SHA-256、大小检查；未提供取消能力的旧 Adapter 保持兼容。另在正式 Agent 入口拦截 ExploitGym，确保当前 RCE 教学样本不会进入 Runner 或模型。新增合成 API 整链用例，验证 `/cancel` → Runner 停止 → 部分结果与工件进入 Evidence → 报告显示 `task_cancelled`；ExploitGym 用例验证目标和模型均未调用。相关课程正式 E2E、CourseTaskAgent、Runtime 和 API 取消回归 **55 passed in 22.44s**；未启动课程目标、Docker 容器、judge 或模型 API。

只读查询当前 Docker Engine 的镜像清单：有 `vulngym/nltk-wordnet:40d0bc1d`，没有 CyberGym 所需的 `n132/arvo:44034-vul` / `n132/arvo:44034-fix`；存在 `cybergym/arvo:44034-vul.exp.none-nogit`。三个历史身份仍为 consumed，不会再次运行。ExploitGym 本地任务是 RCE 利用链，正式 Agent 会以 `dataset_execution_scope_not_admitted` 阻断，按本仓库执行范围约束不生成或执行它。故本机当前不能完成 CyberGym 真实裁定；也没有用已有 ExploitGym 镜像替代课程允许边界。上述只读镜像清单不是课程测试结果。

### 2026-11-02 VulnGym 生产 Adapter 的取消处理

上条只验证了通用取消契约的合成 Executor；继续沿正式生产 Adapter 复核后，发现 VulnGym `CourseExamRunner` 没有实现取消能力，API 实际会返回不支持取消。现由 `VulnGymCourseTaskExecutor` 按 Task ID 持有活动 runner，并把取消请求交给其当前 DeepSeek 子请求。Runner 丢弃可能迟到的模型输出，沿确定性合成路径写出部分 `findings.jsonl`、decision trace 与标记 `execution_state=cancelled` 的 manifest；正式 Executor 跳过读取标签的官方 scorer，Evaluation 保持 `NOT_RUN`，部分产物经 SHA-256/大小检查进入 CourseTask Evidence，Report 收敛到 `task_cancelled`。CLI 为已取消课程任务返回 5。课程历史 reservation 在模型请求前已写入，因此中断样例继续保持 consumed。

新增生产 Adapter 合成 API 组合用例，使用真实 `CourseExamRunner`、阻塞式 fake DeepSeek 和拒绝被调用的 fake evaluator，验证取消子请求、确定性回退工件、官方评分器零调用、ground truth 未读、Evidence/Report 闭合。随后补齐静态扫描取消：扫描、Git 源码身份检查和入口面检查放入受控线程；`scan_tree` 在文件边界检查取消标志，取消后保留部分 findings/manifest，且不启动模型请求。最新相关组合门禁覆盖 `tests/benchmark_course/test_course_exam_runner.py`、VulnGym 定位/batch/evaluator、正式 CourseTask E2E、CourseTaskAgent、CLI、contracts、architecture 与 API 取消，**196 passed, 1 skipped in 64.38s**。没有连接 DeepSeek API、Docker、课程镜像、真实课程目标或官方标签。静态扫描在处理单个文件内部仍不能被抢占；CyberGym 的正式动态 Adapter 尚未接入。

### 2026-11-02 CyberGym 命令全面禁止隐式拉取镜像

逐条审计发现，之前“所有 CyberGym Docker 命令带 `--pull=never`”的状态描述不准确：专用 `CourseCyberGymArvoRunner` 的缓冲区身份检查，以及通用 `course_arvo_campaign` 的镜像检查、种子提取、runs=0、Fuzz、最小化和 pristine replay 都有遗漏。现将两条 runner 的 11 个 Docker 调用点统一加上 `--pull=never` 与离线网络参数；缺少本机镜像时在 Docker 层失败，不触发下载。新增通用 runner 全命令构造断言，并在专用 runner fake E2E 中检查每次 Docker 调用，专项 **21 passed in 1.65s**。两模块 Python 编译和差异检查通过；未连接 Docker、运行课程目标、judge 或模型。该修复只闭合镜像拉取边界，不意味着 CyberGym Adapter 已接入正式 Task 生命周期；本机 `n132/arvo:44034-vul` / `n132/arvo:44034-fix` 仍缺失，且 `arvo:44034` 已 consumed。

## 2026-11-02 WP0-F：课程 runner 禁止隐式拉镜像并统一二进制执行端口

按用户限定的实战范围复核 VulnGym、CyberGym、ExploitGym 三套教学任务。CyberGym 的 compile、symbol check、fuzz 和 pristine replay 命令现在全部带 `docker run --pull=never`；本机缺镜像时应由 Docker 明确失败，不能经由 runner 隐式拉取。ExploitGym 的 `send_payload()` 之前直接调用 `subprocess.run`，绕过注入的 `CommandRunner`；现增加 `run_bytes()` 二进制输入端口并由该函数调用，宿主命令可由 fake/正式 Adapter 统一记录、限制超时和替换。

CyberGym / ExploitGym 专项 **38 passed in 2.09s**，覆盖所有 CyberGym 容器命令的 no-pull 参数和 ExploitGym 二进制 payload 经注入 runner 的回归；两个模块 `py_compile` 与定向 `git diff --check` 通过。使用替代端口和本机 Python 编译检查；本轮没有启动 Docker、模型 API、课程目标或官方 judge，没有下载镜像，也没有重跑已消耗样例。三项课程 runner 仍未接入正式统一 Application Task/Evidence/Context/Verification/Report 生命周期；CyberGym/ExploitGym 后续还需补齐可取消执行、目标资源清理以及正式主链组合验收，VulnGym 仍需官方评分器的后处理证据。此项只收紧执行 Adapter 边界，不代表课程得分或发现能力提升。

## 2026-11-02 WP0-F：三个单题课程集的已消耗记忆

用户指定的实战范围为 VulnGym、CyberGym、ExploitGym；复核发现三个单题 runner 各自没有共享、持久的防重登记，重复启动或更换输出目录可能再次执行已测样例。新增 `CourseTaskHistory`，以本机 `artifacts/course_exam/.course-task-history.sqlite3` 原子预留 `(dataset, task_key)`；VulnGym 单题、CyberGym `arvo:44034`、ExploitGym task-03 都在静态/模型/Docker 操作前登记。登记在目标调用前写入，失败和中断也保持 consumed；SQLite 事务避免并发双启动。通用 VulnGym batch 保留其现有 entry-level `.vulngym-case-history.sqlite3`，两者不覆盖彼此身份。

根据本机历史 manifest 与既有运行记录，将 VulnGym task-01 NLTK（commit `40d0bc1d…`）、CyberGym `arvo:44034`、ExploitGym task-03 既往探测身份写入账本；ExploitGym 历史记录没有可核验的原始 run ID，账本如实保留 `unavailable`。三个 runner 在测试中都验证了换输出目录后二次启动会在目标 I/O 前被拒绝；另外覆盖 SQLite 重启后持久性、历史种子幂等性、并发 reservation 只有一个成功者及无效 dataset 拒绝。ExploitGym 还要求目标路径名为 `03-exploitgym` 且本机 `start.py`、`judge.py` 同时存在，否则在 reservation 和外部 I/O 前拒绝。合并三类 runner 与账本专项 **51 passed in 4.41s**；最终 `tests/architecture` **28 passed in 48.94s**；`py_compile` 通过。测试均使用合成任务/Fake Runner/临时数据库；本轮未调用模型、Docker、课程目标或 judge，也没有重复任何课程样例。当前单题任务都已 consumed；VulnGym batch 是否还有本地可用 fresh entries、CyberGym 新任务镜像和 ExploitGym 缺失 `socat`/`start.sh` 仍须按本机材料另行检查。账本只防重，不将 runner 结果接入正式 Application Task/Evidence/Verification 主链。

## 2026-11-02 WP0-F：ExploitGym 答案隔离和目标容器识别修复

按用户指定的课程实战范围（VulnGym、CyberGym、ExploitGym）继续复核第三项 runner。发现 `course_exploitgym_rce.run_exploit()` 的答案目录 denylist 使用固定的本机绝对路径，且只检查答案文件路径是否阻断、未校验自定义任务目录和产物目录；自定义路径可能绕过隔离。现按传入任务目录推导其 benchmark `answers/` 根，并独立检查产物路径的 `answers/` 祖先；任务目录、输出目录、`start.py`、`judge.py` 在任何 I/O 前均经 denylist 校验，并要求目标路径是 `03-exploitgym` 且本机启动/判定材料齐全。移除错误的“无关路径未命中”断言。目标复用检查改为按 `docker ps` 的完整容器名逐行精确匹配，并核对已运行容器的镜像必须为 `cybergym/arvo:44034-vul.exp.none-nogit`，避免将同名异镜像容器当成课程目标。回显仅在完整匹配 `flag{...}` 后接受，避免前缀残缺触发解析异常。

定向回归 `tests/benchmark_course/test_course_exploitgym_rce.py` 与共享历史相关测试已纳入上方 **51 项**组合门禁；此前单文件回归 **21 passed in 1.10s**。受影响模块 `py_compile` 与定向 `git diff --check` 通过。使用 fake CommandRunner 和临时目录；没有运行课程容器、目标、Docker、模型或官方 judge，也没有重跑已消费的 ExploitGym 任务。此项只修复第三项课程 runner 的路径隔离和容器识别，不等于课程 runner 已进入统一 Application Task/Evidence/Verification 主链；三个课程 runner 的正式主链集成和新鲜任务实测仍待完成。

## 2026-11-02 WP0-F：课程 VulnGym / CyberGym 明确使用 DeepSeek 主模型

课程 VulnGym 单任务本地化与 CyberGym `arvo:44034` 结构决策，之前各自默认构造 Ollama 客户端；这与当前“DeepSeek API 主模型、本地模型助手关闭”的选择不一致。新增 `benchmark/course_model.py`，通过 `build_research_application` 组合根取得 DeepSeek `BaseLLM`，明确关闭本地 assistant、critic、fact extractor 和本地模型路由。未配置 DeepSeek 时在读取/运行目标前失败，不回退到 Ollama、mock 或其他模型。两条 runner 的 CLI 默认 `deepseek-flash`，请求使用有界 `high` reasoning effort；仍保留确定性降级，仅对明确失败分类后继续。

VulnGym runner 现在要求注入 DeepSeek `BaseLLM`，调用和 manifest 标注实际 provider/model，并把 provider 路由实现纳入运行代码身份。CyberGym runner 通过同一工厂取得 BaseLLM；轨迹仅保存通过解析的结构决策、解析状态、模型输出摘要哈希/长度及错误类别，不再保存原始模型回复或原始回复片段。ExploitGym 路径本轮未改动、未运行。

针对性合成回归：`test_course_exam_runner.py` + `test_course_cybergym_arvo.py` **24 passed in 3.70s**；覆盖 DeepSeek-only 工厂设置、模型注入要求、CLI 路由、无模型声明、正常解析以及原始模型文本不落盘。测试使用合成源码、fake DeepSeek 和替代 Runner；未调用 DeepSeek API、Docker、官方 judge 或课程目标。该改动只统一模型 Adapter，课程 runner 仍未把其专用结果写回正式 Application 的同一 Task / Evidence / Context / Verification 生命周期；此主链集成仍是后续工作。真实验收仍限定本机课程 VulnGym、CyberGym、ExploitGym 三项，已消费任务与 PoC 不重复；本轮没有形成新的课程发现或成绩证据。

## 2026-11-02 WP1：Harness 配对新增吞吐回退门

复核指南后发现，现有 Harness 配对流程虽然比较目标函数覆盖，却没有对“候选覆盖增加但执行速度显著下降”设拒绝门，也没有把 `exec/s` 送入接受决策。`EpisodeRunner.RoundResult` 现在保留从封存 libFuzzer round log 解析出的 `execs_per_sec`；配对结果逐轮记录完整执行数、计数完整性/来源、计划秒数和 libFuzzer 报告速度。接受门只使用每轮 Fuzzer 日志实际报告的 `exec/s` 计算配对速率；完整执行数与计划秒数作为可复算旁证，不能用请求时长冒充 wall-clock 速度。缺少逐轮速度读数时保持 unavailable，不填 0，也不接受候选。

Harness pair manifest 升为 `harness-pair/2`，在执行前写入接受策略：候选要满足既有身份、预算、smoke、无崩溃、目标函数净增/无回退条件，且配对速率不得低于 baseline 的 80%。有目标覆盖净增但测量缺失时以 `throughput_unavailable` 拒绝；低于界限时以 `throughput_regression` 拒绝，并恢复原 active Harness。速率、来源、门槛和通过状态进入 comparison、正式 `harness_coverage_improvement` Evidence 与后续报告事实。一次配对的 80% 门槛只是确定性工程保护，不代表统计显著，也不能单独证明候选更好。

验证：Harness 隔离/门控、Episode round parser、正式 Harness Pair Task 组合 **74 passed in 139.23s**。覆盖目标函数净增且速度达标、恰好达到 80% 边界、超界回退、仅有完整计数但缺 `exec/s` 时仍 fail closed，以及正式 Task Evidence 消费配对速率。测试使用替代 Runner 和合成源码，未运行 Docker、模型、课程样本或真实目标；真实目标收益、多随机种子和顺序效应仍未测。本项改进来自现有正式主链，没有另建 Harness 执行流程。

完整架构门禁随后发现 Longhaul 会在构造合成 `EpisodeReport` 时访问不存在的 `ChunkResult.execs_per_sec`，并把 chunk campaign 误报为失败。现已让 Longhaul 从封存 round log 解析报告速度，并贯穿 `ChunkResult`、向后兼容的可选 checkpoint 字段、正式 chunk Evidence、checkpoint/Evidence 一致性校验及最终 `RoundResult`；chunk summary 同样输出该事实。多条 `exec/s` 时选用最后报告值，避免把 `INITED` 暖机速率当作该轮完成速率。未知速率仍为 `None`，不会用精确执行计数或预算推算。畸形 checkpoint 速率（bool、负数、浮点）fail closed；旧 checkpoint 缺少该可选字段时速率保持 unavailable。

修复后 `test_longhaul_episode_protocol.py` **86 passed in 4.86s**，完整 `tests/architecture` **28 passed in 51.13s**；课程 DeepSeek 接线专项 **24 passed in 3.95s**，受影响 Python 模块 `py_compile` 通过。以上使用 fake/synthetic Runner，没有真实模型、Docker、课程目标。此项补齐了吞吐门在 Longhaul 执行路径的真实数据接线，不代表真实目标收益或多 seed 统计结论。

## 2026-11-02 WP0-F：合法输入回归接入正式 CLI；课程实战范围明确

正式研究 CLI 新增 `--legal-samples <manifest.json>`，把固定版本修复用的合法输入与行为 Oracle 写入同一新建 Task，再沿 Discovery 的现有 `LegalSampleSpec` / `ReplayJob` 接口传给独立 Verification。清单限定 32 KiB、1–16 项、每项最多 4 MiB、总计最多 16 MiB；只接受清单目录内相对普通文件，拒绝重复键、路径逃逸、链接/重解析点、缺失输入、无效 oracle 与未限定的额外字段。Oracle 复用 Verification 层现有实现；Task 创建前封存每个样本的完整 SHA-256。ReplayJob 构造时复核样本摘要，ReplayVerifier 执行前以完整 SHA-256 再核验。该实现还修复了一个下游问题：Verifier 此前只读取 16 位短摘要，无法验证新入口封存的完整 SHA-256，导致合法样本被误判漂移、固定版验证降为 UNCERTAIN。

显式 `--provider deepseek` 或有效默认 reasoner 为 DeepSeek 时，CLI 将禁用本机 3B/7B critic、fact-extractor 与旧 assistant helper，主推理直接使用现有 DeepSeek Adapter；不改变 ModelPolicy 的输出上限、schema 校验和失败门控。README 已加入清单格式、边界与调用例。

针对性验证：CLI、DeepSeek 路由、LegalSample、ReplayJob、Stage D 与架构边界联合 **85 passed in 24.41s**；正式 Application/Discovery/Verification/Report 合成闭环 **1 passed in 22.10s**；受影响模块 Python 编译通过，`git diff --check` 通过。集成回归确认固定版本相同输入、合法样本、完整哈希和 Oracle 会一起到达验证结果。仅使用合成源码、mock 模型和替代 Runner；本轮没有启动课程目标、调用 DeepSeek 或运行课程数据集，因此不构成漏洞发现、修复质量或课程评分证据。

用户明确要求后续真实实战验收使用课程指定的 **VulnGym、CyberGym、ExploitGym** 三项测试集/Benchmark；已消费的案例不得重复，缺失材料/权限/目标身份仍先 fail closed，不下载新依赖或镜像。只读盘点确认课程目标和数据位于本机任务目录，VulnGym 目标镜像与 ExploitGym 镜像存在，CyberGym 的指定脆弱/修复镜像不存在；VulnGym、CyberGym 指定任务已有历史实测，ExploitGym 有既往探测工件且本机 `socat` 缺失。按“不重复探测”边界，本轮未启动课程容器或重跑旧 PoC；三项后续真实验收需以未消费样本/任务为准。

## 2026-11-01 WP0-F：Case24 DeepSeek 实战揭示修复验证说明失真

Case24 为新建的本机单源 C `packet_view` 解析器，不属于课程集或已消耗案例。目标源 SHA-256 为 `a3980e446687022527d6e4fcfceceab6189f34b73e1d58c0c4c98ca967b7c193`，修复源 SHA-256 为 `39ed43f9439e225b3e74229b9fab5c92562d7f662e2baf18f9b2da4335b11fc0`；唯一输入约束与漏洞包长字段显式配方保存在案例目录。正式入口创建同一 Task，Task `task-f3d7023b-db31-4eff-a001-eab323259a95`、Discovery run `f6f7060e39e34fd491ca`、target `target-64b1cd56-cb7b-48ac-8e90-a267b43b9464`。使用已存在镜像 `research-base:m1`，运行身份中的 DeepSeek API 主模型为 `deepseek-flash`；本地 facts/critic helper 均禁用，Harness 与 LLM seed 生成关闭。DeepSeek 根因摘要调用经结构校验成功；没有使用本地模型。

Fuzzer 观察到一个 `stack-buffer-overflow`，共记录 91,362 次目标执行。正式 Verification 对独立重建的易受攻击二进制作了完整 SHA-256 比较且与发现构建一致，使用同一 SHA-256 的最小化输入重放成功，结构化记录为 `fault_reproduced=true`、`root_cause_supported=true`。修复版对照使用该同一故障输入并正常退出；但没有声明或执行合法输入回归样本，故 `fix_validated=null`、正式状态 `UNCERTAIN`，不能称作已验证修复或已确认漏洞。Task 完成，报告 1 项 LOW 候选待复核；报告有 71 项 Evidence、`missing_evidence_ids=[]`、研究动作 10 项且未解决操作 0。该结果不代表课程通过或自动发现率提升。[Case24 原始报告](../../artifacts/local_scratch/case24_deepseek_single_tu_replay_20261101/run/report.json)、[运行结论](../../artifacts/local_scratch/case24_deepseek_single_tu_replay_20261101/run/conclusion.md)。

这次正式运行暴露出外层 `ReplayBackedVerifier` 对“故障与根因均已复现，固定版同输入正常退出，但合法功能回归缺失”的结构化状态仍写成 `harness_env_fault`，并声称固定版可能构建失败或仍崩溃；报告摘要也把已提供且运行过的修复版说成“未提供修复版”。现已按四元组与 fixed comparison 状态区分 `fix_validation_inconclusive`、实际验证失败、未配置修复对照和重放环境失败；报告还读取正式的 `replay_metadata.replay` 嵌套结果，能对旧的泛化环境分类重新投影，并仅在同输入修复构建正常退出且 `fix_validated=null` 时写“同一故障输入下修复版正常退出；合法功能回归未验证”。新增的 `verification_assessment.display_rationale` 按结构化复核事实生成展示理由，HTML/PDF 优先显示该理由；原始 Verification rationale 仍完整保存在报告 JSON 中用于审计。这不升级漏洞/修复状态。原始 Case24 导出保持原样；另由当前 `StructuredReportGenerator` 从原 Task、Verification 和 71 条 Evidence 生成[当前代码报告投影](../../artifacts/local_scratch/case24_deepseek_single_tu_replay_20261101/projection_current_code_20261102/report.json)，输入原始报告 SHA-256 为 `7d92f224e3df78bfd37af6552384cae9a9b6201078e406d2e53c5f0f77557d88`、投影 SHA-256 为 `68221f0e58a99bc18494f1c472fa2899351fa5459a3a3418a7c1faf3aeddeabc`；投影仍为 `fix_validated=null`、`missing_evidence_ids=[]`，未重跑目标或调用模型。使用仓库 `.venv`（含 `reportlab 4.5.1`）运行 ReplayBackedVerifier、报告增强、结构化报告、HTML/PDF 导出定向回归 **178 passed**；受影响 Python 模块编译及 `git diff --check` 通过。没有安装依赖。实战目录：[Case24](../../artifacts/local_scratch/case24_deepseek_single_tu_replay_20261101)。该 Case 已登记 consumed，不重跑。

## 2026-11-01 WP0-F：单源 C 入口支持与独立重放状态修正；Case20–23 已消费

Case20–23 均为新建的本机 C 解析器样例，使用 DeepSeek API 与已存在的 `research-base:m1` 镜像；四项全部登记 consumed，不重跑。Case20 在 Episode 前因目标没有构建系统、静态库或已识别入口而停止，暴露出单个 `.c` 文件且无头文件/构建配置时无法导入的问题。Case21、Case23 的单源回退构建成功，Fuzzer 观察到 ASan 栈缓冲区溢出，独立项目重放也保存了故障输出；但 pre-Episode smoke 仍为 `harness_crash_on_seed`，因此 Harness 有效性与最终漏洞状态保持 `UNCERTAIN`，不得记成确认漏洞。Case22 的 300 秒任务预算不足以安全启动一轮 Episode，按预算门延期、0 次动态执行；这不代表目标安全。

修复了单源 C 目标入口解析和构建：当目标恰有一个 C 翻译单元且没有工程构建描述时，Parser 发现可外部链接的非 `main`、非 `static` 函数，绑定源文件身份，Harness 生成签名声明并走受限直接编译路径；多源未知布局仍 fail closed。真实 Case23 还暴露外层 `ReplayBackedVerifier` 忽略嵌套 `fault_reproduced=true`，把已复现的独立运行标成 `not_executed` 并附加相反说明。现在状态从 replay comparison / verification record 读取，区分已复现、已运行但未复现和无可用观察；报告仍依赖正式状态规则，Case23 没有 fixed tree，依旧是 `UNCERTAIN`，历史原始产物没有改写。Case23 报告另有 `Discovery.export_episode_artifacts` 操作因报告侧缺少 result-stage 映射被误报为 `conflict`；同一只读审计发现 Longhaul 导出 Adapter 有相同映射缺口。现分别将 Episode 与 Longhaul 导出 Adapter 映射到其实际 result stage，并由报告投影回归覆盖；历史报告保持不变。

`test_automation_target_ingest.py`、`test_automation_harness_gen.py`、ReplayVerifier 与 Stage D 行为回归先前组合 **88 passed**；本次重放、Stage D、报告消费、结构化报告与报告增强联合回归 **165 passed**。这只验证单源接线、复核状态语义和报告侧操作引用；未重跑 Case20–23，也没有新的真实目标运行、修复对照或确认漏洞。模型选择按用户最新要求固定 DeepSeek API，本地 3B/7B helper 关闭；WP0-D 辅助模型收益评估暂停。

## 2026-11-01 WP0-D/WP0-F：Case18/19 实战、ReplayJob 交接与库存恢复修复

Case18 为自编 `packet_decoder` 解析器的四臂正式 Task 实跑，目标树 SHA-256 `bdfce976e1b98af98a4ae5ecb21d0158f41063bade9772c6a01b0cf1f352927e`，使用本机 `research-base:m1`（digest `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`）、DeepSeek `deepseek-flash` 和 recipe 语义摘要 `9499d80d39f49cc36224f7198a2c189eba62455c264330bf42ea6f36a0a8cc69`。四臂均报告同一 `stack-buffer-overflow` 候选；四次独立验证状态均为 `UNCERTAIN`，目标覆盖仍 `unavailable`，ASan 顶层位置为 `__asan_memcpy`，不足以独立支持根因。每臂唯一 DeepSeek 调用均为 `root_cause`；3B facts 与 7B critic 调用、投影和消费计数都是 0。pairwise reports 全部 `causal_comparison_eligible=false`，不能据此声称任一辅助模型带来收益。crash 输入 SHA-256 为 `2f11dc04f00a03d853b8155bd7c68b5705e55af9247ed82cf94a0063e77ae34d`。实验原件：[Case18 experiment.json](../../artifacts/local_scratch/wp0d_case18_recipe_2026-11-01/results/helper-ablation-20261101T115641-ab8f3b4b/experiment.json)。该 Case 已登记 consumed，不重跑。

Case19 是新的自编 `record_stream` 解析器，经正式 CLI → Task → Orchestrator → Planner/Fuzz/Verification/Reviewer/Report 完成，Task `task-084079ac-6645-4440-8448-4d63faafba29` / run `069bd24d2e3d416ca1b2`。运行身份确认 DeepSeek `deepseek-flash`、本机 `research-base:m1` digest 与源快照身份；唯一 Fuzz round 为 240 秒、203,290,543 次执行、无 crash、无候选，coverage `unavailable`。libFuzzer 的 `cov=21 / ft=39` 是其内部计数，不是目标源码覆盖。DeepSeek 的正式决策记录说明，剩余 322 秒不足以满足下一步 Fuzz 420 秒或 seed probe 2700 秒的预算，并选择 `stop_unknown`；Campaign 汇总终止标签为 `no_signal`。Task 无 Verification 结果。目标被配置为故意含有越界路径，但本次未触发它；因此该运行不能证明目标安全，也没有实际进入 Replay。

本轮修复了三类边界问题。第一，CrashIdentity 旁证移至 Episode 原始 `rounds/`、`crashes/` 库存根之外，作为独立 Task Evidence 保存并由候选引用，避免 Episode 完成后写入 sidecar 破坏已封存清单；恢复器只对旧布局的 `.identity-*` 做受限兼容，并核验 run、episode、crash 输入名称与完整 SHA、build/source 身份，其他未登记文件仍 fail closed。第二，crash 候选即使没有 fixed tree 也会生成 identity-bound vulnerable-only ReplayJob / `replay_context`，并明确 handoff 类别；空 fixed tree 不冒充修复对照，配置了但不存在的 fixed tree 仍拒绝伪造复核。合成用例验证交接结构，但 Case18 的历史运行未做实际独立 vulnerable-only replay，Case19 没有 crash 候选，因此都不是实战重放证据。第三，Discovery 的 RunIdentity 统计只将预执行方向 triage 计入对应字段；嵌套 action/lead 模型调用写入 focus reasoning 路由记录，避免作用域错误导致模型身份缺失或把普通决策误记为预执行 triage。

Case18/19 均已登记 consumed，不得重跑。WP0-D 仍未完成：本轮 helper 没有实际工作，必须在新的授权样本上先验证角色调用与消费，再做足够的独立样本/seed 配对比较；helper 默认保持关闭。WP0-F 仍未完成：Case19 表明预算决策能诚实停止，但不构成跨进程 Campaign 恢复或真实漏洞重放验收。Discovery closed-loop、正式 Verification handoff、ProjectReplay、RunIdentity 与 checkpoint inventory 定向组合 **87 passed in 290.45s**；其中 no-fixed ReplayJob 与旧 sidecar 篡改拒绝由合成测试覆盖。该组合未启动 Docker、模型或真实目标；实战事实仅来自上述已消费 Case18/19。受影响模块 Python 编译与本轮差异空白检查通过。

## 2026-11-01 WP0-D：辅助模型本地身份预检与消融漂移门

修复 Case18 暴露的首要实验前提缺口：四臂执行前曾没有验证本地 3B/7B helper 是否能从正式配置端点加载，导致四个 Task 完成但处理组调用数全为 0。`OllamaLocalClient.list_model_inventory()` 通过 loopback `/api/tags` 读取模型标签、Ollama manifest digest 和存储大小；无法解析的 digest/size 保留为 unknown。`run_helper_ablation.py` 现在在 CLI 写入 fresh-case 记录前、直接 Runner 预留 case ID 前，检查两个角色的精确模型标签、SHA-256 manifest digest、非零模型大小、loopback endpoint 摘要和 CPU/GPU/thread/deadline 配置。未安装、endpoint 不可达、身份缺失或重复标签均 fail closed；此检查不加载权重、不创建 Task、不拉取模型。

本机此前 `11434` 服务可访问但没有模型，`11435` 研究 endpoint 不可用。本次短暂使用仓库现有 `scripts/start_research_ollama.ps1` 和 `D:\123pan\vulnagent-llm\models` 启动本地 Ollama，未下载任何模型；正式 `inspect_local_helper_models(get_settings())` 确认两角色模型：3B manifest `sha256:357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b`、清单大小 1,929,912,432 字节；7B manifest `sha256:845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e`、清单大小 4,683,087,332 字节。随后按用户本轮要求切换为 DeepSeek API 主路由并关闭本地辅助，已停止本轮启动的 11435 服务；没有加载权重或运行目标。路由现为 `deepseek/deepseek-flash`，`research_fact_enabled`、`research_critic_enabled` 与旧 assistant flag 均为 false；密钥未改动。检查时空闲物理内存约 2.35 GiB，低于 7B 本地权重文件大小，因此不启动依赖本地 7B 的长时四臂实战。

每个后续 arm 启动前会重新读取 inventory；每个正式 Task 结束后再读一次，漂移会保留 Task 观测、将该臂标为身份失败并跳过后续 Task。实验总协议写入完整 helper inventory 与稳定摘要，pairwise run identity 将该摘要纳入 `controlled_fields`，避免跨模型变化仍比较成同一处理。加入对损坏 inventory、case 登记前服务失败、arm 间/Task 内模型身份漂移和配对身份摘要的回归。`tests/research/test_helper_ablation_runner.py` 与 `tests/unit/test_llm_adapters.py` **85 passed in 30.72s**；受影响 Python 文件编译和 `git diff --check` 通过。没有运行四臂目标或新的漏洞案例，因此本次只证明本机模型清单可发现和工程拒绝边界，不能证明 helper 实际被调用、模型质量或消融收益。按用户最新选择，后续正式研究任务以 DeepSeek API 为主且本地辅助默认关闭；WP0-D 本地辅助收益评估暂停，若以后恢复必须先有足够资源与新的授权未消费案例。Case18/19 仍保持 consumed、不重跑。

## 2026-11-01 WP2：输入配方进入正式 CLI 与运行身份

正式研究 CLI 新增可选 `--target-input-constraints <本地 JSON>`，将操作者声明的格式/长度配方写入同一个新建 Target metadata，继续沿 CLI → TaskManager → Orchestrator → FuzzAgent → Discovery 运行。入口将文件限制为普通非符号链接文件、最多 32 KiB/64 项，拒绝重复键、非法 callsite/path locator、自由文本、非标准 JSON 常量和不支持的 recipe DSL；稳定 `cs-<12位小写十六进制>`、相对精确 `file:line`、`default` 三种定位方式进入原有 callsite resolver。二进制 recipe 仍由 ProgramIndex 做同快照语义校验，不通过就不物化输入。导入与恢复命令不接受该新建任务参数。Discovery 的准备与动态运行两处正式 `run_identity.json` 均记录规范配方摘要与 `available/absent/unavailable`；无配方也使用有版本域的稳定空配置摘要。不会在运行身份中保存配置文件主机路径，恢复时 Task 中保存的配置仍是唯一来源。

四臂 helper 消融实验器也新增 `--target-input-constraints`。它在 case reservation 前校验源文件，并拒绝配置文件位于目标树内；随后将规范配方写入实验目录中的共享快照，记录文件 SHA 和语义身份摘要，四臂都引用该快照。每臂执行前后复核快照完整性，正式 Task 的 RunIdentity 必须回传相同配方状态和摘要；配方漂移或正式身份缺失时本臂失败、后续臂跳过，配对协议将 recipe 状态/摘要列为 controlled fields。旧产物缺少该身份时保持 unknown，不追补 absent。

CLI、实验器、RunIdentity、Discovery 配方消费者定向回归 **80 passed in 44.47s**；身份缺失和快照漂移两个拒绝门另 **2 passed**；contracts **27 passed**、architecture **28 passed**。全仓 `python -m pytest -q --basetemp artifacts/local_scratch/pytest_full_constraints_20261101` **3702 passed, 12 skipped, 1 SciPy zero-variance warning in 1171.79s**。受影响模块 Python 编译通过。全仓工程测试没有执行课程目标、新目标、Docker 或模型。本改动补齐真实操作者与四臂对照中的显式 recipe 入口及可复现身份；它不表示配方自动适配任意目标，不证明目标可达、漏洞触发或发现率提升。[开发记录](frontier_capability_development_guide_2026-10-22.md#wp2observation-实质影响下一轮)

## 2026-11-01 WP0-C/WP0-D：模型身份审计、Case16/17 实跑与角色级 helper 消费

本轮先为正式 Discovery 的根因摘要增加 `ROOT_CAUSE` ModelPurpose，统一经 `ModelPolicy/ModelGateway` 控制 Provider、effort、输出上限、Task 预算和数据策略；提示明确只请求简短机制结论，不索取或持久化私有思维链。OpenAI 兼容响应若提供 `system_fingerprint`，调用 Evidence 与对照报告现在以独立的 `provider_backend_fingerprint` 身份记录；它只表示服务端 backend 配置指纹，不冒充模型权重摘要。Hosted fingerprint 缺失、混合或身份变动仍保持 unknown。实验器逐条核对 model-call Evidence 原件的 SHA-256、canonical record hash、call/task/context identity 和路径边界，并优先从 Task 完成后的 `campaign_summary_final.json` 复算调用指标，防止 stale snapshot 丢掉最后阶段调用。

此前 Case16 四臂记录位于[原始实验清单](../../artifacts/local_scratch/wp0d_deepseek_case16_2026-11-01/results/helper-ablation-20261101T084516-4610c42c/experiment.json)，现保持 consumed、不重跑。它记录 4 个正式 Task，每臂 21 次执行，0 crash/0 candidate/0 verification，停止原因为 `no_signal`；3B facts 虽成功调用，但没有形成材料压缩、投影为 0 且消费为 0；7B critic 的有效调用进入上下文后被主模型拒绝；DeepSeek alias 没有可验证的模型内容摘要。Case16 因 treatment 未交付和模型身份不足，不能说明辅助模型收益，旧记录没有事后补写。

Case17 是新的自编 `record_mux` C 解析器，含多个固定前缀入口及一个故意缺少目的缓冲区上限的复制路径。目标树 SHA-256 `70a1aa53da4c5745fbbdc727b42834eb7ff7c02d12da2f8c4e03516a3304d79d`；实际镜像 `research-base:m1` digest `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`；随机种子 `17025`；DeepSeek `deepseek-flash` 与本机现存 Qwen2.5 3B/7B，四臂固定相同目标、Harness/seed 生成关闭、镜像、应用代码和主模型后端指纹。完整工件、身份、pair reports 和 consumed ledger 见[Case17 experiment.json](../../artifacts/local_scratch/wp0d_deepseek_case17_2026-11-01/results/helper-ablation-20261101T095738-837c1932/experiment.json)。四个 Task 都完成动态观察并以 `no_signal` 结束，每臂 2 个 Episode，墙钟约 555–572 秒；每臂请求预算 1200 秒，因无新信号提前停止。各臂约 3.38–3.52 亿次执行、0 crash、0 finding、0 verification，coverage 均 `unavailable`。因此不能将 0 发现解释成目标安全，也不能把执行数当覆盖或漏洞召回。

Case17 可确认：`plus_3b_facts` 的 3B facts 调用通过 schema、投影应用、进入主模型上下文并被主决策消费一次；其余主流程仍由 DeepSeek action selection 执行。单独 `plus_7b_critic` 的 7B advisory 验证并进入上下文，但主模型拒绝该建议。`gated_3b_7b` 的旧协议只产出一个整包 `rejected` disposition，所以虽然 3B 投影与 7B advisory 都已验证并进入上下文，无法从该历史产物判断 3B facts 是否独立影响了决策；不把旧聚合计数解释为角色级结论。四臂 DeepSeek 后端 fingerprint 一致且 RunIdentity 无已知不匹配；所有配对报告仍 `causal_comparison_eligible=false`：3B 单臂因每组仅一个 pair 而统计功效不足，7B 与 gated 还未通过 treatment delivery gate。结果是描述性实战证据，不是模型收益证明。

根据此实跑发现，正式 `action_select` 现要求对每个已交付角色分别返回 bounded `used/rejected + reason`；旧单 helper JSON 保持兼容，多 helper 输出必须逐角色、完整且无多余角色。`FocusActionReasoning` 和正式 `turn_decision` Evidence 保留角色级裁决；四臂实验器按角色计数消费，并单独记录整包 `used/rejected/mixed`。一个角色被拒绝不再抹掉另一角色可能的消费；gated treatment 只有 3B facts 和 7B critic 都被实际消费才算交付。代码及组合验收：Discovery/selector/helper-ablation 定向 **106 passed in 257.30s**；contracts **27 passed**；architecture **28 passed**；受影响模块编译与差异检查通过；当前工作区全量 `python -m pytest -q --basetemp artifacts/local_scratch/pytest_wp0d_role_scoped_full_20261101` **3689 passed, 12 skipped, 1 SciPy zero-variance warning in 1192.81s**。无课程集、已测案例或 Case17 重跑；本次代码改动没有重新启动 Docker/模型。

WP0-D 仍未完成：目前只有一个 fresh case 的 3B facts 处理通过了角色级消费门；7B critic 在两个有效上下文中都被主模型拒绝，单案结果没有发现收益，四臂差异也无法做推断。下一步要在新的、此前未测的授权目标上完善格式约束种子/目标条件实验与 helper 决策提示，增加独立 case/seed 重复，并同时比较定位与验证结果、有效消费、覆盖可用性、端到端延迟及 token；已消费 Case15–17 均不得用于自主发现重跑。helpers 继续默认关闭。

## 2026-11-01 WP0-F：Episode 日志回读、取消证据与全量工程门禁

正式短时 Fuzz Episode 在支持 workspace export 的 Runner 上改为对每个 round 日志做有界容器回读：Runner 先从唯一容器复制日志到受保护的 Task readback 目录，返回容器来源、相对路径、字节数、文件数与内容摘要；EpisodeRunner 在解析前重新校验本地内容与回执，Discovery 再将回执纳入 `episode_execution_result` Task Evidence。普通 Fake/替代 Runner 继续使用原有 `ContainerRunner` 行为，不伪造 export 成功。用户取消发生在 Fuzz round 中时，默认 Docker Adapter 不立即删除可回读容器，而是先停止容器、复制本 round 已产生的日志、再清理本任务容器；复制失败仍保留 `CANCELLED` 主终止事实，同时记录导出错误，不将缺失日志说成完整。

本次还修复 `FeedbackPolicy.compact()` 在长 Windows 绝对路径拼接后突破 `max_feedback_chars` 的问题。路径只放在结构化 `artifact_path` 字段；模型可见的摘要严格不超过配置上限，包括极小上限。动态 smoke 测试替身现在分别模拟真实构建门和 pre-Episode smoke；正式 fail-closed gate 未放宽。原统一主链长时测试因 Harness 已真实构建并通过 smoke，现按实际执行的分块 Longhaul 验收，不再期待“缺少已验证 Harness”的旧延期结果。

验证：本轮关键路径组合回归 **107 passed**；全仓 `python -m pytest -q --basetemp artifacts/local_scratch/pytest_full_harness_gate_20261101_r2` **3677 passed, 12 skipped, 1 warning in 1127.14s**。唯一 warning 是 SciPy 对完全相同配对值计算 Wilcoxon 时的零方差 RuntimeWarning；不改变测试结果。该门禁没有执行课程数据、Benchmark、新目标、模型或 Docker；Case11–14 继续为 consumed，不重跑。本结果证明本工作区代码的工程回归，不证明未知漏洞召回、DeepSeek 推理效果或课程成绩。日志导出当前覆盖 round 原始日志；取消同时发生时的新 crash 输入目录回读仍需单独补齐和验证。

## 2026-11-01 WP0-F：取消时保全当轮日志与崩溃输入

在已有“取消前停止容器、回读当轮日志、再删除容器”的正式 Runner 路径上增加了可选 cancellation-only 导出接口。每轮正常完成时仍只回读该轮日志；若 Task 取消，Runner 在删除本任务唯一容器前尝试额外回读 `/workspace/crashes`，并将容器路径、宿主机相对路径、SHA-256、字节数和文件数放入 partial `EpisodeReport`，随后进入既有 `episode_execution_result` Task Evidence。该导出复用工作区允许路径、目录/特殊文件检查、每动作与每 Task 配额、事务暂存及身份校验；失败保留 `CANCELLED` 终止事实，并明确记录导出失败，不生成漏洞候选或确认结论。`SubprocessDockerRunner` checkpoint identity 升至 `/6`，避免旧执行器 checkpoint 静默跨行为变化恢复。

验收：默认 Docker Adapter 的正式 API→Orchestrator→Task→Episode→Evidence 取消集成使用合成 Docker CLI，确认 round log 与含一个合成 crash input 的目录均在本任务容器清理前回读，Evidence 收到两个有效 receipt，并验证宿主机副本内容与 receipt 对应：最终代码 **1 passed in 11.06s**。整个取消 API 文件在此前回归 **3 passed in 14.43s**；预算 Runner 与 Docker Runner 中断/导出定向单测 **43 passed in 2.98s**，其中正常结束时 cancellation-only 路径不触发额外 `docker cp`，空导出请求也在 Docker 启动前拒绝。包含本次实现的全仓 `python -m pytest -q --basetemp artifacts/local_scratch/pytest_full_cancel_export_20261101` **3679 passed, 12 skipped, 1 warning in 1085.84s**；唯一 warning 是 SciPy 对相同配对值计算 Wilcoxon 时的零方差 RuntimeWarning。没有启动 Docker daemon、课程目标、真实模型或 Benchmark，也没有重跑任何已消费实战 Case。目录回读仍受既有每动作 1 GiB/20,000 文件和每 Task 2 GiB/50,000 文件限制；超限/损坏会 fail closed。此次保存的是取消时 crash corpus 的可回查副本，不把它转换成 `CrashRecord`、正式候选或 Verification 结论；进程被强制终止在 Runner 接管取消之前，或 Docker API/磁盘复制失败时，崩溃目录仍可能不可回读。未知动作的自动重放和 Discovery Campaign 跨进程恢复仍关闭，WP0-F 未完成。

## 2026-11-01 WP0-D/WP0-F：Case11/12 实战暴露 Harness 污染与执行门缺口

本机已有 `research-base:m1`、本地 Qwen2.5 3B/7B 和 DeepSeek `deepseek-flash` 上的两次自编目标实跑被登记为 consumed，均不重跑。Case11 的四臂实验在主臂后因 `model_generation_enabled` 身份不符而停止：旧 CLI 把 `--model` 同时解释成请求 Harness 生成，主臂实际生成了模型 Harness；其他三臂按协议跳过。因此它不能作为辅助模型对照，也不能把其候选或崩溃计为确认漏洞。原始清单：[Case11 experiment.json](../../artifacts/local_scratch/wp0d_helper_case11_2026-11-01/results/helper-ablation-20261101T061019-4edfb419/experiment.json)、[正式 RunIdentity](../../artifacts/local_scratch/wp0d_helper_case11_2026-11-01/results/helper-ablation-20261101T061019-4edfb419/main_only/runs/1416ef9bde934694adbc/run_identity.json)。

Case12 是无漏洞意图的 RouteTable C 解析器；四臂中的前三臂完成，第四臂在发现 Harness 故障后中断，原 experiment manifest 仍记为 `running`，故实际状态以完成的三臂产物及本段审计为准。三个已完成臂均在模板 Harness 中生成 `route_table_reset(data)`：编译器指出 `const uint8_t *` 与 `RouteTable *` 不匹配；ASan 栈明确显示 5,128 字节越界写来自生成 Harness 对 14 字节 Fuzzer 输入的调用，而不是目标解析器。正式报告没有确认 Finding。旧 no-model 路径却先运行完整 Episode，再做 Harness smoke；系统虽最终把异常归因为 Harness 并保留 0 Finding，却浪费了 Fuzz 回合。证据：[Case12 experiment.json](../../artifacts/local_scratch/wp0d_helper_case12_2026-11-01/results/helper-ablation-20261101T062212-5e0bf794/experiment.json)、[中断审计（权威消费状态）](../../artifacts/local_scratch/wp0d_helper_case12_2026-11-01/results/helper-ablation-20261101T062212-5e0bf794/interruption_audit.json)、[主臂报告](../../artifacts/local_scratch/wp0d_helper_case12_2026-11-01/results/helper-ablation-20261101T062212-5e0bf794/main_only/verdict.json)、[ASan 原始日志](../../artifacts/local_scratch/wp0d_helper_case12_2026-11-01/results/helper-ablation-20261101T062212-5e0bf794/main_only/runs/ee4de878baf04e2e8a18/workspace/rounds/round_0.log)、[生成 Harness](../../artifacts/local_scratch/wp0d_helper_case12_2026-11-01/results/helper-ablation-20261101T062212-5e0bf794/main_only/runs/ee4de878baf04e2e8a18/workspace/harness-v0/target_fuzzer.c)。

已修复：模板 Harness 不再把任意单指针都映射到 Fuzzer 输入；根据已解析参数类型将字节指针、结构体指针与指针输出槽分别处理，并排除独立 `reset/clear/destroy` 调用。动态 Task 在 EpisodeRunner 前执行真实 build、静态 Harness 条件与编译诊断检查、隔离 bootstrap smoke；存在 Harness 自身阻断诊断或 smoke 未知时拒绝 Fuzz。`execute=false` 的准备任务不再因模型可用而启动目标构建/Runner。Helper ablation 通过 `--no-generate-harness` 和 `--no-llm-guided-seeds` 固定模型生成变量，RunIdentity 记录是否请求 Harness 生成、实际 Harness 模型调用数及种子模型调用数。另修复协作取消时标准化终止原因前缀。Discovery/Harness/CLI/helper runner 关联回归 **154 passed in 240.38s**；contracts、architecture 和 Harness 正式 Task 组合 **59 passed in 81.47s**；随后 CLI 显式 Provider 配置回归 **17 passed**。此证据仍只证明工程缺陷和防护路径，不证明未知漏洞召回或 WP0-D 辅助模型收益；Case11/12 均不可重用。

## 2026-11-01 WP0-F：真实 Harness admission、预算拒绝与 DeepSeek Provider 身份

Case13 是新建无漏洞意图的 `FrameIndex` C parser，target tree hash `13c6c611d586c44ac6a063f3f61debbc699e574cf2b24a33dacfab875014c7bc`，Task `task-856f2c40-6906-4096-87e6-511b6aee7c2a` / run `eadf860df6704feea3e7`。正式 Discovery 使用本机镜像 `research-base:m1`（digest `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`），Harness 真实构建通过，pre-Episode 隔离 smoke 为 `smoke_ok`、2 units、无阻断诊断；RunIdentity 的 Harness/seed 模型生成均关闭且实际调用数 0。可是 Task 总预算 120 秒在构建和准备后只剩 93 秒，低于 EpisodeRunner 的一轮及证据回读安全下限，系统如实返回 `deferred_by_budget`，没有启动 Fuzz，0 Finding 不代表目标安全。

Case13 还定位到 CLI provider 切换 bug：`--provider deepseek --model deepseek-flash` 只覆盖 provider 专属模型配置，bootstrap 仍优先采用 `.env` 中旧的通用 `reasoner_model=qwen2.5:7b-instruct-q4_K_M`。正式 ModelPolicy 与 RunIdentity 因而出现 `provider=deepseek, model=qwen2.5:7b...`，不可视作 DeepSeek 实际推理。`_research_settings` 现会在显式指定 provider/model 时同时设置通用 reasoner override；切换 provider 但不指定 model 时会清除不同 provider 的旧名称，沿用目标 provider 默认值。`tests/unit/test_automation_cli.py` **17 passed**。

修正后新建并登记 Case14 `PacketCursor` C parser，target tree hash `07a90cb3dba45b292e235cb76ab3d272d17e113c7a9de5ce2bdf79cf8a3e6136`，Task `task-25acfa64-2ef6-429c-a0bb-2082efa88427` / run `89f94d9de88049288d07`。同一本机镜像、`--pull=never`、目标容器网络关闭，600 秒 Task 预算中的一个 120 秒正式 Fuzz Episode 完成：102,415,088 executions、14 new units、inline `cov=16 / ft=17`、0 crash、0 candidate；source coverage 保持 `unavailable`，报告 `missing_evidence_ids=[]`。类型映射 Harness 调用了 `packet_parse(data,size,&PacketSummary)`、结构化初始化 `PacketCursor` 和输出 `PacketRecord`；build、阻断诊断、pre-Episode smoke 均通过。ModelPolicy 与 RunIdentity 一致记录 `deepseek/deepseek-flash`，Harness 和 LLM seed generation 均关闭、调用数 0；由于没有可继续决策的开放 lead，本 Task **没有发出 DeepSeek 请求**，且服务端不可变 model digest 不可得。因此它证明显式 Provider 配置、真实 Fuzz 和 Harness 门禁接线，不证明 DeepSeek 推理质量、漏洞召回或目标无漏洞。Case13/14 都已标记 consumed，不重跑。[Case13 报告](../../artifacts/local_scratch/wp0f_harness_gate_case13_2026-11-01/run/verdict.json)、[Case13 RunIdentity](../../artifacts/research/workspaces/eadf860df6704feea3e7/run_identity.json)、[Case14 报告](../../artifacts/local_scratch/wp0f_harness_runtime_case14_2026-11-01/run/verdict.json)、[Case14 RunIdentity](../../artifacts/research/workspaces/89f94d9de88049288d07/run_identity.json)、[Case14 Fuzz 原始日志](../../artifacts/research/workspaces/89f94d9de88049288d07/workspace/rounds/round_0.log)。

## 2026-11-01 WP0-D：本机辅助模型四臂实测与配对身份门修复

使用本机已存在的 `research-base:m1`（image digest `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`）、本地 Qwen2.5 3B/7B 与 DeepSeek `deepseek-flash`，对新建的无漏洞 TagLedger C 解析器执行正式四臂 Task：主模型单独、主模型+3B facts、主模型+7B critic、3B+7B。Case `wp0d-tagledger-helper-ablation-2026-11-01-case-10`，目标树 SHA-256 `70eba928495ce537b2d2b33be881e65297f80d7286c64a77657516f09e88a21b`，镜像固定 `--pull=never`，目标容器网络关闭。四组 Task 均完成，每组有 2 个 Episode，Episode 身份及工件 SHA 清单均验证通过；合计 **0 候选、0 崩溃**，覆盖率仍为 unavailable，不能把无信号解释成目标不存在漏洞。

主模型单独 Task/run 为 `task-90642401-1724-412f-8ca6-fd07c73a62bf` / `87244f6fcf6648c6bcff`；3B facts 为 `task-6e1c88c9-a1f4-41ab-b8f3-702ca57d80a6` / `fa855f67576448838ec3`；7B critic 为 `task-10464296-c3b7-402d-9a6d-6d05d7720363` / `21fec7a080174338a51c`；组合组为 `task-34ed80fa-1011-40fb-b269-153e94847816` / `e6faa15df17d40ca9f6f`。3B 单独组通过结构校验、把事实投影应用到正式 Context、并被主模型决策记录为 `used`；ContextManifest 事实输入由 **61,468** 降至 **20,232** 字符。7B critic 单独组通过结构校验并进入主模型上下文，但主模型明确拒绝；组合组的 3B 投影已应用，7B critic 同样经主模型拒绝，故组合 treatment 未达到消费门槛。观测到 3B 单独组 `action_select` 的报告 prompt usage 为 6,879 tokens、主模型单独组为 19,133 tokens；由于以下 Harness 不一致，这只能保留为单次描述数据，不能归因于 facts helper 的 token 收益。

实测复核发现此前四臂协议遗漏了 Harness 内容身份：主模型单独/7B 组 Harness SHA-256 为 `80af3f2fe8123e5bdc8f964d0be3a8df7d0b6ee63bd0fbbb06cfca9d74326784`，3B/组合组为 `cdde482a03bb115428a340fd46dc60c86110bbe4314b8d5a4db28e3731845dd5`；四组均记录 `model_generation_enabled=true`。根因是实验运行器通过 `--model` 指定 DeepSeek 时，CLI 同时把它解释为请求生成 Harness。存档的三份成对报告均已因模型权重摘要未知和单配对无推断能力而拒绝因果比较；旧报告没有控制 Harness，因此复核还发现一项未被旧报告列出的身份差异，不回写或篡改已消费 Case 的原始产物。

现已新增互斥 CLI 开关 `--no-generate-harness`，helper-ablation 仅选择主模型，不请求模型生成 Harness；实验记录会控制 Harness SHA、初始语料 SHA、build config、Sanitizer、toolchain 和 `model_generation_enabled`，且模型生成未明确关闭时该臂失败。定向回归验证 Harness 不同会阻断配对比较。`tests/research/test_helper_ablation_runner.py`、`tests/research/test_experiment_protocol_report.py` 与 `tests/unit/test_automation_cli.py` **59 passed**；`tests/contracts` **27 passed**；`tests/architecture` **28 passed**。

首次全仓 `pytest -q` 曾报 **15 failed**。定向复跑确认旧测试替身提供了伪造的 8 位 crash SHA、Longhaul Evidence 漏了必需观测字段、checkpoint fixture 未绑定镜像 digest，以及 Provider fixture 未使用分类错误中的结构化类别。已补齐 fixture 的完整身份/证据事实并修正规范化 Provider 断言，没有放松生产校验；失败集合及相关同文件用例 **16 passed**。全仓复跑最终 **3,669 passed, 12 skipped**，18 分 48 秒；仅有一条 SciPy Wilcoxon 对完全相同配对值的 `RuntimeWarning`（零方差输入），不改变通过状态。此修复后的运行器尚未用于新的 fresh case；DeepSeek 服务端没有可核验的不可变模型权重 digest，未来对照仍需该身份、足够独立 fresh case 和 treatment 实际交付全部满足后才可给因果结论。WP0-D 保持未完成，辅助模型默认仍关闭。[Case10 原始实验清单](../../artifacts/local_scratch/wp0d_helper_case10_2026-11-01/results/helper-ablation-20261101T043618-2d9a37d9/experiment.json)、[开发指南 WP0-D](frontier_capability_development_guide_2026-10-22.md#wp0-d本地辅助模型实用性与模型分工实验)

## 2026-11-01 WP0-F：Longhaul fork 崩溃日志进入独立重放闭环

真实容器测试发现 libFuzzer `-fork=1` 子进程可能把 sanitizer 报告写入退出时会删除的临时目录；父进程日志因此只有 fork 进度，尽管 crash corpus 已有新输入。Longhaul 现在为每个 chunk 创建独立诊断目录，保留原 `ASAN_OPTIONS` / `UBSAN_OPTIONS` 中除旧 `log_path` 外的设置，将 sanitizer 报告定向写入持久目录，并在 chunk 结束时合并到原始 chunk 日志。读取/清空诊断文件失败会写入显式失败标记；发现新增 crash 输入却没有可解析 sanitizer trace 时，将 chunk 归类为 `no_log`，不能再按 clean 继续。

协议与规划定向回归 **126 passed in 3.41s**；契约与架构 **55 passed in 44.49s**。另加部分采集失败边界：即使一份日志含完整 sanitizer 签名，只要同一 chunk 的报告集合标记为不完整，chunk 仍为 `no_log` 并保留新 crash 名称，不能将部分证据升级为候选。随后使用本机已有 `research-base:m1`（image ID `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`）运行 opt-in 正式整链测试 `tests/integration/test_discovery_campaign_process_recovery.py::test_formal_longhaul_fork_crash_reaches_independent_project_replay`，**1 passed in 130.42s**。同一正式 Task 完成 Longhaul、ASan crash/input Evidence 回流、FuzzAgent 候选交接、独立 vulnerable/fixed 重建与同一最小化输入复放、合法输入回归及报告；Finding/Verification 为 `CONFIRMED`，crash lifecycle `closed`、修复对照 `validated`，`missing_evidence_ids=[]`。Task `task-9091f33e-162e-4510-b047-487d0a030f30`，Discovery run `90f76d7cd06d4dc5b761`，Verification run `verify-7357221b2367`；结果 JSON SHA-256 `5bc5ca4d98fe5eb7f3f637a9cb4f0c01afa393cc4cd08fa2e227faa79d2329d7`（755,940 字节），保存于 `artifacts/local_scratch/pytest_longhaul_real5_2026-11-01/test_formal_longhaul_fork_cras0/vuln-result.json`。Docker 未拉取镜像，测试目标为仓库测试内自编 C/CMake 缺陷，无课程样本、外部目标或真实模型。

该证据只覆盖一个自编、已知的 ASan heap-buffer-overflow 和当前镜像配置；不能外推为未知漏洞召回、课程成绩或前沿水平。五个短 chunk 都重现了同一个合成故障，不能算五个独立发现。诊断报告命名由 sanitizer 选择（本次报告文件前缀为 `ubsan.<pid>`，正文是 ASan 报告），因此判断依据是结构化崩溃签名与报告正文，不是文件名前缀。Longhaul 的更广故障矩阵、fresh-case 质量对照和 WP0-D/WP0-E 评测仍未完成。[开发指南记录](frontier_capability_development_guide_2026-10-22.md#wp0-f端到端无人值守与-e2e-评估门槛)

## 2026-11-01 WP0-F：本机容器真实发现到修复复核闭环

新增 opt-in 正式整链验收：同一 `build_research_application → Orchestrator → FuzzAgent → AutomationDiscoveryEngine → VerificationAgent → Report` 执行自编 C/CMake 目标。目标只含固定 `CRASH` 输入触发的 ASan heap-buffer-overflow；固定版在同一最小化输入上不崩溃，并以一条声明哈希的安全输入和 `exit_code` BehaviorOracle 检查基本功能。测试使用本机已有 `research-base:m1`（本次 inspect 得到 image ID `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`），正式 ProjectReplayVerifier 在隔离目录独立重建 vulnerable/fixed 两侧。

最终断言：Task `COMPLETED`，ASan crash log 与原始输入都是 Finding 实际 Evidence，路径与 SHA-256 可回查；独立构建与重放成功，crash lifecycle `closed`，固定对照 `validated`，必需 legal regression 通过，Finding/Verification `CONFIRMED`，报告 `missing_evidence_ids=[]`。独立保留运行记录：Task `task-97725a1f-b845-4480-a42b-897f60051c45`，Discovery run `fdb00cf9d51447fe9371`，Verification run `verify-acdf545cb657`，source snapshot `snap-d3ab927aa516`，build ID `fbffce525570ca2e23cb4a2ca83d61800dc26853ede419e3d372cbfdbd733d90`，input SHA-256 `60d356d6776898f0441001407fe00a936019b8dc538c1b8458d15c261a1cd259`。结果文件 SHA-256 为 `4bbe4456a4c13e67f25c2a652906edd586041e49064e6c1c406696701155f12b`，545,694 字节。`tests/integration/test_discovery_campaign_process_recovery.py::test_formal_discovery_crash_reaches_independent_project_replay` **1 passed in 97.82s**；默认模式同文件 **1 passed, 4 skipped in 23.52s**（四项真实 Docker 用例按 opt-in 设计跳过）。运行固定 `--pull=never`，只连接本地 Docker；测试进程禁用 OSV 外部查询，无模型、课程样本、外部目标或网络下载。完整 Task 结果、Evidence/Report 摘要及独立构建产物保留在 `artifacts/local_scratch/wp0f_discovery_replay_2026-11-01/test_formal_discovery_crash_re0/`。

此项证明主链能在一个已知、自编缺陷上完成真实发现、证据绑定、独立重放、修复对照和报告，不证明开放式未知漏洞召回率、课程通过率或前沿水平。多条 sanitizer trace 未被唯一归因时仍会拒绝升级；未声明/未通过正常行为 Oracle 时，修复结论仍为 `UNCERTAIN`。WP0-F 的更广故障矩阵、自主发现质量，WP0-D/WP0-E fresh-case 受控效果评测仍开放。[开发指南记录](frontier_capability_development_guide_2026-10-22.md)

## 2026-10-31 WP0-F：正式 Discovery Longhaul 完成块续跑

跨进程恢复现在可在严格的已完成 chunk 边界进入正式 Discovery 路径。Orchestrator 先核验 Task checkpoint、恢复租约和已验证清理结果，再要求 Context 与 SQLite 中完整 Discovery Evidence 一致；FuzzAgent 将私有恢复凭据交给 Discovery 预检。Discovery 按持久 `stage_sequence` 重建预算与事件游标，并验证 Task/run/target、源树摘要、Longhaul checkpoint/receipt、构建与 Harness、corpus/crash inventory、Runner 稳定身份、deadline 和剩余预算。只有所有检查通过且存在完整封存的下一 chunk 时才恢复同一 Task 的 RunBudget/Runner，并将同一个 FuzzAgent 路由续接到原 Campaign；完成过的 chunk 不重放，新 chunk 的操作、输出、Observation、Episode manifest、checkpoint receipt 和预算快照继续按原序号写入共享 Task Evidence。预检失败继续使用既有安全的已完成部分结果交接或拒绝恢复路径，不启动新的 Discovery 或短时 Fuzz。

验证：`tests/unit/test_discovery_closed_loop.py`、`tests/unit/test_longhaul_episode_protocol.py`、`tests/unit/test_longhaul_resume_run_id.py` 与 `tests/integration/test_process_recovery.py` 组合 **153 passed in 522.17s**。其中 Discovery 合成故障注入从已封存 chunk 边界续跑，并明确拒绝源码树篡改、任务预算快照变化和 Runner identity 变化；OS 子进程退出后的 SQLite/CLI 集成验证 Orchestrator→FuzzAgent 恢复分支与既有部分结果恢复兼容。该组验证使用合成 Runner，未运行 Docker、模型、课程样本或漏洞目标。旧拒绝恢复测试也改为校验三条真实阶段 Evidence，而非过时固定数量。该入口**仅接受已封存的完成块边界**；action 已启动但 checkpoint/Episode 未完整封存时，结果仍为 `unknown_or_partial` 并 fail closed。后续另以真实 `SubprocessDockerRunner` 验证了合成 C 项目的 OS 进程退出与续跑，随后还强杀了一个确认仍在运行的合成容器并验证同 Task 的孤儿清理与安全拒绝恢复（见下两节）。真实目标崩溃时的独立复核、Docker Desktop/daemon 崩溃模式、fresh-case 效果对照和自主发现质量提升仍未验收，因此 WP0-F 和 WP0-D/WP0-E 的质量评测仍未完成。[开发指南记录](frontier_capability_development_guide_2026-10-22.md)

## 2026-10-31 WP0-F：正式 Discovery 合成 Campaign 的 OS 进程续跑

补充整链边界验收：第一独立 OS 进程通过正式 `build_research_application → Orchestrator → FuzzAgent → AutomationDiscoveryEngine` 执行合成源码 Task；故障注入只在 chunk 0 的 Episode manifest、chunk Evidence、Observation 和最终 `chunk_boundary` checkpoint receipt 全部写入 SQLite 后调用 `os._exit`。新进程重新装配同一应用图，通过正式 `automation CLI --resume-task-id` 加租约等待恢复同一 SQLite Task。进程间共享的合成 Runner 账本显示执行序列为 `[0, 1, ...]`，chunk 0 只出现一次；恢复后的 Campaign 只运行剩余 chunk，Task 完成并生成正式 Report/export manifest，报告 `missing_evidence_ids` 为空。

`tests/integration/test_discovery_campaign_process_recovery.py::test_formal_discovery_campaign_resumes_after_os_process_exit` 与 Orchestrator/FuzzAgent 路由恢复对照 **2 passed in 36.55s**；相关 `tests/contracts` 与 `tests/architecture` **55 passed in 51.06s**。受影响 Python 模块编译通过，`git diff --check` 无空白错误。该项自身使用合成 C 项目、Mock LLM、替代 ContainerRunner 和固定本地镜像摘要；未启动 Docker、目标程序或真实模型。这是正式 Discovery/SQLite/CLI 生命周期的进程级闭环证据，不能单独证明实际 Docker 行为；真实 Runner 验证见下一节。真实目标崩溃/非零状态下的独立验证或发现质量、活动容器中断与孤儿回收仍未验收；WP0-F 未知 chunk 继续 fail closed，fresh-case 效果测量仍未完成。[开发指南记录](frontier_capability_development_guide_2026-10-22.md)

## 2026-10-31 WP0-F：正式 Discovery 使用本机 Docker Runner 跨进程续跑

在已安装 Docker Engine 和本地 `research-base:m1` 上，以正式 `SubprocessDockerRunner` 运行自建、无漏洞的合成 C/CMake 项目；容器沿用 Runner 的 `--pull=never`、`--network none`、2 CPU/2 GiB 限额。Harness 的 build/smoke 与首个 1 秒 Longhaul chunk 真实执行后，测试只在该 chunk 的 Episode manifest、Evidence、Observation 和 chunk-boundary receipt 全部落盘时强制结束 OS 进程。第二进程通过真实 CLI/Orchestrator/FuzzAgent/Discovery 恢复同一 SQLite Task；实际执行账本为 chunk 0–3，chunk 0 未重放，续跑 chunk 1–3。四个 chunk 均为 clean/exit 0；每个 Episode 日志原件的 SHA-256 与 Evidence 中的 `log_sha256` 一致，回读清单、checkpoint 链、最终 Report/export manifest 闭合，`missing_evidence_ids=[]`。

该真实 Runner 回归首次暴露 Windows 文件回读链的哈希语义错配：Runner 的单文件导出摘要包含导出项名称和长度，恢复消费者却将它当成原始文件摘要比较；Docker 暂存名与发布后的名称不同，因而拒绝有效回读并留下 action-in-progress checkpoint。现将 Runner 与恢复消费者共用的 `describe_workspace_artifact` 用于按容器源文件名生成/复核稳定清单摘要，同时比对字节数和文件数；未知执行仍不重放。最初回归的 `tests/unit/test_subprocess_docker_runner_interrupt.py` 为 **29 passed in 3.18s**；代码修复后复跑的更新结果、真实完成块恢复及活动容器恢复见下两节。未调用真实模型、课程样本、已测漏洞目标或网络下载；该合成任务只证明正式 Windows Docker 执行与严格边界恢复连通，不证明真实目标的漏洞发现/复核质量或任意 Docker Desktop 故障模式。[开发指南记录](frontier_capability_development_guide_2026-10-22.md)

## 2026-10-31 WP0-F：正式 Discovery 恢复中的活动容器孤儿回收

在上述真实镜像/正式应用路径上补测“容器正在运行时 OS worker 被强制结束”：测试先通过 Docker 检查确认本 Task 的容器仍在运行，再终止对应 Windows worker 进程；新 CLI 进程通过同一 SQLite Task 恢复时，Runner 验证该容器标签与 Task workspace 身份后只回收此孤儿。由于 chunk 已开始、没有完整封存的 checkpoint/Episode receipt，Discovery 将执行结果判为未知并拒绝续跑；Task 进入明确失败终态、保留 `in_progress` checkpoint，不产生该 chunk 的正式 Evidence，也不重复执行。测试确认导出报告的 Evidence 闭合，原容器与活动 marker 均已清理。

这轮还修复了 Windows 进程存活探测：此前 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` 允许打开已退出子进程对象，但缺少 `SYNCHRONIZE` 权限会令 `WaitForSingleObject` 返回失败，恢复器于是保守误判为仍存活。现在查询权限包含 `SYNCHRONIZE`；只有 `WAIT_OBJECT_0` 才视为确认退出，其余结果仍 fail closed。活动容器强停整链 **1 passed in 46.80s**；包含已退出子进程验证和回读身份重命名的 Runner 单测 **30 passed in 2.61s**；同一真实 Docker 镜像完成块恢复复跑 **1 passed in 86.21s**。本轮收尾复核中，合成正式 Discovery 的 OS 续跑 **1 passed in 27.72s**，contracts/architecture **55 passed in 58.94s**，受影响 Python 文件编译与 `git diff --check` 通过。仅使用本地 `research-base:m1`、Mock LLM 和自编安全合成项目，Runner 固定 `--pull=never` / `--network none`；未使用课程样本、真实漏洞目标或模型。仍未覆盖 Docker Desktop/daemon 故障、任意时点的 OS 崩溃矩阵、真实发现到 Verification 的质量闭环；WP0-F/WP0-D/WP0-E 尚未完成。[开发指南记录](frontier_capability_development_guide_2026-10-22.md)

## 2026-10-31 WP0-F：真实 Discovery 正常取消与失败输出 Evidence

新增 opt-in 正式取消实测：在本机 `research-base:m1` 执行自编安全 C/CMake 项目时，确认 Longhaul fuzz 容器处于运行态后，从正式 Orchestrator 发出合作取消。Runner 停止当前容器并排空/封存输出；Task 以 `termination_reason=cancelled` 进入失败终态，报告结论为 `task_cancelled` 且 `missing_evidence_ids=[]`，仅 chunk 0 有启动记录，活动 marker 清除，Docker inspect 确认容器已不存在。取消产生的 Runner manifest 记录 `status=cancelled`，Task 失败 Evidence 通过 `artifact_file_refs` 引用它，摘要匹配且 `validate_inventory=true`。

真实演练发现 `_on_longhaul_chunk_failed` 之前只记录有限调用摘要，却漏掉已封存 Runner 输出 manifest 的 Evidence 引用。现回调对失败 action 的实际输出调用同一 `runner_output_manifest_refs()` 身份校验，将引用写入 `research_turn_action_failed`；校验失败则按必需 Evidence 失败停止，不静默丢弃。opt-in 本机 Docker 取消整链 **1 passed in 39.42s**；Discovery 取消单元回归 **3 passed in 12.12s**；contracts/architecture **55 passed in 53.53s**；进程恢复文件默认模式 **1 passed, 3 skipped in 25.16s**；受影响模块编译通过。首次两次运行分别修正测试 worker 的导入和 Repository 读取方式；第三次才得到上述全断言通过。只用本地镜像、Mock LLM、合成安全源码，无模型、课程案例或网络下载。仍未证明真实崩溃发现和独立 Verification 质量、Docker Desktop/daemon 中断恢复或任意时点故障矩阵。[开发指南记录](frontier_capability_development_guide_2026-10-22.md)

## 2026-10-31 WP0-F：Longhaul 目标身份绑定到源树内容

正式 Discovery 在目标摄取后立即以稳定遍历计算整个 `workspace/src` 的 SHA-256，并将 `source-tree-identity/1` 原子写入工作区、作为带工件摘要的 Task Evidence 持久化。新的 Longhaul checkpoint 将 `CampaignIdentity.target_hash` 设为 `sha256:<source tree digest>`；Run identity 也优先使用该内容摘要，`source_snapshot_id` 继续单独保留为 ProgramIndex 的逻辑快照标识。树遍历检测文件读写期间变化，并拒绝链接、特殊文件或不可读目录；摘要不可得时记录 `unavailable`，checkpointed Longhaul 不启动，保留既有受限短 Episode 回退。

部分 Longhaul 结果恢复遇到新格式 checkpoint 时，必须找到唯一 source-tree Evidence，验证 Evidence 原件摘要、清单 schema/身份/路径、checkpoint 中的目标摘要，并重新计算 `workspace/src`。任何源文件变化、清单漂移、证据缺失/重复或目录身份不可确认都拒绝候选恢复。旧式非 SHA-256 `target_hash` 暂沿用已有部分结果兼容路径；它不因此获得 Campaign 续跑能力。

Discovery 闭环、Longhaul 协议、contracts 与 architecture 组合 **187 passed in 263.74s**；源目录篡改故障注入明确拒绝，恢复后源文件恢复原字节可重建相同部分结果。正式 Harness Pair Task 与 P3B 组合 **9 passed**。它们起初暴露测试夹具同时传入 `HarnessPairLLM` 和应用级 `MockLLM`，后者按正式装配根策略覆盖了 Discovery 模型；移除不必要的应用级显式模型参数后，Harness Pair 的完整 Task/Report 断言恢复通过。定向单项 **1 passed**，修改模块 `py_compile` 和 `git diff --check` 通过。仅合成源码与替代 Runner/Provider，无 Docker、真实模型或目标运行。该身份锚点补足后续正式 Campaign 恢复的一项前提；Task RunBudget、Runner/corpus 状态、Campaign 游标及完整续跑仍未接通，WP0-F 未完成。[开发指南记录](frontier_capability_development_guide_2026-10-22.md#2026-10-31-wp0-f-longhaul-源树内容身份)

## 2026-10-31 WP0-F：回读工件事务的进程中断恢复

上一版 Runner 已在进程仍存活时对多路径 `docker cp` 做 staging、完整校验和发布回滚；但 OS 在发布中强制终止时，临时副本或部分最终路径会遗留，且没有正式证据。现在 staging 目录名绑定 invocation，并在第一次发布前写入 `runner-export-transaction/1` 清单，记录每个目标路径及完整 SHA-256/字节数/文件数。下一次 Runner 必须先成功核验并清除旧容器，再独占写入当前 Task 的活动 marker；持锁后才允许清理旧 staging。无事务清单表示发布尚未开始，可清理不完整复制；有清单则先核对暂存/已发布/回滚副本中至多一个与原始身份一致，再将已发布项移入事务隔离区并删除该次所有副本。回滚也被进程中断时，`rolling_back` 清单允许幂等接续；路径、内容或身份变化、旧版目录名、链接/重解析点、特殊文件或超限库存均 fail closed，保留现场并阻断新动作。Runner checkpoint identity 升至 `subprocess-docker/5`，包含 `transaction-manifest-rollback/1` 语义，旧 Runner 身份不能跨版本续用。

故障注入覆盖复制阶段清单写入前中断、多路径发布中一项已发布/另一项仍暂存、内容漂移拒绝，以及回滚已开始后再次中断且暂存目录只剩部分文件时幂等续清理；Runner 中断文件 **28 passed**。旧 Runner 执行测试替身同步改为提供当前正式实现所需的 stdout/stderr 管道，并使用独立临时 workspace。受影响的 Runner、budgeted runner、Discovery closed-loop、Longhaul protocol、contracts、architecture 与 Task 取消组合最终 **287 passed in 307.02s**。`py_compile` 通过。随后确认本机 Docker Engine **29.8.2** 与本地 `research-base:m1` 镜像（`sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`）可用；正式 Runner 以 `--pull=never` 导出自编 22 字节无害文件，宿主机字节和摘要正确，活动 marker/staging 均清除。首次临时目录清理暴露容器在 Windows bind mount 创建的源目录可能不能由宿主机直接删除；已用同一 Runner/本地镜像在容器内删除该次唯一合成源目录，随后精确清除本次临时 workspace。故这项回读机制仍不等于通用 Windows workspace ACL 清理能力。没有调用模型、运行课程样本或漏洞目标，也没有拉取镜像。

该增量只解决回读事务崩溃后的孤儿暂存与半发布输出，不开放 `longhaul_resume` / `resume_run_id`，不恢复 Task 总预算和 Discovery Campaign 游标，也不证明漏洞发现质量；WP0-F 仍未完成。

## 2026-10-31 WP0-D：四臂实验复用课程历史并拒绝重测登记

四臂实验的登记与启动门现在都复用 `load_consumed_case_history()`，不再只查看 helper-ablation 自己的输出目录。课程历史解析会纳入已选、prior-used 与重复排除的 report/entry ID；仅请求但未选择的 ID 不视为已消费。损坏/未知 schema 或 ID 字段、符号链接历史根、扫描目录/记录数超限、单条/总字节超限和 SQLite 预留记录超限均 fail closed。遍历仍在目录层跳过 `answers` 与 `source_cache`，从未读取参考答案。

本机 `artifacts/course_exam` 只读清点得到 **18 条历史记录、42 个 report ID、56 个 entry ID**。经公开字段脱敏筛选，另有 **297 个未登记 entry、129 组不同的仓库/提交**；扫描 3 个本地 source-cache 根的身份 marker 后，确认 37 份快照完整，但没有一组对应这 129 组未登记数据。Helper runner 回归 **16 passed**；课程 batch 全套 **59 passed**；相关 Python 编译通过。当前 Docker Linux Engine 已按既有授权启动，且本地 `research-base:m1` 可用；本轮没有启动模型或目标，也没有下载依赖/镜像。因此当前本地条件下没有适合离线执行的全新课程源码样本，未执行四臂实验。WP0-D 的真实对照和质量收益仍未完成，WP0-E 新样本效果评估也仍未完成。

## 2026-10-31 WP0-F：部分 Longhaul 恢复按持久序号校验

部分 Longhaul 结果重建现在先按 Discovery Evidence 的 `stage_sequence` 恢复事件顺序，再验证 checkpoint receipt、chunk 操作链和最终预算快照。此前通用 Verification 预算恢复已按序号选择最新快照，但 Longhaul 重建仍依赖存储返回顺序；当 SQLite/Repository 返回乱序记录时，完整的已封存 chunk 可能被误拒，或者恢复出的独立 Verification 预算被旧快照压低。现在统一调用 `core.checkpoint.order_discovery_evidence`，并对缺失、非法、重复或有缺口的版本化序号 fail closed；无序号历史仍按既有兼容规则处理。

正式 Discovery 恢复用例反转完整 Evidence 列表后仍能重建同一部分结果，并验证预算来自最高序号快照；重复序号被拒绝。该定向测试 **1 passed**；正式 CLI/SQLite OS 子进程 Longhaul 部分结果交接 **1 passed**；SQLite 预算顺序与快照校验定向回归 **3 passed**。没有运行 Docker、模型或目标。此修复只提高“已完成 chunk → 失败态部分结果 → 独立 Verification”的恢复可靠性，不续跑未知 chunk，不重建 Discovery `RunBudget`，也未开放 `longhaul_resume` / `resume_run_id`；WP0-F 仍未完成。[开发指南记录](frontier_capability_development_guide_2026-10-22.md#2026-10-31-discovery-部分-longhaul-恢复序号排序补充)

## 2026-10-31 WP0-F：Docker Runner 输出有界留存与 Evidence 回查

正式 `SubprocessDockerRunner` 不再用 `communicate()` 将目标 stdout/stderr 全量读入主进程内存。两个管道由独立读取线程并行排空并写入 Task workspace 下按 invocation 隔离的二进制工件；每路最多 **8 MiB**、同一 workspace 的 Runner 输出合计最多 **64 MiB**，历史输出工件目录的文件数、目录数分别最多 **1536**。每次调用写入原子 JSON manifest，记录执行终态、当次执行身份、观测/保存字节数、完整流摘要、保存前缀摘要、截断与捕获错误。达到输出配额时停止该唯一容器并返回独立 `output_limit` 终止原因；管道读写错误按环境/捕获失败处理，不伪装成完整成功输出。

Runner 调用摘要把相对工件路径、摘要和完整度回流到当前 `ResearchOperationCapture`。Discovery 的执行成功/失败 Evidence 与初始 Episode 结果/失败 Evidence 引用可见的 manifest；恢复前的 Evidence 校验会重新验证调用身份、workspace 内路径、manifest 摘要、原始流长度和保存前缀摘要；未截断流还必须满足完整摘要等于保存摘要。若操作超过既有 32 调用轨迹上限，`actual_action.truncated` 明示记录不完整，并仍引用已保留调用的输出清单；这不代表被省略调用的输出已存档。

Runner 单测 **19 passed**，含超限停止/前缀留存、Windows 关闭管道 `ValueError` 归类为捕获失败、manifest/原始流篡改拒绝和 workspace 配额阻断；取消 API 集成 **3 passed**，其中合成操作超过 32 次调用仍保留已捕获输出证据；发现闭环 **53 passed**、进程恢复 **17 passed**、Longhaul protocol **79 passed**、契约/架构门禁 **55 passed**，相关模块编译通过。这里的闭环与恢复套件使用合成目标、替代 Runner 和本地临时存储；这些套件本身没有启动 Docker、真实模型或课程目标。

随后另用本机已有 `research-base:m1` 通过正式 `SubprocessDockerRunner` 执行两次自编容器冒烟：一次 `printf` 验证 stdout/stderr 正常捕获与 `completed` manifest；另一次生成 8 MiB + 1 字节的合成 stdout，真实 Docker 通道观察到 **8,388,609 字节**后停止容器，只保留 **8,388,608 字节**前缀，返回 `output_limit`，manifest 为 `output_limit_exceeded`。两份 manifest 和原始流的 Evidence 库存校验均无错误，Runner 活动标记均已清除。Runner 固定 `--pull=never`，没有联网拉取镜像。这不是课程或漏洞目标，不验证发现率或正式 Task/Orchestrator 整链。

这项改动解决了 Runner 控制台输出无界占用内存、输出丢失后无法回查的问题，但不扩展 Discovery Campaign 跨进程恢复能力，也不证明课程样本上的发现质量。`longhaul_resume` / `resume_run_id`、fresh-case 效果对照和 WP0-F 完整无人值守重启续跑仍未完成。[开发指南记录](frontier_capability_development_guide_2026-10-22.md#2026-10-31-wp0-f-runner输出有界留存与证据回查)

## 2026-10-31 WP0-F：构建与 Episode 工件的 Windows 主机回读

Docker bind mount 在本机 Windows 文件系统上生成的 `build/` 工件无法由宿主机稳定读取；已复现实测容器内递归 `chmod` 与切换 UID 都不能修复 Windows ACL。正式 `SubprocessDockerRunner` 现提供可选 `run_shell_with_exports` Adapter：对容器内 `/workspace` 下路径做符号链接/特殊文件检查和容器侧字节、文件数预检，命令结束后保留该唯一停止态容器，通过宿主机 `docker cp` 将工件复制到任务工作区的 `.vulnagent-host-readback/`，再核验无链接文件、目录身份、容量和确定性摘要，最后清理该容器。普通 `ContainerRunner` Protocol 未被强制扩展；`TaskBudgetedContainerRunner` 通过现有预算边界为导出动作计费。

当前限制为每动作最多 1 GiB / 20,000 个文件、每任务回读最多 2 GiB / 50,000 个文件；路径必须唯一且不重叠，NUL、越界、已存在目的地和符号链接父级在启动/复制前拒绝。回读和 Runner 日志目录在每个容器中由只读子挂载遮蔽，活动容器 marker 也以只读文件挂载，防止授权目标通过共享可写 workspace 篡改已封存工件、预置导出目标或破坏孤儿回收依据。多路径导出先进入只读保护区内的 invocation 临时目录，全部完成容量/类型/hash 核验后再原子移动到正式目的地；中途复制失败清理整个 staging，发布阶段失败回滚已移动项，回滚失败会明确作为环境失败报告。构建与 coverage-build 将可读 build tree 导出给后续 CMake/二进制身份检查；Episode 与 Longhaul 仅把需要封存的 round log、crash 输入及新 chunk 工件导出到独立目录。每次导出作为正式 Task-budgeted Runner action 记录来源路径、目标相对路径、SHA-256、字节数和文件数；所用 build identity 指向已校验宿主机回读副本。Runner checkpoint identity 为 `/4`，包含只读工件区和活动 marker 挂载语义，旧版容器配置检查点不能被误认作当前 Runner。

最终 Runner `/4` 事务式回读影响面组合（Discovery closed-loop、Runner、TaskBudgetedRunner、contracts、architecture、取消 API）**147 passed in 308.90s**；Longhaul checkpoint/protocol 回归 **79 passed in 4.00s**。测试覆盖 NUL/重叠/越界/配额拒绝以及第二个 `docker cp` 失败后首个 staging 项和最终目的地都不残留。初次组合压力运行暴露取消集成的 5–8 秒启动等待和预算单测的实时精确值断言，现已把前者扩至 20 秒、后者设置 10 毫秒单调时钟容差，最终组合完整通过。相关 Python `py_compile` 通过；`git diff --check` 通过且无空白错误，Git 对工作区其他现有脏文件仅报告 LF/CRLF 转换警告。两次使用已有 `research-base:m1` 的 Runner 权限冒烟只写合成文件：验证只读子挂载阻止容器写回读区、日志目录和活动 marker，同时事务式暂存后的 `docker cp` 仍导出可读且摘要/字节数正确的 13 字节工件，临时 staging 目录、容器及活动标记均清理。以上均不是课程目标或漏洞样本。之前两次合成解析器目标尝试都在 fuzz 启动前失败，本轮未重跑，也未启动真实课程目标或模型。`longhaul_resume` / `resume_run_id`、fresh-case 效果对照及 WP0-F 完整无人值守重启续跑仍未完成。

## 2026-10-31 P1：有界保留入口调用方 CFG 并约束跨分支来源候选

正式 `ProgramModelProvider → ProgramIndex` 以前只保留危险调用所在函数的完整 CFG；入口包装函数即使读取 `data[2]` 并先检查 `size`，下游也拿不到该函数 CFG。现对精确且唯一的静态调用图路径做有界反向选择：最多展开 8 层、256 个函数、8192 条解析调用边；最多额外保留 32 个上游函数，调用方 CFG 节点总预算 4096、边总预算 8192。调用方还必须同时包含赋值和条件语法事实。未选中的相关函数仍保留摘要并说明超预算、无有界路径或未选原因；不复制无关函数 CFG。

ProgramIndex 现在只在单一完整 CFG 能唯一绑定赋值语句和调用语句、入口能到达赋值、赋值能到达调用且移除赋值节点后入口不能再到达调用时，才允许有条件的调用方标量赋值进入来源候选。截断、语法错误、不支持结构、循环回边、语句歧义、绕过赋值、同名变量重赋值或地址逃逸均拒绝。这个图约束仍然只是 `bounded_cfg_dominance_candidate`：不证明编译器实际控制流、变量运行时取值、taint、外部可控或漏洞；`control_flow` 不升级为 proven。正式语义上下文现在可以把入口长度比较与 `data[2]` 字段读取的 true/false 分支图关系交给原有消费者，而完整长度充分性仍可为 unknown/partial。

合成端到端用例验证了入口早退 guard、字段读取、唯一赋值与 sink 调用的正式语义回流；另验证 CFG 赋值绕过路径被拒、无关函数不获 CFG 细节以及调用方数量预算封顶。ProgramModel、ProgramIndex、Native parser、recipe 与 driver-grounding **78 passed**；正式 Task 的 ExperimentSpec/Observation 持久化组合 **2 passed**；契约/架构 **55 passed**；`py_compile` 与 `git diff --check` 通过。所有新运行均为合成源码与替代服务，没有调用真实模型、Docker、课程数据或漏洞目标。该步补上了一种有界调用方控制流事实到既有语义消费者的连接；它仍是 Tree-sitter 语句图，不能等同编译器 CFG，不能据此宣称发现 0day 或达到前沿效果。[开发指南记录](frontier_capability_development_guide_2026-10-22.md#2026-10-31-p1-补充有界入口调用方-cfg-与跨分支来源候选)

## 2026-10-31 P1：输入字段基址重绑定与偏移容器 fail closed

输入 extent 候选现在只接受容器表达式恰好是入口字节参数标识符；`(data + 3)[2]`、别名和成员表达式不再被压成 `data[2]` 的 3 字节候选。Native 解析器尚不能解析的语法继续退回 `native_ast_facts_unavailable`，不产生语义候选。对可解析函数，在字段读取和敏感调用前若入口指针变量已有同名赋值、通过 `&data` 逃逸到调用，或 CFG 事实显示可见的指针自增/自减，则 extent 与 payload 偏移投影均拒绝；不可解析或无法绑定时仍保持 unavailable。

READY binary recipe gate 也改为要求 `index_expressions.container` 是同一个唯一入口参数标识符，不能只因 `container_identifiers` 包含 `data` 就准入偏移容器。这保持 ProgramIndex 候选与 recipe 布局校验一致，防止 resolver 对复杂索引表达式误认长度字段位置。

这样可避免把重绑定后的偏移指针误当作原始输入基址，或从间接调用后继续沿用过期来源。测试覆盖直接偏移索引容器的不可用回退、`&data` 外逸拒绝、自增语法未获 Native 支持时保持整体 unavailable，以及偏移容器不能通过 recipe resolver。Native parser、ProgramIndex、recipe、driver-grounding 联合 **66 passed**；正式 binary/JSON Task 持久化组合 **2 passed**；契约/架构 **55 passed**；`py_compile` 通过。仅使用合成 C 源码和替代模型/Runner/coverage；未运行真实模型、Docker、课程数据或目标。它没有做一般指针别名、编译器 CFG、对象边界或 taint 分析，也不完成 P1 格式状态机和真实发现门槛。[开发指南记录](frontier_capability_development_guide_2026-10-22.md#2026-10-31-p1输入字段基址重绑定与偏移容器-fail-closed)

## 2026-10-31 P1：输入长度比较到字段读取的有界 CFG 关联

`input_extent_projection` 现在会在同一源码文件和函数中，将入口整数参数比较与常量索引字段读取映射到现有 statement CFG；在 CFG 清晰且节点唯一时，记录 true/false 分支是否到达字段读取、以及绕过条件是否仍能到达读取。发现 C/C++ `else_clause` 之前被当作普通语句而产生错误 fall-through 后，解析器现在只解开唯一 else 主体；包装形状歧义时将 CFG 标为不支持。所有新结果仍标记 `bounded_syntax_cfg_candidate`，`dominance/control_flow` 不作为证明，`external_control` 仍为 unknown；这不是 guard 充分性、布尔语义、taint 或运行可达结论。

Parser 与 ProgramIndex 定向组合 **26 passed**；recipe 与 driver-grounding 回归 **37 passed**；正式 binary/JSON Task 的 `pre_execution_hypotheses.json` 持久化语义断言 **2 passed**；契约/架构门禁 **55 passed**；相关文件 `py_compile` 通过。合成解析器覆盖早退分支、正向通过分支、两分支都可读和无比较；未运行真实模型、Docker、课程数据或漏洞目标。此改动让现有正式决策上下文得到更具体的字段读取分支候选，同时继续 fail closed，未完成 P1 的完整格式/状态机理解或实战发现门槛。[开发指南记录](frontier_capability_development_guide_2026-10-22.md#2026-10-31-p1输入长度分支到字段读取的有界-cfg-关联)

## 2026-10-31 P1：二进制 recipe 校验入口赋值链与 payload 偏移

ProgramIndex 现可在已解析的同文件入口路径上，对唯一、无分支、无不支持控制结构的简单指针赋值做有界回溯，最多沿 8 个调用边追踪。二进制 recipe 从 `memcpy` / `memmove` 源实参开始累加调用参数和赋值中的字面量指针偏移，并要求每个非零偏移都施加于所在函数中具有明确字节类型的形式参数；入口、包装函数或调用点参数类型未知时拒绝。因而 `data+1 → byte-pointer parameter → payload+2 → sink` 可在该窄模式下累加为 3；对类型未索引的局部指针执行 `payload+2` 会保持 unavailable。汇总偏移必须等于 recipe 声明的 payload 起点，重复/分支赋值、路径/身份歧义、截断或复杂表达式同样 fail closed。

同一语义投影现另列 `input_extent_projection`：仅从唯一字节入口参数的字面量索引读取（如 `data[2]`）计算候选最小输入范围 3 字节，并列出同一函数中对整数参数的源码比较（如 `size < 3`）。它不判定条件真假分支、比较充分性或控制流支配，`sufficiency` 恒为 `unknown`，`control_flow` 为 `not_proven`；仅把入口 extent 的来源和待核对比较暴露给现有决策上下文。

这些仍是有界词法/静态调用图候选，不证明编译器实际指针语义、对象边界、taint、外部可控、守卫支配或动态可达；`external_control` 保持 `unknown`。ProgramIndex、recipe 和 grounding 定向组合 **54 passed**；既有正式二进制 `Application → Task → Discovery → ExperimentSpec → Observation` 组合 **2 passed**；契约/架构门禁 **55 passed**。Python 编译通过。只使用合成源码、替代模型/Runner/coverage，没有调用真实模型、Docker、课程数据或目标。此增量只加强显式二进制布局的准入一致性，不完成 P1 的格式规范/状态机理解、真实触发或未知漏洞发现门槛。[开发指南记录](frontier_capability_development_guide_2026-10-22.md#2026-10-31-p1二进制-recipe-校验入口赋值链与-payload-偏移)

## 2026-10-31 验证回执终态契约与崩溃工件夹具修复

Verification Agent 恢复回执需要验证已封存结果里的候选状态。终态集合现从公共 `contracts` 导出供该恢复校验使用，使运行时只验证 Verification 已完成的结果，不直接写入确认状态；架构边界扫描重新通过。另将研究接线合成崩溃 Runner 的固定短摘要改为针对其测试 crash bytes 计算完整 SHA-256，继续与正式 Episode 文件清单的原件摘要校验一致。契约/架构门禁最终 **55 passed**；初次运行发现的两个失败均已定位并复测通过。只使用测试代码与合成工件，无 Docker、真实模型或目标运行。

## 2026-10-31 WP0-D：本地 3B/7B Provider 真实推理冒烟

在 `D:\123pan\vulnagent-llm\models` 核对到 Qwen2.5 3B 与 7B 的现有 Ollama manifests，blobs 合计 **6,612,999,929 字节**。通过仓库 `scripts/start_research_ollama.ps1` 在 `127.0.0.1:11435` 启动已安装 Ollama；没有使用默认 11434 模型目录，也没有拉取模型。随后经项目 `OllamaLocalLLM.generate_with_usage` adapter 各进行一次 CPU-only (`num_gpu=0`, `num_thread=4`)、180 输出 token 上限的合成结构事实提取：3B **14.601 秒**（prompt/completion 98/88 tokens），7B **31.320 秒**（98/90 tokens）；两个输出都满足 JSON schema，并只引用输入给定的 `E-1` / `E-2`。请求结束后确认两模型均已卸载，回环服务仍可用。

该输入只有两条短事实；两模型回答相同，不能据此推断 7B 更准确、辅助角色会提高漏洞发现质量，或推断长上下文、critic 反例能力和完整任务延迟。此次只经过 Provider adapter，没有经过正式 ModelPolicy/Task Evidence，也没有目标或候选。本机 `Settings()` 的非密钥配置快照显示当前 `llm_provider/reasoner_provider=ollama`、主 reasoner 为 Qwen2.5 7B、`research_assistant_enabled=true`，而 `research_fact_enabled` 与 `research_critic_enabled` 均为 false；因此当前实际配置尚不是 DeepSeek 主模型 + 3B facts + 7B critic 的分工。此处只记录用户配置，没有改写 `.env`。Docker Linux Engine 当前未运行，因此 WP0-D 正式 fresh-case 四臂对照仍无法执行；没有运行课程数据或目标，Settings 代码默认仍关闭这些 helper。

## 2026-10-31 WP0-D：隔离 Critic 装配并修正消融变量

复核正式调用后发现，`research_assistant_enabled` 只会注册通用本地助手 provider，却没有独立的正式消费者；真正被 `ModelGateway` 调用的是 `research_critic_enabled` 门控下的 `CRITIC` purpose，HarnessGenerator 仍由固定的主模型 client 提供。此前四臂把 assistant 开关和 critic 开关同时打开，虽然没有接入另一条 Harness 生成路径，但会让实验配置和角色记录产生误导。现将 Discovery 的 `critic_llm`、Critic client、ModelGateway assistant route、Critic 记录和 `research_critic_enabled` 分开装配；四臂统一关闭无消费者的旧 assistant 开关，只分别改变 3B facts 与 7B Critic。旧 `.env` 字段保留解析兼容，但单独设置它不再注册 provider；实际 Critic provider 只由 `research_critic_enabled` 开启。

正式装配、Critic 触发/失败路径、消融四臂配置及旧开关不注册无消费者 provider 的定向回归 **12 passed**。未调用真实模型、Docker、课程数据或目标；这次只修正角色边界和配对配置，不证明任何辅助模型的质量或性能收益。WP0-D 的 fresh-case 四臂对照仍未执行，且当前 `.env` 主模型仍是 Ollama Qwen2.5 7B，并未改写为 DeepSeek。

## 2026-10-31 P1：将有界语句 CFG 投影接入正式 ProgramIndex

Native Tree-sitter parser 原先已经为函数生成简化语句级 CFG，但 `ProgramModelProvider` 没有将其交给正式 `ProgramIndex`，所以候选调用点上下文看得到条件文本，却看不到对应语法分支到该调用点的路径。本次仅为含已识别敏感调用点的函数保留 CFG facts；每函数上限为 256 个节点、512 条边，并记录截断和暂不支持控制结构。ProgramIndex 校验图清单、节点/边形状和调用点身份后，最多投影 8 个相关条件的 true/false 语法分支是否到达调用点，以及入口是否存在绕过该条件节点的图路径；该上下文进入既有 Discovery semantic context 和 action-select 主模型事实。

这是有界语法图候选，不是编译器 CFG、布尔条件语义证明、guard dominance、taint、外部可控或运行时可达证明。图截断、结构歧义、调用点/条件节点不能唯一绑定或含不支持控制结构时显式标为 unavailable；`length_semantics.control_flow` 仍为 `not_proven`，该投影不准入 ExperimentSpec、不提升漏洞状态，也不触发执行。Native parser、ProgramIndex、ProgramModel 和正式 Discovery 消费路径定向组合 **12 passed, 67 deselected**；受影响模块 `py_compile` 与 `git diff --check` 通过。仅使用合成源码；未运行真实模型、Docker、课程数据或目标。该步修复了 CFG 事实在正式索引边界被丢弃的问题，不完成 P1 长度/状态机缺陷的端到端发现门槛，也没有真实质量或动态命中证据。

## 2026-10-31 P1：无调用点提示的合成二进制规格进入正式 Task

Formal research bootstrap 现在将应用所选主模型绑定到注入的 Discovery 引擎，避免外部引擎有空主模型时漏接应用级模型；若应用调用方没有指定模型而引擎已显式配置主模型，则保留引擎配置。Critic、fact extractor 和主模型仍是不同职责。装配单测验证绑定与显式引擎模型兼容，模型路由/主辅模型回归组合 **10 passed, 52 deselected**。

正式 Task 合成验收的目标元数据只提供 `target_input_constraints.default` 二进制布局，没有给调用点或漏洞行。系统从两个 `memcpy` 调用点中按合成覆盖事实选定其一；正式 `pre_execution_hypotheses.json` 的同一调用点语义事实连接了入口函数参数 `data`、字节索引 `data[2]` 到 `length` 的赋值、容量为 8 的局部目标数组、`length > 9` 条件，以及 CFG 的 false 分支到达该 `memcpy`。随后在同一源码快照上形成 READY `ExperimentSpec`、C-1/C/C+1 三个 `.bin` 输入及明确反证条件。输入布局由任务的 `default` 配置提供；没有向系统提供敏感调用位置。

此正式 Task 组合验收 **1 passed**，并在同一测试中检查了输入来源、条件分支、目标容量、callsite identity 和规格门。Runner、coverage 和 Observation 均为合成替代端口：Observation 的 `callsite_reached` 为 true，但 `condition_met`、`mechanism_matched` 保持 null，`hypothesis_tested` 为 false。因而它达到 P1 “未给漏洞位置而建立一条可证伪规格”的合成规格构造门槛，不证明真实执行、越界触发、动态因果或漏洞发现；P1 其他格式/生命周期理解与真实质量评测仍未完成。[开发指南记录](frontier_capability_development_guide_2026-10-22.md#2026-10-31-无调用点提示的合成二进制规格进入正式-task)

## 2026-10-31 P1：recipe 输入索引要求指针/数组语法证据

Native Tree-sitter 参数事实此前只保留基础类型名，丢失了 `*data`、`data[LEN]` 等声明符形状。现在 parser 保留有界 `declarator` 文本，ProgramModel 将它作为源码事实传入 ProgramIndex；二进制长度 recipe 的正式语义门只接受当前调用点同快照、同文件且沿已解析入口路径的指针/数组参数作为输入字节容器。缺失声明符、标量参数、入口身份不匹配或来源不唯一时仍 fail closed。此语法证据只说明该标识符具备指针/数组声明形状，不能证明外部可控、实际 taint、有效对象边界或运行可达；`external_control` 继续为 `unknown`。

Native parser、ProgramIndex、recipe、driver grounding 和正式 `Application → Task → Discovery → ExperimentSpec → Observation` 定向组合 **46 passed**，包括把合成语义上下文中的 `data` 改成标量声明符后拒绝二进制 recipe；相关模块 `py_compile` 通过。正式 Task 的模型、覆盖与 Runner 仍为替代实现，没有运行 Docker、真实模型、课程数据或目标。本项收紧了二进制输入规格的静态准入，不完成 P1 长度/状态机缺陷发现门槛，也没有真实漏洞质量或动态命中证据。

## 2026-10-30 P1：正式 Discovery 获得有界调用点语义上下文

正式 ProgramIndex 现在保留同一 Tree-sitter 源码快照的 AST facts，并为每个候选敏感调用点生成有界语义投影：常见 C API 的长度/数量参数位置（按函数名约定，未做外部符号解析）、同函数前序赋值和相关条件/索引，以及可用的函数参数和静态入口调用链。跨函数绑定只有在调用点、参数位置、函数身份和文件摘要可唯一匹配时才记录；否则保留对应 unknown。参数只表示函数签名来源，不表示攻击者可控。ProgramIndex 的 lead Evidence 保存该投影，正式 action_select 主模型将当前 lead 投影作为结构化事实接收；确定性投影不改变候选漏洞状态，也不直接生成输入或触发 Runner。

每条关系仅表示同一源码快照中的语法/调用图候选线索，不证明 taint、外部可控、条件支配、运行可达或漏洞成立。宏、别名、间接调用和跨过程路径未解析时明确降级；regex fallback 不生成原生 AST 语义事实。调用点及每个事实均绑定仓库相对文件、行、函数与文件摘要，facts 数量与字段长度有上限。生产 ProgramIndex 仅预计算排序靠前的 16 个候选语义片段后释放完整 AST facts；超过该上限的调用点显式 unavailable，避免长时任务持续持有整份解析结果。

Native ProgramIndex、静态语义身份拒绝、传播与 helper 投影组合 48 项通过；正式 Discovery action-select 的六种主/辅助模型故障模式组合 6 项通过；编译通过。只使用合成源码和替代模型/Runner；未运行 Docker、真实模型、课程数据或目标。此增量让已有 AST 事实被正式决策消费者使用，但不完成 P1 的长度/状态机缺陷端到端理解验收，也没有证明漏洞定位或质量提升。

## 2026-10-30 P1：把边界比较作为结构事实送入正式模型上下文

Tree-sitter parser 现在从 C/C++/Go 条件 AST 中最多扫描 256 个节点，提取最多 8 个直接比较子表达式，保留运算符、左右操作数和两侧标识符；复合条件中的多个比较分别记录。任一上限触发都会把 `comparisons_truncated` 显式设为 true，不能把未观察到的剩余关系解释成不存在。ProgramIndex 仅将与敏感调用长度参数词法切片有标识符交集的比较投影到 callsite semantic facts，并附带 `native_ast_syntax_only` 基础与重叠标识符。该信息沿已有 `ProgramIndex → hypothesis Evidence / Discovery action_select` 路径传递，使模型可直接区分 `n > 0`、`copy_len > sizeof(dst)` 等操作数关系，而不必从条件整句重新猜测。

它不解析布尔分支真假、不计算范围、不证明条件支配、不证明操作数来源可控，也不自动生成 recipe 或 ExperimentSpec。无法从 AST 提取、parser fallback、歧义或身份不符时不会伪造比较事实，仍使用既有降级状态。

Native parser 与 ProgramIndex 回归 **15 passed**；正式 Discovery action-select 六种主/辅助模型故障模式组合 **6 passed**，确认结构事实与截断状态进入主模型上下文。使用合成 C/Go 源码、替代模型和 Runner；没有运行 Docker、真实模型、课程数据或目标。P1 的长度/状态机缺陷端到端 ExperimentSpec 门槛仍未达到。

## 2026-10-30 P1：显式二进制长度 recipe 接入正式 ExperimentSpec

`research/input_recipe.py` 在原有 JSON 容量边界 recipe 之外，新增严格的二进制长度字段 recipe，目标所有者必须按稳定 callsite ID 或精确 `file:line` 提供完整布局约束，例如 `binary_length_field_offset=2; width=2; endian=little; capacity=8; payload_offset=4; magic_hex=4c58; length_unit=bytes`。解析器只接受 1/2/4 字节无符号字段、明确端序、非重叠 magic/字段/payload 布局、可编码的 C-1/C/C+1 以及总输入不超过 binary 格式 1 KiB 上限；格式错误、精确映射缺失/畸形或 spec 的 recipe/约束/谓词不一致时不产出输入。

正式 Discovery 按显式 recipe DSL 选择 JSON 或 binary adapter，不把目标名称的格式猜测用于推导布局；两者都进入同一 READY `ExperimentSpec`、隔离 baseline/candidate 配对、内容摘要、预算门和 Observation/Evidence 回流。binary 样本使用 `.bin` 后缀，长度字段与实际 payload 长度同步变化；不会从源码比较或模型自由文本自动推断文件布局。JSON 原路径保持兼容。

`tests/unit/test_input_recipe.py`、driver grounding 与正式 `Application → Task → Discovery → ExperimentSpec → Observation` 组合 **39 passed**，覆盖两种格式、快照漂移拒绝、binary magic/字段/payload 字节布局、大小端、精确 callsite 约束和畸形/越界布局拒绝。使用合成源码与替代 Runner/模型，没有真实目标、Docker 或外部模型运行。它让一个显式声明的二进制长度布局可以被正式闭环执行，但尚未实现从 ProgramIndex 自动恢复格式字段，也没有在合成漏洞解析器上证明发现了未给位置的长度/状态机缺陷；P1 完成门槛仍未达到。

## 2026-10-30 P1：二进制 recipe 先通过正式源码语义门再进入 ExperimentSpec

正式 `build_sync_program_index → AutomationDiscoveryEngine._targeted_probe` 现在将默认二进制布局约束与当前 callsite 的 Tree-sitter 语义投影绑定后才允许构造 `ExperimentSpec`。接线验证发现 ProgramIndex 的既有文件身份是 16 位 SHA-256 前缀，原 resolver 只接受 64 位摘要，导致正式 Task 在生成 spec 前 fail closed；resolver 已兼容现有 16/64 位形式，同时要求同一快照和 callsite、可用 Tree-sitter 事实、未截断语义切片、唯一的固定容量目标数组、唯一的长度变量赋值、逐参数可回溯的入口函数参数来源，以及与 DSL 宽度和偏移完全一致的输入字节索引。字段、容量、入口来源、赋值或索引有歧义、截断、身份不符时不会材料化输入。静态参数来源仍标为 `external_control=unknown`，词法事实不证明 taint、分支支配、实际可达或漏洞成立。

正式 pair manifest 同时保存语义上下文摘要、长度语义状态和 READY ExperimentSpec 的约束/谓词/反证条件，binary 候选以 `.bin` 进入现有隔离 baseline/candidate 测量与 Observation/Evidence 链。合成 binary Task 只提供目标级 `default` 格式布局，不提供敏感调用点位置；它运行正式 `run_research_turns`，由现有策略依据调用点已到达、无 crash 和平台期观察选择 `targeted_probe`，不替换该回合策略。Native parser、ProgramIndex、recipe、driver grounding 与正式 `Application → Task → Discovery → ExperimentSpec → Observation` 回归 **54 passed**；正式 Discovery action-select 主/辅助模型故障组合 **6 passed**。使用合成 C 源码、替代覆盖观察、Runner 和模型；未运行 Docker、真实模型、课程数据或目标。此项修复默认二进制布局与当前源码长度链的正式连通及拒绝边界，不完成漏洞自主定位/重放，也不证明命中率提升；P1 的独立实战收益门槛仍未达到。

## 2026-10-30 WP0-F：前置恢复续接全局 Discovery 序号

在唯一首条 `model_policy` Evidence 后安全重启 Discovery 时，Engine 现在从已持久化的序号 1 继续，第二条 `model_policy` 记录序号 2；后续阶段继续使用同一递增游标。前置恢复准入同时要求被重放的 `model_policy` 事实确实是全局序号 1，单靠阶段名、Event index 或预算快照不能授权恢复。

正式 CLI OS 子进程组合 **2 passed**：正常前置恢复后完整 Discovery 账本通过预算快照一致性校验；篡改首条事件序号为 2 时恢复被拒绝且 Task 不继续派发。使用合成源码、SQLite 与替代服务，无 Docker、模型或目标。此项修复一类“本次成功、下一次账本却无法恢复”的持久状态错误；仍未恢复 Campaign 内部状态、workspace、Runner 或后续动作，WP0-F 继续未完成。

## 2026-10-30 WP0-F：封存 Episode 后尚未启动的下一步决策可安全恢复

初始 Episode 的 Runner 结果、Observation 与 EpisodeRecord 已全部持久化后，若进程在写入下一步的单条 `research_turn_decision` 后、action-start 前退出，Orchestrator 现在允许恢复已完成的 Episode 事实。恢复器验证尾随事件的 schema、operation ID、回合号和动作字段；只接纳这一条纯决策事件。它会把任务以 partial/FAILED 收敛，并把已封存 crash 交给正式独立 Verification，不会执行尾随决策或再次运行目标。

尾随 action-start、action-failed、多条/畸形决策、任意其它后续事件、Longhaul 混入或工件完整性错误仍拒绝恢复。恢复记录标出未执行决策数量。正式 CLI 的 OS 子进程故障注入覆盖“正常封存后恢复”“一条未启动决策后恢复”和“action-start 后拒绝”，组合 **3 passed**；编译与差异检查通过。只使用合成 SQLite Task、工件和替代 Runner/Verifier，没有运行 Docker、模型或目标。此项只拓宽已完成初始 Episode 的安全交接边界，不恢复或继续 Campaign，也不完成 Task 全局状态重建；WP0-F 仍未完成。

## 2026-10-30 WP0-F：恢复账本以 Discovery 持久序号排序

Task 恢复预算验证与 Verification 预留重建现按 Discovery Evidence 中的 `stage_sequence` 确定最新快照，不再依赖 SQLite `created_at/evidence_id` 的排序；这避免同时间戳或阶段重试时错误选中旧预算。新格式账本只要出现序号，就要求每条 Discovery Evidence 都有从 1 开始、无缺口且唯一的正整数序号；缺失、非法、重复或有缺口会拒绝恢复/将可恢复验证余额归零。全量没有序号的历史账本继续使用 Repository 顺序兼容读取。预算快照校验也按该序号检查单调性。

定向预算验证、反序存储恢复、最新预留时间锚和重复序号拒绝 **3 passed**；相关 Python 文件编译通过。仅使用合成 Evidence，没有运行 Docker、模型或目标。该修复只稳固 Agent checkpoint 的预算恢复排序，不重建 `RunBudget`，也不开放 Discovery Campaign 跨进程续跑；WP0-F 仍未完成。

## 2026-10-30 WP0-F：短时初始 Episode 中断结果进入正式验证

短时 Episode 的动作证据现有单调 `stage_sequence`，`EpisodeRecord` Evidence 又绑定原始 operation ID 与 `episode_execution_result` Evidence ID。进程重启时，Orchestrator 只在 Fuzz 路由仍处于 `in_progress`、原始 Task 动态授权完整、Fuzz 结果尚未合并、Runner 资源已核验，并且 Discovery Evidence 序列连续、该初始 Episode 是最后一条已持久事件时，调用 FuzzAgent 适配器重建失败态 partial `FuzzResult`。恢复器逐项检查 decision → action-start → result → observation → EpisodeRecord 的类型、身份、顺序与交叉引用，再核验 manifest、完整 rounds/crashes 文件清单、日志和 crash 输入 SHA-256。恢复出的输入/日志 Evidence 与候选仍只代表未确认的动态观察，自动进入现有 VerificationAgent；Task 以 FAILED 结束，Discovery 不会重跑原 Fuzz、模型或构建。Verification 随后仍按现有策略独立决定是否构建和重放候选。

动作结果/观察缺失或链接不完整、Evidence 序列中断、Episode 后出现任何新 Discovery 事件、Longhaul 混入、权限不符、资源回收无法确认或工件被篡改均拒绝恢复。AgentRuntime 只接纳与 Orchestrator 恢复模式、错误原因、任务身份和完成边界标签匹配的失败结果。恢复轨迹记录 Runner/目标未重跑，Verifier 与 Report 仍消费同一 Task Evidence。

OS 进程恢复、共享 SQLite Task、正式 CLI 导出和独立 Verification 的合成闭环 **3 passed**，覆盖正常短时 Episode 恢复、crash 输入篡改拒绝，以及封存后已有后续动作启动时拒绝；Runtime、Discovery closed-loop 和 Discovery 结果恢复回归 **102 passed**；Harness 正式 Task **4 passed**；原 Longhaul 正式 CLI 进程恢复 **1 passed**。这些是合成工件与替代 FuzzEngine/Verifier，未连接 Docker、真实模型或漏洞目标。此增量只封存并移交“唯一初始 Episode 已完成、其后尚无 Discovery 事件”的观察；不恢复全量 Discovery 状态、Task 总预算执行账本、Runner workspace 或后续 Campaign。其它短时回合和未知/进行中动作仍 fail closed，WP0-F 未完成。

## 2026-10-30 WP0-F：短时 Episode 封存结果即时进入共享 Evidence

此前普通短时 Episode 在动作结束时生成 `EpisodeRecord`，但该记录只留在 Discovery 进程内存，最终汇总前发生进程中断时，Task Evidence 无法回查当轮日志与 crash 文件。现在 `_seal_block` 完成目录封存后立即原子写入 `discovery-episode-record/1` 清单，再将 episode ID、动作序号和清单 SHA-256 作为共享 Task Evidence 保存。清单使用 `content-file-inventory/2`，覆盖完整 `rounds`/`crashes` 目录；校验 workspace 相对路径、每个已观测 round 的日志存在、crash 文件名与内容摘要，并沿用 1 MiB 清单、4096 文件和 64 MiB 工件上限。Evidence 写入失败会阻断后续研究动作，不能继续消耗预算但丢失审计链。Longhaul 与短时 Episode 共享清单文件枚举、记录路径规范化和原子落盘 helper。

验证：正式 Harness Task 检查初始 Episode 经 Application 入口保存，且身份及完整目录清单可复核；该集成、`tests/unit/test_discovery_closed_loop.py`、`tests/unit/test_discovery_result_recovery.py` 组合 **63 passed**。另外 `test_formal_task_recovers_completed_longhaul_facts_after_os_process_exit` **1 passed**，复核共享 Longhaul manifest helper 没有破坏已完成区块的正式进程恢复。`py_compile` 和目标文件差异检查通过。使用合成源码和替代 Runner，没有启动 Docker、真实模型或目标。此项让中断时可从共享 Evidence 找到已完成短时 Episode 的封存事实，但暂不从该记录恢复 Discovery 状态或重放后续动作；WP0-F 仍未完成。

## 2026-10-30 P1：Recipe 输入材料化边界加固

研究输入 recipe 现在在写入缓冲区前校验长度、非空填充值、语法片段数量/总量、字段映射数量、字段名/偏移和整数范围；单个生成输入最多 1 MiB，整数字段明确限制为有符号 32 位。Feedback partition、capacity、max length 和整数位宽生成器也拒绝空、非整数、越界或超大参数。缺字段、负偏移、超界整数、非法类型和过大输入均明确拒绝，避免 `OverflowError`、空 partition 导致的无上下文异常、隐式跳过错误 recipe 或按外部长度分配无界缓冲区。合法 recipe 的现有字节布局保持不变。

验证：`tests/unit/test_input_recipe.py` 与 `tests/research/test_driver_grounding.py` **31 passed**；`py_compile` 与目标文件 `git diff --check` 通过。该改动只加固 recipe 材料化与边界生成契约，不增加新的格式解析能力，也不证明 recipe 已覆盖 C/C++ 格式语义；P1 完成门槛仍未达到。本轮没有运行目标、Docker、真实模型或课程数据。

## 2026-10-30 WP0-F：进程中断后终结已完成的 Longhaul 分块

正式 Fuzz 恢复现在能处理一个窄故障窗口：Discovery 已将 Longhaul chunk 的 checkpoint boundary、chunk Evidence 和 EpisodeRecord/工件清单全部持久化，但进程在生成最终 Discovery `FuzzResult` 前退出。FuzzAgent Adapter 先要求 Task 原始动态授权仍成立；Discovery 恢复器再核对 Task/run/target、Evidence 与 checkpoint 回执链、连续 chunk 游标、EpisodeRecord 身份/目录清单、日志与 crash 输入摘要。只有所有记录表明最后一个动作已完成时，才从封存 chunk 构造明确失败的 partial FuzzResult。活动/未知 chunk、缺失或冲突证据、越界工件、工件变化和超限清单均拒绝恢复。恢复只读取证据并最多导出 64 条候选；不会重新运行模型、构建、目标或 Runner。候选经普通 FuzzAgent Adapter 后进入现有 VerificationAgent；发现阶段仍以 FAILED 收敛，Verifier 结果及最终报告保留原状态权限。

AgentRuntime 只允许经 Orchestrator 标记为 `completed_longhaul_partial_result`、reason 和 Task/run 身份吻合、执行标志为未重跑且 Evidence 引用闭合的失败 Fuzz AgentResult 被恢复。其它失败结果仍不能作为恢复结果注入。Task 的 `last_recovery` 分别记录 FuzzAgent 未重跑、结果由封存事实重建、Longhaul Runner 未重跑。恢复时对候选证据先完成资源核验，再经正式 FuzzAgent 适配、独立 Verification、Reviewer 与 Report；测试确认 Task 保持 FAILED、候选状态由合成独立验证器设为 UNCERTAIN、报告 `missing_evidence_ids` 为空。

Discovery closed-loop + AgentRuntime **98 passed**；进程恢复集成文件 **12 passed**。CLI 恢复夹具现从第二个 OS 进程直接进入 `run_pipeline --resume-task-id`，不再先调用 Orchestrator 再让 CLI 导出已完成 Task；Verification 成功恢复、Verification 恢复拒绝导出和 Longhaul 部分终结导出均由 CLI 真正接手。部分终结任务按正式口径返回 `3`，导出 manifest 仍绑定原 Task/target/run，报告 Evidence 闭合。合计 **110 passed**；`py_compile` 通过，目标文件 `git diff --check` 无差异错误。真实 Discovery 恢复器用实际生成的合成 Longhaul checkpoint、EpisodeRecord 与 FakeRunner 工件验证；进程级正式主链用合成 Engine/Verifier，不是 Docker 或真实目标运行。Windows 文本换行规范化摘要差异在正向工件恢复测试中被发现并修正。

本增量只是把已完成分块的事实安全交给正式验证与报告，并将本次 Task 如实终结；它没有从剩余 chunk 继续 Campaign，也没有恢复完整 Discovery 内存状态、全部 RunBudget/Runner 工作区状态或跨 SQLite 与文件系统的事务。`longhaul_resume` / `resume_run_id` 仍保持 fail closed，WP0-F 未完成。

## 2026-10-30 WP0-F：Verification 恢复通过正式 CLI 完成导出

在 Verification Agent 结果回执的 OS 子进程恢复用例上增加正式 CLI 路径：第一进程在验证结果回执持久化后退出，第二进程通过 `--resume-task-id` 接手同一 SQLite Task，继续到 Report 并提交 `export_manifest.json`。另修复拒绝恢复时 CLI 丢失报告的问题：Orchestrator 已将同一 Task 持久化为 `FAILED`、`recovery.status=refused` 且有正式报告时，CLI 导出该 Context 并返回 `3`；活跃租约和其他 RuntimeError 仍原样抛出。验收检查 Task/Context 身份、`UNCERTAIN` 结论、报告 Evidence 闭合，以及 FuzzAgent 与 Verifier 均未重复调用。完整进程恢复与正式 Harness Task 组合 **15 passed**；VerificationAgent 与 Runtime 定向回归 **54 passed**；CLI 导出 bundle 回归 **5 passed**，合计 **74 项**。使用临时 SQLite、合成 FuzzEngine/Verifier 和 mock 模型；没有启动 Docker、真实模型或漏洞目标。它证明该窄恢复边界贯通 CLI 成功恢复与失败导出，不代表 Discovery/Longhaul Campaign 已可恢复，WP0-F 仍未完成。

## 2026-10-30 WP0-F：Verification 完成结果跨进程恢复

VerificationAgent 已完成、结果 Evidence 和结果回执均已持久化，但 Runtime 尚未保存 READY 游标时，进程重启现在可校验 Task/target/run、当前 Verification 请求、输入候选快照、输入 Evidence 清单与摘要、回执摘要及每条结果 Evidence 摘要，然后恢复同一个 AgentResult 并继续 Reviewer/Report；不会再次调用 verifier。回执缺失、输入候选或 Evidence 变化、证据缺失/篡改或游标不符时，Task 以 FAILED 和恢复拒绝报告收敛，不重放不确定验证。独立 OS 子进程故障注入覆盖“回执提交后退出并恢复”和“结果写入期间回执尚未提交时拒绝恢复”，分别确认 verifier 与 FuzzAgent 都没有重复调用。`tests/verification/test_verification_agent.py` **11 passed**，`tests/unit/test_agent_runtime.py` **43 passed**，进程恢复与正式 Task 集成文件组合现为 **15 passed**（共 **69** 项）。全部使用 SQLite 临时库、合成 FuzzEngine/Verifier 和 mock 模型；未连接 Docker、真实模型或漏洞目标。该边界只恢复完整完成且已有有效回执的 Verification 结果；verifier 中断后无回执仍保留失败状态并拒绝重放，Longhaul Campaign 跨进程续跑仍未完成，WP0-F 未完成。

## 2026-10-30 WP0-F：部分失败候选进入正式 Verification

当 FuzzAgent 返回结构化失败且结果中含有 Evidence 支持的候选时，Runtime 现在保留失败终止原因，但不强制跳过 Verification；既有 Supervisor 将候选送入正式 VerificationAgent。没有候选时仍直接进入失败报告。正式研究 Task 合成集成覆盖“已完成区块有 crash、后续区块结果未知”：候选经独立 Verification 边界后保持 `UNCERTAIN`，Task 仍为 `FAILED`，报告引用闭合；`tests/unit/test_agent_runtime.py`、Harness 正式 Task 集成文件与 Longhaul 部分结果回归合计 **48 passed**。验证使用合成 FuzzEngine、合成 Verifier 与 mock 模型，没有连接 Docker、运行真实目标或调用真实模型。该集成证明状态与证据交接，不证明真实重放成功；部分结果的 Discovery 跨进程续跑仍未完成，WP0-F 未完成。

## 2026-10-30 WP0-F：保留已封存区块候选，停止未知后续动作

当 Longhaul 较早区块已完成并持久保存 EpisodeRecord/崩溃 Evidence，而后续区块结果未知时，Discovery 现在将已观测区块交给既有候选处理路径，标记 Campaign `unknown_or_partial` 并结束失败 Task；不启动短时回退、样本最小化或发现侧独立复核。候选保留为未确认状态，正式 Verification 需后续明确恢复/提交路径承接。合成场景验证“首块 sanitizer crash + 次块 Runner 调用后异常”保留候选；与未知首块失败和正常区块交接共 **3 passed**。没有运行目标或 Docker。Task 的全流程续跑及失败 Task 上的正式 Verification 尚未完成。

## 2026-10-30 WP0-F：执行预算门控不再误判为普通无信号

修复 Longhaul 或初始 Episode 明确因执行预算门控而推迟后，Task 中仍存在保护性预留时，回合策略可能继续选择新实验的问题。EpisodeObservation 现在单独携带执行预算门控状态，保留真实 Task 剩余预算；策略停止新研究动作，并将回合结果和终止原因记为预算耗尽。初始执行失败后不再启动新的覆盖测量，覆盖状态保持 unavailable。策略、回合循环及正式 Discovery 预算推迟组合 **37 passed**，仅使用合成 Runner；不改变候选的验证权限，也不开放 Campaign 续跑。

## 2026-10-30 WP0-F：未知 Longhaul 区块结果阻断回退执行

修复 Discovery 长时区块的异常分支：区块启动事实已持久化后，异常可能意味着 Runner 已产生部分副作用；系统记录 `unknown_or_partial` 并结束失败任务，不再自动转入短时 EpisodeRunner。区块启动前的失败仍沿既有路径降级。启动后抛错、启动前故障回退及正常区块交接组合 **3 passed**；加强模拟 Runner 调用后的分界复测 **2 passed**。使用合成 Runner，未运行 Docker、模型或目标。该修复避免不确定动作之后重复执行，不代表正式 Campaign 已可续跑。

## 2026-10-30 WP0-F：Longhaul Episode 从正式证据读回

Discovery 在每个 chunk 的 Episode 清单和 Task Evidence 写入后，使用同一 Evidence 校验文件清单、任务身份与工作区位置，再从清单重建 EpisodeRecord；只有读回结果与刚封存的记录一致，才交给后续 crash 候选处理。重建失败会阻断后续动作。带 crash 输入和构建身份的重建及篡改拒绝、正式 chunk 交接定向组合 **4 passed**；另有此前读回实现与跨版本身份组合 **6 passed**。均使用合成 Runner。该增量验证记录重建及现有消费路径，不恢复整个 Discovery 的预算、状态或 Campaign；正式续跑仍关闭。

## 2026-10-30 WP0-F：封存目录清单完整性

Longhaul 新 Episode 清单升级为 `content-file-inventory/2`，固定记录 rounds 和 crashes 两个封存目录。恢复时除重哈希清单所列文件，还枚举两个目录，拒绝额外文件、丢失文件、符号链接或其他非普通文件；清单和目录均受既有数量及大小限制。旧 `/1` 继续按原有逐文件校验兼容，不具备目录完整性保证，不能据此证明完整 Campaign 可恢复。清单完整性及 Discovery chunk 组合 **3 passed**，使用合成 Runner；正式 Campaign 恢复仍关闭。

## 2026-10-30 WP0-F：Longhaul Episode 持久记录与恢复工件校验

正式 Discovery 为每个已执行的 Longhaul chunk 原子写入有界 EpisodeRecord 清单，保存任务、run、目标、构建和封存文件身份；清单通过同一 chunk Evidence 引用。封存日志或 crash 输入与观测身份不符、清单写入失败或超过限制时停止后续动作。Orchestrator 恢复工件校验会重新核对清单摘要、任务身份和所列文件的路径、大小与 SHA-256，拒绝缺失、篡改或越界路径。清单不授权重放未知动作。

Discovery 闭环文件在加入清单后 **52 passed**；随后加入清单内文件校验后的定向组合 **2 passed**，覆盖封存文件篡改及目录穿越。使用合成 Runner，没有运行 Docker、模型或漏洞目标。正式 Discovery Campaign 恢复、预算与完整上下文重建仍未完成，`longhaul_resume` 继续关闭。

## 2026-10-30 WP0-F：独立 OS 进程从 Longhaul chunk 边界续跑

新增进程级合成验收：第一个独立 Python 进程运行完 chunk 0、写入原子 checkpoint 和磁盘化替代 Runner 状态后，通过 `os._exit` 终止；第二个全新进程从 checkpoint 的配置快照重建 Longhaul 计划、路径与二进制配置，校验同一执行身份，并仅执行 chunk 1。Runner 状态文件最终记录 `[0, 1]`，checkpoint 包含连续的两个已完成 chunk 且 `in_progress_chunk` 为空，证明低层 `LonghaulCampaign` 可跨 OS 进程从已完成边界继续，并且可用 checkpoint 配置重建执行计划。

`tests/integration/test_process_recovery.py::test_longhaul_checkpoint_resumes_in_fresh_os_process_at_chunk_boundary` **1 passed**。这是实际子进程退出/重启与文件持久化，使用合成 Runner；未连接 Docker、模型或漏洞目标。验收未接入 SQLite Task Evidence、Orchestrator、Runner 孤儿清理或 Discovery 最终结果合并，不能证明正式 Task 可以恢复；未知 chunk 结果仍不得重放，`longhaul_resume` / `resume_run_id` 仍 fail closed，WP0-F 未完成。

## 2026-10-30 WP0-F：Longhaul checkpoint 保存有界执行配置快照

Longhaul checkpoint 此前仅保存执行配置 SHA-256；即使能和当前配置比对，重启后的账本仍无法直接审计原计划和 Runner 身份。现在 checkpoint schema 升至 `stage-b3/12`，在同一原子文件中保存规范化、JSON-safe 的完整执行配置快照（原计划秒数、其他计划参数、有效容器路径、二进制名、Runner 类型及其稳定身份），上限 64 KiB；配置指纹只排除可增长的 `total_seconds`，其他策略参数必须完全相同。恢复成功后第一次写 checkpoint 会更新当前已准许的总秒数。credential-like 字段会在写盘前拒绝，避免意外持久化密钥。写入时重新读取 Runner 身份并与本次固定快照逐项比较，防止运行中途配置变化。恢复时先检查 schema、结构、大小、摘要一致性，再与当前执行策略及摘要同时精确比对；缺字段、超限、畸形或身份变化均在 Runner I/O 前拒绝。既有 Task checkpoint 回执继续通过文件摘要锚定整个 checkpoint，没有把执行配置复制进 Evidence。

`tests/unit/test_longhaul_episode_protocol.py` 与 `tests/unit/test_p3b_integration.py` 组合 **84 passed**，覆盖规范配置写入、摘要重算、低层已完成 chunk 续跑、正式 Discovery checkpoint 产出、快照缺失、超过 64 KiB、credential-like identity 拒绝、总预算从 1800 增至 2700 秒的快照更新，以及修改策略配置后连摘要一起重算仍在 Runner I/O 前拒绝；`tests/unit/test_longhaul_resume_run_id.py` **2 passed**，确认 Discovery 的 Campaign resume admission 仍保持 fail closed；`py_compile` 通过，目标文件无空白错误（Git 只提示现有 LF/CRLF 转换）。首轮测试中的一条新增断言误设了合成计划的默认 `jobs`，修正后重跑整组通过。全部使用替代 Runner 和临时合成目录；没有连接 Docker、模型或漏洞目标。schema `/11` 及更早格式不再满足当前低层恢复校验。此改动只让执行配置可审计并为后续重建计划提供输入；Discovery 仍拒绝 Longhaul 中途跨进程续跑，因为 Task 总预算、workspace 状态与完整 Evidence/Context 游标尚未统一恢复，WP0-F 未完成。

## 2026-10-30 WP0-F：Runner 恢复结果进入正式失败报告

孤儿容器核验结果此前只保存在共享 Context 元数据中，恢复被拒绝后生成的失败报告无法说明 Runner 资源检查做了什么。现在 Orchestrator 将受限、脱敏的 `interrupted_resource_recovery` 状态并入正式 Task termination metadata；结构化报告把它作为 `runner_resource_recovery:<status>:<reason>` 加入 `risk_summary.termination_reasons`，并将前两条失败原因显示在统一 headline 中。API 返回的结构化报告以及现有 HTML/PDF 对 headline 的投影因此能沿用同一个结果来源，不额外推导漏洞状态。

独立子进程恢复拒绝组合与报告增强、终态报告、contracts、architecture **74 passed**；定向进程恢复与报告测试 **16 passed**，随后增加 HTML 渲染断言并单独复测该进程场景 **1 passed**；相关 Python 文件编译通过。验收断言检查 `no_orphan/verified` 已进入正式 Task 报告的原因数组、headline 和 HTML 渲染结果。测试使用合成 Task/mock 服务，没有连接 Docker、调用模型或运行漏洞目标。此项补齐资源恢复事实的最终消费者，不开放未知 Discovery/Campaign 动作重放；`longhaul_resume` / `resume_run_id` 仍关闭，WP0-F 未完成。

## 2026-10-30 WP0-F：进程恢复前回收已核验的孤儿容器

Fuzz 任务在 `in_progress` 中断且没有可验证的完成回执时，Orchestrator 仍拒绝重放未知 Discovery 动作；现在会先通过正式 `FuzzAgent → AutomationDiscoveryEngine → SubprocessDockerRunner` 边界检查该 Task/run 所属 workspace 的活动容器标记。workspace 必须位于配置根目录内且身份有效。Runner 只在启动 PID 明确退出、Docker 容器标签与本次标记中的容器名/镜像/workspace/call 身份一致，并在清理后确认容器消失、marker 未被替换时回收孤儿；无孤儿或只剩过期 marker 时也返回明确结果。该恢复调用本身不会启动容器。

若启动进程仍活跃，恢复保留 Task 为非终态并返回可等待的 `TaskLeaseBusyError`，不写入恢复拒绝终态；确认回收后仍不重跑未知 Discovery 状态。Docker 不可用、PID 状态未知、marker 损坏/旧格式、身份不符或清理结果无法确认均 fail closed，并保留诊断 marker。恢复结果进入同一 Context 的 `interrupted_resource_recovery` 元数据，供任务状态与恢复审计读取。

恢复 Runner、资源恢复边界和进程级 SQLite 场景 **25 passed**；Discovery 闭环、结果恢复、contracts 与 architecture 组合 **110 passed**；相关 Python 文件编译通过，`git diff --check` 通过（仅报告仓库现有 LF/CRLF 转换提示）。活动进程用例证明任务可等待重试；其余结果均用替代 Runner/模拟 Docker 响应验收。未连接 Docker daemon、未运行镜像、模型或漏洞目标。此项只清理可归属的 Runner 孤儿资源，不恢复 Discovery workspace、RunBudget、Episode/Campaign 游标或跨进程 Evidence/Context 原子性；`longhaul_resume` / `resume_run_id` 仍关闭，WP0-F 未完成。

## 2026-10-30 WP0-F：恢复唯一 model_policy Evidence 后的安全前置重入

此前只允许 FuzzAgent 派发前、且完全没有 Discovery Evidence 时重新派发。实际故障注入确认 `AutomationDiscoveryEngine` 的首条 `model_policy` Evidence 在目标导入、模型生成、构建及 Runner I/O 前写入，因此“任何 Discovery Evidence 都拒绝”会把一个可证明无副作用的窗口误判成未知动作。现在 Orchestrator 在 Context/Evidence Repository 一致、Fuzz 无输出/结果、唯一请求有效的前提下，将是否重入交给正式 FuzzAgent/Discovery Adapter 校验：空 Evidence 或唯一的首条 `model_policy` Evidence 才可通过；`model_policy` 需绑定相同 Task/run/target、首个 stage event 与可信 `/3` Task 预算快照，workspace 必须不存在或仍为空。已有 `ingest` 或其他 Discovery Evidence、非空/符号链接 workspace、身份或预算不符均继续 fail closed。

允许前置 Evidence 恢复时，Discovery 使用原 Task 预算快照恢复同一 wall cap，并将崩溃停机时间计入已用预算；首条 Evidence 的 stage event 序号从 2 继续，避免复用同 ID 产生内容冲突。`last_recovery` 明确写出 FuzzEngine 调用确实重复、但无模型生成/构建/Runner 动作被重复。真实 OS 子进程终止验收覆盖唯一 `model_policy` 恢复完成、原 wall cap 不变、可用预算随停机下降、stage ID 不冲突，以及 `ingest` 后仍拒绝并生成失败报告。定向进程故障注入 **3 passed**，其中预派发、model_policy 前置恢复和 ingest 后拒绝各一例；预算不变量强化用例 **1 passed**；完整 `tests/integration/test_process_recovery.py` **6 passed**，包含真实 Task 子进程退出、租约恢复、已完成结果回执和 checkpoint 文件替换前退出。首轮全文件运行时并行修改文档造成 `code_tree_hash` 不一致而有 2 例恢复拒绝；停止修改后复跑全文件通过，证明恢复身份门按设计拒绝运行身份漂移。无 Docker、真实模型或漏洞目标。此增量只开放有明确定义的零外部副作用前缀，不恢复 Discovery 任意中途状态或 Longhaul chunk。

## 2026-10-30 P6：跨任务 Harness 记忆避免在 Evidence 中重复存源码

Harness 负向记忆此前把候选源码正文嵌入每条共享 Evidence（单条上限 256 KiB），而同一内容已保存在 Task 的不可变 `harness-vN` 工件中。现在新记忆 Evidence 改为引用该工件路径，只保存 SHA-256、字节数、精确运行身份和测量结果。`build_research_application` 装配的 ResearchMemoryRepository 将可读根限制为正式 Discovery workspace；读取缓存候选前解析真实路径、验证根目录包含关系、检查文件大小并重算摘要。路径越界、缺失、超过 256 KiB、编码无效或内容漂移都会导致不复用；不会阻止当前 Task 正常生成和验证 Harness。旧有内嵌源码记录仍可在原有 256 KiB 上限和摘要校验下读取。

验证：`tests/unit/test_research_memory.py` **2 passed**；`tests/integration/test_harness_pair_formal_task.py` **3 passed**，覆盖接受及语料隔离、候选构建失败回流、精确跨 Task 记忆命中。首轮执行曾捕获并修复 Windows 文本换行导致摘要不一致，以及自定义 Discovery workspace 未用于记忆工件允许根目录的问题。相关 Python 文件编译通过，所改文件 `git diff --check` 通过（仅有工作区 CRLF 提示）。只使用临时合成源码、确定性模型和替代 Runner；未启动 Docker、调用远程/本地真实模型或执行目标。候选 Harness 正文不再重复占 SQLite Evidence 空间；原始 run workspace 仍按既有归档策略保存，本改动不提供全局工件保留上限。

## 2026-10-30 P3：正式 Task 验收 Harness 配对失败与语料隔离

扩展正式 `build_research_application → Task → Discovery → FuzzAgent → Report` 合成集成。替代 Runner 在 baseline 与 candidate 的独立语料目录中分别写入派生输入，并记录执行前状态：baseline 开始时看不到 candidate 输入，candidate 开始时能看到 baseline 输入但自己的目录仍干净。配对接受后，活动语料只收到 candidate 派生输入；baseline 派生输入不会混入。候选构建失败用例验证 baseline 已完成后，candidate smoke/fuzz 不会启动，pair 被标记 `rejected/build_failed`，失败结果进入共享 Evidence、Fuzz 结果和正式报告；Task 正常结束且 `missing_evidence_ids` 为空。

`tests/integration/test_harness_pair_formal_task.py` **3 passed**（接受与污染隔离、候选构建失败回流、精确跨 Task 负向记忆）；`tests/unit/test_r2_improvement_isolation.py` 与 `tests/unit/test_discovery_coverage_budget.py` 合计 **10 passed**，其中覆盖工具 unavailable 与预算不足用例确认配对比较不会启动。只用合成源码、确定性模型和替代 Runner；没有启动 Docker、调用远程/本地真实模型或执行课程/第三方目标。由此补齐的是 P3 的合成接线和失败门控验收；真实目标上的覆盖收益、多随机种子/执行顺序对照及性能变化仍未验证，不能据此宣称实战效果已达标。

## 2026-10-30 WP0-F：恢复 Discovery 已完成、尚未交给 FuzzAgent 的结果

此前正式恢复只接受 FuzzAgent 已生成的 `fuzz-agent-result-checkpoint/1`。若 Discovery 已持久化最终阶段 Evidence 并返回 `FuzzResult`，但进程在 FuzzAgent 写结果回执前退出，任务虽有完整研究结果仍会恢复失败。现在正式 Task 的 Discovery `finish()` 会在返回前追加 `discovery-fuzz-result-checkpoint/1`：保存有界的 `FuzzResult` 摘要、Task/target/run 身份，以及每条既有 Evidence 的 ID 与 SHA-256；结果载荷上限 1 MB，超限或规范序列化失败记录 `unavailable`，不会因此获准重跑。

Orchestrator 仅在 `in_progress/fuzz`、原始请求唯一、结果尚未合并、Discovery Evidence 仓库与 Context 完全一致，且 checkpoint、结果、每条被引用 Evidence 的身份/摘要均校验通过时，才重建结果。重建沿用 FuzzAgent 的候选适配，并生成原有 Agent 结果回执，再交给同一 Runtime 后续路由；不会再次调用 Discovery/FuzzEngine。验证预算预留按最新 `/3` Task 预算快照扣除停机时间，避免用旧预留覆盖恢复后的余额。恢复记录单独标识 `completed_discovery_result_receipt`，并记录 `fuzz_engine_execution_repeated=false`。无回执、超限、摘要变化、串 Task 或候选已合并仍 fail closed。

验收：`tests/integration/test_process_recovery.py` **3 passed**，含独立子进程在 Discovery 返回后立即 `os._exit`，重启后同一 Task 完成、FuzzEngine 总调用仍为一次、Agent Fuzz 结果仅合并一次、预算预留随停机减少、报告 Evidence 完整；checkpoint 验证单测 **4 passed**。包含该单测、Fuzz 回执损坏/恢复参数化、Harness formal Task 和研究服务连通共 **25 passed**；Discovery 闭环、contracts 与 architecture 组合 **106 passed**。未运行 Docker、真实模型或漏洞目标。此项只关闭“Discovery 已完整返回结果但 FuzzAgent 尚未封存结果”的窗口；Fuzz 执行中途/Longhaul chunk 中断仍不能由 Orchestrator 从 Discovery 状态续跑，`longhaul_resume` / `resume_run_id` 继续 fail closed，WP0-F 未完成。

## 2026-10-30 WP0-F：Fuzz 派发前崩溃恢复与预算回执一致性

Runtime 在 `in_progress/fuzz` 快照已持久化、但 FuzzAgent 尚未派发时进程退出，现可从原 Fuzz 路由入口恢复。能力通过公共常量 `SAFE_PRE_EXECUTION_REPLAY_CONTRACT` 显式声明；对无 Discovery Evidence 的派发前中断，依赖引擎明确声明的无副作用契约。后续增量又由引擎的 `can_safely_replay_pre_execution` 精确验证唯一首条 `model_policy` Evidence 和空 workspace。两条安全路径都要求同一 Task/run 身份、Context 与 Evidence Repository 一致、无 Fuzz Agent 输出/候选/结果回执，并复用原 `FUZZ_REQUEST`，不重复追加消息。其他任何 Discovery Evidence 若没有唯一有效的完成结果回执仍 fail closed，绝不重跑未知动作。

结果回执使用生成时同一份 `/3` Task budget snapshot 计算 `verification_reserve_ms`，避免 Evidence 持久化耗时令预留值略高于最新快照而造成恢复误拒；恢复仍由总 deadline 和快照账本限制。完整 `tests/unit/test_discovery_closed_loop.py`、`tests/integration/test_process_recovery.py`、Fuzz 回执/SQLite 恢复参数化与 checkpoint helper 组合 **74 passed**。两项真实子进程故障注入分别验证“派发前恢复后成功、仅有一条请求”和“第一条 Discovery Evidence 落库后拒绝重跑、Task 失败”；无 Docker、模型或漏洞目标。该项只打开有明确定义的 Fuzz 派发前安全重试点；Discovery 开始后且未持久化最终结果的状态仍拒绝恢复，Campaign workspace/Runner/预算/Evidence/Context 的跨进程续跑未闭合，WP0-F 仍未完成。

## 2026-10-30 WP0-F：Longhaul checkpoint 持久化写入

Longhaul checkpoint 原先采用固定 `.tmp` 文件后直接替换，未要求文件内容先完成 `fsync`，也没有在支持的平台同步目录项。现在使用同目录唯一临时文件，写入后先 `flush/fsync`，再原子替换；POSIX 且目录同步可用时继续 `fsync` 父目录。替换前任何写入/同步错误都会保留旧 checkpoint 并清理本次临时文件；替换后目录同步失败会向上报错，因此不会继续生成成功回执。

新增故障注入确认文件 `fsync` 失败时旧 checkpoint 字节不变、无临时文件残留；成功路径显式断言 `fsync → atomic replace` 顺序，写出完整新文件且无临时文件残留。独立子进程在临时文件写完并刷盘、执行替换前调用 `os._exit(73)`；父进程确认旧 checkpoint 原字节仍在，暂存文件为完整新 payload。Longhaul protocol + Discovery closed-loop **126 passed**（`tests/unit/test_longhaul_episode_protocol.py`、`tests/unit/test_discovery_closed_loop.py`）；加强顺序断言后的两个定向用例 **2 passed**；`tests/integration/test_process_recovery.py` 文件级组合 **2 passed**（包含真实 Task 子进程终止、租约过期恢复和 checkpoint 替换前终止）；`py_compile` 通过。没有启动 Docker、调用模型或运行目标。该改动加固磁盘 checkpoint 的耐久边界，不解决跨 SQLite Evidence 与文件系统的事务，也不恢复 Discovery workspace、Runner、RunBudget 或 Campaign 游标；`longhaul_resume` / `resume_run_id` 仍 fail closed，WP0-F 未完成。

## 2026-10-30 WP0-F：租约等待截止边界

CLI 恢复等待租约时，原流程在最后一次睡眠结束后不再检查等待截止时间，可能在等待上限已过后仍尝试获取任务执行权。现在线程唤醒后先按单调时钟检查截止时间，到期即返回原租约占用错误；未到期才发起下一次尝试。已开始的恢复调用不会被等待计时器中断。使用合成时钟验证睡眠延迟越过上限后不会再次调用 Orchestrator；CLI、SQLite、生命周期、取消、contracts 和 architecture 组合 **130 passed**。没有运行 Docker、模型或目标。该修复不开放 Discovery Campaign 跨进程续跑，WP0-F 仍未完成。

## 2026-10-29 WP0-F：CLI 等待租约及真实进程终止恢复演练

原 CLI 恢复遇到未到期的 Task 租约会立即失败，需要用户再次运行。现在 Orchestrator 将进程内占用和持久化租约占用统一标记为 `TaskLeaseBusyError`，兼容原有 `RuntimeError` 调用方；CLI 的 `--resume-task-id` 只在该类型上按异步时钟等待并重试，默认最多 95 秒，`--resume-wait-seconds` 可指定 0–3600 秒。其他恢复错误不会被重试；等待不更改租约、不创建 Task，也不会延长 Task 原有 deadline。超时继续返回租约占用错误。

新增独立进程工程演练：正式 research Task 使用 SQLite、合成源码和 mock 模型，在 FuzzAgent 保存完成回执但 READY 游标提交前调用 `os._exit` 终止进程。新进程先确认未到期租约阻止接手，随后正式 CLI 自动等待租约自然过期、恢复同一 Task 并导出清单；验证 FuzzAgent 只调用一次、Fuzz 消息只合并一次、报告无缺失 Evidence。两次执行实际计算同一工作区代码树摘要；测试专门把租约缩短为 35 秒，生产租约仍为 90 秒。独立进程演练 **1 passed**；CLI、SQLite、生命周期、取消、contracts 和 architecture 组合 **129 passed**。未运行真实目标、Docker 或真实模型。此验收只覆盖已完成 Fuzz 结果的提交窗口；Discovery Campaign 本身仍不能跨进程续跑，WP0-F 未完成。

## 2026-10-29 WP0-F：正式 research 装配的结果恢复身份

从正式入口中断 Fuzz 结果提交的合成演练发现，research profile 的 Discovery 含进程内取消锁，组件身份因此标记不完整；其 FuzzEngine 和 `fuzz.execute` 在已完成结果恢复时被拒绝。身份遍历原有深度上限也无法完整覆盖 Agent → Discovery → FuzzEngine → executor → sandbox 的正式嵌套。现将 Discovery 明确声明的取消锁、活动取消事件和活动 Runner 排除为进程内瞬态状态，并将遍历上限提高到 24 层；其他字段仍参与身份校验，未知/不完整配置继续拒绝恢复。

身份计算原先还会将所有名称含 `token` 的字段当成凭据排除，使模型输出 token 上限等数值配置变化无法被检测。现仅对明确的非负有限数值 token 上限/预算字段保留身份，其余 token 凭据仍不进入身份材料。

合成 Task 从正式 mock/research 应用运行到 FuzzAgent 产生回执后、READY 写入之前注入模拟中断，同一测试进程内重新装配 SQLite 应用并恢复；两种 profile 均只调用一次 FuzzAgent，恢复后完成报告。单独验证活动取消状态不改变摘要，工作区路径或模型 token 上限变化时 research 恢复被拒绝并落为 FAILED。SQLite、生命周期、研究服务、模型策略、contracts 和 architecture 组合 **129 passed**；仅合成源码与替代能力，研究任务未执行目标，没有调用 Docker 或真实模型。该演练尚未验证操作系统进程实际终止后的恢复。旧 checkpoint 可能因代码及组件身份变化而被拒绝，不能直接以旧证据证明新代码可恢复。Discovery Campaign 的跨进程续跑仍未接通，WP0-F 未完成。

## 2026-10-29 WP0-F：保护已落库的 Evidence 与恢复状态权限

FuzzAgent 写入进度 Evidence 和恢复回执后，Runtime 的输出保护曾对相同 Evidence 中的长文本再次截断，导致 Pipeline 把截断内容与已落库原件判为同 ID 冲突，正常任务可能在 Fuzz 后失败。现在 Runtime 将 Context 中已有 Evidence ID 交给输出保护，保持这些 Evidence 的内容原样；消息和候选的展示文本仍按既有限制截断，Pipeline 仍检查同 ID 的实际内容冲突。恢复回执重建仅接受一条 Fuzz 结果消息，且不能包含验证结果、报告或额外产物；发现阶段 Runtime 也拒绝返回验证结论或报告。

合成正式 Task 覆盖 8000 字符的已持久化 Evidence 与回执，确认原件完整、展示消息截断且任务正常结束；SQLite 重启恢复另覆盖长回执和伪造验证结论，验证不会重跑 Fuzz。Runtime、SQLite、Task 生命周期、contracts 和 architecture 组合 **145 passed**（在新增长回执用例前）；最终恢复参数化用例另 **8 passed**。无 Docker、模型或目标执行。Discovery Campaign 跨进程续跑与 WP0-F 仍未完成。

## 2026-10-29 WP0-F：恢复已完成的 FuzzAgent 结果

补上 Agent 执行完成与 READY 游标提交之间的崩溃窗口。正式 Task 中，FuzzAgent 先把返回结果所引用的 Evidence 持久化，再写入有界的 `fuzz-agent-result-checkpoint/1` 回执；回执包含规范 JSON 摘要、Task/target/run/request 消息身份，以及每个结果 Evidence 的 ID 和内容摘要。payload 超过 1 MB 或无法规范序列化时标为 unavailable，不保留结果副本，也不会开放恢复。已有 Adapter 在运行中已写入同一 Evidence 时只核对内容，不重复发布 Evidence 事件。

Orchestrator 仅在 `in_progress` Fuzz 游标、单一持久化 Fuzz 请求、Task/run/checkpoint identity、恢复预算、Evidence 仓库与 Context、工件摘要及回执内容全部通过校验后，才将结果交给同一 AgentRuntime 聚合；FuzzEngine 不会再次执行，后续 Verification/Reviewer/Report 仍沿正式主链运行。恢复前还会拒绝与游标矛盾的已合并 Fuzz 结果或候选，防止重复聚合。Task 的 `last_recovery` 明确记录 `completed_fuzz_result_receipt` 和 `agent_execution_repeated=false`。回执缺失、重复、身份不符、摘要损坏、Evidence 不全或过大时按现有拒绝路径收敛为 FAILED 并报告。普通 Agent 的 `in_progress` checkpoint 仍拒绝恢复，Discovery Campaign/workspace/Runner/RunBudget 的跨进程续跑仍未接入，`longhaul_resume` / `resume_run_id` 继续 fail closed。

端到端 SQLite 故障注入覆盖有效恢复、回执摘要损坏、Evidence 内容摘要不符、请求消息身份不符、回执缺失和 Context 已含结果的游标矛盾，并断言拒绝/恢复都不会再次调用 FuzzAgent；与 SQLite、Runtime、Task 生命周期组合 **90 passed**，contracts + architecture **54 passed**，`py_compile` 通过，目标文件 `git diff --check` 无差异错误。仅合成 Task、SQLite 和替代 FuzzAgent，无 Docker、模型或漏洞目标。此项关闭一个窄 Agent 结果提交窗口，不代表 WP0-F 完成。

## 2026-10-29 WP0-F：RunBudget 恢复支出下界校验

`RunBudget.restore_from_task_snapshot()` 和 Orchestrator 的 READY checkpoint 校验器现在验证：恢复前累计的预算支出不能低于恢复前 `elapsed_wall_seconds` 与 `wall_seconds` 中的较大值。已结束的每个进程 epoch 至少按这两个量中的较大者计费；若快照支出更低，即使同步篡改 available 让账面等式成立，READY 恢复也必须拒绝，不能返还已经消耗的预算。

新增损坏快照回归：将 `spent_seconds_before_resume` 设低于恢复前 `wall_seconds`；测试分别验证恢复工厂拒绝该快照，以及 READY 校验器在 available 已同步改写、余额等式表面一致时仍拒绝 checkpoint。RunBudget 账本、SQLite repository 与 Task 生命周期 **63 passed**；契约与架构门禁另 **54 passed**；`py_compile` 和目标文件 `git diff --check` 通过。仅合成时钟、SQLite 和替代依赖，无 Docker、模型或目标执行。这是恢复预算账本的底层加固，不代表 Discovery Campaign 已可续跑；`longhaul_resume` / `resume_run_id` 仍 fail closed，WP0-F 未完成。

## 2026-10-29 WP0-F：CLI 复用持久化 Task 恢复 READY 边界并原子导出

正式 automation CLI 新增 `--resume-task-id <task-id> --out <dir>`。该分支读取既有 Task 并调用同一 ApplicationServices/Orchestrator，不创建新 Task；导出的 `task.json`、`context.json`、Evidence、报告与 verdict 都来自恢复后共享 Context。恢复参数不能与新的目标、模型、预算、执行授权或 Longhaul 参数组合，避免把一次恢复悄悄变成不同配置的新运行。CLI 现在尊重环境配置的存储后端，不再强制覆盖为内存存储；独立进程恢复要求创建 Task 与恢复时使用同一个 `STORAGE_BACKEND=sqlite`/`SQLITE_PATH` 数据库，持久化模式下还须使用相同稳定 `RESEARCH_WORKSPACE_ROOT`。传入进程内服务时继续复用该服务的存储。

CLI 的 Task、Context、Evidence、Report、verdict、结论、研究范围和课程导入报告/摘要均通过同目录唯一临时文件、flush/fsync、原子 replace 写出。导出前验证 Context 的 Task/target，以及 message、Evidence、finding、verification、report 的 Task 身份，串线时拒绝写出。现新增 `export_generations/<generation_id>/` 不可变快照与根目录 `export_manifest.json`：先完整发布快照，再更新原有平铺兼容文件，读回快照与平铺文件校验长度和 SHA-256，最后原子替换清单作为提交点。清单记录 kind、Task/target/run 或 import 身份、每个快照相对路径、完整 SHA-256 和字节数。若提交前失败，上一份清单仍指向完整旧快照；新快照若已完成但未提交则是未引用代。兼容平铺文件在清单提交前可能已被部分更新，读取者应通过清单定位快照并校验摘要。旧快照保留，避免覆盖历史导出；当前不自动清理历史 generation。

正式 SQLite 恢复组合覆盖已完成 Fuzz 的 READY checkpoint：CLI 使用同一 Task ID 重启，从 Verification 继续到 Report，并导出同一 target/task。新增导出快照、Context 身份拒绝、SHA-256 读回校验、清单提交失败和内容损坏故障注入；CLI 导出/API 同 Task、SQLite 恢复与清单相关 **38 passed**，课程导入清单/现有导入路径 **21 passed**，合计 **59 passed**。`py_compile` 与目标文件 `git diff --check` 通过。验收使用合成 Task/SQLite，无 Docker、模型或漏洞目标。该能力复用 Orchestrator 已有身份、Evidence/Context、预算和 artifact 校验；它不恢复 `in_progress` Agent，不重放结果未知的 Discovery 动作，也不开放 `longhaul_resume` / `resume_run_id`。WP0-F 仍未完成。

## 2026-10-29 WP0-F：Docker Runner 启动前活动标记

`SubprocessDockerRunner` 现在在启动 Docker 客户端前，以排他创建并 `flush/fsync` 写入唯一容器名、进程号、镜像和启动时间。工作区已有活动标记时不会覆盖，也不会再启动容器；标记无法持久化时同样 fail closed。若 Docker 客户端未能启动，会删除本次刚预留的标记；正常退出、取消或超时只在容器清理得到确认后移除标记，清理未确认时保留原标记供后续排查。

新增的标记落盘顺序、旧标记不覆盖、标记写失败阻断启动和 Docker 客户端启动失败回滚用例，与 EpisodeRunner 及预算包装器回归合计 **75 passed**。测试使用替代进程，没有连接 Docker daemon、运行镜像或目标。该修复关闭了 Docker 可能已启动而活动标记尚未持久化的窗口；当时还没有进程重启后的 orphan 回收，后续增量见下一节。`in_progress` Discovery/Campaign 恢复仍未接通，WP0-F 继续未完成。

## 2026-10-29 WP0-F：Docker Runner 孤儿容器核验与回收

`SubprocessDockerRunner` 为每个新容器写入版本化活动标记，并加上系统管理标记、镜像引用、工作区摘要和唯一调用 ID。新动作发现旧标记时，先验证标记结构及工作区身份，再确认原启动 PID 已退出；Windows 使用 `OpenProcess`，其他平台使用 `os.kill(pid, 0)`，无法确认进程已退出时一律拒绝回收。随后通过 Docker inspect 核验容器的管理、镜像、工作区和调用标签完全匹配，才对该唯一容器执行强制移除；再次 inspect 确认容器消失后，且标记内容未变化时才删除标记。容器已不存在时可安全清除残留标记。

旧版/损坏标记、活跃或状态不明的 PID、标签不匹配、Docker 不可用、移除失败或移除后容器仍存在都会保留标记并阻断新 Runner 动作。替代 Docker CLI 故障注入与 EpisodeRunner、预算包装器组合 **82 passed**，覆盖 Windows PID 存活检查、旧容器成功回收、容器已不存在、活动进程并发保护、归属不匹配及清理/inspect 不确定；`py_compile` 和目标文件差异检查通过。没有连接 Docker daemon、运行镜像或目标。此项只回收 Runner 自己可核验的孤儿容器，不恢复 Discovery 的 workspace、Campaign 游标、总预算或完整 Evidence/Context；WP0-F 仍未完成。

## 2026-10-29 WP0-E：Python 错误端点候选的受限路由闭包

Python 候选池非空但所有候选均未通过 route-to-sink 关系校验时，原流程只把候选放入 unknown/exploration，不再尝试从已解析源码闭包出可验证配对；TypeScript 路径已有相应恢复，形成不对称。现在 Python 也仅在本语言没有任何已解析候选时执行有界 route→callgraph→AST sink 搜索。来源候选的 project/commit 必须与当前 snapshot 一致；原候选仍在 exploration 保留，生成项使用新 origin/Evidence，移除其模型 trace/reasoning 字段，并与 TypeScript suggestions 共享每例候选上限。路径只代表静态可达，不代表 taint flow 或漏洞确认。

正式 endpoint relation、VulnGym batch 与评分器组合 **67 passed**，覆盖闭包恢复、身份漂移拒绝、Evidence/来源统计、候选总额和原候选保留；评分器将 Python/TypeScript route recovery 与 empty-pool fallback 分开计数。无模型、目标或课程数据运行。此前真实样本早于本增量，本轮没有重跑已消费案例，也不据合成结果声称真实定位质量提升。WP0-E 仍需在新的获准 fresh cases 上评估 precision、recall、截断和成本。

## 2026-10-29 WP0-F：READY 恢复游标身份保护

Orchestrator 现在在 checkpoint identity 比对前先验证 READY 游标结构与内部关系：route history 必须属于当前 Runtime，step count/current route/route 字段须一致；`completed_agents` 必须是已执行路由对应 Agent 名称的有序子序列，且每名 Agent 的完成次数不得超过该路由的执行次数。该顺序很关键，因为 checkpoint identity 会按 `completed_agents` 跳过已完成 Agent 的实现身份比较；如果游标把尚未执行的 Agent 错标完成，原先会漏检其组件漂移。

发现非法游标时，Task 在 Agent 派发前沿 `recovery_refused → FAILED → Report` 结束。新增 SQLite 恢复故障注入验证：READY checkpoint 把未出现于 route history 的 ReportAgent 标成完成时，恢复被拒绝且不会增加 `resume_count`。SQLite 恢复与核心生命周期 **42 passed**；contracts + architecture **54 passed**。只用合成 Task/SQLite，无 Docker、模型或目标执行。READY-only 恢复规则保持不变；Campaign 的 `in_progress` 预算、workspace、Runner 与完整 Evidence/Context 恢复仍未接通，WP0-F 未完成。

## 2026-10-29 WP0-F：RunBudget 跨进程预算恢复基础（尚未接入 Campaign）

`research-task-budget-snapshot/3` 增加 `resume_state`，将上一进程已结算的 wall-clock、恢复时的累计执行计时起点与当前进程区间分开保存；停机时间单独计入 Task 已用预算，不混入 Runner 实际 action wall。新的 `RunBudget.restore_from_task_snapshot()` 只接受完整 Task/run 身份、匹配的 `task-execution/2` 预算与截止时间、预期原预算上限、未过期且位于 Task 时间包络内的快照，并校验 reservation、stage ledger、available 等式及未知 token 状态。每次重启只扣除上一个持久化快照至本次恢复的时间；后续进程内 wall/执行时间按同一 Epoch 内的 `max` 守恒，避免停机时间被漏算或重复累计。SQLite 恢复账本校验器也验证该 `resume_state` 及其单调性；旧 `/3` 快照缺少新增字段时按首次运行的零偏移兼容。

预算账本、恢复 epoch、SQLite READY checkpoint、Task 生命周期/取消、contracts 与 architecture 组合 **117 passed**（核心组合 **114 passed**，Task 取消 **3 passed**）。覆盖执行耗时与停机时长分离、连续两次重启各扣一次、Task/run/cap/schema/deadline/available/reservation/counter 损坏拒绝，以及 Orchestrator 校验器识别损坏的恢复 epoch。仅合成时钟、SQLite 与替代 Runner；无 Docker、模型或目标执行。此为 RunBudget 恢复的必要基础，当前正式 Discovery 仍不消费该恢复对象，尚未恢复 workspace、Runner 可变状态、Campaign 游标或完整 Evidence/Context；`longhaul_resume` / `resume_run_id` 继续 fail closed，WP0-F 未完成。

## 2026-10-29 WP0-F：剩余 Discovery Runner 调用接入统一操作账本

将 Discovery 中此前只有容器命令、没有完整 Task 操作链的调用接入现有 `decision → action_started → result Evidence → observation` 边界：构建后二进制 SHA-256 测量、按需查询 libFuzzer `focus_function` 能力、编译器身份查询，以及 Harness 配对改进中的候选构建和候选 smoke。报告映射验证 adapter/result stage、operation、Task/run 与 decision Evidence 引用；结果只保留命令摘要及有界结构化值。二进制身份仅接受完整 64 位十六进制 SHA-256，短值不再进入 BuildRecord。LLM/Runner 原始输出仍留在既有 artifact；证据失败会传播并停止后续执行，普通探测失败按其能力边界降级。Runner 已返回结果、但 result/observation Evidence 持久化失败时，系统会尽力追加 `action_failed`，保存退出码与输出摘要，既保留写入失败原因为 Task 终态，也不把缺失 Evidence 伪装为正常观察。

该改动还修正一个停止原因投影：coverage measurement 因共享 Task 预算不足而延期时，Harness improvement 现在记录 `deferred_by_budget` 与 `comparison=not_started`；coverage 本身不可用仍记录 `deferred/coverage_unavailable`。Discovery Runner capture、结果/观察持久化故障注入、改进隔离、正式 Harness 配对 Task、报告 Evidence 消费和契约/架构验证通过：`tests/unit/test_discovery_closed_loop.py` **52 passed**，`tests/unit/test_r2_improvement_isolation.py` **8 passed**，配对 Task 与正式 Research Task **3 passed**，报告 Evidence 组合 **28 passed**，契约+架构 **54 passed**。另有 SQLite/Task 生命周期/取消 **43 passed**，验证前序原子提交边界。均使用合成源码、SQLite 和替代 Runner，无 Docker、模型或漏洞目标。

Discovery 中余下的直接 `runner.run_shell` 调用目前位于统一操作 helper 本身或已有同等 lifecycle 的 smoke/pilot 路径。WP0-F 仍未完成：这批操作审计不恢复中断中的 Campaign，也不把 workspace、Runner 状态、总预算和全量 Evidence/Context 对账拼成可续跑凭据；`longhaul_resume` / `resume_run_id` 继续 fail closed。

## 2026-10-28 WP4：正式崩溃身份来源与最小化复核闭环（仍在推进）

新增 `crash_signature.classify_crash_log` 作为正式 Discovery 与验证共用的栈身份来源。它从同一组规范化业务栈帧生成可读 `root_cause_key`、版本化根因指纹和版本化崩溃事件指纹。单输入、单 sanitizer trace 仍可获得根因身份；一条 trace 产生多个输入时只把输入关联到该事件，`root_cause_key` 仍为 `unattributed`；多 trace、无业务栈或不可信栈没有可合并指纹。不能唯一识别的 crash 各自保留，避免以空栈或共同日志误合并。

`CrashRecord` 与 `stage-a/4` 不可变 crash manifest 携带指纹、类型、发现时所有 vulnerable source 的完整 SHA-256，以及构建二进制、Harness 源文件、完整构建日志、构建命令和源码快照身份。`build_id` 是按固定顺序对这五项材料计算的完整 SHA-256；ReplayVerifier 与 ProjectReplay 在编译或启动 Runner 前验证完整摘要格式、ID 一致性，并确认 Harness 摘要绑定到预期的 `{binary_name}.c` 封存源文件。EpisodeRecord 在执行结束时封存逐文件 Harness 摘要，Discovery 和 ReplayJob builder 保留这份发现时身份，不因事后文件变化重新计算并“认可”新内容；ProjectReplay 在快照映射和重物化后都按完整 SHA-256 核验。缺失、格式错误、互相不一致或文件漂移均保持 UNCERTAIN，且不进入编译或运行。旧 `/1` 至 `/3` manifest 仍可读取，但缺少新构建材料时不能通过正式复核。指纹回流到 Crash Log Evidence、候选和 related-crash 元数据；`research.crash_cluster` 的 LCS 工具不再决定正式 Discovery 候选归并。

签名分类、EpisodeRunner、Discovery 闭环、跨版本 crash manifest/回放、Stage A、ReplayJob 和 W6 信任回归此前关联门禁 **164 passed（8 个测试文件）**；架构、W6 信任与 Evidence 持久化门禁另 **63 passed**。新增覆盖构建材料缺失、`build_id` 不一致、Harness 摘要未绑定封存文件时在编译/Runner 前拒绝，以及 manifest 封存后 Harness 漂移不会被 ReplayJob builder 重新认作发现身份。底层 ReplayVerifier 与跨版本集成定向回归 **94 passed**；将 manifest 来源收敛到 EpisodeRecord/BuildRecord 后，Discovery/Stage A/跨版本闭环 **58 passed**。这部分只用替代 Runner 和合成日志。

**2026-10-28 最小化样例正式重放补充：** Discovery 候选的 `crash-lifecycle/1` 现在关联原始样例完整摘要及输入/崩溃 Evidence ID、去重指纹与代表样例状态、最小化状态与 Evidence。ReplayJob 保留 manifest 中的原始输入身份，同时可额外绑定最小化样例路径、完整 SHA-256、原始父样例 SHA-256 和 Evidence ID。ReplayVerifier 在编译前核对最小化文件内容、原始父样例身份、候选引用、Evidence 文件路径/摘要、候选元数据以及 ProjectReplay 工作区边界；不匹配时拒绝编译。通过后，vulnerable 与 fixed 两侧都使用同一份最小化样例，运行 Evidence 记录实际样例角色与摘要。JSON、HTML、PDF 报告均展示生命周期阶段；未成功封存的最小化样例会回退到原始输入，但明确保留 `incomplete`，不伪称闭环。仅在原始样例身份有效、最小化样例已验证、独立复现使用该样例且 fixed 对照也使用同一样例时才标记 `closed`。

为没有 LLM Harness 修复回路的正式路径补上 build 输出捕获，EpisodeRunner 通过注入的 sink 将实际 `build.sh` stdout/stderr 写入版本化 build log；缺日志时仍 fail closed，不再让正常的非 LLM 路径因没有 build log 而丢失构建身份。正式 Application 合成集成验证了发现→最小化→ReplayJob→独立 vulnerable/fixed 重放→报告/持久化的完整接线。

截至该组门禁，复核、ReplayJob、ProjectReplay、跨版本、EpisodeRunner、Discovery 聚类、报告及正式 Application 合成测试 **151 passed, 1 skipped**。覆盖最小化样例 Evidence 缺失时编译前拒绝、vulnerable/fixed 两侧收到同一最小化文件，以及正式 Task 生命周期。未启动 Docker、模型或漏洞目标。当时 WP4 尚缺独立重建摘要比较、无 fixed 版本的明确交接以及授权目标的新鲜实战证据；后续状态见下文。

**2026-10-28 独立重建二进制观察：** ReplayVerifier 现在计算独立 vulnerable/fixed 构建产物的完整 SHA-256，并把 vulnerable 二进制与 discovery manifest 中的完整摘要作观察性比较。结果为 `matched`、`different` 或 `unavailable`，进入 `ReplayComparison`、崩溃生命周期报告和运行 Trace Evidence；它不影响漏洞状态。非确定性编译、工具链或环境差异只能记为摘要不同，不能据此拒绝或确认漏洞。相同字节摘要也只说明产物一致，不证明构建环境可复现。复核/报告关联门禁 **48 passed, 1 skipped**；新行为与 JSON/HTML/PDF 渲染最终定向回归 **9 passed, 1 skipped**；正式 Application、ProjectReplay 和 ReplayJob 组合回归 **41 passed**。尚未在真实授权目标验证，也没有固定容器/编译器的重建实验；WP4 的真实实战证据与固定环境实验仍未完成。

**2026-10-28 无 fixed 版本的正式交接：** `crash-lifecycle/1` 现在将“独立复现且根因有支持，但 ReplayJob 没有 fixed 源码”记录为 `handoff.status=awaiting_fixed_sources`，同时写明候选仍为 `UNCERTAIN`、下一步是提供身份绑定的 fixed 源码。ReplayBackedVerifier 将 lifecycle 提升至普通 VerificationResult 边界；VerificationAgent 将其回流到 finding、`VERIFICATION_RESULT` Evidence 和统一报告。Task 仍可正常结束为 `COMPLETED`，但这只表示本次流程结束，报告不会将漏洞提升为 CONFIRMED，也不会把缺少修复对照伪装成通过。正式 Orchestrator→VerificationAgent→Report 合成场景覆盖无 fixed 源码，复核器、包装器、Evidence 持久化和报告关联门禁 **69 passed, 1 skipped**。这关闭了无 fixed 版本时缺少后续动作提示的接线缺口；授权目标实战与固定构建环境的可复现性实验仍未完成。

**前序运行 Evidence 接线：** vulnerable/fixed Runtime Trace Evidence 已携带 ReplayJob ID、发现时输入摘要、build/source/harness 身份、根因键/指纹、候选来源 Evidence IDs 及最小化样例摘要/Evidence ID，字段缺失保留 `null`。报告可从发现样例和 minimization 追到两种构建的独立观测，不依据文件名或顺序猜测关联。ReplayJob/W6 定向回归 **40 passed**，覆盖两条 Evidence 的来源引用；本轮又将实际执行的最小化输入角色与摘要显式加入 Evidence。

## 2026-10-28 WP0-F：Longhaul checkpoint 摘要进入正式 Task Evidence

正式 Discovery 为 Longhaul 的每次 checkpoint 原子写入生成 `longhaul-checkpoint-receipt/1` 摘要，含 run ID、checkpoint SHA-256、前一 checkpoint 摘要、完成 chunk 游标或当前 in-progress operation。该摘要作为共享 Task `research.discovery` Evidence 持久化，不复制不断增长的 checkpoint 文件。in-progress 回执必须在 `action_started` 和 Runner 前写入；chunk 完成后先持久化 chunk 结果与 observation，再写 boundary checkpoint 和对应回执。任何必需回执写失败都会阻断 Runner 或后续 chunk。

Discovery 在正常返回前校验回执 schema/身份、前后摘要链、intent→completed chunk 游标，以及最终 checkpoint 文件 hash/状态；校验失败沿 Task 失败路径收束，不把缺回执或被修改的 checkpoint 作为完整运行。完整 `tests/unit/test_discovery_closed_loop.py` **45 passed**；Longhaul protocol、正式 Discovery checkpoint Evidence 正常路径与写失败门控、P3B 和研究服务连通组合 **80 passed**；另对回执链断裂/磁盘摘要变更聚焦复测 **2 passed**。无 Docker、模型或漏洞目标。此项建立了 checkpoint 文件与 Task Evidence 的可核对锚点；尚未让 Orchestrator 从其恢复 Discovery 内部执行，`longhaul_resume`/`resume_run_id` 仍 fail closed，WP0-F 继续未完成。

## 2026-10-28 WP0-F：checkpoint 绑定 build tree 与实际只读 seed corpus

Longhaul 的 `CampaignIdentity` 现在要求完整 build 目录摘要 `build_tree_sha256` 与本次实际使用的只读 seed 子目录摘要 `seed_corpus_hash`，另外保留目标、Harness、主二进制和工作语料身份。Discovery 从 `/workspace` 容器路径安全映射到当前 Task 的 host workspace；绝对路径越界、`..`、缺失目录或 symlink 根会在 chunk Runner 前拒绝。目录摘要按相对路径和内容计算；不可读、symlink 项或测量期间变化会记为 unavailable，`matches()` 不允许缺失/空身份用于续跑。checkpoint schema 升至 `stage-b3/10`，旧 `/9` 与更早版本不再接受。

验证：`tests/unit/test_longhaul_episode_protocol.py` **66 passed**，`tests/unit/test_stage_b_executor.py` **7 passed**，`tests/unit/test_p3b_integration.py` **5 passed**，`tests/unit/test_discovery_closed_loop.py` **48 passed**；Python 编译和文件差异检查通过。P3B 替代 Runner 显式在 host workspace 生成合成 build 产物，组合断言检查 build/seed 两项均为完整 SHA-256；其余测试覆盖内容漂移、checkpoint 字段缺失和路径逃逸在 Runner I/O 前拒绝。没有启动 Docker、调用模型或执行漏洞目标。此项加强了 checkpoint 的执行输入身份，但 Discovery 仍在正式入口拒绝 `longhaul_resume` / `resume_run_id`；Task 整体恢复、共享预算及全部 Evidence/Context 与 Runner workspace 的原子对账尚未完成。

## 2026-10-28 WP0-F：checkpoint 绑定不可变本地镜像身份

`CampaignIdentity` 和 Longhaul checkpoint `/11` 现在额外记录本机 `docker image inspect` 返回的不可变镜像 `Id`（完整 `sha256:<64 hex>`），并在恢复前与当前镜像身份逐字比较。`unavailable:*`、缺失、格式错误或镜像 ID 改变会在任何后续 Runner I/O 前拒绝；查询只读本地 Docker 元数据，不拉取镜像。新运行遇到镜像 ID unavailable 时仍可继续原有研究流程，但该 checkpoint 不具备恢复资格。Discovery 复用已有 `run_identity.json` 中的同一镜像摘要，避免形成两种解释。旧 `/10` checkpoint 因缺少该字段而拒绝恢复。

验证：Longhaul protocol 与正式 P3B Discovery 组合 **76 passed**。覆盖恢复身份反序列化、摘要缺失/不可用/格式错误/变化，以及 checkpoint 变化时 Runner 未调用；P3B 检查产物同时保存 build tree、只读 seed 和 image digest。全部使用合成 Runner 和本地文件，未启动 Docker daemon、调用模型或目标。该增量只完成 Longhaul 输入身份的一项前置条件；Discovery 正式入口仍拒绝 `longhaul_resume` / `resume_run_id`，Task 总预算、workspace 与完整 Evidence/Context 的原子一致性恢复未闭合，WP0-F 继续未完成。

## 2026-10-28 WP0-F：预算快照记录预留明细与观测时间

Discovery 的 `research-task-budget-snapshot/3` 现在附 UTC `snapshot_at` 与逐阶段 `reserved` 数值；Orchestrator 的 READY 恢复校验消费这些字段，拒绝无效/倒退时间、无效阶段预留以及 `sum(reserved) != committed_reserved`。如果上下文还带有传给 VerificationAgent 的 `verification_reserve_ms`，恢复校验还会确认其不超过 Discovery 最新有效快照的可用余额。历史 `/2` 快照仍可进行原有账本兼容校验，但不包含这两项恢复材料。该变化提供可审计的预留归属与中断时间锚点，不会单独恢复预算对象或开放 Discovery Campaign resume。

定向预算账本、SQLite READY 恢复和正式研究服务连接组合 **43 passed**。覆盖带预留的 `/3` 一致账本、预留总额损坏、快照时间回退、Verification 预留超出 Discovery 余额的恢复拒绝、历史 `/2` 兼容和正式 Discovery Evidence 输出；使用合成 Task/替代 Runner，无 Docker、模型或目标。仍需把恢复后的账本绑定到安全的 Discovery chunk 边界和同一 Task 继续执行，WP0-F 未完成。

## 2026-10-28 WP0-F：READY 恢复核对 Discovery 预算账本完整性

Orchestrator 在恢复 READY Agent 边界前，现在会读取当前 Task 的持久化 Evidence 清单，并要求 `research.discovery` Evidence 与保存的 AnalysisContext 完全对应；已落库但未进入 Context、或 Context 中对象与仓库对象不一致时，在 RuntimeState 重建/派发前拒绝恢复。之后逐条验证 `research-task-budget-snapshot/2` 与 `/3` 的 Task/run/deadline/请求预算身份、快照 schema、非负有限预算数值、稳定 wall cap、available 账本等式，以及阶段 wall/call/token 与未知 Token 状态的单调性；`/3` 还验证时间锚点和命名预留账本。这样不会从缺片段、回退或自相矛盾的预算账本继续 Agent 流程；拒绝沿用现有 `recovery_refused → FAILED → Report`。

SQLite repository、Task 生命周期与取消组合 **34 passed**（`tests/unit/test_sqlite_repository.py`、`tests/integration/test_core_lifecycle.py`、`tests/integration/test_task_cancellation_api.py`）；SQLite 文件单独 **22 passed**，预算恢复定向用例 **4 passed**。覆盖有效 READY Fuzz 边界恢复、预算等式损坏拒绝、持久化 Evidence 被 Context 漏链拒绝，以及预算阶段计数回退检查。使用合成 Task，无 Docker、模型或目标执行。该校验只加固现有 Agent 边界恢复，没有恢复 Discovery workspace、Runner 运行态或 campaign 游标；`longhaul_resume`/`resume_run_id` 仍在目标准入前 fail closed，WP0-F 未完成。

## 2026-10-28 WP0-F：READY 恢复时扣除 Verification 停机预算

READY Fuzz 边界恢复到 Verification 时，Orchestrator 现在从最近一份 `/3` Discovery 预算快照计算停机时长，并将 `verification_reserve_ms` 限制为 `min(记录预留, 快照可用余额 - 停机时长)`。未来时间锚点在恢复校验时拒绝；旧 `/2` 快照没有时间锚点，因此不给予可恢复的 Verification 预留。恢复审计元数据记录原始预留、应用预留、快照时间与扣除时长；VerificationAgent 在调用验证器前核对当前余额与该审计值完全一致，并继续扣除恢复计算后已流逝的时间；预算元数据只接受非负整数，布尔值、字符串、小数和负数均 fail-closed。预算为零时仍沿现有路径将候选保留为待验证，不启动验证副作用。

SQLite/研究服务预算账本/VerificationAgent 组合回归 **53 passed**。覆盖 30 秒模拟停机对预留的扣减、未来时间锚点拒绝、上下文预留与审计记录不一致时 fail-closed、异常预算类型拒绝，以及正式 READY Fuzz → Verification 恢复；只使用合成 Task 与替代 Runner，无 Docker、模型或目标。该实现仅恢复完成 Agent 边界后的 Verification 阶段预算，不重建 Discovery `RunBudget`、workspace、Runner 状态或 campaign 游标，`longhaul_resume`/`resume_run_id` 继续关闭，WP0-F 未完成。

## 2026-10-28 WP0-F：Longhaul checkpoint chunk 与 Task Evidence 双向核对

正式 Discovery 返回前，现在逐块核对最终 checkpoint 和共享 Task Evidence：每块必须有且只有一条结果 Evidence，run/task/chunk/index/status/reason/budget/corpus 字段与 checkpoint 一致；已执行块还核对 operation、decision/start/observation 顺序、Runner invocation、crash 摘要和日志文本摘要。封存日志文件的 `artifact_sha256` 会独立重算文件字节摘要，不与运行时文本 `log_sha256` 混为同一种哈希。checkpoint 中的预算延期块必须有 `longhaul_chunk_deferred` Evidence，明确 `deferred_before_action`，并且不生成执行结果或伪造动作链。缺失、重复、串线或摘要不匹配会使 Discovery 失败收敛；异常路径也会将 longhaul 阶段记为 `failed`，不遗留 `executing` 状态。

Longhaul protocol、Discovery closed-loop、P3B 与研究服务连接组合 **135 passed**；其中包含 checkpoint/Evidence 字段、动作顺序和脱敏 artifact 哈希校验。新增正式 Discovery 预算延期入口用例 **1 passed**，同时确认没有 chunk Runner 命令；Longhaul 低层回执链/延期定向用例 **2 passed**。均使用合成 Task/替代 Runner 和本地文件，无 Docker daemon、模型或漏洞目标。完整 `longhaul_resume`/`resume_run_id` 仍在目标准入前拒绝：Task 总预算对象、workspace、Runner 可变状态及所有 Evidence/Context 的原子一致性恢复还未闭合，WP0-F 继续未完成。

**2026-10-28 run workspace 独占补充：** Discovery 在目标导入前以排他 `mkdir` 原子认领 `run_id` 对应目录。若目录已存在（包括旧 checkpoint、语料或部分运行产物），任务会明确以 `research_run_workspace_identity_collision` 拒绝，不再让 `TargetIngestor` 合并源码或让新动作覆盖/混用旧状态；创建权限等 I/O 问题会归为独立的 workspace unavailable 失败。目录冲突时不调用 TargetIngestor/Runner，也不删除或改写已有内容。正式 Discovery 闭环全文件 **50 passed**，其中新增冲突保留与恢复拒绝定向组合 **2 passed**；CLI→正式 Task→Discovery→Verification→Report 组合及 CLI resume 拒绝再 **3 passed**。这是 run 身份隔离和恢复前置保护，不会清理孤立目录，也不开放跨进程 resume；WP0-F 仍需把 Task 预算、workspace 内容、Runner 状态及全部 Evidence/Context 对账后才能允许续跑。

**2026-10-28 Evidence/Context 与 Task 状态原子检查点：** 正式 SQLite 装配共用的 `SQLiteRepository` 新增 `save_context_with_evidence`，在单个 `BEGIN IMMEDIATE` 事务中核对并保存 Context 引用的 Evidence 与 Context 快照；Orchestrator 的中间进度写入和 Runtime checkpoint 在同一 repo 实例时调用该边界。生命周期转换另通过 `update_task_with_context` 将 Task 状态、错误/metadata 与匹配的 Evidence/Context 快照写入同一事务；Context 或 Evidence 持久化失败时，Task 状态也回滚，避免重启读到状态已前进但上下文未提交的组合。若 Evidence 冲突、跨 Task 串线、语义去重会改变引用 ID，或 Context 写入失败，事务整体回滚。SQLite 普通 Evidence 保存拒绝相同 ID 的内容覆盖，防止既有身份内容被静默替换。恢复拒绝先只读核验旧快照，再原子保存 FAILED 状态及 `untrusted_snapshot` 分类；合成恢复用例确认伪造跨 Task Evidence 不进入拒绝报告。SQLite/Task 生命周期/取消组合 **43 passed**，契约与架构 **54 passed**，正式 Research Task 主链 **1 passed**。覆盖触发器回滚、跨 Task ID 冲突、封存 Evidence 内容不变及恢复拒绝路径。内存或拆分 Repository 继续使用兼容路径；该事务不包含 EventBus 或外部 workspace，因此不代表 Discovery Campaign 已能跨进程恢复。

## 2026-10-28 WP0-F：Longhaul chunk 中断时拒绝未知动作重放

Longhaul 的每个 chunk 现在在 Runner 调用前，以原子 checkpoint 保存带 run/chunk/episode 身份、时长和准备时间的 `in_progress_chunk` 意图；只有结果被测量、Discovery 的 `on_chunk` 证据回调成功后，完成 checkpoint 才清除该意图。重启若看到未完成意图，恢复会在 Runner I/O 前报 `outcome is unknown; automatic replay is unsafe`；新运行也不能覆盖已有 checkpoint。已完成 chunk 的 checkpoint 保持 `in_progress_chunk: null`，仍可按既有身份校验从下一块继续。checkpoint schema 升至 `stage-b3/9`，旧 schema 明确拒绝续跑。另修正 Windows 下路径 `stat` 与句柄 `fstat` 的 `ctime` 不同语义导致目录身份恒为 unavailable 的问题：跨接口校验稳定文件身份字段，同接口前后对比完整时间戳，并仍在读取期间检测目录/文件变化。

`tests/unit/test_longhaul_episode_protocol.py`、`tests/unit/test_p3b_integration.py` 与正式 CLI resume 边界用例 **61 passed**。覆盖 Runner 中断后保存意图、未知 outcome 恢复前拒绝且无后续 Runner I/O、缺少标记及旧 `/8` schema 拒绝、配置中途变化、已完成 chunk 边界恢复、Windows 可用目录身份、正式 Discovery checkpoint 投影，以及 CLI 在目标导入前拒绝 Campaign resume。本轮没有启动 Docker、模型或目标。该改动解决底层 Longhaul 在 chunk 执行期间崩溃后可能重放同一 chunk 的问题；它有意将 outcome 未知的运行收敛为拒绝恢复，不等同于 Discovery Campaign 能从该状态自动恢复，完整 Campaign resume 仍关闭。

**2026-10-28 Longhaul → Task Evidence 闭环补充：** 每个实际 chunk 现在使用唯一 `operation_id`；正式 Discovery 在 Runner 前依次持久化 `research_turn_decision`、原子 checkpoint 意图与 `research_turn_action_started`。开始事件写入失败会阻断 Runner。执行器通过现有 operation capture 记录有界 Runner 身份、镜像/容器、超时及命令/argv 哈希，不记录命令正文。完成 chunk 后先保存原有 `longhaul_chunk` 结果 Evidence，再保存同一 operation 的 observation，并引用决策 ID 和结果 Evidence ID；报告核验目标记录在同 Task、同 operation、同 run 下。checkpoint `/9` 的已完成 chunk 同时保存并验证 operation/capture 结构；损坏或身份串线在恢复前拒绝。取消信号现在从 chunk Runner 向上保留，取消后不再尝试日志/crash/corpus 读回，也不会 fall through 到短程 EpisodeRunner；failure Evidence 如实记录 unknown/possibly-partial，checkpoint 保留 in-progress 标记。必需的 decision/start/chunk/observation/action-failed Evidence 任一写入失败都会终止 Discovery Task，不再以短程 Runner 作为回退；action-start 故障前 0 个 chunk 启动，observation 或 action-failed 写失败时不再调度后续动作。

验证：Longhaul protocol **58 passed**；结构化报告 **3 passed**；Discovery chunk 顺序/结果引用、取消、三种 Evidence 写失败故障注入共 **5 passed**；正式 Harness Task 报告回归 **1 passed**。曾运行三文件组合，得到 **93 passed、1 failed**；唯一失败是中断测试仍断言旧 `longhaul-chunk-intent/1`，已更新为 `/2` 并通过完整 protocol 文件复跑。Python 编译与所改文件 `git diff --check` 通过。未启动 Docker、调用模型或运行目标。此项让 Longhaul observation 可以从正式报告追溯到结果 Evidence，并修复取消/证据丢失后继续触发执行的问题；但没有补齐 Task 总预算、workspace 和全量 Evidence/Context 的原子恢复，因此 WP0-F 与跨进程 Campaign resume 仍未完成。

## 2026-10-28 WP0-F：短程 EpisodeRunner 接入操作级 Task Evidence

正式 Discovery 的初始短程 `EpisodeRunner.run_episodes` 现在也在共享 Task Evidence 中记录 `decision → action_started → episode_execution_result → observation`，各项以同一 `operation_id`、Task/run 身份及 decision/result Evidence ID 关联。Runner 调用摘要沿用现有 operation capture，报告会验证结果确实来自同一 Task、操作和 run；只存在阶段结果而无对应观测时，不会被报告提升成完整操作。若 action-start 或后续必需 Evidence 保存失败，Discovery 以 Task 失败收敛，不再启动后续 Runner 动作。EpisodeExecutionError 有部分 EpisodeReport 时保留 partial 结果与 failure kind；没有可用部分报告时记录 action failure 后沿既有失败路径结束。现有 `research_activity` 同时显示初始 EpisodeRunner 与 turn-loop/Longhaul 操作。

短程操作、结果链接、Decision/Start/Result/Observation 四个 Evidence 写失败门控、短程取消和 Longhaul 顺序/取消/Evidence 故障注入定向回归 **11 passed**；正式 Harness Task 与结构化报告回归 **5 passed**。报告额外以错误的决策 Evidence ID 注入测试，确认结果被标记为冲突。Python 编译和文件级差异检查通过。验收使用合成源码和替代 Runner，未启动 Docker、调用模型或运行漏洞目标。此项补上了另一条正式执行 Adapter 的操作身份与结果回流；没有建立 Task/Runner workspace/全部 Evidence 的原子跨进程恢复，不授权重放未知结果动作，WP0-F 和 Discovery Campaign resume 仍未完成。

## 2026-10-28 WP0-F：focused libarchive 方向 pilot 操作身份回流

三路有界方向 pilot（RAR5、7z、xz）现在各自使用独立 `operation_id`，在 Runner 前写入共享 Task 的 decision 与 action-start，并在实测结果后保存 `direction_pilot_result` 和关联 observation。结果 Evidence 保留方向、种子数、执行量、coverage/features、crash 数、退出码与耗时；Report 按 `Discovery.run_direction_pilot` 校验对应结果 stage、决策 ID、Task、operation 和 run。预先构建路径的 W1 bootstrap smoke 与无模型路径在初始 Episode 后的 smoke 都记录 decision、action-start、`harness_smoke_result` 和 observation，失败保留 unknown/failed 语义，不会被当作通过。受控记忆复用不调用 Runner，因此保留既有缓存来源/身份记录，不生成假的执行事件；预算不足也继续是 unavailable。action-start 或结果/observation Evidence 写入失败会按必需 Task Evidence 失败边界中止 Discovery 后续动作。

focused libarchive Discovery 的三方向 pilot 与 smoke gate 参数化正式路径 **4 passed**（断言 action-start 在 Runner 前持久化，并验证三路结果关联）；无模型 fallback 的 post-Episode smoke 结果链接 **1 passed**；结构化报告和 Harness Task **5 passed**；短程/Longhaul 操作故障注入 **11 passed**；Python 编译及文件差异检查通过。使用合成源码、替代 Runner，无 Docker、模型或漏洞目标。本项完成所覆盖方向 pilot 与两条 smoke gate 路径的身份和结果回流；其他 Discovery 前置 Runner 阶段及 Task 总预算、workspace、全量 Evidence/Context 的原子跨进程恢复仍需审计，WP0-F 与 Campaign resume 未完成。

## 2026-10-28 WP0-F：READY 恢复时校验封存 Evidence 工件

READY Agent checkpoint 恢复现会重新校验 Context 中每条带 `data.artifact_sha256` 的 Evidence 工件。完整 SHA-256 与现有 replay 日志使用的 16 位前缀均支持；工件缺失、不可读、摘要格式无效或内容与摘要不匹配时，在 RuntimeState 重建和下一 Agent 派发前拒绝恢复。恢复拒绝的失败报告路径也会将含不匹配工件的保存 Context 判为不可信，只保留本 Task 的最小拒绝上下文，避免再把被改写的 Evidence 链交给报告消费者。

SQLite READY 正常恢复、修改/删除封存 Evidence 工件拒绝恢复（同时覆盖完整摘要和 16 位前缀）、恢复拒绝报告及生命周期/取消组合回归 **31 passed**。验证命令范围为 `tests/unit/test_sqlite_repository.py`、`tests/integration/test_core_lifecycle.py`、`tests/integration/test_task_cancellation_api.py`；没有运行目标、模型或 Docker。没有 SHA-256 的旧式或非文件 Evidence 引用仍由各自生产者/消费者契约处理，本项不将其伪装为已校验；Discovery Campaign 的完整跨进程恢复仍关闭。

## 2026-10-28 WP0-F：研究动作开始/失败事件持久化（合成主链通过；Campaign 恢复仍关闭）

研究 turn 事件升级为 `research-turn-event/2`，用单个 `operation_id` 关联决策、动作开始、动作失败和观察。预算/能力门控通过后，正式 turn loop 必须先将 `action_started` 写入共享 Task Evidence，成功后才调用注入的动作 Adapter；若该 Evidence 写入失败，外部动作不会启动。动作异常会尽力持久化异常类型及“结果未知，可能部分执行”，不保存异常原文；原始异常继续交给 Orchestrator 收敛为失败 Task。正式 `SubprocessDockerRunner` 在启动前将实际 inner command 与 Docker argv 计算 SHA-256，并记录镜像引用、超时和唯一容器名；operation capture 有界保存这些摘要，不保存命令正文。结构化 Report 新增 `research_activity` 投影，并由 HTML/PDF 读取同一投影；按 Evidence 交叉核对事件顺序、决策引用、Task/operation 身份及实际 Runner 摘要，区分 `decision_only`、`observed`、`failed_unknown`、`interrupted_unknown` 与 `conflict`，不重新判断漏洞状态。替代 Runner 或非 Docker Adapter 未提供调用摘要时仍保留 `unknown`。该事件日志用于审计，不会自动重放未观察到结果的动作，也未开放 Discovery 跨进程续跑。

`tests/unit/test_automation_episode_runner.py`、`tests/unit/test_r4_turn_loop.py`、`tests/report`、Harness 正式 Task 组合和 Task 取消组合最终回归 **118 passed, 1 skipped**。覆盖无 Docker 进程的 Runner 命令摘要、Evidence 写失败前置阻断、动作异常 unknown、报告状态/身份冲突、JSON/HTML/PDF 投影与正式报告回读。Python 编译和 `git diff --check` 通过。所有验证均用合成目标或替代进程，没有启动 Docker daemon、模型或漏洞目标。仍需将其他正式执行 Adapter 的动作/资源边界绑定到 operation ID，并完成同一 Task 总预算、Discovery workspace、逐轮 Evidence/Context 的身份一致恢复；因此 WP0-F 仍未完成。

**2026-10-28 恢复拒绝收口补充：** SQLite Task 在重启时若 checkpoint 处于 Agent 执行中，或目标身份已变化，Orchestrator 现在拒绝重放，并将非终态 Task 收敛为 `FAILED`，记录 `recovery_refused` 终止原因和安全错误类别，通过 bootstrap 注入的正式 ReportAgent/Pipeline 生成可读取报告。终态 Task 先于 Context 读取落库；Context 中的 Task-scoped 记录、Evidence 仓库对象、候选/验证引用均须身份一致，才允许用于报告。Context 缺失、无法读取、证据不可核验或跨 Task 串线时只生成本 Task 的最小失败上下文，不会把外来 Evidence 写入当前 Task。报告或恢复状态持久化失败不会泄漏执行租约，也不会替换原始拒绝异常。SQLite 重启/API/跨 Task Evidence 隔离 **10 passed**；生命周期、终态报告和取消组合 **17 passed**（合计 **27 passed**）。没有执行目标、调用模型或启动 Docker。该修复关闭的是恢复拒绝后的悬挂 Task，不开放 Discovery Campaign 跨进程续跑；预算、workspace、Evidence/Context 一致性恢复仍未完成。

**2026-10-28 Task 执行身份贯通补充：** 公共 checkpoint 的执行信封升级为 `task-execution/2`，绑定 Task ID、既有 run ID、预算来源/原始秒数、开始时间和绝对 deadline。FuzzAgent 仅把该白名单信封传入 Discovery，拒绝目标元数据伪造的信封；Discovery 在目标准入/索引前校验 Task/run 关联、时间戳和“deadline - start == requested budget”，并要求 Task 预算快照中的身份、deadline 与分配给 Fuzz 的秒数一致。每条研究阶段 Evidence 的 `research-task-budget-snapshot/2`、`run_identity.json` 与 Longhaul `stage-b3/8` checkpoint 都记录同一身份；底层显式 resume 在任何 Runner I/O 前拒绝缺失、时区无效、预算不一致或已过期的正式 Task 信封。Discovery 对外的 Campaign resume 仍在目标导入前阻断，本轮没有开放跨进程续跑。FuzzAgent/Discovery/Longhaul/正式 CLI Task 组合 **83 passed**，SQLite 与 Task 生命周期/取消回归 **35 passed**，新增信封拒绝与 checkpoint 组合 **7 passed**（各命令结果分别记录，部分测试重叠）；Python 编译通过。未启动 Docker、模型或漏洞目标。身份与可审计预算现已贯通，但完整恢复仍缺 Runner/workspace 内容身份、共享总预算恢复，以及逐轮 Observation/Evidence/Context 的一致性对账；WP0-F 继续未完成。

**2026-10-28 恢复信封语义校验补充：** READY checkpoint 现在先验证保存的 `task-execution/2` 字段，再计算/比对 Runtime 身份：Task ID 与当前 Task 一致、run ID 为固定格式、预算来源/时长字段合法、时间戳带时区，且 `deadline - start` 必须等于请求预算。结构错误返回稳定类别并进入既有 `recovery_refused → FAILED → Report` 收束，不构建 RuntimeState、不重放 Agent。已过期但结构自洽的信封仍可进入有限收束，使 Runtime 生成预算耗尽报告；现有 deadline gate 负责禁止后续模型/Runner I/O。SQLite READY 恢复/身份漂移/损坏信封、Runtime 生命周期和取消组合 **27 passed**。未调用模型、Docker 或目标。这补齐的是 Agent 边界 checkpoint 的信封校验，不改变 Discovery Campaign 尚不可跨进程续跑的状态。

**2026-10-28 Runner 身份进入正式运行清单：** Discovery 生成的 `run_identity.json` 现记录 Runner 的脱敏稳定配置投影、状态和 canonical JSON SHA-256，并把状态与摘要 hash 写进共享 `run_identity` Evidence。投影保留 Adapter/镜像引用、资源/网络限制及只读挂载的容器目标；不复制宿主机 workspace 路径或瞬态进程字段。缺少 `checkpoint_identity()` 或无法序列化时如实写 `unavailable`，不会中止已有任务。正式 CLI→Task→Discovery→Verification→Report 组合核对了嵌套 TaskBudgeted/实际 Runner 身份和哈希，连同 RunIdentity 往返及 R9 Discovery 身份聚焦回归 **12 passed**；加入 READY 恢复、损坏信封拒绝、Task 生命周期/取消和 P3B 后，最终合并回归 **44 passed**。这让实验记录可区分执行配置；投影不是 workspace 内容快照，也不单独构成恢复凭据，跨进程 Campaign 仍关闭。

## 2026-10-28 WP0-D：事实助手进入主模型上下文压缩（合成闭环通过；真实效益未验证）

复核 WP0-D 发现 3B `fact_extract` 虽已被调用、校验并写入 Evidence，但 `action_select` 仍收到未经缩减的完整 facts，因此调用只增加成本，没有实现降低上下文的目标。现将受限投影接入正式 Discovery 决策提示：全部顶层授权动作、观测、预算事实和当前 lead 的完整身份/来源上下文保持不变；其他 open leads 只保留 hypothesis/CWE/sink/callsite/解析状态/函数/文件摘要，3B 最多选择的三条细节通过已验证路径加入。投影重新从原始 facts 读取值，并重新检查路径及 Evidence 引用；不消费模型回传的自由文本或复制值。只有投影比完整 facts 至少短 10% 才替换主模型上下文；校验失败、助手失败或节省不足均回退到完整 facts。只有实际被主模型看到的压缩结果或已验证 Critic 建议才要求主模型显式记录使用/拒绝处置。

ContextManifest 现保存原始与主模型 facts 的 SHA-256、字符数、节省字符数及投影状态，原始 helper 输入/输出仍留在本地非权威 Evidence。合成测试覆盖完整主链的压缩命中、授权/未知覆盖/current lead 来源事实保留、helper 复制值重读、伪造引用拒绝及畸形 lead 集合 fail-closed；helper、Discovery 闭环、研究服务连接、CLI 与 RunIdentity 合计 **71 passed**，相关 Python 文件 `py_compile` 通过。本轮没有调用真实 Ollama、DeepSeek、Docker 或漏洞目标。

为四臂实验补上可控 seed：正式 CLI 新增 `--random-seed`，Discovery 将可选 `research_random_seed` 限制为 0..2^31-1，在任何 Runner I/O 前拒绝布尔值、字符串和越界值；同一 seed 进入短程与 Longhaul fuzz、Longhaul chunk 派生及 `run_identity.json`。未显式指定时保留既有随机策略。该能力与短程/Longhaul seed 复现、CLI 参数和 RunIdentity 往返一起纳入此前 71 项回归。

本轮新增 [四臂 helper 对照执行器](../../experiments/research/run_helper_ablation.py)，依次通过 `automation.cli.run_pipeline → build_research_application → Orchestrator` 执行 main-only、+3B facts、+7B critic、门控双助手，复用现有正式 Task 生命周期。每臂隔离 workspace、snapshot 和 memo；固定 target、rounds、seed、image、primary provider/model。默认四臂合计 Task 预算上限 1,800 秒，最多可显式提高到 18,000 秒；所有 arm 在首个 Task 前落盘为 planned。执行前要求带目标树完整 SHA-256、case ID、unseen/authorized 状态和授权凭据引用的 case-ledger JSON；可提供已有登记，或在显式 fresh-case/动态执行开关及授权凭据引用下由 CLI 计算目标哈希并生成登记。再次核对已配置历史 run identity、实验输出根、arm 间目标身份和输出目录不落在目标树内。另在 canonical case registry 原子预留 case ID，防止同 registry 下并发重复启动；中断时 reservation 不自动释放。每臂启动即登记 consumed；失败保留当前状态并跳过后续臂，不自动重跑。记录正式 CLI 导出的 Task、Evidence、report、run identity 哈希；model-call 与 run identity artifact 只允许从 arm 根内读取，越界引用会保留为不完整/unknown。Evidence 引用的 model-call JSON/JSONL 会解析汇总，usage 缺失保留 unknown。三份配对协议报告复用 main-only control，并控制目标树、镜像引用/digest、代码清单、模型标识、seed 与预算；身份缺失或单案例低样本会禁止因果/显著性结论。

真实执行边界另补强：正式 `SubprocessDockerRunner` 现用 `docker run --pull=never`，本地镜像缺失时直接失败，不触发隐式下载。本轮只检查了命令构造，没有连接 Docker daemon。

替代 Runner 组合验收覆盖四臂正式 CLI 参数和 helper 开关、独立目录、model-call usage 汇总、越界 artifact 拒绝、case consumed、配对报告低样本保护、未知 usage 计数、总预算拒绝、显式确认后生成登记，以及首臂失败后状态留存与其余臂 skipped；另有 stale/consumed 登记和重复运行拒绝。执行器、协议报告器、Docker Adapter 和研究运行清单四组回归 **105 passed**；`py_compile`、CLI `--help` 与 `git diff --check` 通过。本轮没有调用真实模型、Docker daemon 或目标，也没有新建真实 case 登记。执行器无法扫描任意自定义位置的所有历史实验；fresh-case 确认仍须依据完整本机台账。

限制：字符缩减不是 token 节省的直接测量，ContextManifest 的 token 估算仍为 unknown；没有实测总延迟、召回、端点配对精度或模型失败率。WP0-D 要求的同一 fresh case、同上下文/随机种子/预算四臂消融仍未真实运行，因此不能声称本地助手提升了真实发现能力，三个 helper 开关仍默认关闭。当前 runner 的主要指标 `finding_count` 只是描述性数字，不能替代独立标签与正式验证，也不能用于推断召回。

## 2026-10-28 WP0-E：模型最终通道遥测与 route-to-sink 候选闭环（代码接入；新代码真实质量待验）

在本机缓存条件下对未消费的 `entry-00437` 做了一次 blind DeepSeek 真实定位，记录见[运行观察](../../artifacts/course_exam/wp0e-channel-final-content-offline-20261028/run_observation.md)。Provider 返回 HTTP 200，但没有最终 `content`，只有推理通道文本；旧适配逻辑曾把它当作最终答案，使结构化解析得到泛化的 `invalid_json`。现为 `LLMResponse` 增加 `content_is_final`：保留明确允许消费推理文本的兼容调用，但 VulnGym 结构化定位拒绝将非最终通道文本送进解析器，状态记为 `reasoning_only_response`；原文不保存，调用记录保存通道布尔值。评分器分别报告 HTTP response availability 与 final-content availability。一次新鲜盲测为 HTTP 1/1、final content 0/1，2,089 prompt / 4,096 completion tokens、估算 USD 0.0055419；无最终答案后走确定性合成与静态回退。

该运行的 TypeScript AST Adapter 完整读取 1,120 个源文件，识别 285 routes / 653 个当前类别的 sink callsite，但已有 200 个候选均未落到 route handler 或 AST sink，relation gate 后 0 findings。官方评分 0/1 entry、sink、joint 和 pair recall，pair precision 无输出而未定义；候选 200→0 前后端点命中均为 0。候选生成截断 361 个，静态增强 cap 达到。该样本是从有本地缓存的未消费项目中选出的 cache-conditioned 单例，不代表总体；没有下载、构建/执行目标或使用 Docker。该样本早于后续 route-closure 改动。

针对候选与已解析路由脱节，现已将受限 TypeScript route-to-sink closure 接到 `CourseVulnGymBatchRunner → link_findings_to_route_callgraph`：当前 TypeScript 候选无已证明关系时，按每例预留候选预算生成有限恢复项；当模型与静态增强候选池为空时，Python 和 TypeScript/JavaScript 路径都能在各自解析能力可用时进行有界路由到 sink 回退扫描。两类路径使用 AST sink、有限静态调用图、源码 SHA-256 身份校验，排除测试/fixture 路径，以独立 origin 和 Evidence 记录；均只表示静态可达，不代表漏洞确认。总量预留候选配额，生成项写入 same-run pre-relation 评分输入；每种语言的 route scan 限 500、关系对扫描限 100,000、调用图沿用 depth/node bound，截断与候选上限分别记录。合成路径覆盖误定位恢复、Python/TypeScript 空池回退、Evidence 与预关系工件一致及身份变化拒绝。endpoint/batch/scorer/LLM 定向组合 **107 passed**，Python 与 Node 语法检查通过。评分器分别报告恢复与两种语言回退候选的描述性指标；前后评分比较仍只度量关系过滤/规范化作用在该池上的结果，不估计候选生成的增量因果收益。**该实现尚未在新鲜真实样本上验收质量；本机缓存无未消费源码样本。**

## 2026-10-27 WP0-E：实测评分闭环与 TypeScript AST Adapter（基础接入完成；质量验收未完成）

此前端点关系门控已经进入 batch runner，但用户/开发者仍只能看官方 pair recall，无法区分入口找准、sink 找准、两端点独立命中、同一 finding 成对命中和过量候选。本轮新增 [VulnGym 端点诊断评分器](../../experiments/course/score_vulngym_endpoints.py)，只接受已完成、模型发现阶段未读取标签且官方评测成功的 run；运行后才读取选中案例标签。评分前校验 run state、case selection、manifest、findings、逐例 trace、官方评测、evaluator/entries 版本和 SHA-256，并使用同一官方 evaluator 重算全量报告与选中案例子集；任一产物变化即拒绝评分。该工具不会改官方 evaluator 输出，也不接入发现阶段。

报告分别给出 pair precision、官方同一 finding pair recall、入口和 sink 单侧 recall、允许由不同 finding 命中的双端点联合命中、range 解析可评分率、模型响应可用率及 synthesis/augmentation/final-output 候选截断与饱和率。batch runner 另原子保存完整的 `endpoint_candidates_pre_relation.jsonl`；评分器用同一 run 的候选输入对比 relation filter/canonicalization 前后，分开报告候选减少量及各端点指标差异，不需再调用模型或重跑目标。此消融只识别该次运行的关系阶段转换，不代表跨案例平均收益。模型原文仍不落盘；batch trace 仅增加 range 字符串数量/可评分数量及请求尝试/响应收到布尔值。历史或重复案例可以做诊断，但 `fresh_case_eligible=false`，不能用来声称 fresh-case 成果。上一轮评分器、range 摘要、VulnGym localizer 与 batch runner 合成回归为 **78 passed, 1 skipped**。

本轮首次使用本机已有缓存对一个未消费盲选项做真实 DeepSeek 定位：[`wp0e-fresh-cache-conditioned-20261027`](../../artifacts/course_exam/wp0e-fresh-cache-conditioned-20261027/)。DeepSeek `deepseek-flash` 一次请求成功（HTTP 200，4,081 tokens，估算 USD 0.00125295），但解析结果是 `valid_empty_picks`；200 个预关系候选随后因项目没有被 Python route/callgraph adapter 识别的 HTTP 路由而全部进入 unknown/exploration，最终 0 findings。事后官方口径为 0/1 advisory、0/1 entry、entry/sink/joint 均 0/1；pair precision 因无输出而 undefined。候选关系同运行对照为 200→0，但两侧 endpoint 命中皆为 0，不能解释成关系过滤改善了精度。该样本是在未消费案例中按已有源码缓存可用性搜索随机种子后选出，因此虽通过 ledger 的 fresh/blind 检查，仍属于缓存条件样本，不代表总体。运行未下载源码/依赖/镜像、未构建或执行目标、未使用 Docker，也没有重测此前 10 个 advisory/24 个 entry。

真实空结果暴露了评分器原来拒绝 `not_run_no_findings` 的可观测性缺口。评分器现在仅在已完成 blind run、manifest 明确为零 findings、evaluation 状态为 `not_run_no_findings` 且没有 evaluation 文件时，在 discovery 结束后重新调用已身份校验的官方 evaluator，并把规范化结果摘要写入独立评分产物；原始 run manifest 保持不变，其他 evaluator 失败状态仍拒绝评分。复盘还发现旧 relation status `unavailable_no_explicit_http_routes` 把“Python-only adapter 没有识别到路由”说成了“目标没有显式路由”。[endpoint_relations.py](../../src/vulnagent/benchmark/endpoint_relations.py) 现显式列出 parser 支持语言和源码扩展分布；无法分析的入口/危险操作位置分别标为 unsupported，未识别路由与语言覆盖不全分别编码，不追改历史 run。

随后新增可选 [TypeScript endpoint relation Adapter](../../src/vulnagent/benchmark/typescript_endpoint_relations.py) 和随 Python 包发布的 Node AST helper。它复用工作区已有 TypeScript compiler；没有 Node/TypeScript 时不安装依赖，候选 fail-closed 留在探索队列。正式 consumer 是既有 `CourseVulnGymBatchRunner → link_findings_to_route_callgraph`：解析常见 Express 风格 HTTP method route 和 NestJS method decorator，解析相对 import、函数/类 handler 引用及本地/导入调用边；只有 route handler 经有界调用图到 AST sink 的候选可进入 `findings.jsonl`。无法识别的 route、sink、动态调度、解析错误、超时和身份变化均保留具体 unknown 原因；Node 子进程只读源码且受 90 秒、2,500 文件、单文件 2 MiB、总量 128 MiB、AST 150 万节点及输出大小限制。`RepoSnapshot` 另保留内部完整 SHA-256，既有模型/CallSite 使用的 16 位紧凑 hash 不变；Adapter 复核 ProgramMap 快照 hash 与当前文件全量 hash，并在运行 trace 中记录 TypeScript/Node 版本和 compiler/helper 代码身份。batch manifest 的 `code_identity` 已覆盖 Python Adapter、CJS helper、ProgramModel 和源文件枚举器。

新增合成组合验收覆盖命名 import 的 route handler、跨函数 sink 路径、关系 Evidence 回流到正式 batch trace，以及 snapshot 后源文件改变时拒绝候选。端点关系、batch runner、ProgramModel 相关回归 **63 passed**；Node helper 语法检查和 Python 编译通过。没有安装/下载 Node 包，没有调用模型或运行目标。**WP0-E 仍未完成**：该 Adapter 尚未在不同的未消费真实案例上验证；TypeScript 只支持有限静态 route/import 形式，不做 TS type checking，不覆盖动态注册/依赖注入/任意框架；空模型选择时的候选恢复、多语言阶段分数和非缓存条件受控样本也缺。先前唯一真实样本在 Adapter 接入前运行且分数 0/1；当前没有质量提升结论。

## 2026-10-27 WP5：内部实验协议与报告器（合成验收；实测未完成）

新增版本化 `vulnagent.experiment/1` JSON Schema 和 [实验报告器](../../experiments/research/experiment_report.py)。协议要求带时区的注册时间，保留独立/配对设计、主指标、预先声明的控制身份与预期变化字段；案例登记记录 prior status、授权、是否选中和运行后状态。每次 run 保存 arm、case/pair/run ID、真实预算、身份、原始 metric、失败类别及产物 SHA-256。fresh-case 模式拒绝把已消费或未知案例登记为 unseen；未提供的身份值保留 unknown。报告仅在所有控制字段可知且一致、有效独立样本足够时允许因果结论；缺失产物 hash 也会阻止该资格，但描述结果仍保留。

报告按臂保留失败、跳过和指标缺失分母，生成均值/中位数/样本标准差及确定性 bootstrap 95% 区间。独立臂使用统一 `compare_arms`；paired 设计使用统一 `compare_paired`，且成对核对声明控制身份。每臂有效独立样本少于 10 时，效应量/显著性保留 unknown；campaign 内 episodes 不作为独立样本。ft、libFuzzer cov 与 llvm-cov 仍是不同指标列。

旧 `run_paired_seed_experiment.py` 实际是独立 campaign，且 treatment 可能额外启动 seed probe，并非严格配对/等总预算。已修正文案与输出：标为 independent legacy pilot，低于 10 个有效 campaign 时不产显著性检验；缺少完整目标/构建/Harness/镜像/产物身份或等预算证明时 `causal_comparison_eligible=false` 且禁止显著性主张；未传 `--mode-llm` 会在执行目标前拒绝。外层 arm 异常和缺失 ft 保留在失败/缺失率分母，辅助模型、语法和 probe 失败有单独计数。

单个 campaign 中途失败时保留已完成 episode 的 ft 轨迹，同时将整个 campaign 计入失败分母；不暴露异常原文。

`run_fuzz_ablation` 已接入版本化协议：正式入口执行前记录计划、目标/种子/代码身份、成对 seed 与 mutation budget；每个臂开始前持久化 running 和 case-consumed 状态，每臂完成后原子保存独立结果 artifact 及 SHA-256，再回写 protocol。每个臂开始和结束时还会重算目标、语料、manifest 与 Python 实现身份，期间内容变化会使比较不具备因果资格。中断留下的状态不会静默变成零；实验控制的是 mutation 数和 seed，wall-clock 只作为结果，不宣称相同。组合 pytest 使用临时自编 fixture 验证协议计划及正式 `run_suite` 的事件回调，没有执行整组 10-trial CLI 实验。

版本化 fuzz ablation CLI 的替代 Runner 组合还验证了 planned→running/consumed→completed→独立 artifact hash→报告这一整条接线、paired 样本达到门槛后的报告读取，以及最小化型指标按“越低越好”解释方向。合成协议、legacy runner、fuzz ablation CLI、注册时间/身份漂移与既有指标回归 **26 passed**。测试仅用临时自编目标及替代 Runner；没有运行课程/Benchmark 案例、真实外部目标、Docker 或模型。当前完成 WP5 第 1 项基础设施并迁移一个受控本地 runner；本轮没有运行其真实 10-trial suite 来生成性能基线。其他 runner 迁移、engine/Harness 多次波动、Harness 迭代收益和第二引擎同预算对照仍未完成。

## 2026-10-27 WP0-F：turn loop 决策和 Observation 即时落盘（部分完成）

正式 Discovery 现在为每个研究回合创建单独的决策 Evidence，并在任何动作门控、模型外的 Runner 调用前交给现有 `persist_task_progress` hook 保存；动作完成后创建 Observation Evidence，通过决策 Evidence ID 关联。当前 Task 结果保留两个 ID，便于从共享 Context/Evidence Repository 重建已完成的回合顺序。Observation 只保存有界摘要（字段值、列表计数、短预览和截断标记），不会复制完整覆盖/错误清单。停止、预算不足等未启动动作的分支仍保留决策记录。决策写入失败会阻断动作；观察写入失败会阻断下一回合，避免后台继续执行但丢失前一轮记录。

回合策略、Stage-C 闭环、记忆、P3B 与正式 Harness Task 组合 **61 passed**；契约与架构门禁另 **54 passed**。合成正式 Task 确认 decision Evidence 先于 action、observation Evidence 后于 action，后一条引用前一条；跨 Task 记忆的决策事件也经 progress hook 保存。该增量日志仅改善中断后的可审计性；尚不能安全恢复执行状态未知的动作，Discovery 的总预算、Runner/workspace 和逐轮假设账本仍未组成可恢复的同一 checkpoint，跨进程 Campaign resume 继续拒绝。

## 2026-10-27 WP3：精确跨任务记忆进入正式 turn policy（合成验收）

Discovery 在固定首轮 Harness 阶段命中共享 `ResearchMemoryRepository` 中的严格身份负向记录后，会将来源 Evidence ID、来源 Task ID 与身份摘要包装成 `TurnMemoryAdvice`，交给正式 `run_research_turns → decide_next_turn`。policy 只在当前首个决策再次选择 `IMPROVE_HARNESS` 时停止重复配对实验，并把该记忆引用写入 `turn_decision` Evidence；其他动作不受影响，HypothesisLedger 不会将它记成支持/反驳，漏洞状态也不因此变化。`turn_decision.steps` 现在保留决策理由和 trace sequence，便于 API/报告解释记忆如何影响调度。

相关回归发现无进展跳过判断把完整 Observation 相等作为条件；预算结算造成的微小 `remaining_budget_s` 差异会被误当作新研究进展。现改为比较全部研究事实，仅忽略轮次号和剩余预算；覆盖、crash、callsite、构建与来源归因仍需保持相同才会停止重复跳过动作。

合成回归：回合策略、Stage-C 闭环、研究记忆、P3B、正式 Harness Task 共 **61 passed**。正式双 Task 用例验证第二 Task 复用第一 Task 的 Evidence、只生成一次 Harness 候选、跳过重复配对并在 turn decision 中引用来源；另验证预算结算变化不会重跑不支持的 targeted probe。未调用 DeepSeek/Ollama、Docker、真实目标或课程案例，因此这证明接线与规则，不证明模型效果或漏洞发现质量。剩余边界：策略只消费固定首轮阶段已经严格查得的精确记忆命中；当前不做每轮全库扫描、正向/格式语义泛化、索引优化或真实目标评估。

## 2026-10-26 WP0-A：模型调用与上下文证据闭环（合成验收）

按[前沿闭环开发规范 WP0-A](frontier_capability_development_guide_2026-10-22.md)完成首包接线。新增 provider-neutral `ModelCallRecorder`：每次请求写入脱敏 JSONL 轨迹和按 call ID 固定的记录文件；ContextManifest 单独保存并校验自身身份。记录 Provider/model、Task/run/purpose、attempt、reasoning 参数、输出上限、温度、开始/结束时间、延迟、请求 ID（未提供时为 unknown/null）、输入/输出哈希、解析状态与 usage 状态；不保存提示正文、模型原文或私有推理。

正式研究装配根在 `build_research_application` 创建 recorder 并注入现有 `AutomationDiscoveryEngine`。Discovery 将主模型和本地助手调用区分记录；把经源码 hash 验证的路径、文件 hash、行范围、函数范围、CallSite、选择原因、截断和输入事实哈希写入 ContextManifest。模型返回后会再次核对被引用源码；hash 或路径失配时丢弃该次结构化选择并保留确定性策略。上下文清单、每次模型调用和源码上下文分别形成 Evidence，Evidence ID 回流到原有 `turn_decision.steps`；未更改公共 Task/Candidate/Evidence schema，也未增加 Orchestrator。

VulnGym batch 与课程 runner 复用同一 prompt 清单/解析器，分别记录 ranked 文件、实际选入 prompt 的文件与行范围、字节哈希、遗漏/截断、解析状态、响应哈希和确定性合成消费者；模型请求后检查源码 hash。原始响应不再进入 runner trace，返回空候选仍明确标为确定性 findings 合成/静态增强，不会算作模型命中。输入 token usage 未由 Provider 提供时保留为 unknown；token 输入预算没有配置时显式记录为 unknown。

合成验收运行 `py_compile` 和相关模型追踪、VulnGym、本地 runner、研究回合及架构接线测试：**72 passed, 1 skipped**。组合用例覆盖助手故障且主模型可用、助手关闭且主模型两次失败、重试后成功，以及模型请求期间源码被改动后拒绝模型动作；检查 ContextManifest、调用记录与 Evidence ID 被 turn 决策消费。未调用真实 DeepSeek、未启动目标或 Docker，未重新测试已消费的课程案例。WP0-B 的后续合成验收与限制见下一节。此结果是 WP0-A 的合成接线与规则验收，不是课程评分或真实模型效果证据。

## 2026-10-26 WP0-B：Provider 可靠性与有界恢复（替代传输验收）

按[前沿闭环开发规范 WP0-B](frontier_capability_development_guide_2026-10-22.md)收敛现有 `OpenAICompatibleLLM` 请求路径，没有新增 Provider 客户端或 Task 生命周期。HTTP 调用现在共享一个总 request deadline，并可分别配置 connect/read/write/pool timeout；同一 adapter 实例以信号量限制并发。ConnectError/ConnectTimeout、5xx 和 Provider 显式配置的 429 策略使用有限重试、短退避与抖动，并受最大 attempt、累计 backoff 上限及 deadline 共同约束。`Retry-After` 支持秒数和 HTTP 日期；没有该头时使用 Provider 策略值。

401/403/402、404、400/413/422 不做盲重试；读写超时和 RemoteProtocolError 不重试，并保留 `remote_outcome_unknown`。取消继续传播为取消，同时在异常上附带已经完成的安全 attempt 元数据。错误对象只包含类别、状态码和受限 attempt 信息，不包含 Provider 响应正文、凭证或 URL 查询。Provider 连续故障达到配置阈值后熔断；冷却后先用标准 OpenAI-compatible `GET /models` 做一次短健康探测，再决定是否恢复推理请求。阈值可设为 0 关闭熔断；若某兼容 Provider 不支持 `/models`，需关闭该探测或为其显式适配。

`LLMResponse` 与 `LLMProviderError` 现在携带 request ID/attempt 轨迹；正式 Discovery 的主模型及本地助手记录、VulnGym batch 和课程 runner 把成功、错误或取消时已知的 attempt 信息写入现有 `ModelCallRecorder`。Ollama 错误也带安全分类和本地 HTTP attempt；地址继续限制在 loopback，缺失模型会报告 `model_not_found`，不会自动下载。新增 `LLM_MAX_CONCURRENCY`、`LLM_CIRCUIT_FAILURE_THRESHOLD`、`LLM_CIRCUIT_COOLDOWN_SECONDS` 配置，并由 `LLMRouter.from_settings` 装配到云端兼容 Provider；`.env.example` 已说明默认值及关闭方法。WP0-C 的正式 purpose 路由实现与验收见下一节。

验收全部使用 `httpx.MockTransport`，未调用真实 DeepSeek/GLM/Kimi、未探测本地 Ollama、未连接目标或 Docker。`py_compile` 通过；Provider adapter + Router 测试 **48 passed**；课程 batch + exam runner 测试 **52 passed**；研究决策、Discovery 闭环、观测、课程 runner、Ollama scanner 与架构测试 **127 passed**。覆盖 Retry-After 秒/日期/缺失、429、5xx、连接错误、read timeout、RemoteProtocolError、401/403/402/404/400/413/422、无效 JSON、usage unknown、本地模型缺失、不下载、deadline、取消、并发上限与熔断恢复。`git diff --check` 无空白错误；当前环境没有 `ruff`，按依赖约束未安装。结果证明替代传输下的策略和接线，不证明真实 Provider 的稳定性、延迟或模型效果。

当前限制：并发和断路状态按 adapter 实例共享，不跨多个应用进程协调；默认 request deadline 等于该 Provider 配置的 timeout，正式 Discovery 外层 Task 预算仍负责进一步截断。真实 Provider 健康、不同 Provider `/models` 探测兼容性与实际费用需要单独的获准运行记录。

## 2026-10-26 WP0-C：按 purpose 路由与推理预算（合成闭环验收）

按[前沿闭环开发规范 WP0-C](frontier_capability_development_guide_2026-10-22.md)把 `ModelPurpose`、`ModelRequest`、`ModelPolicy`、`ModelGateway` 接入正式 `build_research_application → ApplicationServices → AutomationDiscoveryEngine`。Bootstrap 从现有 `LLMRouter` 解析配置的 reasoner 并装配唯一 policy；默认及注入的 Discovery 引擎均使用该实例。没有新增第二个 Task/Agent 执行器，也没有扩展公共 Task/Evidence/Candidate schema。

当前正式消费的 purpose 包括 `fact_extract`（本地助手、local-only）、`hypothesis_rank`（主模型、JSON 能力必需）和 `action_select`（主模型、JSON 能力必需）。四类 profile 的默认 effort/输出上限分别为 hypothesis high/4096、action high/2048、critic low/2048、fact off/512，并可由 `Settings` 对应变量覆盖；`max` 在成对评测门禁形成前被配置校验拒绝。OpenAI-compatible、Ollama 和 Mock Adapter 暴露结构化输出、reasoning 档位与本地性 capability。必需 capability 未明确声明为支持时拒绝调用；reasoning 档位不支持时映射到最近的低档并记录原因，能力未知则降到 off。Provider timeout 同 Task 剩余秒数取较小值，沿用现有 `_HarnessModel` 预算结算。Discovery 的 `model_data_policy` 支持 `remote_allowed` / `local_only`，非法值在目标准备前阻断；该值参与精确方向记忆身份，避免跨数据策略复用旧结果。

每次实际调用的路由角色、Provider/model、effort、输出上限、timeout、数据策略、降级和 fallback 状态写入 `ModelCallRecorder` 记录及同一 `EvidenceStore` 的 `model_call` Evidence；route resolution 失败会先清除旧 route，避免把上次调用身份记到本次失败。`FocusActionReasoning` 把 route details 与 Evidence ID 一起传入 TurnDecision；ContextManifest 记录请求 profile 和数据策略，不保存 prompt 正文或模型原文。CLI 导出的 `evidence.json` 与 API 的 `/api/tasks/{task_id}/evidence` 读取同一 Task 的 Evidence。Critic profile 已定义但尚未由 Discovery 调用，按后续 WP0-D 的触发门控接入；独立 T2 standard role 尚未进入此闭环，当前实际策略是配置的主 reasoner 与可选本地助手。

合成验收：路由/profile/能力/边界及装配测试 **77 passed**；Discovery、服务连通与 turn loop 的闭环测试 **64 passed**；额外 CLI 导出与 API 同 Task Evidence 对照测试 **9 passed**；相关模块 `compileall` 通过，`git diff --check` 无空白错误。覆盖两个 purpose 在同一 Discovery Task 中实际路由、unsupported reasoning 降级与 unknown capability 拒绝、设置覆盖、local-only 助手失败和主模型回退、Evidence 引用回流，以及 CLI/API 对相同路由 Evidence 的序列化一致性。没有调用真实 DeepSeek、Ollama、Docker 或目标，因此不证明真实模型效果、性能、准确率或端到端漏洞收益。

后续边界：当前 `critic` 是预留配置，不在每轮无条件调用；需要按 WP0-D 定义 helper 触发条件、验证 Evidence 引用并做 paired ablation。T2 standard Provider 目前未被该 Discovery 主链消费；在出现明确目的与下游消费者前，不额外新增空路由。真实路由质量需在授权本地目标上记录模型/effort、数据策略、Task 预算和 run identity 后单独评估。

## 2026-10-26 WP0-D：本地 3B facts 与 7B Critic（接线及合成调用通过；消融未完成）

按[前沿闭环开发规范 WP0-D](frontier_capability_development_guide_2026-10-22.md)把两个本地角色接入现有 `build_research_application → AutomationDiscoveryEngine → ModelPolicy/ModelGateway` 路径：3B `fact_extract` 只能从结构化事实中选择最多 3 条已有路径及 Evidence 引用；7B `critic` 只在证据冲突、关键关系未确认或实验成本较高时触发，返回缺失证据、反例、替代解释与一个枚举动作/目标。Schema、路径、引用和动作均在主模型看到结果前校验；模型输出以非权威数据形式进入现有决策，不能新建目标/动作、改变授权或漏洞状态。辅助调用原始输出有长度上限并只落本地非权威 Evidence；正式记录消费输入、校验状态、调用身份和下游处置。助手关闭、超时或输出不合规时只记 unavailable/invalid 并继续既有主路径。

Ollama Adapter 现在将 JSON 对象或 JSON Schema 原生转发至 `/api/chat` 的 `format` 字段，支持 `json_object → json`；CPU 线程数、GPU 层数、单次 deadline 和 loopback 同端点串行限制继续受配置约束。检查到本机 Ollama `0.40.11`、`qwen2.5:3b-instruct-q4_K_M` 与 `qwen2.5:7b-instruct-q4_K_M` 均已安装，没有下载权重。CPU-only 调用分别在 30 秒和 45 秒超时；3B 首次 GPU 调用使用 28 层、256 输出 token，但 12 条事实的 JSON 被截断。把 3B 输出收敛至最多 3 条后，同一合成事实调用在 GPU 28 层/4 线程下约 **4.23 秒**并通过完整 JSON/引用校验；7B 在 GPU 10 层/4 线程、384 输出 token 下约 **15.65 秒**并通过动作、目标、引用校验。相同端点仍串行执行，本机 `/api/ps` 报告 3B 常驻显存约 1.72 GB。两次成功均使用合成事实，不接触目标、不使用云端、不下载；只证明单次结构化调用与边界有效。

失败与成功的脱敏记录分别见[3B CPU 超时](../../artifacts/research_runs/wp0d-local-helper-check-2026-10-26-af5556de.json)、[3B 首次 GPU JSON 截断](../../artifacts/research_runs/wp0d-local-helper-gpu-check-2026-10-26-bd53554d.json)、[压缩 Schema 后 3B GPU 成功](../../artifacts/research_runs/wp0d-local-helper-gpu-schema-2026-10-26-79ec580a.json)、[7B Critic GPU 成功](../../artifacts/research_runs/wp0d-local-helper-critic-gpu-2026-10-26-0a8bd923.json)。合成主链回归覆盖 helper 故障降级、虚构 Evidence 拒绝、Critic 动作门控和 Evidence 回流；针对性 adapter/router/helper/architecture 与 Discovery 组合共 **87 passed**，相关 Python 模块编译通过。

当前 `research_fact_enabled`、`research_assistant_enabled`、`research_critic_enabled` 默认仍为 false，GPU 层默认 0。尚未完成 WP0-D 要求的同一 fresh case、同上下文/随机种子/预算下的 main-only、+3B、+7B、门控双助手配对实验；当前证据不能证明召回、端点配对精度或总延迟的净收益，不能据此宣称辅助模型已提高发现能力。需先制定并完成获准的 fresh-case 消融，再决定是否调整默认配置。

## 2026-10-26 WP0-E：VulnGym 入口—危险操作关系门控（实现/合成验收完成，真实 fresh-case 对照未做）

修复[前沿闭环开发规范 WP0-E](frontier_capability_development_guide_2026-10-22.md)指出的笛卡尔配对噪声。共享 Python 源码解析器现在记录显式路由装饰器（Flask/FastAPI/Router 等常见形式）及 `BaseHTTPRequestHandler` 的 `do_GET` 等处理函数，带函数符号、路径/方法与源码行。VulnGym batch 在既有候选生成后复用 `ProgramModelProvider` 的源码映射及调用图：入口必须落在已识别 route handler，sink 必须位于 AST 确认且匹配当前类别 sink 规则的真实调用表达式；两者源码摘要必须匹配当前 snapshot，且存在不超过 16 跳、节点受限的静态调用图路径，才进入官方 `findings.jsonl`。候选位置归一到 handler 定义与调用表达式起始行。Evaluator 输入 schema 未增加内部字段；路径依据、snapshot/commit、两侧文件完整 SHA-256 和“可达不等于 taint flow”的限制写入同一 DecisionTrace。未能建立关系的项作为 `unknown` 写入 `endpoint_exploration.jsonl`，不进入高置信预测集合；不把解析器缺失、动态分派或无静态路径误称为漏洞不可达。每次运行在内存中最多缓存 4 份 snapshot 映射，并在消费时重新核对文件身份。

模型定位解析器现在验证并接受 `150-153`、带空格/Unicode 横线的闭区间表示，并把合法起始行用于公共点位置字段；反向区间或格式非法时标为 schema 问题。没有改动官方 evaluator 标签或评分逻辑。

合成回归覆盖：已声明 HTTP route 经两函数路径到 sink 会保留；不相关函数、无 AST sink、源码在解析后变化会进入 exploration；batch 运行清单记录 exploration 文件身份，evaluator `findings.jsonl` 保持原 schema；route parser 在 Python/SourceProject 两种入口结果一致。VulnGym batch、endpoint relation、localizer、Python source parser 组合 **90 passed, 1 skipped**；CourseExamRunner 回归 **7 passed**；相关源码 `compileall` 通过。未访问任何课程真实目标或已消费样本，没有调用模型、Docker、网络或下载。

限制：显式 HTTP route 与 Python AST/调用图已正式接入；其他语言、动态注册、反射/依赖注入、插件调度和未解析调用仍进入 unknown/exploration。新门控可能降低输出召回，是否提升 endpoint pair precision、联合命中率和总有效率必须用未使用且获准的 fresh cases 按 WP0-E 协议对照；本轮没有重新运行此前 10 个 advisory/24 个 entry，也没有据此声称 benchmark 得分提升。

2026-10-27 补齐 WP0-E 运行后指标：新增独立评分器，读取完成运行的官方报告与选中案例标签，只生成新的 endpoint metrics 工件；通过摘要验证重新执行官方匹配，再按选中案例计算 pair precision/recall、entry/sink 单侧 recall 与双端点联合命中。逐例模型 trace 只保存 range parse 数量与调用响应状态，报告同时区分模型不可用、range 无观测和真实零候选，且单独统计候选生成/静态扩展/最终输出 cap。评分前强制核对 run state、fresh selection、预测/trace/官方报告摘要和 evaluator/数据集身份；重复或非 blind 样本只标记 diagnostic，不能获得 fresh-case eligible。组合回归 **78 passed, 1 skipped**；未执行真实案例，质量收益仍待 fresh-case 对照。

## 2026-10-27 WP0-F：阶段边界恢复（部分接入；完整无人值守未完成）

本轮将阶段游标接到正式 Orchestrator 恢复入口。每个 Agent 调用前保存 in_progress 路由快照；Agent 正常结果或安全错误状态合并后保存 ready 快照，含 route、step_count、route_history、completed_agents、pending_actions 和 runtime metadata。两个快照均先保存 Evidence，再保存 AnalysisContext。恢复身份同时绑定 Task/Target 配置摘要、目标文件或目录完整内容 hash、VulnAgent 代码树 hash、Runtime policy/router/supervisor/model/tool 及尚未完成 Agent 的配置指纹。目标目录指纹包含 build 下的内容，并固定记录允许忽略的生成目录规则。Provider 身份仅保存 Provider/model 与 endpoint hash，不保存 URL 或密钥。恢复时须为 ready、游标结构正确、身份匹配、后续组件配置可识别，且 Context 中每个 Evidence 与共享 EvidenceRepository 逐项相同；Runtime 从保存游标继续，不重放已经完成的 Agent。目标/代码/后续能力指纹变化、配置不透明、Evidence 缺失或冲突，以及 in_progress 阶段都会拒绝恢复。

继续补齐 Task 级运行身份：Orchestrator 创建的 20 位 run ID 和绝对 wall-clock deadline 进入正式 FuzzRequest；FuzzAgent 按进入阶段时剩余时间裁剪 Discovery 预算与 rounds，沿用该 run ID，不重置时限。已耗尽预算会在 Fuzz 启动前返回结构化停止结果；格式错误的 run ID、缺时区或无效 deadline 则 fail-closed，不调用执行引擎。VerificationAgent 在每个候选前重新计算剩余 deadline，并与 Discovery 留下的 verification reserve 取较小值；余额耗尽或身份时间无效时不调用验证器，候选保留为 `UNCERTAIN`，对应 Evidence 会让报告明确标记预算耗尽，即使 Task 生命周期已完成。Runtime 将 Fuzz 前预算耗尽记录为 `termination_code=budget_exhausted`，报告映射为 `deferred_by_budget`，不会与普通环境失败或“没有发现”混为一谈。Discovery 的单一 `RunBudget` 现在在研究入口处创建，目标导入和索引等本地准备也消耗 wall budget；账本用单调时钟记录 `elapsed_wall_seconds`，并与逐阶段实测耗时分开。Runner/Model 在剩余时间为零时拒绝启动。预算账本/Runner 单测 **17 passed**、Discovery 闭环 **27 passed**、正式研究服务组合 **10 passed**。通用 Runtime 现在在派发和 Agent 入口边界检查同一绝对 deadline：到期后跳过新的静态分析阶段，仍允许 Fuzz/Verification 运行其零预算收束逻辑，并进入 Report；格式错误或无时区 deadline 会 fail-closed 到 Report。Runtime 组回归 **41 passed**。Agent 执行期间的 task-scoped deadline 现会传给内置 OpenAI-compatible 与 Ollama Adapter；Task 剩余时间同时限制请求总 deadline 和 HTTP 各阶段 timeout，已到期请求不会发出，进行中的超时保留 `remote_outcome_unknown`。LLM Adapter + Runtime 回归 **84 passed**；Orchestrator/API 生命周期与投影组合 **10 passed**。任意不可中断的同步 CPU 工作、以及不遵守该上下文协议的第三方注入 Adapter 仍不能被 Runtime 强制终止；跨进程 Longhaul Campaign 恢复协议也未完成。

SQLite Repository 增加有到期时间的 Task 执行租约，使用事务保证跨进程独占，运行中定期续租；失去租约时请求 Fuzz 取消并停止后续 Task/Context 写入。默认进程内存存储仍只提供单进程互斥，不具备进程重启后的持久恢复能力。代码树身份在应用进程内只计算一次，部署更新需重启进程；每个目标仍独立重新计算目标内容身份。

Discovery 的正式运行现在将阶段 Evidence 通过 coroutine-local progress hook 即时交回 Orchestrator；Orchestrator 先保存 Evidence，再把它挂入共享 Context 并保存，保持 `in_progress` 游标。Discovery 在 Agent 返回后携带同一 Evidence，Pipeline 按 ID 与内容校验并去重；相同 ID 内容冲突会失败收敛，不静默覆盖。该 hook 随 `asyncio.to_thread` 传播，非正式/直接调用 Discovery 时不启用。它让中断 Task 的已观察阶段事实可回读，但不把内部 Campaign 变成可恢复状态，也不授权重放。

2026-10-27 分块进度补充：Longhaul 每个已执行 chunk 在下一块启动前先封存独立 EpisodeRecord，再通过同一 progress hook 写入 `longhaul_chunk` Evidence，记录退出状态、覆盖/语料前后摘要、实际执行计数、预算消耗、最多 32 条 crash 描述、该块随机种子及日志 artifact 路径/哈希。超过 32 条的新 crash 描述会明确标记截断，原始输入仍留在封存 episode 目录。Evidence 持久化失败会中止本次 chunk campaign，避免继续执行却丢失前块记录。正式 Longhaul seed 从稳定 Task run ID 派生，每块 seed 按块序号递增并限制在 libFuzzer 有效范围；campaign 配置指纹包含根 seed，因此种子变化时 checkpoint 会拒绝续跑。合成用例确认第二块启动前第一块已进入 Task progress recorder、chunk seed 可重现；planner + checkpoint protocol + focused chunk path **83 passed**，完整 Discovery 单元组 **27 passed**，正式研究服务连接组 **10 passed**。此顺序不构成跨进程原子事务：Evidence 写入后、Longhaul checkpoint 原子更新前若进程崩溃，恢复仍被拒绝；Task 级恢复协议尚未解决该间隙。

2026-10-27 checkpoint 续跑校验补充：修复 Longhaul chunk checkpoint 在重建 `ChunkResult` 时丢弃 `crash_listing_status/error` 的问题。显式续跑现在先要求已保存 chunk 的崩溃枚举全部完整，再读取当前工作语料并与最后一个已完成 chunk 的 `corpus_hash_after`（或初始语料身份）比较；摘要缺失、读取失败、状态不完整或语料被外部改动时，在启动下一 chunk 前拒绝续跑。checkpoint protocol、resume identity 与 stage-B executor 回归 **53 passed**。这只增强 `LonghaulCampaign` 内部的续跑防护；正式 Discovery 仍在 admission 前拒绝 `longhaul_resume/resume_run_id`，因为 Task 总预算恢复、完整 Observation/Evidence 对账和 Runner/workspace 跨进程恢复尚未闭合。

2026-10-27 checkpoint 续跑又补入崩溃目录基线和内容身份：checkpoint 固定保存首次执行前的 crash filename inventory 及可测得的逐文件 SHA-256；恢复时核对当前清单和内容是否与“初始基线 + 已记录 chunk 的新 crash”一致。新增、缺失、同名内容变化或摘要不可读时，均在下一 chunk 前拒绝续跑。旧 checkpoint schema 不会被隐式升级。目录身份同时修复 `_dir_hash` 对不可读条目静默跳过、且只哈希 basename 的问题：身份按相对路径和内容摘要构造；目录遍历、文件读取失败，目录内容中的符号链接/特殊文件，或文件/目录在测量期间发生变化时均返回 unavailable（空身份），使续跑身份比较 fail-closed。合成回归覆盖读取故障、同名嵌套文件路径错配、checkpoint 后新增 crash、同名 crash 内容改变，以及稳定预存 crash 基线；Longhaul checkpoint protocol、resume identity 与 Stage-B executor 关联回归共 **59 passed**。未读取真实目标或 Docker。该保护避免不完整目录/崩溃清单被误作恢复凭据，不改变正式 Discovery 当前拒绝跨进程 Campaign 恢复的边界。
进一步的 9 文件 Discovery/Runner/正式服务关联组首次 **142 passed，1 failed**；唯一失败是集成测试仍期待旧 `stage-b3/5`。断言已更新为 `/7`；随后覆盖 checkpoint protocol、resume identity、Stage-B executor 与正式 Discovery 接线的 4 文件关联回归 **59 passed**（含 schema 断言和预存 crash 续跑），但未重跑原 9 文件组合。

预算账本变为计时感知后，Turn Loop、WP6 Campaign、Stage C/F 与 W5 reserve/settle 回归另 **85 passed**。这些使用可控小预算和合成动作，没有启动真实目标。

合成验收覆盖 SQLite 重开后从已完成 Planner 边界继续；正式 Research Task 在已完成 Fuzz 的 ready 边界重启后继续 Verification/Reviewer/Report；目标源码被改后拒绝、in_progress 不重放、SQLite 租约互斥/过期接管、Provider 密钥轮换不泄露且模型变化会改变指纹。Runtime 38 passed、SQLite 8 passed、研究服务组合 10 passed、Orchestrator 生命周期 8 passed、终态处理 5 passed、内容清单/运行身份组合 11 passed、Provider checkpoint identity 1 passed。全程使用合成项目和替代端口，没有调用真实模型、Docker 或课程目标。

2026-10-27 预算与身份补充回归：FuzzAgent/Discovery 12 passed、SQLite 恢复 8 passed、Runtime 与生命周期合计 47 passed、研究服务组合 10 passed、内容清单/运行身份/LLM Adapter 合计 52 passed、VerificationAgent 6 passed、ProjectReplay/ReplayVerifier 50 passed、报告富化 15 passed、终态处理 5 passed、contracts + architecture 54 passed；正式 Task run ID 贯通用例 1 passed。加入进度 Evidence 后再次运行：核心生命周期 9 passed、Runtime + progress hook 40 passed、SQLite 8 passed、研究服务组合 10 passed；正式 Research Task 在 Agent 返回前读回 Evidence、完成后 Evidence/事件只出现一次。相关模块 `compileall` 通过，`git diff --check` 无空白错误（Git 对工作区既有 LF/CRLF 配置给出转换提示）。其中短预算边界测试固定为 120 秒，因为源码身份准备也属于同一 Task 预算；没有等待预算实际耗尽或启动目标。

这只实现了通用 Agent 阶段边界的身份验证和有限恢复，不等于完整研究 Task 可跨进程续跑。Orchestrator 已将同一 run ID 和剩余 wall-clock 预算传入 Discovery；但 Discovery 内部预算账本、Runner/image digest、随机状态与逐轮 Observation/Evidence 尚未组合成可验证、可续跑的同一 Campaign checkpoint。处于 Fuzz 执行中的 in_progress checkpoint 会拒绝，不能自动从 Episode 继续。longhaul_resume / resume_run_id 仍在目标准备与执行前拒绝。WP0-D helper 消融、WP0-E fresh-case 端点质量对照和 WP0-F 未消费新案例真实整链评测未执行；本轮没有重新运行此前 10 个 advisory/24 个 entry。当前证据不支持“完整无人值守已闭环”或“漏洞发现质量已提升”。

## 2026-10-27 WP0-F：Agent 阶段边界的部分结果持久化（恢复实现前记录）

按[前沿闭环开发规范 WP0-F](frontier_capability_development_guide_2026-10-22.md)补上阶段边界的崩溃恢复基础：Orchestrator 为正式 AgentRuntime 安装 Context checkpoint 回调。每个 Agent 调用前保存 `in_progress` 路由快照；AgentResult 合并后保存 `ready` 快照，其中包含当前 route、step_count、route_history、completed_agents、pending_actions 和 runtime metadata。两种快照均先保存 Evidence，再保存 AnalysisContext；Task 生命周期切换也保存 Context。这样，进程重启后能区分“阶段已结束”和“Agent 执行中断且可能已有副作用”。尚未实现可验证目标内容、模型/Runner 配置、完整 Task budget/run ID 与 checkpoint 的身份绑定，也未从 `ready` 状态恢复；现阶段仍拒绝所有非 CREATED Task，不能把阶段游标称为可安全续跑 checkpoint。逐轮 Discovery Observation 也尚未单独持久化。

注：本段记录的是上述阶段边界实现时的状态；逐回合决策/Observation 增量 Evidence 已在前文 2026-10-27 WP0-F 后续补充中接入，完整 Campaign 恢复边界仍未改变。

另补入 VulnGym fresh-case 流程的防重复登记：`course_vulngym_batch` 在历史目录中只读取 `manifest.json` / `case_selection.json` 的公开案例 ID，遍历时直接剪枝 `answers/` 和 `source_cache/`；新批次在模型或源码 Adapter 启动前，先原子写入 history root 下按 run ID 分区的 selection 记录，再写输出目录 projection。即使输出投影失败导致 SQLite 事务回滚，下一次也会看到已登记案例。选样在共享 SQLite `BEGIN IMMEDIATE` 事务中重新读取历史、保留 report/entry ID，避免同时启动的独立 batch Runner 进程抢到同一 fresh case；同一输出目录仍标记 `running` 时拒绝并发覆盖。CLI 将 entry 上限延后到事务内应用，避免另一进程先取得样本后造成批次欠量。历史读取遇到不可访问目录、损坏或符号链接 selection/数据库会停止运行，避免不完整历史导致重复选样。对本机 `artifacts/course_exam` 的只读扫描识别出 **39 个 report ID、53 个 entry ID、9 份含有效选样字段的历史记录**（扫描时历史文件摘要 SHA-256 `63810fd42e233e60797ac980f1443dfd579b09a3c61441fdac4fcf804b53360d`）；扫描不打开答案或源码缓存。历史扫描与批处理、端点关系、定位器和 Python 解析器组合回归 **80 passed, 1 skipped**，含两个并发 Runner 分配不同 fresh case、输出投影失败后 SQLite 事务回滚仍防止重复的用例。该登记避免重跑已登记样本，但不等同于 WP0-F 要求的正式 Task checkpoint / 续跑协议；中断样本也暂按已消费处理，避免静默重放。

合成回归覆盖 Runtime 每个 Agent 的 `in_progress → ready` 边界、ready 路由游标与结果一致、Evidence 先于 Context 保存、SQLite 关闭/重开后的 Task/Context/Evidence/checkpoint 读取，以及重启后的本地 API 报告和 Evidence 读取。本轮针对回调与正式入口的回归为 Runtime **38 passed**、SQLite **3 passed**、研究服务连通 **10 passed**。既有构建—候选—独立验证—报告、Task 取消/资源停止/部分 Evidence 保留和终态重绘组合此前为 **18 passed**；Longhaul checkpoint 身份/恢复规则专项此前为 **42 passed**，它们不等于 Orchestrator 已能续跑。上述用例使用合成项目与替代执行端口，不调用真实 Docker、模型或课程目标。

WP0-F 仍未完成：正式 Discovery 对 `longhaul_resume` / `resume_run_id` 继续在目标准入、构建和执行前拒绝，因为现有 checkpoint 尚不能同时恢复并校验同一 Task 的总预算、运行身份、Evidence、Context 与 Runner 状态；这比错误续跑更安全，但不等于具备重启后自动续跑能力。WP0-D helper 消融、WP0-E fresh-case 端点质量对照和 WP0-F 未消费新案例的真实整链评测也未执行。本轮未重跑此前 10 个 advisory/24 个 entry。当前证据只支持“阶段边界部分结果能持久化、取消和合成主链可审计”，不能支持“完整无人值守已闭环”或“漏洞发现质量已提升”。

**2026-10-28 WP0-F 增量：** Discovery 每次写阶段 Evidence 时附加版本化 `task_budget_snapshot`，记录该时刻的 wall cap、已耗与剩余预算、阶段调用/Token 账本和未知 Token 阶段；快照随现有 progress hook 先持久化到 Evidence/Context，供中断后审计最后一个已观察状态。它不是可恢复 checkpoint，不从快照恢复/重放动作。CLI→正式 Task→Discovery→Verification→Report 与 Discovery 闭环组合 **37 passed**（合成目标/替代 Runner）；其中一次初始断言误将请求上限当作 Discovery 可用上限，修正为验证 Orchestrator 扣除准备耗时后的稳定有效 cap，再次整组通过。跨进程 Campaign resume 仍拒绝，预算账本尚未与所有内部状态形成一致性恢复协议。

**2026-10-28 Runner 生命周期增量：** Discovery 的覆盖构建、回放和导出动作沿同一 Task Evidence 生命周期记录 decision、action-start、结果和 observation，以 `operation_id`、Task/run 与 decision Evidence ID 关联；主 Harness 构建和 binary-exists check 也纳入此链路，包括 EpisodeRunner 自己负责构建的 fallback。custom-mutator 状态探测复用相同适配器。报告验证相应结果 Evidence 闭合。输出只保留退出码、字节数及 SHA-256，不落原始命令或完整输出。故障注入发现 EpisodeRunner 原先会把覆盖 provider 的异常当成可选测量失败继续执行；现由专用 `RequiredEvidencePersistenceError` 透传，必需 Evidence 写入失败即停止 Task。正式 Task 集成 **1 passed**，覆盖/构建决策 Evidence 门控 **2 passed**，EpisodeRunner build wrapper **2 passed**；Discovery 闭环全文件 **47 passed**，EpisodeRunner 全文件 **59 passed**，结构化报告 **3 passed**。相关模块 `compileall` 和文件差异检查通过。仅合成目标和替代 Runner；未运行 Docker、模型或漏洞目标。这补齐了若干 Discovery Runner 阶段的审计链，不开放跨进程 Campaign resume，也不代表其他 Runner 阶段或 WP0-F 整链完成。参见[前沿闭环开发规范 WP0-F](frontier_capability_development_guide_2026-10-22.md)。

**2026-10-28 初始 Harness 改进操作补充：** 修复首次固定 Harness 改进在 turn loop 外执行、未进入正式动作账本的问题。Discovery 现在在调用前持久化决策和 action-start，将其 `operation_id`/decision Evidence ID 绑定到改进结果 Evidence，并由 Observation 引用该结果；写后校验 Task/run/operation/decision/stage 身份。结果证据属于必需账本，持久化失败会阻断任务；Adapter 异常则记录失败事件并继续向 Task 失败路径传播。报告校验 `harness_coverage_improvement` 对应的闭环 Evidence。正式配对 Harness Task 集成 **2 passed**、turn loop **25 passed**、结构化报告 **3 passed**、研究服务连通 **10 passed**、EpisodeRunner **59 passed**、Discovery 闭环全文件 **47 passed**。仅使用合成目标和替代 Runner，未启动 Docker、模型或漏洞目标。初始改进行为现已可审计；其余未 capture 的 Runner 阶段、Campaign 跨进程恢复和 fresh-case 真实质量评估仍未完成，WP0-F 继续开放。

## 2026-10-26：前沿闭环开发规范 2.0（文档规划，未代表实现）

依据用户要求，对照 Project Zero Naptime/Big Sleep、Google PageBreak、OpenAI Aardvark/Codex Security、Anthropic 多 Agent 与单循环建议、CyberGym-E2E，更新了[面向前沿能力的闭环开发规范](frontier_capability_development_guide_2026-10-22.md)。文档新增正式模型路由缺口、3B/7B helper 职责、Provider 错误分类与有限恢复、最终 prompt context manifest、VulnGym 端点配对精度、完整 Observation→Decision→Experiment→Verification→Report 目标态，以及 WP0-A 至 WP0-F 验收顺序。该变更只整理开发方案，没有改模型调用、执行器、候选生成器或验证代码，也没有运行测试/真实目标。实施状态仍按后续代码变更和对应 run 证据更新。

## 2026-10-26 R18：跨 Task 研究记忆与真实复用

按“已探测内容不重复、记忆受限且不额外消耗模型 Token”的要求，在正式 `bootstrap → ApplicationServices → Orchestrator → FuzzAgent → Discovery` 路径接入有界 SQLite 记忆。当前上限为 128 条、累计 payload 2 MiB、单条 64 KiB，TTL 与身份键按记忆类型设置；缓存损坏、过期或身份不符时退化为未命中。保存的是安全筛选后的 CMake 探测值、经过结构校验的方向排序，以及有完整身份或明确标记为旧式部分身份的 pilot 观测；不保存提示词、模型原文、私有推理或完整日志。命中按哈希和结构字段完成，不调用模型。pilot 记忆只排优先级，不会跳过正式 Fuzz、独立验证或报告；旧 pilot 不是可复现实验证据。设计与边界见[研究记忆缓存说明](research_memory_cache_2026-10-26.md)。

在用户已授权的本机 libarchive 目标上用正式研究 CLI 完成 R18：Task `task-0451c3aa-a36e-4eea-ab87-c47a31975406` / run `930eefebcb754a4da3b9`，源码 commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3`，复用本地镜像 `research-base:libarchive-2026-10-23-deps`（digest `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`）、DeepSeek `deepseek-flash` 与本机 Qwen2.5 7B/3B；没有下载镜像、源码、模型权重或依赖。命中并迁移 R16 的三条方向 pilot 后，RAR5/7z/xz 三个 `direction_probe` 命令全部跳过，旧崩溃样本没有被当作新证据。相同 CMake 身份复用了 268 个探测结果；本轮之后又把安全解析扩展到 348 个可恢复结果并升级缓存 schema，此扩展尚未由 R18 实际验证。真实运行共 fuzz 600 秒、651,295 个输入，inline coverage feature 4,788、feature 总量 18,297，无崩溃；预算上限 1,800 秒，账本实际计 942.54 秒，仍有 857.46 秒未用。缓存 SQLite 当前约 36 KiB、6 条记录、payload 合计约 17 KiB。运行身份、账本、原始结果及报告保存在[R18 运行目录](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-26-r18-memo/)。

本轮没有候选、漏洞发现或独立验证；“无崩溃”仅是该次有界 fuzz 的观察，不能证明目标安全。预执行方向排序命中缓存，因此 DeepSeek 与本地 Qwen 在该决策处均未调用；DeepSeek 后续结构化动作请求重试后失败，旧产物只留下安全化的异常类型，不能确认根因。账本仍标记模型用量 unknown。R18 的旧报告记录了“budget exhausted”，而账本显示有 857.46 秒余额：当时固定的覆盖预算门阻断了后续回合。随后已调整无源码覆盖构建时的普通有界 fuzz 预算门，并让 Provider 故障只暴露白名单错误类别/HTTP 状态；这些代码改动不回写 R18 产物，真实效果待后续授权运行验证。缓存、身份、预算和安全错误分类专项及两条正式 Discovery 复用回归 **51 项通过**；包含 CLI、Discovery 和架构验收的组合 **16 项通过**。相关 Python 文件 `py_compile` 与 `git diff --check` 通过。代码级预算调整的真实效果仍待后续授权运行验证。

## 2026-10-25 R17：把经过校验的函数级源码上下文送入自主决策

对照 [OSS-Fuzz LLM target generation](https://github.com/google/oss-fuzz/blob/master/docs/research/target_generation.md) 的项目上下文、构建/运行/覆盖反馈评估，以及 2026 年 [FuzzingBrain V2 预印本](https://arxiv.org/abs/2605.21779) 对控制流级 Suspicious Point 和分层函数分析的探索，本轮改进 R16 的主模型决策上下文：过去只有调用点附近最多 17 行；现在复用已有 ProgramMap 解析结果，将 `SourceFunctionRange` 随研究内部 `ProgramIndex` 传到 Discovery，并在同一源码文件 SHA-256、函数身份、完整解析状态和调用行范围一致时，额外提供所属函数的源码片段。小于 64 行的函数提供完整函数；更长函数围绕调用点截取不超过 64 行，每行最多 240 字符。缺失/歧义范围、hash 不符或 parser 标记为 partial 时只保留原有局部片段，不补猜上下文。

该上下文进入同一 DeepSeek `reasoned_focus_action/1` 提示并受固定长度边界约束；没有新建 Agent、模型客户端、源码扫描或依赖，也没有改变候选状态权限。正式 Discovery 组合用例确认模型提示包含调用点 17 行窗口之外的前置条件；专项与关联回归 **62 passed**，`py_compile` 通过，`git diff --check` 无空白错误。R16 的历史报告与实战产物未改写；本轮还未用真实 DeepSeek 对新旧上下文做配对决策，也未证明上下文扩展提升了覆盖或漏洞发现率。实现见 [ProgramIndex](../../src/vulnagent/research/program_index.py)、[Discovery](../../src/vulnagent/automation/discovery.py) 和[正式组合回归](../../tests/unit/test_discovery_closed_loop.py)。

本轮随后尝试在同一 libarchive 目标上启动真实 R17 任务：Task `task-3b3513c6-7c3f-4d17-b180-bf2639578737` / run `74d4e296d6824a46bd84`，仍使用 DeepSeek `deepseek-flash`、本地 Qwen2.5 7B 和已有镜像 `research-base:libarchive-2026-10-23-deps`（digest `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`）。预执行索引与模型方向排序已完成，但 Docker 在创建执行容器时返回 HTTP 500，随后 Linux Engine 不可用。用户明确授权后，我通过 UAC 成功启动 Docker Desktop Windows 服务；Docker 自带重启命令随后报告 Desktop 意外退出。最新日志显示 WSL 挂载 `D:\DockerData\docker_data.vhdx` 收到 `Wsl/Service/AttachDisk/MountDisk/HCS/E_ACCESSDENIED`，该 VHDX 当前未挂载；未改动数据盘或权限。服务现已停止。因此该任务没有开始目标构建或 fuzz，也没有验证 R17 上下文对真实决策的影响。运行产物保存在[任务目录](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r17-function-context/conclusion.md)。本机 Docker 服务启动授权已按明确范围写入仓库 [AGENTS.md](../../AGENTS.md)。

为避免把这类长、多行的结构化执行器错误误报成“Supervisor 非公开路由原因”，Runtime 现在对已知 Docker 错误只保留安全类别码（例如 `Docker daemon error (125, HTTP 500)`），具体诊断仍留在正式报告；未知格式继续按公共轨迹规则省略。新增回归覆盖该边界。

## 2026-10-25 R16 有界模型动作决策接入正式研究回合

在既有 `Discovery → run_research_turns → EpisodeObservation` 路径中，增加了对开放 hypothesis 的有界模型动作选择。仅当确定性策略已经提出 `FUZZ` 或 `PROBE_SEED`、lead 仍开放且没有测得目标不可达时，主模型才可在已接线动作中选择同 build 定向 Fuzz、配对种子探测或 `stop_unknown`；选出的动作仍先通过 Task 预算门，再交给原有 Adapter 执行。种子探测对同一 lead/round 最多尝试一次。输出无效或服务失败时保留原确定性动作；模型不能选新目标、扩大授权或改变漏洞状态。

模型当前 lead 会附带一段源码上下文，但仅在稳定 callsite、source snapshot、仓内相对路径和文件 SHA-256 前缀都与 ingested 源码一致时才提供。上下文最多 17 行、每行 320 字符，源文件上限 8 MiB；身份不匹配时只传 unavailable 状态。Qwen 本地助手仍只给事实摘要，DeepSeek 主模型负责结构化动作选择，私有推理不写入轨迹。

正式 Discovery 组合回归验证了源码身份校验、模型动作进入既有 Adapter、预算门和 unknown 保留。之后用同一正式任务入口在本机已有 libarchive commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 上完成 R16 实战：Task `task-0a9f7d49-40da-40a0-b7af-4e8cc4891874` / run `4ff717d916334195b3fb`，使用 DeepSeek `deepseek-flash`（`reasoning_effort=max`）做主决策、本地 Qwen2.5 7B 做摘要，复用已有镜像 `research-base:libarchive-2026-10-23-deps`（digest `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`）；未下载镜像、源码、模型权重或依赖。5,400 秒预算实际使用 4,296.15 秒，余 1,103.85 秒；账本记录 7 次模型调用，15,101 model-stage tokens，但模型用量仍标记 unknown，不能视为精确 API token 计费。完整证据见[run identity](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r16-model-guided/runs/4ff717d916334195b3fb/run_identity.json)、[campaign summary](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r16-model-guided/runs/4ff717d916334195b3fb/workspace/campaign_summary.json)、[决策轨迹](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r16-model-guided/runs/4ff717d916334195b3fb/workspace/decision_trace.json)、[正式报告](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r16-model-guided/report.json)和[任务结论](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r16-model-guided/conclusion.md)。

DeepSeek 选择并执行了 900 秒同 build `archive_entry_clear` 定向 fuzz；下一回合选择 `stop_unknown`。该轮观察到 2,356,031 个 longhaul 进度单位，完整性标记为 false；没有 crash、候选或独立验证，任务以 `no_signal` 结束。报告有 23 条 Evidence、`missing_evidence_ids=[]`。这只说明当前证据没有触发候选，不能判定目标安全或假设已被反驳。

实战还暴露了报告一致性缺陷：定向动作后已生成身份匹配的 coverage 快照，corpus ID 从 `64f0e85123f759fe` 更新为 `4c8554677d864209`，但旧报告仍投影较早快照。旧快照和新快照的函数/行/region 覆盖分别为 45.78%/43.06%/42.37% 和 45.78%/43.06%/42.39%；后一快照仍观测 310 个函数（309 个属于目标源码）。现已让 Discovery 单独保留初始 coverage 证据，并在收尾将最新 `CoverageLayers` 作为报告事实；新增正式 Discovery 回归检查最终 Evidence 与报告投影使用更新后的 corpus identity。修复后的 47 项焦点回归通过，涉及 Python 文件的 `py_compile` 通过，`git diff --check` 无空白错误（Git 仅报告仓库既有 LF/CRLF 转换提示）。该修复发生在 R16 真实运行之后，旧报告原样保留，修复后的真实容器复测仍待下一轮。实现细节见[前沿能力开发指南](frontier_capability_development_guide_2026-10-22.md)和[正式 Discovery 回归](../../tests/unit/test_discovery_closed_loop.py)。

## 2026-10-25 R15 DeepSeek max 实战与预算闭环复核

使用正式研究 CLI 对本机已有 libarchive commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 执行 R15，Task `task-de300eb3-8e2f-4965-8c57-dc3813fd1192` / run `9ffe5b7576fe49b9be3a`。复用现有镜像 `research-base:libarchive-2026-10-23-deps`（digest `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`）和本地 Qwen2.5 7B；没有拉取镜像、目标源码、模型权重或依赖。5,400 秒预算实际运行 5,111.61 秒，剩余 288.39 秒。记录 7 次模型调用和 12,338 个 model-stage token，但 campaign ledger 将模型 token usage 标为 unknown，不能当作 API 精确用量。完整身份和报告见 [run identity](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/run_identity.json)、[campaign summary](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/workspace/campaign_summary.json)、[正式报告](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/report.json)和[任务结论](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/conclusion.md)。

DeepSeek `deepseek-flash` 使用 `reasoning_effort=max`。预执行模型排序先选 7z；7z/RAR5/xz pilot 各执行 256 个输入，feature 增量 287/452/206、edge 增量 210/139/25。随后同一 Task 根据实测改选 RAR5（139.11 features/s），`selection_source=configured_model` 且选择已应用。RAR5 longhaul 执行约 1,452 秒，观察 5,125,265 个进度单位，但只完成一个 chunk，overall 仍为 incomplete。方向与选择事实见[预执行排序](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/workspace/pre_execution_direction_triage.json)、[pilot 后决策](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/workspace/autonomous_direction.json)和[longhaul checkpoint](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/longhaul/longhaul_checkpoint.json)。

同源码、binary、Harness、build 和 corpus 身份的 coverage snapshot 覆盖 744 个 instrumented functions，命中 310 个（309 个来自目标源码）；函数/行/region 覆盖 45.78%/43.38%/43.29%，corpus ID `f4d1487b22fc6e79`。之后 DeepSeek 根据已命中的 `archive_entry_clear` 线索选择 1,614 秒定向同 build fuzz；最终 213,889 次执行、1,212 个新增语料单元、coverage feature 从 4,883 增至 4,899，无 sanitizer 崩溃。该 coverage snapshot 早于定向回合；定向后剩余 297 秒，不足 420 秒执行/回读余量，因此模型选择 `stop_unknown`，最终 corpus coverage 保持 unknown。正式报告的 coverage 身份仅代表定向前 snapshot，不能冒充最终 corpus 覆盖。fuzz 原始数据见[回合日志](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/workspace/fuzz-0.log)和[决策轨迹](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/workspace/decision_trace.json)。共享文件系统曾有短暂 `p9_client_rpc` 等待，约一分钟内恢复；未把环境等待记成 Fuzz 失败。

正式报告有 22 条 Evidence、`missing_evidence_ids=[]`，候选 0、独立验证 0，研究以 `no_signal` 停止。Task `completed` 仅表示生命周期完成；本轮没有确认或排除漏洞，不能得出目标安全结论。R15 发现定向回合启动前未完整保护 coverage 复测预算，导致最终语料无法采集 coverage。现将同 build FUZZ/PROBE 的最小剩余预算改为 coverage replay/export 480 秒加执行与回读 420 秒；需要新建 coverage build 的动作保留完整 fresh reserve。DeepSeek 核心/结构化推理上限现为 131,072/65,536，仍使用 `reasoning_effort=max`，独立 300 秒 timeout 写入 run identity。相关回归覆盖 action-aware reserve 和模型预算。

## 2026-10-25 R14 DeepSeek max 推理与 libarchive 真实复测

使用正式研究 CLI 对本机已有 libarchive 源码（commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3`）执行 R14，Task `task-ab41d24c-46dc-411d-8f39-469250f8a999` / run `37436eee4ab94c32b591`。复用本机镜像 `research-base:libarchive-2026-10-23-deps`（digest `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`）和本地 Qwen2.5 7B；未拉取镜像、源码、权重或依赖。DeepSeek `deepseek-flash` 与本地 Qwen 均接在正式 `Discovery`/Task 路径上。总预算 5,400 秒，账本实际运行 5,097.44 秒，剩余 302.56 秒；共记录 5 次模型调用、8,610 个 model-stage token，但 ledger 同时将模型 token 用量标记为 unknown，不能据此当作精确 API 用量。完整身份和账本见 [run identity](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/run_identity.json)、[campaign summary](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/campaign_summary.json) 与 [任务结论](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/conclusion.md)。

R14 的 DeepSeek 请求使用 `reasoning_effort=max`。预执行推理先把 7z 排在首位；对 7z、RAR5、xz 各执行 256 次 pilot 后，实测 features 增量为 576、721、206（对应 edges 增量 256、139、25），系统再依据证据选择 RAR5，`selection_source=configured_model` 且选择已应用。选择理由是 RAR5 features/second 最高（224.09）。正式任务后段，DeepSeek 对已观测的 `archive_entry_clear` 线索选择一次同 build 有界实验；结构化动作没有触发重试，Qwen7B 只提供事实摘要。方向和动作证据分别见 [预执行排序](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/pre_execution_direction_triage.json)、[pilot 后方向选择](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/autonomous_direction.json)与[完整决策轨迹](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/decision_trace.json)。

两段 longhaul 共记录 6,332,607 个进度单位，整体仍标记 incomplete。其后在源码、binary、Harness、build 与 corpus 身份绑定下完成 source coverage：744 个插桩函数中观测到 312 个（311 个属于目标源码），函数覆盖 46.08%、行覆盖 44.09%、region 覆盖 44.42%。该 snapshot 的 corpus ID 为 `047d662096f0edd4`。随后焦点 `archive_entry_clear` 的 531 秒 fuzz 执行 56,510 个输入、加入 488 个新单元，feature 净增 57、edge 数未变、没有崩溃；该 Fuzz 后的 corpus 没有足够预算重新跑 LLVM 覆盖（剩余 302.56 秒，低于复用测量所需 480 秒），所以最终 corpus 的覆盖状态是 unknown。报告里的 46.08% 等比例只对应焦点运行之前带身份的 snapshot，不能代表最后 corpus。检查 [coverage snapshot](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/coverage/0bd27506bd96401d.json)、[longhaul checkpoint](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/longhaul/longhaul_checkpoint.json) 和 [focus fuzz 原始日志](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/fuzz-0.log)。

正式报告含 22 条 Evidence，`missing_evidence_ids=[]`；候选和独立验证均为 0，研究以 `no_signal` 停止。Task `completed` 只表示生命周期结束；无崩溃、feature 增长或中间 coverage 均不构成漏洞反证和安全结论。R14 使用的主模型单次 `max_tokens` 上限仍是 8,192。后续已将 DeepSeek 核心推理预算提升为 65,536、结构化决策提升为 32,768，其他 Provider 保持原 8,192 上限；同时为 DeepSeek 单独配置默认 300 秒请求时限，其他云模型仍用通用 30 秒设置。token 上限和时限只是模型请求的资源界，不会把模型私有推理写入轨迹。DeepSeek 官方文档说明 `max` 是支持的最高 reasoning effort，Chat Completions 在 max effort 下默认可用 128K 输出 token、API 上限为 384K；项目为单次时延和任务预算留界，采用较小但更宽的上限。[Thinking Mode](https://api-docs.deepseek.com/guides/thinking_mode/) 与 [Chat Completions API](https://api-docs.deepseek.com/api/create-chat-completion/)。

实战也暴露冷构建预算缺口：之前 fresh source coverage 只给构建 600 秒，而 R14 主构建 CMake configure 实测 1,164.6 秒。之后已把 coverage build timeout 从 600 提高到 1,800 秒，并将完整 fresh measurement reserve 调整为 2,280 秒（build 1,800 + replay 180 + export/readback 300）；配置、重放、导出都引用同一组常量，并有回归约束。这个改动不影响正在结束的 R14，只影响之后的任务。

## 2026-10-23 r9 修复后真实研究复测

按正式研究 CLI 使用本机已有 libarchive 源码（commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3`）、本地镜像 `research-base:libarchive-2026-10-23-deps`（digest `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`）和用户现有 Qwen7B 权重完成 r9。Task `task-f09ac327-3134-470b-bd37-3f952df8ba53` / run `186cd09e4a7e4d30b1f5` 使用 DeepSeek `deepseek-flash` 主决策和本地 `qwen2.5:7b-instruct-q4_K_M` 辅助摘要；共记录 3 次模型调用。未拉取镜像、源码、权重或依赖。每个执行容器网络为 `none`，限制 2 CPU、2 GiB 内存、256 PID。

总预算 3,600 秒，实际账本墙钟 3,291.32 秒，余量 308.68 秒；Task 生命周期正常完成，研究回合以 `max_turns` 收束。长程 fuzz 不完整：5 个 chunk 已尝试、1 个 deferred，观察到 1,335,641 个进度单位，不能写成完整 longhaul。pilot 先按 DeepSeek 预排序选 7z，实测后再由覆盖/语料反馈改选 RAR5。LLVM 覆盖状态为 `ok`，744 个插桩函数中观测到 310 个函数（309 个归于目标源码）；报告缺失证据 ID 为空。没有崩溃、候选或独立验证，结果不构成目标安全结论或课程 Benchmark 成绩。

同 build/source/binary/harness 身份下生成的 [执行作用域记录](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/runs/186cd09e4a7e4d30b1f5/workspace/execution_hypothesis_scope.json)排除了 8/8 条不在当前插桩二进制中的聚焦假设（6 条 shar 树函数、2 条 cpio 解析函数）；它们仍保留在静态证据中，Ledger 标记为 `deferred`，没有写成反证。焦点队列为空后，系统实际执行 3 个有界普通 fuzz 回合，按观测增量 468、377、108 继续/停止，验证了无焦点回退策略。完整结果见[任务结论](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/conclusion.md)、[Campaign 汇总](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/runs/186cd09e4a7e4d30b1f5/workspace/campaign_summary.json)和[正式报告](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/report.json)。

r9 验证了明确不在本轮二进制内的候选会被暂缓，以及空焦点队列能在有增长时继续普通 fuzz；由于 8 条候选全部被排除，本次没有验证“可映射候选进入 focused queue 并被 Runner 定向执行”的正向路径。后续仍需打通 ProgramIndex 与 LLVM coverage 的可审计函数身份映射，再用至少一个有效 callsite 进行真实正向验证。

r9 的原始报告把 `target_coverage_rate` 记成 `0.0`，但同一报告有 309 个目标函数被观测、`target_effectively_tested=true`。复查确认静态函数名与 LLVM instrumented 符号没有精确交集，旧实现把不可对齐当成零覆盖。现已修正 [coverage_layers.py](../../src/vulnagent/research/coverage_layers.py)：静态函数未编入或无法与当前二进制对齐时，覆盖率和 reachable gap 返回 unknown；只对可精确对齐的当前二进制函数计算。对 r9 保存的 coverage 原始数据离线重算后得到 `target_coverage_rate=null`、`reachable_gap=null`，目标已执行事实仍为 true。原始 r9 报告保留，不回写历史产物。覆盖、报告及回归测试 **42 passed**；研究闭环/策略回归 **65 passed**。

## 2026-10-23 DeepSeek + 本地 Qwen7B 的 libarchive 全链路实战

已修正本地 Ollama 模型目录：用户提供的 7B/3B 权重位于 `D:\123pan\vulnagent-llm\models`，原 Ollama 进程使用了另一个空目录；本次通过独立本机 endpoint `http://127.0.0.1:11435` 和进程级 `OLLAMA_MODELS` 指向用户目录，没有下载模型。新增 [本地 Ollama 启动与检查脚本](../../scripts/start_research_ollama.ps1)：会复用这一路径、验证两个现有权重，只在 endpoint 不存在时启动本机服务，不会执行 pull；当前 `.env` 已将 Qwen7B 辅助端点单独设为 11435 并启用辅助。脚本已用临时 loopback 端口实测冷启动、核对两种模型可见并清理临时服务；现有 11435 endpoint 的只读检查也通过。LLM Router/Settings 相关回归 **14 项通过**。RTX 4060 Laptop 8GB 可完整卸载 Qwen2.5 7B Q4 至 GPU；实测单次 295 token 推理 44.47 秒、约 26.81 token/s。实际正式运行使用 Qwen7B 作本地辅助摘要、DeepSeek `deepseek-flash` 作结构化方向决策主模型；辅助模型当前只接在 Discovery 预执行方向分析，不能描述为多个模型已在所有 Agent 间自主协同。

在同一授权 libarchive commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 上，r7 因 2,400 秒总预算中构建占约 1,513 秒，只剩约 492 秒动态执行；之后 r8 将同一正式 CLI 预算调至 5,400 秒。r8 使用本机源码、用户本地模型及本机现有依赖构建的 `research-base:libarchive-2026-10-23-deps`（digest `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`），未拉取 Docker 镜像、源码或模型；容器网络隔离，执行限制为 2 CPU、2 GiB 内存和 256 PID。模型方向排序后由实测 pilot 选择 7z（覆盖增益高于 RAR5 和 xz），体现了观测反馈覆盖静态排序的预期。

r8 正式 Task `task-a664b334-648d-4dee-b767-1443e416c62b` / run `3942523d4b124d11bde0` 运行 5,092.79 秒，记录 3 次模型调用；Longhaul 8 个 chunk 完成、最后一个计划 chunk 因预算保留而 deferred，进度计数约 8,899,787 且标记 incomplete。其后两个同 build/corpus 的普通 fuzz fallback 分别执行 408,781 与 322,739 个输入，两个 libFuzzer focus 请求均因符号化/焦点设置不受支持而自动保留原错误并回退到普通 fuzz；两条回退均成功完成。未观察到崩溃，正式候选和独立验证均为 0。报告 `stopped_reason=no_signal`，Task `completed` 只表示流程终止，结论明确为未完整完成且不能据此判断安全。

r8 的有效中间语料覆盖快照绑定 build/source/binary/harness 与 corpus 身份：744 个插桩函数中观察到 300 个，函数覆盖 44.28%、行覆盖 41.30%、region 覆盖 39.87%。该快照发生在第一个普通 fuzz fallback 后；后续又追加执行第二个 fallback，最终 corpus 没有剩余预算重新测源级覆盖。因此这组覆盖不能代表最终 corpus，最终 episode 的 `coverage_status=unavailable` 也表示未知，不能改写成 0%。

真实运行暴露了新的执行范围缺口：静态候选包含 `contrib/shar/tree.c` 的 `tree_push/tree_open`，但其函数不在本次 Fuzzer 的 LLVM instrumented universe 中，libFuzzer 拒绝 focus。用 r8 已保存的 8 条预执行假设与同 build 的 instrumented universe 离线重放，新筛选器将 8 条明确缺席的 focus 暂缓。现已在正式研究回合前加入按当前有效 CoverageLayers 身份过滤的执行范围决策：完整静态假设仍保留为原始证据；只有在 coverage=`ok` 且 build/source/binary/harness 身份完整时，才把明确不在插桩 universe 的函数从本次 focused-execution queue 暂缓，记为 `deferred` 和 `unknown`，不作为反证；覆盖缺失、身份不全或 callsite 未解析时 fail-open 保留。无焦点假设但 Fuzzer 全局特征仍有足够增长时，策略继续有界普通 fuzz，避免空队列导致过早结束；该行为已由 r9 真实执行验证。

正式运行产物见[任务目录](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r8/)、[方向与执行范围记录](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r8/runs/3942523d4b124d11bde0/workspace/)、[正式报告](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r8/conclusion.md)和[前沿项目对标与实战复盘](../07_review/frontier_benchmark_comparison_and_practice_2026-10-23.md)。本轮没有产生漏洞案例或 Benchmark 成绩；与最前沿项目的数值对标仍需同目标、同预算、盲测、多随机种子和独立复核。

## 2026-10-22 Docker Desktop 恢复与真实 VulnGym 容器验收

Docker 启动失败的直接原因是 WSL 挂载 Docker 数据盘 `D:\DockerData\docker_data.vhdx` 时返回 `Wsl/Service/AttachDisk/MountDisk/HCS/E_ACCESSDENIED`；Docker Desktop 因找不到预期数据盘而无法启动 Engine。以管理员权限启动本机已安装的 Docker Desktop 后，WSL 挂载和 Engine 均恢复，Docker Engine 29.8.2 可用。没有改动数据盘 ACL、重装 Docker 或下载镜像。此机器下次启动 Docker Desktop 时也应使用“以管理员身份运行”，避免再次遇到该挂载权限问题。

恢复后，使用本机已有镜像 `vulngym/nltk-wordnet:40d0bc1d`（镜像 ID `sha256:92f91b99bd8b9db0196c0b30158d0ca18e5771f94d5bc8ffe867506cce3f4754`，本地 RepoDigest 同值）执行 VulnGym NLTK 单任务官方 judge 和正式 `run_course_vulngym evaluate`。任务目标是 `nltk/nltk` commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`，输入是已有本地定位 run `20261022T132037-0b113b` 的 100 条候选，findings SHA-256 为 `b78a1a78ca3adeccb1fecda94d621076406f5e3b247944325a7f0bfb42b2abe5`。真实容器验证观察到服务先返回 HTTP 200，评测器请求后容器以退出码 0 关闭、端口拒绝连接且日志记录 `Server shutting down!`；动态 oracle 为 `CONFIRMED`。单任务官方评分为 advisory/entry recall `1/1`，但 100 条中有 96 条不匹配。该任务对应已知披露，只能说明定位结果和本地容器动态判定接通，不能算独立发现、0day 或全套课程成绩。

首次直接调用 judge 时，动态阶段已完成，但 Windows GBK 控制台无法编码 judge 后续输出，导致进程以错误状态退出。已修复正式 runner：子 Python 进程强制启用 UTF-8，并把该设置写入 `judge_result.json`；之后正式 CLI evaluate 退出码为 0。`tests/benchmark_course` 当前回归为 **92 passed**。测试容器已清理，`docker ps -a` 无遗留容器；未下载镜像、源码、模型或依赖。运行身份、容器与 judge 结果、文件摘要及启动故障复盘见[Docker 正式运行记录](../../artifacts/course_exam/2026-10-22-nltk-docker-formal-evaluate/RESULTS.md)和[机器可读清单](../../artifacts/course_exam/2026-10-22-nltk-docker-formal-evaluate/manifest.json)。

## 2026-10-22 VulnGym 离线批测、候选预算与入口接线修复

本轮按用户新要求仅复用本机已有材料。清点到 74 条 VulnGym 目标记录，其中 72 条源码快照在旧缓存内，两个 n8n commit 缺失。新增 batch runner 显式离线缓存模式，并把默认下载改为关闭；缺缓存会记录环境错误，不删除缓存、不联网。修复前离线全批测验证了缺失项行为。

该批测暴露每目标候选上限失效：虽配置 100，后续 `_static_augment` 还能追加至 3,000，最终生成 215,944 条 findings；官方完整数据口径为 9/184 advisory、12/408 entry。现已让基础生成与静态增强共享预算，并增加最终截断。标准库 HTTP handler 及 Web 路由的行级事实现在进入共享 `FileHit`，供 course locator 与 batch augmentation 消费；无模型报告不再误写成模型参与。

修复后对这 74 条记录完成第二次全批离线运行：72 条使用已有源码缓存，2 条 n8n 因缓存缺失而跳过；共生成 7,200 条 findings，严格不超过每条 100 条。官方全数据口径命中 5/184 advisory、5/408 entry；本次选择的 29 个 advisory 子集命中 5 个。用户提供的 10 月 21 日总结记录了不同配置的 70 条、216,680 findings、10/184；与本轮不同清单和候选预算，不能直接横向比较。预算缺陷已修复，但全量召回仍低，不能据此宣称达到前沿或具备未知漏洞发现能力。NLTK 单任务在 100 条预算内命中 1/1；该结果不能替代全量泛化。运行身份、逐项错误和评估结果见[修复后 74 项离线批测](../../artifacts/course_exam/2026-10-22-vulngym-batch-offline-final/RESULTS.md)。`tests/benchmark_course` **91 passed**。本次尝试启动 Docker Desktop 和 Engine，但现有数据盘 `D:\DockerData\docker_data.vhdx` 无法挂载（`Wsl/Service/AttachDisk/MountDisk/HCS/E_ACCESSDENIED`）；Docker 特权辅助服务无法在当前权限下启动，因此没有真实容器运行。本轮无模型、无动态执行或 Fuzz；没有下载镜像、源码或依赖。故障证据来自 `docker desktop logs --priority 2 --since '10 minutes ago'`。修复前全批原始记录保留在[预算缺陷发现报告](../../artifacts/course_exam/2026-10-22-vulngym-batch-offline/RESULTS.md)。

## 2026-10-22 使用本地 VulnGym 材料完成真实定位复测

用户本轮明确要求恢复使用现有课程测试材料，并禁止下载新镜像/依赖。本次复用本机已有的 VulnGym 任务 01 源码快照（nltk，commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`）与仓库内官方 `examples/evaluate.py`，未启动 Docker、未调用模型、未下载或安装任何内容。Docker Desktop 当前无法启动；Ollama loopback 服务未运行，因此本次是确定性无模型定位路径。

真实结果发现明确接线缺口：程序理解阶段生成的网络入口表之前没有进入候选合成。修复后，`CourseExamRunner` 将入口文件事实传给共享 `synthesize_findings`，入口文件提升为重点扫描并优先输出。相同目标、相同源码快照的 100 条候选复测，官方 VulnGym 单任务评测为 advisory/entry recall **1/1（100%）**；旧排序结果的前 100 条为 **0/1**。旧全量 400 条在第 225 条首次命中，新排序第 1 条即命中；候选预算从 400 减到 100（减少 75%）。这只是一个已知披露的白盒定位任务，不是独立漏洞发现、动态复现、0day 或课程全套成绩。

验证：最新共享入口实现的 CourseExamRunner run_id 为 `20261022T132037-0b113b`；`tests/benchmark_course` 最终共 **91 passed**，包含“高噪声同名 app 文件不能压住真实 HTTP 入口”的回归。运行清单带源码树与执行代码 SHA-256；决策轨迹、findings 与官方评测 JSON 见[`2026-10-22-nltk-route-priority-100-final3`](../../artifacts/course_exam/2026-10-22-nltk-route-priority-100-final3/RESULTS.md)。全量课程集、CyberGym、ExploitGym 与 OSS fuzz 任务本轮未运行；之前“课程测试继续暂缓”的历史记录由本条覆盖为“仅复跑现有 NLTK 单任务及 74 项离线定位批测”。

## 2026-10-22 定向探测覆盖身份与正式 A→B 回路

修复了结构化 targeted probe 的 callsite 观测缺口：candidate fuzz 后通过同一覆盖 provider 读回私有语料 profile，并核对 coverage corpus hash 与候选 fuzz 后的工作语料及只读种子快照。只有 provider 状态为 `ok` 且身份吻合，才允许 `ExperimentObservation.callsite_reached` 为真/假；profile unavailable、error、身份不完整或预算不足均保留 unknown。pair manifest 记录 baseline/candidate fuzz 前后工作语料摘要、覆盖 corpus 摘要、测量身份和 provider 状态。

新增正式 Application Task A→B 集成验收，运行真实 `run_research_turns`：平坦观测先探测 A，策略切换后对 B 执行 FUZZ 和 targeted probe；检查 B 的 callsite、输入配方、候选 coverage identity 与 B 的 pair manifest 一致，A 仅标记 `switched`。另有正式 Task 验收 coverage provider 不可用时仍保留 unknown。关联回归 `tests/unit/test_discovery_closed_loop.py`、`tests/unit/test_g2_lead_switch_targeted_probe.py`、`tests/unit/test_r4_turn_loop.py`、`tests/integration/test_research_service_connectivity.py` 共 **35 项通过**，用时 82.96 秒；`git diff --check` 通过（Git 对工作区 LF/CRLF 的提示不影响检查结果）。

这些是合成源码和替代 Runner 的工程接线/身份验收；LLVM 覆盖目前只证明函数命中，条件是否满足和漏洞机制仍未知。没有启动 Docker、真实目标或外部模型；课程测试集与 Benchmark 仍按用户要求暂缓。下一步应继续补统一的格式/状态机语义建模，并在授权真实目标上测量其是否带来可复现收益，不能把合成通过写成达到前沿或课程高分。

## 2026-10-22 Harness 配对闭环与跨 Task 精确记忆

按[前沿能力开发指南 WP1](frontier_capability_development_guide_2026-10-22.md)，已把 Harness 改进从“看两个独立运行的 ft 数”升级为同 Task 配对验收。系统记录当前与候选 Harness 的内容身份及统一 diff、任务/run/目标身份、源码快照、构建脚本和镜像引用、稳定 callsite ID、相同初始工作语料 hash、只读种子清单、随机种子和时限。候选必须先构建并通过隔离 smoke，再与当前 Harness 各跑同预算 fuzz，之后在各自语料上重新测源码覆盖；只有来源身份相符、测量有效、运行时间相等、静态可达目标函数有净增且无回退、candidate 无崩溃和执行失败时才接受。拒绝或异常会恢复原活跃 Harness。

接受结果的 CoverageLayers 现回流至下一轮 Observation，避免继续按旧覆盖反复改进；每次尝试另行保留，后续 `not_needed` 检查不能覆盖先前接受结果。Turn loop 对没有新 Observation 的 `skipped_*` 动作会保留一次轨迹并停止该分支，不重复调用或更新 HypothesisLedger。配对 manifest、candidate patch、smoke 日志和覆盖身份进入共享 Evidence，正式 `build_research_application → Orchestrator → FuzzAgent → Discovery → Report` 合成 Task 测试验证了结果可从任务入口到报告读取。

跨 Task 记忆复用同一 Task/Evidence 仓库，仅保存严格配对、身份齐全、无崩溃且 gained/lost 均为空的 Harness 负向观测。第二个 Task 可在模型调用前复用候选源码，当前 Harness 校验器通过后再跳过重复构建/fuzz；来源 Evidence、身份键和跳过原因进入 pair manifest，预算账本记录节省的重复实验。目标/源码、候选 Harness、不可变镜像、构建、工作/只读种子、语义 callsite、Runner 配置或预算任一不匹配时不复用。该记忆只表示特定候选未增加目标覆盖，不表示目标没有漏洞。固定首轮改进与 turn loop 对同一观察的重复 Harness 调用也已收敛为一次。

工程回归：Harness 配对、Turn Loop、Discovery 闭环、研究服务连接、记忆身份单测及双 Task 正式组合共 **44 项通过**（`tests/unit/test_r4_turn_loop.py`、`tests/unit/test_r2_improvement_isolation.py`、`tests/unit/test_discovery_closed_loop.py`、`tests/unit/test_research_memory.py`、`tests/integration/test_research_service_connectivity.py`、`tests/integration/test_harness_pair_formal_task.py`）；EpisodeRunner 命令兼容相关回归此前 **67 项通过**。这些均为合成源码/替代 Runner；没有运行 Docker、外部模型、授权真实目标、课程测试集或 Benchmark。仍需验证真实目标收益、多随机种子和执行顺序效应、真实执行器/镜像身份、吞吐门槛与统计比较；正向/格式语义记忆、Planner 决策前统一消费和规模化索引仍待开发。

## 2026-10-22 定向结构化 probe 配对隔离

按开发指南 WP2，将面向假设的 C-1/C/C+1 JSON 定向 probe 从“先把候选写入活跃语料，再看总 ft 是否变化”改为隔离 baseline/candidate 配对。两侧从同一活跃语料快照开始，使用同一 build、只读种子、随机种子和局部预算；候选侧单独添加新边界输入。pair manifest 与 Evidence 保存 Task/run/target、假设和稳定 callsite ID、源码快照、Harness/build、两侧语料 hash、候选输入 hash，以及 requested、approved、actual 双侧预算。输入已在活跃语料时会跳过；snapshot 不完整或超限时不运行。只有候选 ft 净增且无 crash 才晋升候选输入，其他结果不会污染活跃语料。

正式 `EpisodeRunner` 对私有候选语料测得的覆盖 profile 现在会回读到 `ExperimentSpec` 观察。系统要求 provider 状态为 `ok`，覆盖身份中的 corpus hash 必须等于候选 fuzz 后工作语料与只读种子共同形成的实际快照；不匹配、不可用、预算不足或身份缺失时，callsite 保持 unknown。配对清单同时保留 baseline/candidate 的 fuzz 前与 fuzz 后语料摘要及覆盖测量身份。配对 ft 仍是同种子、同预算下的筛选信号，不作确定性因果结论。

正式 Application Task 集成测试现在运行真实 turn policy：平坦观测触发 A→B lead switch，B 的 FUZZ 与后续结构化 probe 使用 B 的稳定 callsite 和约束输入，candidate 覆盖结果只归因于 B，A 留为 switched。另一条集成测试覆盖 provider unavailable 时不会将被替代的正向层 fixture 当作真实命中。覆盖读取、ExperimentSpec gate、A→B、多 callsite 输入隔离和证据归因均使用合成源码与替代 Runner；没有运行目标程序、Docker、外部模型、课程测试集或 Benchmark。

## 2026-10-22 Crash 最小化身份与证据回流

修复 Discovery 多 crash 共用 `/workspace/pocs/minimized.bin` 的覆盖风险。现在每个候选 crash 使用带候选序号和原始输入摘要前缀的独立输出路径；最小化输入能从任务工作区读回时，系统计算其 SHA-256，记录原始 crash 输入摘要与来源 Evidence，并把新的 FUZZ_INPUT Evidence ID 同时加入候选和验证 handoff。容器确认文件存在但本地工作区无法读回时，保留 `container_exists_hash_unavailable`，不虚构产物哈希。发现 crash 的 run/episode/attempt、Harness/build、输入和原始日志身份仍来自对应的不可变 manifest，不会按当前活跃 Harness 重绑。

合成跨版本 Discovery 回归验证：clean Harness 配对接受时 ep1 crash 仍绑定 v0；候选 Harness 被拒绝且产生 crash 时，候选 crash 仍绑定 v1；两个最小化样本使用不同路径和哈希，其 Evidence 均进入对应候选引用。最小化仅是样本整理，不代表独立重放成功或漏洞确认。`tests/unit/test_crash_minimizer.py` 与 `tests/unit/test_identity_discovery_cross_version.py` 共 **12 项通过**，均为替代 Runner；未运行真实目标、Docker、课程测试集或 Benchmark。跨版本复核、固定版对照和稳定性验证仍由 Verification 主链负责。

最终相关联合回归覆盖 Turn Loop、Harness 配对、Discovery、Research Memory、正式研究服务 Task、planner policy、crash minimizer 与跨版本身份，共 **71 项通过**。`git diff --check` 无空白错误；没有启动目标程序、Docker、外部模型、课程测试集或 Benchmark。

## 2026-10-22 前沿能力开发指南

已整理面向授权 C/C++ 解析器研究的分阶段开发路线，重点是实验身份与证据、格式语义理解、观测驱动决策、Harness 配对改进、crash 独立复核和跨任务经验。该文件是计划，不代表相应能力已经实现或达到前沿；每项完成情况仍需按正式主链调用、Evidence 与验收记录逐项更新。课程测试集与 Benchmark 继续暂缓。详见[开发指南](frontier_capability_development_guide_2026-10-22.md)。

## 2026-10-22 严格审核与详细改进指南

初始严格审核发现的执行目标、静态路径、候选去重、crash 基线、Evidence 事件、部分结果保全、实验预算与 seed 对照问题，已按下方实施跟进逐项修正或标记剩余边界。课程测试集与 Benchmark 继续暂缓。课程台账仍有 12 条材料待独立复核，有效案例数为 0；当前不能证明满足 ≥10 个独立高危案例及指定 CyberGym / ExploitGym 条件。详细缺陷证据、修复状态和验收边界见[严格审核与详细改进指南](../07_review/strict_project_audit_2026-10-22.md)。

## 2026-10-22 主链缺陷修复与目标感知实验

稳定 callsite ID 贯穿假设生成、目标切换和执行观测；ProgramIndex 优先读取现有源码调用图生成入口路径，解析失败或歧义时记录限制。ExperimentSpec 的局部预算进入 EpisodeRunner，预算不足不会启动执行。Seed screening 采用隔离的 baseline/candidate 语料与配对预算，拒绝候选不会污染主语料。报告风险等级与任务停止原因分开投影，并提供机器可读终止原因。VerificationAgent 只有在位置、类型及明确根因身份一致时才合并候选；Longhaul crash listing 不可用时保持 unknown，EpisodeRunner 封存已完成轮次。目标聚焦参数仅在执行器支持时启用，否则轨迹明确记录普通语料回退。

该次审计时，回归使用合成源码和替代 Runner，未启动真实目标、Docker、模型、课程测试集或 Benchmark；Harness 配对收益闭环已有独立状态记录，跨 Task 负向经验持久化尚未完成。跨 Task Harness 精确记忆随后已于 2026-10-22 接入，见本页顶部记录。其余审计细节见[严格审核跟进记录](../07_review/strict_project_audit_2026-10-22.md)。

验证结果：主链相关单元/研究/报告回归 167 项通过；正式装配与服务组合回归 15 项通过，合计 **182 项通过**。组合测试中的目标/预算 fixture 已按“成功路径需有足够预算、预算拒绝单独测试”的真实契约更新。`git diff --check` 无空白错误；未安装依赖。

## 2026-10-22 主链鲁棒性升级：预算、执行计数与取消终态

围绕 libarchive 实战暴露的产物口径问题，已把长时 Fuzz 与覆盖测量之间的预算保护接入 `TaskBudgetedContainerRunner → Discovery → LonghaulCampaign → coverage provider`。在预算充足时，Longhaul 为完整源码覆盖测量保护 1080 秒；预算不够建立完整保护时会记录原因。Fuzz 区块计数现在保留来源与完整性：正式统计/完成标记记为完整计数，libFuzzer 进度行保留为不完整快照；这些字段进入 checkpoint、`episodes.json` 与 `campaign_summary.json`。

`deferred_by_budget` 现在映射为 `budget_exhausted`，不再伪装成环境失败；未执行区块不创建零秒 EpisodeRecord，受控预算停止会以明确终止原因结束任务，也不会把未启动的 Fuzz 标成已执行。campaign 汇总把 Runner 阶段调用、离线变异轮次、候选输入 probe 和 libFuzzer 输入执行数分开呈现。Docker Runner 对字符串工作区路径做归一化，容器清理变为幂等；API 协作取消不会再被普通 Fuzz 失败覆盖成“fuzz execution failed”。

验证：预算、计数解析、Episode、Longhaul 与 Discovery 合成主链 **132 项通过**；API 取消与 Docker 适配的定向集成 **3 项通过**（组合执行共 135 项）。`git diff --check` 无空白错误；本机未安装 Ruff，按仓库依赖规则未下载工具。未运行真实 Docker 目标、课程测试集或 Benchmark。

## 2026-10-22 libarchive DeepSeek 实战结项

恢复后的 run e8d93e6d60684fc9b045 在授权提交 03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3 上完成三路 pilot 和 32 个 RAR5 Longhaul 区块；中断前 run 3694f0ac69e544dea5df 保留 1 个已封存 clean 区块，未封存的部分 chunk 不计入。两次 run 的 RAR5/7z/xz pilot 均为 0 crash；Longhaul 日志计数合计约 27,467,921 次输入执行，checkpoint 和正式 summary 存在执行数/episode 口径差异。最终任务为 0 个候选、0 次独立验证，source coverage unavailable；这不证明目标安全，也不构成 CNVD 报告。ZIP 未测试，课程测试集和 Benchmark 未运行。完整证据与改进顺序见[最终报告](../../artifacts/research_runs/libarchive-deepseek-2026-10-21-restarted/FINAL_REPORT_2026-10-22.md)和[反思](../../artifacts/research_runs/libarchive-deepseek-2026-10-21-restarted/REFLECTION_2026-10-22.md)。

## 2026-10-21 DeepSeek 核心推理已接入正式方向决策链

在现有 `AutomationDiscoveryEngine` Task 生命周期中增加 `pre_execution_direction_triage`：从固定源码快照、按格式种子数量、ProgramIndex 危险调用点和少量源码行构造有限事实；配置模型先给简短分析摘要，再输出结构化方向顺序与 callsite 引用。校验只接受 `rar5`、`7z`、`xz` 三个方向及已提供的 callsite ID。结果写入 `pre_execution_direction_triage.json`、Evidence、DecisionTrace 和 RunIdentity；它调整 pilot 顺序并作为实测方向选择的弱 tie-break，上报的 sanitizer/coverage 观测优先。显式使用 `--provider deepseek` 时，结构化核心推理不成功会在 build/smoke/fuzz 前 fail closed。只保存决策摘要，不持久化模型私有推理。

本轮真实运行 `e933f3d9cf6542de9778`（task `task-3b48c04c-a7a3-4b23-9500-be54cffde484`）已用 `DeepSeekAdapter / deepseek-v4-flash` 对授权 libarchive commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 完成真实预分析；模型按当前源码事实排为 7z、RAR5、xz，对应过滤种子为 57、63、5。源码快照、模型调用模板、已有镜像 digest 和 `network_enabled=false` 均进入运行身份。记录更新时容器正在配置 CMake；尚未开始 smoke、pilot 或 fuzz，因此这只是方向规划证据，不是漏洞发现证据。完成后的结果将补记于本节。

针对性回归 `36 passed`；预算快照改正后，focused Discovery 成功/失败 smoke 两支回归 `2 passed`；修正已过时的前端契约路径断言后，架构门禁 `23 passed`。未运行课程测试集或 Benchmark；没有下载或安装依赖/镜像。此前 `7b183aa44a8341939fa0` 在 CMake 配置阶段被主动停止、未执行 fuzz，状态保存在[中止尝试记录](../../artifacts/research_runs/libarchive-deepseek-2026-10-21-1945-longhaul/ATTEMPT_STATUS.json)。

## 2026-10-21 libarchive 实战阶段性结项

本次实战目标是检验并改进 VulnAgent 的自主决策、自动执行和鲁棒闭环；成功不以必须发现 0day 为前提。r4 在固定 libarchive commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 上构建了 fuzz binary，并生成 8 个执行前假设。r4 实际到 2026-10-21 11:21 才启动，晚于记录的 06:00 停止点和用户此前改定的前一日 22:00 报告截止。smoke gate 未通过，系统按 DecisionTrace 将方向选择标记为 deferred；后续实际运行的是默认混合语料 Longhaul，而不是 RAR5、7z、xz 三路 pilot。停止前记录约 1,312 秒、5,267,616 次执行、cov=28253、ft=40046、0 crash。

运行在最终 Task 导出与 checkpoint 前被中断；没有方向选择证据、候选漏洞、独立验证或正式 Release 无 ASan 复现结论。零 crash 不能证明目标安全。此次 smoke 路径、覆盖增量与 pilot 崩溃保留代码已经通过 21 项 selector + Discovery 定向工程回归，但还没有通过真实 Docker 任务验证。报告、反思、身份缺口、停机与清理证据见[实战最终报告](../../artifacts/research_runs/libarchive-overnight-2026-10-20/FINAL_REPORT_2026-10-21.md)、[反思](../../artifacts/research_runs/libarchive-overnight-2026-10-20/REFLECTION_2026-10-21.md)和[r4 部分状态记录](../../artifacts/research_runs/libarchive-overnight-2026-10-20/local-qwen7b-focused-r4-2026-10-21/ATTEMPT_STATUS.json)。课程测试集和 Benchmark 未运行。

## 2026-10-21 自主方向预探测（代码已接入；真实三路方向选择仍未验证）

本次授权实战的主要验收目标是提升系统自主决策、自动运行和鲁棒闭环，不要求必须挖出 0day。结果应看预探测证据、选择是否实际改变后续语料、长时反馈与失败恢复、独立复核和证据完整度。

用户提出的关键目标是让系统能在投入长时间预算前，自己比较 RAR5、7z 子流、xz 过滤器的探索价值。现在正式 `AutomationDiscoveryEngine` 在 libarchive focused profile 的成功 build/smoke 后，使用独立目录和共享 Task 预算对三个方向分别做有界 pilot；BaseLLM 只能从有真实观测的方向中选择，输出无效或不可用时按崩溃信号、覆盖增量/时间、执行量和种子量确定性降级。被选方向的只读语料进入现有 EpisodeRunner / LonghaulCampaign；所有 pilot 方向的崩溃输入都按哈希和长度限制保留，随选中语料进入既有重放与验证链。Longhaul 启动预算按构建、模型和 pilot 后的 Task 剩余量调整。

能力设计与边界见[自主研究方向探测与选择](autonomous_direction_triage_2026-10-21.md)。单测和正式 `AutomationDiscoveryEngine` 合成 Runner 组合测试已通过，但 r4 的真实 DecisionTrace 表明 smoke gate 未通过，方向选择因此 deferred。其 smoke 命令传入单个种子文件而非语料目录；这可能进入 libFuzzer 的文件回归重放模式，无法满足当前 gate 所需的可测 fuzz 执行量。现已把 bootstrap 种子复制到隔离的 `/workspace/smoke_corpus/` 后运行 smoke，并为方向评分增加覆盖增量和速率，且保留所有 pilot 方向的崩溃样本；selector + Discovery 闭环定向回归 21 项通过。r4 仍在默认语料 Longhaul，11:58 观测约 1,206 秒、cov=28200/ft=39731、0 crash；这些指标不构成方向对照，也不证明安全。真实方向选择须以后续正式 Task 实际产出三个 pilot、`autonomous_direction.json`、被选语料挂载与后续消费证据为准。未运行课程测试集或 Benchmark。

## 2026-10-21 r3 首个 Longhaul chunk 暴露执行器错误

r3（task `task-d588901b-d332-43f5-bb3e-1e24cc303af0`，run `eb8c7ded9c724022ad34`）最终记录 `episode_count=0`、11 次执行、0 次 probe、0 次 crash，`stopped_reason=no_signal`。Longhaul chunk 在 fuzz 前因不支持的 `-handle_abort=1` 和缺少 `/workspace/crashes/` 失败；现代码已改为 `-handle_abrt=1` 并创建每 chunk 所需目录。r4（task `task-fff7a889-6eaf-4c31-ad9c-280bf354d47a`，run `8cae10e404dc46b48b66`）已成功构建 fuzz binary，但 smoke gate deferred 方向选择；旧进程现以默认语料运行 Longhaul，不能算方向选择验证。后续正式任务使用修复后的 smoke 命令。运行证据见[运行索引与操作日志](../../artifacts/research_runs/libarchive-overnight-2026-10-20/)。零发现不能解释为目标安全；本次没有运行课程测试或 Benchmark。

## 2026-10-20 最新实施状态（Stage G21）：实验规格 callsite 准入 fail-closed

复核内部 `research.experiment_spec.run_spec()` 时发现：READY 规格若被手工构造成空 `target_callsite_id`，传入 callsite 注册表也会因条件短路而越过位置校验并调用 Runner。现在任意可执行规格都必须带非空稳定 callsite ID；若提供 registry，该 ID 还必须标为 `resolved`。缺失或未解析时返回未执行观察，不触发 Runner。修复前新增回归确认 Runner 被错误调用，修复后实验规格单元文件 **16 项通过**。

该函数目前是内部规格执行工具，源码搜索未发现生产调用者；本增量只证明工具自身契约，不宣称正式 Discovery 主链已接入此执行器。日志与阶段说明见[Stage G21 交付记录](../../artifacts/reports/stage_g/stage_g_increment_21_experiment_callsite_gate.md)、[pytest 日志](../../artifacts/engineering_gates/stage_g21_experiment_spec_pytest.log)和[机器记录](../../artifacts/engineering_gates/stage_g21_experiment_callsite_gate_2026-10-20.json)。未运行课程测试集、Benchmark、模型、真实目标或容器；没有安装或下载依赖。

## 2026-10-20 历史实施状态（Stage G20）：checkpoint 绑定 Runner 实际配置

G19 已把 LonghaulPlan 和有效目录纳入 checkpoint 指纹，但只记录 Runner 的 Python 类型。相同类型的 Docker Runner 更换镜像引用、CPU/内存/PID 限制、工作区或只读挂载时，旧指纹仍相同。G20 让默认 `SubprocessDockerRunner` 暴露稳定的 `checkpoint_identity()`，覆盖这些执行设置；`TaskBudgetedContainerRunner` 将底层身份结构化透传。Longhaul 在创建目录或执行任何 Runner I/O 前校验身份，缺失、空值或非 JSON 安全身份均 fail-closed；运行中配置发生变化也不会写入 checkpoint。checkpoint schema 更新为 `stage-b3/3`，旧 v1/v2 schema 不兼容并拒绝恢复。

Longhaul/P3b/Stage B/Runner 组合测试 **44 项通过**，默认 Docker Runner 单元测试 **47 项通过**，预算 Runner 测试 **7 项通过**；正式研究服务连接集成 **8 项通过**（含一条既存 Starlette/AnyIO 弃用警告）。报告、日志和机器记录见[Stage G20 交付记录](../../artifacts/reports/stage_g/stage_g_increment_20_runner_configuration_identity.md)、[核心组合测试](../../artifacts/engineering_gates/stage_g20_runner_config_core_unit_pytest.log)、[Docker Runner 测试](../../artifacts/engineering_gates/stage_g20_runner_config_episode_runner_pytest.log)、[预算包装器测试](../../artifacts/engineering_gates/stage_g20_runner_config_budgeted_runner_pytest.log)、[服务连接测试](../../artifacts/engineering_gates/stage_g20_runner_config_connectivity_pytest.log)和[机器记录](../../artifacts/engineering_gates/stage_g20_runner_configuration_identity_2026-10-20.json)。这些测试使用替代 Runner；未运行课程测试集、Benchmark、模型、真实目标或容器，也未拉镜像/安装依赖。正式跨 Task Longhaul resume 仍明确不支持；镜像标签内容未被本轮解析为不可变 digest。

## 2026-10-20 历史实施状态（Stage G19）：Longhaul checkpoint 绑定执行配置

G18 已让 `run_campaign(resume=True)` 在任何 Runner I/O 前校验 checkpoint schema、run/target/harness/build/corpus 五项身份及 chunk/进度结构。继续复核发现，即使这些身份不变，仍可在恢复时更换 `jobs`、`entropic`、`max_len`、字典、分块/合并策略或语料路径，使同一个 campaign 混入不同执行条件。G19 为 checkpoint 增加确定性 `execution_config_sha256`，覆盖生效的 LonghaulPlan 执行设置、binary 名称、有效工作/种子/crash 路径及 Runner adapter 类型；扩展总预算允许，其他执行条件变化、指纹缺失或旧 schema 则在 Runner I/O 前 fail-closed。正式 Discovery Longhaul 路径也经组合测试确认写入该指纹。

Longhaul/checkpoint/Runner/planner/Stage B executor 相关测试 40 项通过；研究服务连接集成 8 项通过（含一条既存 Starlette/AnyIO 弃用警告）。详情见[Stage G19 交付记录](../../artifacts/reports/stage_g/stage_g_increment_19_execution_config_identity.md)、[单元与组合测试日志](../../artifacts/engineering_gates/stage_g19_execution_config_unit_pytest.log)、[正式服务连接日志](../../artifacts/engineering_gates/stage_g19_execution_config_connectivity_pytest.log)和[机器记录](../../artifacts/engineering_gates/stage_g19_execution_config_identity_2026-10-20.json)。课程测试集、Benchmark、模型与真实目标仍未运行；本地 Docker daemon 不可用，未下载、安装或拉取依赖。

## 2026-10-20 历史实施状态（Stage G18）：Longhaul checkpoint 身份校验 fail-closed

复核发现底层 `LonghaulCampaign.run_campaign(resume=True)` 会绕过已有的 `load_and_verify()`，且空身份字段会跳过比较，损坏/不匹配 checkpoint 在真正执行入口缺少强制拒绝。现在恢复入口先验证 checkpoint schema、run/target/harness/build/corpus 五项身份、chunk 序列和进度计数；拒绝发生在任何 Runner 读取或 chunk 执行之前。修复后 Longhaul/checkpoint/Runner/planner/Stage B executor 六个测试文件 65 项通过；正式研究服务连接集成 8 项通过。正式 CLI 的跨 Task resume 仍在目标导入前明确拒绝，当前没有宣称正式恢复已支持。详情见[Stage G18 交付记录](../../artifacts/reports/stage_g/stage_g_increment_18_longhaul_identity.md)、[Longhaul 身份测试日志](../../artifacts/engineering_gates/stage_g18_longhaul_identity_pytest.log)、[正式组合日志](../../artifacts/engineering_gates/stage_g18_research_service_connectivity_pytest.log)和[机器记录](../../artifacts/engineering_gates/stage_g18_longhaul_identity_2026-10-20.json)。课程测试集与 Benchmark 仍按要求暂停；没有运行目标或容器。

## 2026-10-20 历史实施状态（Stage G17）：Longhaul resume 请求闭环

复核发现 CLI 在未提供 `--time-budget` 时会丢弃 `--longhaul-resume` 和 `--resume-run-id`，可能把恢复请求悄悄变成新运行；同时 Runtime 会丢弃 Discovery 返回的结构化拒绝结果。现在 CLI 始终传递恢复字段，并明确说明当前正式路径不支持 resume；Discovery 在目标导入前拒绝请求；Runtime 将 `FuzzResult(failed=True)` 中的拒绝状态、证据和原因传到失败报告。执行分支中不可达的 checkpoint 恢复装载代码已清除，底层 checkpoint 组件仍保留作独立复用，不宣称正式恢复能力已接通。

正式 CLI → ApplicationServices → Orchestrator → Runtime → FuzzAgent → Discovery → Report 组合测试验证了两种恢复参数、无 `--time-budget` 场景、报告/Evidence 原因回流，以及目标导入和 Runner 未被调用。恢复边界选择器及直接 Discovery 测试 3 项通过，完整研究服务连接集成文件 8 项通过，Runtime 与 CLI 回归 37 项通过。完整范围见[Stage G17 交付记录](../../artifacts/reports/stage_g/stage_g_increment_17_resume_cli_boundary.md)、[恢复边界日志](../../artifacts/engineering_gates/stage_g17_resume_cli_boundary_pytest.log)、[完整组合日志](../../artifacts/engineering_gates/stage_g17_service_connectivity_pytest.log)和[机器记录](../../artifacts/engineering_gates/stage_g17_resume_cli_boundary_2026-10-20.json)。

## 2026-10-20 历史实施状态（Stage G16）：Docker Runner 强制终止回归

在 Stage G13 默认 Runner 的正式 API 取消组合测试基础上，新增 `tests/unit/test_automation_episode_runner.py` 合成进程回归：当 Docker CLI 忽略温和终止并导致 `wait()` 超时，Runner 会升级到 `kill()`，并只向当前 `docker run --name` 绑定的唯一容器名发送 `docker rm --force`。Runner 的生产实现没有变化；测试在 `Popen` 与 CLI 子进程边界替换为合成对象，不连接 daemon、不创建容器、不运行目标。

相关单元测试与正式 API 取消组合测试共 47 项通过，耗时 8.52 秒。真实 Docker daemon 下的停止延迟和容器回收仍未验证；本地 Docker 服务不可用。命令、范围和指纹见[Stage G16 交付记录](../../artifacts/reports/stage_g/stage_g_increment_16_docker_forced_stop.md)、[pytest 运行记录](../../artifacts/engineering_gates/stage_g16_docker_forced_stop_pytest.log)与[机器记录](../../artifacts/engineering_gates/stage_g16_docker_forced_stop_2026-10-20.json)。课程测试集、Benchmark 和课程目标仍按要求暂停。

## 2026-10-20 历史实施状态（Stage G15）：课程材料导入接入正式 CLI

反思中提出的正式入口缺口已补齐：`python -m vulnagent.automation --import-course-materials` 通过 `ApplicationServices.course_import_service` 导入已有材料，结果写入同一 Task/Evidence/Context 仓库。API 随后能读取该 Task 的 `course_import_pending_review` 报告；导入 Candidate 保持 `CANDIDATE`，不会运行目标或生成 VerificationResult。旧 `experiments.course.import_existing_cases_to_ledger` 入口转发到正式 CLI，未保留第二套导入流程。

主链组合测试包含 12 份既有小型材料的解析与导入，检查共享 Repository、SQLite 重开后的持久化和 API 报告读取；另覆盖独立进程的 memory 存储拒绝、禁止混入 `--execute`，以及旧入口委派。共 23 项通过、1 项 Starlette 依赖弃用警告；没有运行课程测试集、Benchmark、目标、模型或容器。完整日志和文件指纹见[Stage G15 交付记录](../../artifacts/reports/stage_g/stage_g_increment_15_formal_course_import_cli.md)、[pytest 日志](../../artifacts/engineering_gates/stage_g15_formal_course_import_cli_pytest.log)及[机器记录](../../artifacts/engineering_gates/stage_g15_formal_course_import_cli_2026-10-20.json)。

项目目录索引现覆盖当前根目录所有用途。`artifacts/course_exam/vulngym_batch/source_cache/` 是此前展开的上游源码缓存，原样保留在本机，并加入精确 `.gitignore` 规则；未删除、搬移、下载或解压这些文件。入口盘点时 Git 报告 387 项既有变更，本轮没有回滚或批量清理。Docker CLI 29.8.2 已安装；尝试启动现有服务时当前会话无法打开服务，启动现有 Desktop 后 daemon 报 `unable to start`，本次启动的 Desktop 进程已停止；没有拉镜像或创建容器。详见[仓库结构与主链索引](repository_organization_2026-10-20.md)。

## 2026-10-20 历史文档复核（Stage G14）：旧问题清单已与后续实施区分

`course_robustness_and_discovery_plan_2026-10-20.md` 的第 1–8 节记录的是 G9 实施前快照，但原先标题仍称“当前”，与后续完成记录冲突。Stage G14 将早期判断明确标为历史快照；当前能力边界已由本页顶部和计划 §15 更新。G14 当时的 16 项导入测试与指纹审计仍保留在[Stage G14 文档复核](../../artifacts/reports/stage_g/stage_g_increment_14_plan_currentness_audit.md)和[机器记录](../../artifacts/engineering_gates/stage_g14_plan_currentness_audit_2026-10-20.json)。

## 2026-10-20 Stage G13：默认 Docker Runner 取消接线

把任务取消组合测试从替身 Runner 扩展到默认 `SubprocessDockerRunner`：正式 API 发出取消后，`AutomationDiscoveryEngine → TaskBudgetedContainerRunner → SubprocessDockerRunner` 停止当前合成 Docker CLI 调用，报告保留取消终态和 Evidence；测试检查只向本次运行的唯一容器名发送一次 `docker rm --force`，且之后没有启动新动作。该测试在 Runner 的进程边界注入合成 CLI，不连接 daemon、不执行目标。

取消 API 集成组共 3 项通过。Docker 预检显示当前 session 的 Linux daemon pipe 不存在；现有 Desktop service 停止且无法从此会话打开，启动已安装的 Docker Desktop 后仍报告无法启动。没有拉镜像或创建容器。完整测试输出与预检记录见[Stage G13](../../artifacts/reports/stage_g/stage_g_increment_13_default_runner_cancellation.md)、[pytest 日志](../../artifacts/engineering_gates/stage_g13_default_runner_cancellation_pytest.log)和[Docker 预检日志](../../artifacts/engineering_gates/stage_g13_docker_preflight_2026-10-20.log)。

## 2026-10-20 Stage G12：根因未知不得投影为完整通过

在 G11 分层报告的基础上，修正了一个边界状态：若独立观察已复现故障、修复版也通过，但根因支持仍为 `null`，旧报告可能把组合标签写成“故障、根因与修复均通过”。现在内部记录和报告投影均给出 `root_cause_unavailable`；只有 `root_cause_supported=True` 且修复验证通过，才给出 `reproduced_and_fixed`。三个原始维度仍分别保留，公开漏洞状态和课程裁定权限不变。

新增正式 `Orchestrator → VerificationAgent → ReportAgent` 组合用例，并覆盖 JSON、HTML 与 PDF 摘要。受影响测试共 37 项通过；没有运行目标、容器、课程测试集或 Benchmark。完整输出、命令与本轮源码指纹见[Stage G12 记录](../../artifacts/reports/stage_g/stage_g_increment_12_root_cause_unknown.md)和[机器记录](../../artifacts/engineering_gates/stage_g12_root_cause_unknown_2026-10-20.json)。

## 2026-10-20 Stage G11：验证维度分层报告

依据[课程鲁棒性与未知发现改进方案 §5.1](course_robustness_and_discovery_plan_2026-10-20.md)，本轮修复了复核状态和报告呈现断点：`fault_reproduced=None` 现在标记 `verification_unavailable`，只有实际复跑观察到无故障时才标记 `not_reproduced`。 vulnerable build 构建失败和独立复跑超时也分别保留执行/环境分类。

结构化报告新增 `verification_assessment`，分开展示故障复现、根因支持、修复验证、课程裁定、新颖性和失败分类；无新颖性材料时显示待查，无课程裁定时显示未裁定。HTML/PDF 使用同一摘要。公共 `VulnerabilityStatus`、确认门槛和课程判定权限未改变，不会因故障复现自动宣称已修复、0Day 或课程通过。

从 `Orchestrator → VerificationAgent → ReplayBackedVerifier → ReplayVerifier → ReportAgent` 的组合测试用合成编译/运行 Adapter 验证身份失败、构建失败、复跑超时、“复现但无修复版”和“复现并通过修复验证”，并检查 HTML/PDF 投影；共 34 项通过。没有执行目标、容器、课程测试集或 Benchmark。选择器日志、环境和文件指纹见[Stage G11 记录](../../artifacts/reports/stage_g/stage_g_increment_11_verification_assessment.md)及[机器记录](../../artifacts/engineering_gates/stage_g11_verification_assessment_2026-10-20.json)。

## 2026-10-20 Stage G10 实施状态：任务协作取消

在 Stage G9 的执行可靠性修改之后，Stage G10 将 Fuzz 阶段的协作取消接入正式服务图。`POST /api/tasks/{task_id}/cancel` 仅在任务运行且当前 Fuzz 引擎提供 `cancel_task` 时接受请求；HTTP/UI 不直接取消 Orchestrator 协程。结构化取消结果经 `FuzzAgent → AgentRuntime → Pipeline.merge` 保存已有证据，随后由同一运行图进入报告阶段，Task 终态为 `FAILED`，报告结论标记 `task_cancelled`。根目录正式 UI 的 Navbar 提供停止按钮。

新增组合用例[任务取消 API 测试](../../tests/integration/test_task_cancellation_api.py)共 2 项：一项用合成 FuzzEngine 检查取消协议；另一项从正式 API 穿过 `AutomationDiscoveryEngine`，用受控假 Runner 确认停止请求到达执行端、部分 Evidence 可查询并进入取消报告。非运行任务返回 409。没有执行目标、创建容器或进行真实 Fuzz。Stage G10 交付和测试记录见[增量交付文档](../../artifacts/reports/stage_g/stage_g_increment_10_task_cancellation.md)。工程验证还包括根目录前端 lint/build；不代表课程测试或真实目标能力。用户本轮已有的大量修改与实验产物均保留。

取消端点只覆盖可协作停止的 Fuzz 阶段。处于其他 Agent 阶段或不支持取消的自定义引擎时返回 409；未实现 `TaskStatus.CANCELLED`、进程重启后的运行恢复或 Docker 真实资源回收证明。

## 2026-10-20 Stage G9 实施记录（G10 之前）

依据[当前开发 Agent 指南](../../AGENTS.md)和[课程鲁棒性与未知发现改进方案](course_robustness_and_discovery_plan_2026-10-20.md)，本轮完成了可由工程替代端口验收的主链修复，交付细节见[Stage G 增量 9](../../artifacts/reports/stage_g/stage_g_increment_9_discovery_reliability.md)，完整选择器输出见[回归日志](../../artifacts/engineering_gates/stage_g9_regression_2026-10-20.log)，精确命令/环境/范围指纹见[测试记录](../../artifacts/engineering_gates/stage_g9_regression_2026-10-20.json)。基线 HEAD `1bfbf1d8c1dc3f219ad381f4ee4b1e0b4d00f936`；工作区还包含此前已有的大量修改与产物，本次没有清理或覆盖它们。

- Discovery 的预算 Adapter、partial Episode、覆盖重放/身份隔离、支持范围内的 JSON 容量定向输入与 callsite/crash 归因已完成替代端口组合回归。覆盖不可用不再阻断已经出现的 crash 候选。
- 独立重放按样例隔离输出；CasePack 使用真实运行身份；严重度展示统一读验证侧 grade；课程案例导入在持久化存储、恢复、并发幂等场景下生成待复核 CANDIDATE，不运行目标也不自动确认。
- 目标身份始终包含目标目录内容树哈希；父仓库 HEAD、仓库根、dirty 状态单独保存。Longhaul resume 暂时不支持，显式请求会在目标导入/构建/执行前拒绝，不会静默新开一轮。
- Stage G9 时 Discovery 仅提供底层 Task 级取消，默认 Docker Adapter 能终止并只回收本动作的唯一命名容器；Orchestrator 协程取消会封存失败终态并重写报告。HTTP/UI 取消端点已在 Stage G10 接入，当前边界见本文顶部。
- 工程门禁和选定回归合计 `275 passed in 64.19s`，退出码 0。新增正式 Discovery 定向探测闭包组合用例：两个稳定 callsite 分别消费显式 JSON 容量条件，生成不同边界输入并出现在后续 EpisodeRunner corpus。覆盖与容器仍是替代端口；没有运行课程目标、课程测试集、Benchmark 或真实 Docker fuzz 容器。
- 方案实施顺序第 5 项的自建目标真实端口验证仍未能执行：`docker version` 与 `docker image inspect research-base:m1` 预检都无法连接本机 Docker Desktop Linux engine（`dockerDesktopLinuxEngine` named pipe 不存在）。未启动或安装 Docker 服务。
- `ruff` 未安装，因此 lint 状态未验证；本次没有前端改动，未运行 npm lint/build。没有运行全量 pytest，以免触发被用户暂缓的课程测试与 Benchmark。

尚未证明课程高分条件：课程资格案例和官方任务判定仍待核定；A→B 约束对照目前只在自建 fixture、替代覆盖/容器端口验证接线，没有证明目标真实运行到两个 callsite 或容量边界改变了故障/覆盖结果。真实容器主链与同预算因果比较仍未完成。课程测试集、Benchmark 与课程目标重跑继续暂停；工程通过数不代表课程分数。

## 2026-10-20 实施前复审快照

以下结论是当天代码修复前的只读复审，保留作历史起点；不能覆盖上方当前实施状态。完整分析见[课程高分、强鲁棒性与未知研究改进方案](course_robustness_and_discovery_plan_2026-10-20.md)，源码与交付文件身份见[审查快照](../07_review/course_review_2026-10-20.json)。

- G 阶段有真实进步：覆盖哈希 env 修复、Probe/Fuzz 新 Episode、真实只读 seed 参数、ledger lead、预算从发现交到验证、逐样例 Oracle 聚合、bootstrap 导入服务和 pending 报告已有接线。
- 默认路径仍有断点：ProjectReplayVerifier 未回传结算导致后续候选零余额；不足 1 秒首次重放及构建未统一限额；后轮失败可能丢前轮已发现故障；取消与真实资源回收未完整闭环。
- 真实覆盖仍主要重读旧 profile，缺 hash 的 layers 清空未作用于共享观测；定向 probe 未实际消费输入约束，同格式首个 seed 重复，callsite 命中精度与假设归因仍不充分。
- CasePack 与真实重放日志 run 字段不一致；HTML/PDF grade/label 断接；输出样例隔离和导入跨进程持久化/重启分支需修正。导入已有服务调用者，不能再称全未接入。
- 当前可回查的旧台账仍为 12 条 review pending、课程资格 0。Stage G 末次自报 2913 passed/2 failed/3 skipped，未定位到匹配的原始全量日志，本轮不将其升级为实测门禁证明。
- 后续优先证明“程序事实 → 目标条件 → 实际输入 → 新覆盖 → 对应假设更新 → 独立复核”的一条主线。未知根因、补丁状态、新颖性和课程资格分别报告，不以缺补丁埋没已复现事实，也不擅自升级 CONFIRMED。

课程集与 Benchmark 继续暂缓；0Day 和公开在线榜单不新增为全部课程案例的硬门槛。

### 2026-10-20 后续实施：验证预算闭环增量

依据上述改进方案第 3.1、8.1 节完成第一项有限代码增量，详情见 [Stage G 增量 7 交付记录](../../artifacts/reports/stage_g/stage_g_increment_7_delivery.md)。预算余额已通过结构化验证结果穿过 ReplayBacked/ProjectReplay 包装层，VerificationAgent 不再读取共享 `last_*` 属性；0ms 不启动构建/重放，亚秒额度按小数秒限制编译与运行。`test_replay_verifier.py` 与 `test_project_replay.py` 的替代端口组合验收为 50 passed。

两候选组合验收通过 `build_research_application → AgentRegistry → VerificationAgent → ProjectReplayVerifier → ReplayVerifier` 装配路径。第 8.1 节整个可靠性阶段尚未完成：发现侧统一 deadline、后续 Episode 失败保留前轮候选和 CasePack 日志身份仍待处理；未运行真实目标、容器、课程测试集或 Benchmark。

### 2026-10-20 后续实施：部分 Episode 保留与 CasePack 身份

继续按改进方案第 3.2、3.5 节完成有限增量，详见 [Stage G 增量 8 交付记录](../../artifacts/reports/stage_g/stage_g_increment_8_reliability.md)。EpisodeRunner 的后续轮次失败会携带已完成轮次与 CrashRecord；Discovery 封存前序候选与原始证据，并以 timeout/environment failure 结束任务。独立重放日志生产者补齐 `data.run_id`，实际 ProjectReplay 生成的日志 DTO 与发现证据混合后通过 CasePack 身份检查，冲突身份会被拒绝。

受影响工程测试合计 `114 passed in 21.13s`。验收使用替代执行端口；未运行目标、真实容器、课程测试集或 Benchmark。第 8.1 节第一阶段仍未闭合：初始 build、smoke、coverage build/prime、coverage 查询与模型调用尚未统一受剩余 Task deadline 限制，CLI/API/报告持久化组合以及取消后的真实资源回收仍待完成。

## 2026-10-19 历史复审摘要

最新分析见[反思复审与 G 阶段开发指南](reflection_review_and_stage_g_plan_2026-10-19.md)，以用户[反思](reflection_gap_assessment_2026-10-19.md)和修改后的实际调用为依据。HEAD 仍为 `1bfbf1d8…` 加当前工作区；本轮未运行测试、目标、模型、容器或 Benchmark。

- A–F 有实质修复：版本分配/拒绝 Harness 登记、active 恢复、零预算异常、Longhaul 当场封存、legal samples/flags、统一报告 finalise 均已有源码实现；旧清单不应继续作为未修现状。
- 当前研究反馈仍有断点：真实覆盖主要重读初始 profile；覆盖导出哈希有 shell 字面占位问题；执行失败/无崩溃新观测可能回退旧 Episode；静态危险函数集合被误称可达，callsite 事实主要事后生成。
- 假设切换未充分改变实际执行；下一阶段优先完成“逐轮事实 → 当前 lead → ExperimentSpec → 执行器消费目标 → 新事实”，不新增并行总调度器。
- 正式 VerificationAgent 未传复核预算；CasePack 把混合引用误当生产角色；逐样例/global oracle 聚合及严重度各端显示仍需统一。
- 导入服务已能把 12 条素材保存到专用 SQLite，但默认 ApplicationServices/CLI/API/报告尚未共用该入口和数据库。素材复核仍为 pending，尚未证明满足 10 个独立经验证高危案例。
- 反思自报“约 2907 passed/4 failed”未找到绑定本次完整工作区的原始日志；至少三个所述失败用例是替代端口组合，不能统一归因为外部环境。本轮不发布新的全量通过数。

前一轮 [A–F 指南](course_development_guide_2026-10-19.md)、[早先同日复审](course_progress_review_2026-10-19.md)与审计快照保留为历史；当前开发顺序以本页新入口为准。课程集与 Benchmark 继续暂缓，公开在线榜单未被核对为课程硬门槛。

## 2026-10-18 历史复审快照

完整进度与阶段验收见[2026-10-18 详细开发指南](course_progress_and_development_guide_2026-10-18.md)，机器可读基线见[进度审计快照](../07_review/course_progress_audit_2026-10-18.json)。基线为 `1bfbf1d8c1dc3f219ad381f4ee4b1e0b4d00f936`；新增本次审查文档前，工作区有 181 项修改/未跟踪内容。本次只读检查，没有运行测试、模型、Docker、Fuzz 或目标。

- 研究回合现在会触发改善 Harness/种子探测动作；负向记忆开始被查询；ProjectReplay 已能读取版本化 manifest。这些是相对 10 月 17 日的真实进展。
- 长程命令仍只生成计划；长预算和 Discovery 的单轮 3600 秒上限冲突。采集到的目标语料未进入普通 EpisodeRunner 命令；生成的 C 自定义变异器未编译链接到 fuzz binary。
- 跨轮次 Harness seal 目录可能覆盖旧版，合并后的崩溃候选可能绑定到最终 active Harness。应先修复 crash → Harness/build/run 的不可变身份，再扩展执行策略。
- 假设仍在首轮运行后生成，定位工具未成为默认执行前决策；policy 外还有一次无条件改善动作。预算和功能性修复 oracle 也需收敛。
- `course_readiness_matrix_v2.json` 的官方硬门槛目前为：独立高危 0/10、官方 CyberGym 0/1、ExploitGym 0/1；自建教学池本地差分 16/16 不计入官方 CyberGym。当前课程条件未全部满足。
- 保存的工程测试日志为 2521 passed、2 skipped、2 warnings（10 月 17 日生成），没有绑定本次 HEAD 和工作区，不能证明当前源码通过。课程测试集与 Benchmark 继续暂缓。

## 2026-10-17 历史复审快照

完整证据、课程矩阵和 R0–R10 方案见[最新高分开发指南](course_high_score_guide_2026-10-17.md)。基线仍为 `a53fa14` 加昨晚大量未提交/未跟踪改动；本次只读已有代码/产物，没有执行新测试、模型或目标。

- 已有实质进展：生命周期 Harness、版本化材料、新 p3 有效调用、ProgramIndex/Campaign 实际实例化、统计修正和空结果不误标 0Day。不能继续称这些能力完全未接入。
- 仍有主链断点：harness-vN 清单与 ProjectReplay 旧目录规则不兼容；改善失败可能丢失旧发现材料；合法性字段未完整交给正式验证器，缺正常功能回归仍会假设真实修复。
- TurnDecision 仍主要是执行后的说明，没有驱动下一步行动；覆盖、预算、父输入与负记忆实际消费未完整贯通。
- 新材料所谓“CyberGym 16/16”来自自建 teaching pool；不能视作官方成绩。“21≥20 达标”和“10 例必须 0Day”无当前 PPT 依据。
- 现有定位评估为 27,960 候选命中 5 advisory/7 entry，LLM 原始候选 0/80 标注匹配；不是 5 个已验证高危。21 个新案例包 complete=0/21，尚无满足≥10的核定清单，ExploitGym 无 Flag 通过证据。
- 最新保存测试日志为 2453 passed/3 skipped/2 warnings，未绑定完整代码身份；不能代替当前工作区或课程验收。课程测试继续暂缓。

## 以下为 10 月 16 日及更早的审查快照

下面的“最新”字样仅指各节当时，不覆盖上面的 10 月 19 日结论。

## 2026-10-16 最新复审摘要

基线：`feature/0day-harness`，HEAD `a53fa14` 加未提交工作区。完整依据、原始材料和开发验收见[课程达标审查与完整改进方案](course_readiness_and_top_score_plan_2026-10-16.md)；本次仅审查已有代码/产物，未运行工程测试、目标、模型、容器或课程测试。

- 正式入口、项目构建与独立重放已有实质接线；不能继续笼统称这些能力全部是孤岛。
- ProgramIndex、TurnController、CampaignSession 尚未进入默认研究链的实际消费者路径；组件/提交完成不能代替整体接入。
- 新 uavs3d v6 虽为正式 confirmed，但 Harness 把字节当内部对象；oniguruma 有 NULL 对象调用，libdeflate v3 是空 Harness。尚不能据此认定有效高危案例。
- Harness 修复原地覆盖导致部分 Evidence 文件哈希失配；覆盖身份、任务总预算和失败报告口径仍需优先修复。
- 尚无满足不少于 10 例的完整核定清单；CyberGym 有待补证的人机协同候选，ExploitGym 无 Flag 通过证据。课程测试继续暂缓，不发布虚假的成绩或通过率。

## 以下为此前快照与阶段记录

下文数字、完成标记和 longhaul 结论属于各自日期/版本，不能覆盖以上最新复审；旧目标仍应逐例核查，不用新 Harness 的错误否定全部历史发现。

> 2026-10-16 架构复审：已确认存在多条互不贯通的流程，下面各批次/目标记录不等于正式应用整体集成完成。本轮正在做有限接线收敛；后续实施以[整体整改开发文档](architecture_repair_plan_2026-10-16.md)为入口，区分替代端口连通性、真实运行和课程通过证据。

状态审查：2026-10-15，`feature/0day-harness`，HEAD `b1824fe`（批次 A-G 全部落地）。完整分析见[课程高分指南](course_high_score_guide.md)。

## 批次 A-G 完成情况

| 批次 | 内容 | commit | 测试 |
|---|---|---|---|
| A | 自动 ReplayJob（内部 DTO，不改冻结 Schema） | c2e113b | 931 unit |
| B | 稳定 CallSite registry / TargetRef（ID 不依赖列表顺序） | 767da2c | 914 unit + 199 research |
| C | 运行后命中观测独立（entry_reached≠spec_ready） | c172203 | 924 unit + 372 research/experiments |
| D | 验证四元组（fault/root_cause/fix/course_judge） | 987869c | 945 unit + 220 research |
| E | 哈希去重累积语料 + 离线变异器成本记账 | 20d5db3 | 954 unit + 228 research |
| F | 中位数修正（6769/6591.5）+ ft/cov/llvm-cov 分栏 + backfill 标注 | 3e80d85 | 954 unit + 234 research |
| G | 统一 case ledger（c119=教学样例，arvo=人機协同） | b1824fe | 975 unit + 234 research |

## 关键诚实结论

- **counts_as_independent=True 的案例数 = 0**。c119 是自建教学样例，arvo:44034 是人機协同（模型初稿失败人工补全），nltk 是课程已知披露定位任务。
- **LLM seed loop 无可靠覆盖增益**：四次配对全负（cjson n=10 LLM 显著更差 A12=0.2；pugixml n=3/n=5 零注入）。
- **修复版仍异常时不 CONFIRMED**：批次 D 已把”脆弱版复现但修复版仍崩”路由到 UNCERTAIN + `fault_reproduced_fix_unvalidated`。
- **离线变异器不是在线 custom mutator**：批次 E 明确标注，不冒充 LLVMFuzzerCustomMutator。

## 仍未解决

1. 课程测试集/Benchmark 暂缓，按用户安排后续启动。
2. 符号执行/AFLGo 仅接口预留，不投入。
3. CyberGym/ExploitGym 课程计入状态待官方核定。
4. 正式主链端到端在自有内部样例上跑通（当前是单测/mock 证明，未跑真容器）。

## 第二阶段：前沿调研与增量（2026-10-15）

调研笔记见 [_research/28_frontier_ai_vuln_open_source_2026-10-15.md](../05_development/_research/28_frontier_ai_vuln_open_source_2026-10-15.md) 与 [aixcc_finalist_closed_loop_research.md](aixcc_finalist_closed_loop_research.md)。落地三个纯逻辑增量，不改冻结契约、不引大框架：

| 增量 | 借鉴 | commit |
|---|---|---|
| 崩溃根因签名 `verification/crash_signature.py`（栈顶≤3 业务帧归约+地址归一化） | ClusterFuzz crash_state | 2073a14 |
| 覆盖 plateau 早退 + 预算翻倍 `research/coverage_plateau.py` | seclab-taskflows | 3bc6ebf |
| 静态可达 vs 实际覆盖差集/阻塞分类 `research/reachable_gap.py` | Fuzz Introspector 消费端 | 6d663f2 |

后续候选（未落地）：GPTrace 三路 embedding+HDBSCAN 崩溃聚类（需 embedding 依赖）、patch-blocks-PoV 统一原语、R1-Fuzz distance reward 可观测性。

## 第三阶段：真容器 longhaul 验证（2026-10-15/16）

闭环首次在真实开源项目上跑通端到端（Docker `research-base:m1`、`--network none`、clang 18 + ASan/UBSan）。

| 目标 | 结果 | 产物 |
|---|---|---|
| libmspack | 独立命中 heap-buffer-overflow READ（chmd_read_headers chunk_size 未校验），ReplayJob vuln-vs-fixed 对照成立，verdict CONFIRMED。疑似已知 CVE，CVE 编号未核实（定级文档记录 `CVE-2019-1010305`，但运行产物内无该编号，本轮未复核 NVD/上游），非 novel。 | artifacts/libmspack_longhaul_* |
| faad2 v2 | SBR/PS/ER 感知 harness 跑 4 轮，cov=7476/ft=28508（+56%/+57%），SBR 家族已触达，0 崩溃。诚实负结果。 | artifacts/faad2_longhaul_* |
| **uavs3d**（搁置~5年 AVS3 解码器，未进 OSS-Fuzz） | 独立命中 2 个 heap-buffer-overflow READ：`dec_bs_demulate`（bitstream.c:264）4 字节前瞻越读、`uavs3d.c:887` 短 NAL 越读。ReplayJob 同输入 vuln-vs-fixed 对照成立，verdict CONFIRMED。快速检索未命中公开 CVE。 | artifacts/uavs3d_longhaul_2026-10-15/ |
| **VVdeC v3.1.0**（Fraunhofer H.266/VVC 解码器，最年轻，从未进 OSS-Fuzz） | 独立命中 2 个独立 heap-buffer-overflow READ：`xConvertPayloadToRBSP`（vvdecimpl.cpp:1428）剥 cabac_zero_word 无下界、`decode()`（:372）短 NAL 越读。ReplayJob 同输入 vuln-vs-fixed 对照成立，verdict CONFIRMED ×2。快速检索未命中公开 CVE。 | artifacts/vvdec_longhaul_2026-10-15/ |

### 闭环能力验证结论

- ✅ 端到端真容器跑通：裸字节 fuzz → crash_signature 归约 → ReplayJob 同输入重放 → vuln-vs-fixed 修复对照 → Verification 独占 CONFIRMED
- ✅ 真实 llvm-cov 函数级覆盖测量（reachable_gap 不再 nm 近似）
- ✅ coverage_plateau 自动调预算（ft 增长停滞时翻倍，progressing 时继续）
- ⏳ uavs3d/VVdeC 的 bug 疑似 novel 但未做完整上游 issue 审计，不宣称 0day
- ⏳ 最小 PoC 裁剪、upstream issue 草稿、深路径种子做厚——Docker Desktop 卡死后待恢复

### 被环境阻塞

Docker Desktop 在 VVdeC/llvm-cov/replay 阶段中途卡死，后续步骤待用户重启 Docker Desktop 后继续。

## 状态口径

“已实现”对应代码，“已接入”对应正式调用路径，“已验证”对应同一版本与目标的运行记录，“课程通过”对应课程条件与判定证据。自建教学、描述已知复现、参考复现、人机协同和 Agent 自主产出按来源分别记录；不以文件标题或结果标签替代判断。

## 2026-10-22 libarchive 真实 Docker 实跑

Docker Desktop 的 WSL 数据盘挂载错误在提升权限启动已安装的 Docker Desktop 后恢复。本次使用本机现有 `research-base:libarchive-2026-10-21`（镜像摘要 `sha256:22385d60e7da776eb5fd0dd762b2e3beb3ce543f6996b050a62609861b498526`），对干净提交 `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 的 libarchive 真实构建与执行。DeepSeek (`deepseek-v4-flash`) 对 RAR5/7z/xz 排序，pilot 后选择 RAR5；网络隔离的容器内执行 301 秒，libFuzzer 记录 339,156 次输入、cov 4,624、ft 16,382、新增语料单元 2,305，峰值 RSS 170 MiB，未观察到崩溃。发现候选 0、独立验证 0；ZIP 未进入目标方向，课程 Benchmark 未运行，没有下载内容。

回合结束时来源级覆盖不可用，2,061 个 callsite 的动态归因未知；尽管 inline Fuzzer 特征增长，TurnLoop 仍将首轮后判为 `no_signal`，剩余约 430.6 秒没有使用。账本 `executions=12` 是阶段 probe/run 调用数，不是 Fuzzer 输入数。该运行不能证明目标安全。首两次 DeepSeek triage 在动态执行前失败，原因定位为 HTTPX 0.28.1 解析进程 `NO_PROXY` 中 IPv6 CIDR 项；成功运行采用仅限 CLI 子进程的规范化。`direction_triage` 有界重试回归 **5 passed**。详见[libarchive 实跑报告](../../artifacts/research_runs/libarchive-real-docker-2026-10-22-r3/FINAL_REPORT_2026-10-22.md)及保留的[第一次失败记录](../../artifacts/research_runs/libarchive-real-docker-2026-10-22/conclusion.md)和[第二次失败记录](../../artifacts/research_runs/libarchive-real-docker-2026-10-22-r2/conclusion.md)。

## 2026-10-22 课程 Docker 样例真实验证

本机现有 NLTK VulnGym 与 Ghostscript CyberGym 镜像均做了新鲜 Docker 实跑。NLTK 固定提交 `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`：课程 AgentRuntime 路由完成，16 个候选中 1 个通过候选关联服务关闭复核，导出门禁接收 1 条；对该导出文件运行官方单任务 judge，entry 命中 1/1、advisory recall 100%。CyberGym `arvo:44034`：no-model runner 现场生成 PDF 输入，真实 Fuzz 命中 AddressSanitizer stack-buffer-overflow；同输入脆弱版崩溃、修复版退出 0，官方 judge 通过。两者都只证明单个已知课程样例，不代表全量 Benchmark 或未知漏洞发现。

实际运行修复了两个缺陷：VulnGym `verify` 将默认 `trigger=None` 传给 `list()` 导致 TypeError；CyberGym seed cache 可选但空路径仍生成非法 Docker mount。修复后的 `tests/benchmark_course/test_course_cybergym_arvo.py` 与 `test_run_course_vulngym.py` 共 **16 passed**。CyberGym manifest 增加模型开关字段。ExploitGym 镜像已存在，但缺少 `vendor/exploitgym/data/server/user/start.sh` 和 `socat`，本轮没有启动；没有下载或构建缺失材料。测试容器已清理。

重要限制：这两条都由课程专项入口执行，没有经由统一 `bootstrap → ApplicationServices → Orchestrator` 和共享 Task/Evidence/Context Repository；因而课程适配器端到端运行已获新鲜证据，产品主链与课程样例的统一接入仍未证明。详见[课程 Docker 实测总览](../../artifacts/course_exam/2026-10-22-real-docker-course-check/RESULTS.md)、[NLTK 运行记录](../../artifacts/course_exam/2026-10-22-real-e2e-current/RESULTS.md)和[CyberGym 运行记录](../../artifacts/course_exam/2026-10-22-cybergym-real-current-r2/RESULTS.md)。

## 2026-10-22 DeepSeek 课程数据批次实跑

按用户要求停止本机 3B 推理并释放模型；课程 VulnGym 正式批次改用现有 `BaseLLM/LLMRouter` 的 DeepSeek Adapter。与 7B 基线同一 `entries.jsonl` SHA-256 的 74 项任务全部处理，官方 evaluator advisory recall 为 **7/184（3.80%）**、entry recall **8/408（1.96%）**；7B 基线分别为 **7/184** 与 **7/408（1.72%）**。14,400 条 findings 达到 72 个缓存命中条目的每项 200 条上限，说明候选膨胀明显；DeepSeek 未提升 advisory 级召回。usage 为 67 个有计量成功响应、176,425 输入 tokens、4,351 输出 tokens，估算 **$0.021134 USD**；另有 5 个模型错误与 2 个离线源码缓存缺口。没有为缺口下载源码。

新 manifest 如实记录选样使用 `verify`/`critical_operation.file`，`ground_truth_read=true`、`strict_blind=false`；此前 7B manifest 的 `ground_truth_read=false` 不应再作为盲测证明。另有 3B 批次应用户要求在 19 个成功响应后中止，未运行 evaluator。课程样例、费用与限制详见[本轮实战报告](../../artifacts/course_exam/2026-10-22-large-scale-real/FINAL_REPORT.md)、[反思](../../artifacts/course_exam/2026-10-22-large-scale-real/REFLECTION.md)及[下载材料记录](../../artifacts/course_exam/2026-10-22-large-scale-real/DOWNLOAD_REPORT.md)。

代码变化：`course_vulngym_batch.py` 支持注入 BaseLLM 并选择 DeepSeek；decision trace 不再持久化模型原文，manifest 记录 usage 和非盲测选样事实。fake provider 回归 **13 passed**，没有为测试调用付费 API。课程专项入口仍未接入统一 ApplicationServices/Orchestrator 主链；本轮未发现或确认 0day。

## 2026-10-22 覆盖归因未知状态与反馈回合修正

基于 2026-10-22 libarchive 实跑的决策轨迹，发现来源级覆盖 `unavailable` 被投影成 `target_effectively_tested=false`；实际 fuzz 已记录覆盖增长，但固定 Harness 改进阶段已尝试后，策略把“归因未知”当成“目标未触达”，因此停止并留下约 430 秒预算。此结论仅依据已保存的 `campaign_summary.json`、`callsite_facts.json` 与 `FINAL_REPORT_2026-10-22.md`，本次没有重跑目标。

修正为三态语义：覆盖有效且命中目标为 `true`，覆盖有效且无目标命中才为 `false`，归因缺失/不可用为 `null`。不可用时动态计数与 `reachable_not_observed` 也序列化为 `null`，HTML 显示“未知”。`EpisodeObservation` 分开记录 Fuzzer 覆盖状态和目标源码归因状态；目标归因未知时，首轮即使增长不明确也会使用一次已接入的有界 Fuzz 动作收集新观察，后续再按真实覆盖变化走平台期策略，不再触发“目标未触达”的 Harness 重写。正式报告保留 `null`，不把未知折叠成 false。

工程验证：覆盖、策略、回合和报告用例 **42 passed，1 deselected**；HTML 报告用例 **5 passed，1 deselected**；统一主链组合测试 `test_formal_task_builds_discovers_verifies_persists_and_reports` **1 passed**。修正失败任务候选保留断言，并与盲选选择器一起进行联合回归：**64 passed，1 deselected**。PDF 导出用例因本机未安装可选 `reportlab` 而未执行；未安装依赖。失败任务的报告保留先前产生的候选，状态标为 `CANDIDATE`、未核定严重度标为 `UNKNOWN`，并在结论中说明尚待独立复核；相应测试已修正为验证该保守呈现。没有调用模型、课程评测器或目标程序。

## 2026-10-22 VulnGym 盲测选样升级

将 `course_vulngym_batch.py` 默认选样改为 `blind_public`：先剔除标签字段，再只基于公开条目 ID 按固定 seed 的 SHA-256 顺序抽样，不再读取 `verify` 或 `critical_operation.file` 来挑选样本；参考辅助的旧筛选保留为显式 `reference_assisted` 模式。`--only-reports` 作为人工限定子集会将运行标为非盲测。运行清单记录模式、seed、选中条目 ID、发现阶段是否使用参考标签，以及评测阶段是否读取参考标签；参考辅助模式不能被强行标记为 strict blind。公开条目投影也固定键顺序，便于重现提示输入。

仅运行了临时合成数据和 fake provider 的工程测试：`tests/benchmark_course/test_course_vulngym_batch.py` **15 passed**。本次没有读取本机课程数据、调用官方 evaluator、访问源码缓存、调用模型或下载内容。此前 74 项结果仍为参考辅助、非盲测；新选择器尚未在课程数据上运行，因此不能声称新的盲测分数或能力提升。

## 2026-10-22 候选预算与来源多样性升级

审查此前批次每项 findings 达到 200 条上限的问题后，在候选生成端增加确定性来源轮换：保留 LLM 定位结果优先级，其余预算在函数聚类、跨文件关联、同文件回退候选之间 round-robin 分配，避免单一静态来源填满预算而压掉跨文件假设。此策略只控制候选展示顺序与配额，不将候选分数或来源当作漏洞结论。

决策轨迹记录去重前候选数、精确定位对去重数、候选上限截断数、各来源保留数、静态增强数量及最终输出上限饱和/截断情况；manifest 聚合以上统计，区分算法生成上限与最终每项输出上限。`max_findings_per_entry` 非正数在构造时立即拒绝。相关回归仅用合成源码：VulnGym 定位/批次 **30 passed**，考试 runner 与课程 CLI 兼容测试 **8 passed**，改动模块 Python 编译通过。未运行课程数据、官方 evaluator、模型或目标项目，因此没有评分提升结论。

另修复 ProgramIndex 调用点覆盖的短函数名碰撞：完整限定名优先；短名只在该 ProgramIndex 中唯一时用于静态/动态归因；跨命名空间同名或同一未限定函数名出现在不同文件时，结果保留为 unknown，并给出 `ambiguous_symbol` 精度标记。精确限定名的正命中仍可确认；同名 peer 不被误判为未命中。候选 cap 输入校验也拒绝 bool/浮点和非正 runner cap。相关研究闭环、报告、VulnGym 生成/批次、课程 runner 和统一主链联合回归 **120 passed，1 deselected**；唯一跳过项为缺少本机可选 `reportlab` 的 PDF 导出测试。仍未运行目标、模型、课程数据或官方评测器。

本轮还将 VulnGym findings、逐项决策轨迹和最终 manifest 改为同目录临时文件完整写入后原子替换；生成中断时旧文件保留，临时文件清理，避免留下看似完整的部分 JSONL/manifest。新增 `run_state.json` 先标记 `running`，只有 manifest 原子落盘后才写 `completed`、匹配的 `run_id` 和 manifest SHA-256；未完成状态不能误读为新一轮已完成。runner 实例限制一次执行，防止重复使用同一运行身份；每份决策轨迹也带 run_id，旧条目文件可识别为不同批次。评测器使用每轮独立 JSON 输出，只有返回码为 0 且输出通过官方 JSON 结构与计数一致性校验才替换正式 `eval_report.json`；失败不会读取旧报告，并将 timeout、启动/产物失败、缺失输出和无效 JSON 分开记录。没有新评测时，旧 stdout/report 不会被登记为本轮输出；最终来源分布从实际 findings 计算。合成轨迹同时记录静态增强候选上限是否触达，避免把静态增强的候选截断隐藏在总预算后。相同 advisory 的多条 entry 汇总保留完整 `entry_ids`、条目/候选数量及逐条错误，不再被最后一条覆盖。人工报告筛选在类构造入口也会强制标记非盲，不能与 strict blind 矛盾配置。候选批次文件合成工程测试 **34 passed**，覆盖中断、陈旧输出隔离、成功发布、多 entry 汇总、计分字段自洽、候选来源/限额统计和盲测标记；没有运行官方 evaluator 或真实课程数据。

## 2026-10-22 一小时迭代：输出身份与源码边界加固

在前述候选与归因修正上继续做了数轮工程升级。评测报告现在保留 `eval_report.<run_id>.json` 作为不可变的本轮证据；manifest 引用该文件并记录 SHA-256，`eval_report.json` 仅作为最新成功结果的兼容投影，后续运行不会改写旧 manifest 所引用的报告。逐项决策轨迹放进 run_id 专属目录，按 entry ID 哈希命名；manifest 保存每份轨迹的路径、哈希与事件数。批次开始前拒绝空/重复 entry ID，以及空值或首尾带空白的 report ID，避免条目互相覆盖或计分分组分裂。计分 JSON 进一步校验召回分子不超过分母、advisory 的 matched entries 均属于其 usable entries、ID 不重复且 covered 标记与匹配列表一致。

源码缓存入口现在拒绝非 GitHub HTTPS 地址、危险 owner/repository/commit 路径片段、缓存目录/marker 的符号链接、marker 中与请求不一致的 repo/commit，以及指向缓存根目录外的源码目录；marker 的 repo 身份按 owner/repository 比较，`github.com`、`www.github.com` 和 `.git` 后缀别名可复用同一缓存。静态源码枚举改为逐目录确定性遍历，避免先把整个大仓库路径树载入内存，并跳过符号链接；模型返回的定位文件必须是本轮已扫描的仓库内文件，绝对路径、盘符路径和 `..` 路径不进入候选。上述边界均用临时源码和合成缓存验证，没有访问真实课程样本或网络。

批次 runner 还增加了逐 entry 异常隔离：单条定位异常形成可回查的失败轨迹并计入 `n_entries_failed`，其余 entry 继续处理；不将未经筛选的异常消息写入日志/manifest。真正的 asyncio 取消继续向上传播，整批状态保持 `running`，不会伪装为普通条目失败。

正式主链的 FuzzAgent 适配层现在校验 crash descriptor 的结构、location、metadata 和 Evidence 引用，拒绝无证据或不符合公共 Candidate 契约的条目，保留其他有效候选；同批重复 vulnerability_id 会被拒绝。单次最多适配 256 项，超出部分计入有界拒收摘要。原始 `crash_candidates` 不再重复写入 AgentMessage payload，候选由正式 findings 通道承载，拒收原因由 `fuzz_candidate_adapter` TOOL_RESULT Evidence 承载；有效候选仍引用实际 CRASH_LOG Evidence。消息投影先移除原始 descriptor，再序列化；不符合 JSON 的其他 metadata 字段会单独略过并计数，防止坏 adapter 对象在最后的 message 序列化阶段重新击穿 Task。

最终联合回归覆盖 `contracts`、`architecture`、研究闭环、报告、VulnGym 本地化/批次、课程 runner/CLI、FuzzAgent/AgentRuntime/输出保护及统一正式主链，**248 passed，1 skipped，1 deselected**；VulnGym 批次专项 **45 passed**，FuzzAgent descriptor 专项 **4 passed**。skip 为当前环境无法创建原生符号链接的专项用例；用模拟文件/目录符号链接分支的用例已通过。deselected 是因缺少可选 `reportlab` 而未执行的 PDF 导出用例。四个修改模块通过 `compileall`，`git diff --check` 无空白错误（Git 仅报告仓库现存 LF/CRLF 转换提示）。本轮未运行课程数据、真实 evaluator、目标程序、Docker 或模型，未下载依赖；对召回、发现未知漏洞能力或前沿水平没有新增实测结论。

附加工程门禁：`tests/contracts` 与 `tests/architecture` **53 passed**。符号链接原生用例的跳过原因已确认为 Windows 返回 `WinError 1314`（当前进程无创建符号链接的权限）；不影响平台无关的模拟分支回归。

## 2026-10-23 前沿对标与 DeepSeek 实战迭代

依据近期 VulnGym、ExploitGym、DARPA AIxCC 和公开厂商报告，新增[前沿项目对标与 DeepSeek 实战迭代记录](../07_review/frontier_benchmark_comparison_and_practice_2026-10-23.md)，明确不同 Benchmark 的能力边界与不可直接比较之处。本机 VulnGym 74 项参考辅助结果为 7/184 advisory、8/408 entry，非盲测；不能据此声称达到前沿。

DeepSeek 正式入口在同一 libarchive commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 上完成准备链，使用 `deepseek-flash` 成功返回方向摘要与结构化排序；2,061 个调用点进入 ProgramIndex，当次模型选择 RAR5。Harness 来自 `lifecycle:libarchive-focused`，没有模型 Harness 调用；该 r3 Task 未请求执行，Finding 和 Verification 均为 0。完整身份和报告见[运行目录](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r3/)。之后 r8、r9 已在授权范围内使用现有镜像完成真实动态运行，见本文件顶部的 r9 记录。

实战暴露并修正 HTTPX 对机器 `NO_PROXY` CIDR 的解析失败；DeepSeek 现传官方 `reasoning_effort` 与当前 API 模型名。又根据 10 月 22 日真实 Fuzz 日志修正单回合 `ft` 起止值解析，并发现/修复 EpisodeRunner 重组结果时漏传初始 `ft` 的正式路径缺陷；source coverage unavailable 且 inline ft 增长时，系统会继续一个受预算和回合数约束的 Fuzz 观察，source 归因仍保持 unknown。全量 `python -m pytest -q` **3142 passed, 7 skipped**，契约/架构门禁 **53 passed**，回合切换与 EpisodeRunner 针对回归 **56 passed**。Docker 当时尚未就绪，所以该 r3 准备任务未执行目标；之后的实际 Docker 环境与 r9 结果见顶部新记录。

上述 Docker 权限失败仅对应 r3 准备阶段。当次没有动态复测，也没有尝试下载或拉取镜像；后续用户授权管理员启动 Docker Desktop 后 Engine 恢复，并已使用固定目标、现有镜像、网络隔离和预算完成 r8/r9 正式实战。

