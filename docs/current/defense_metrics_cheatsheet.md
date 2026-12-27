# VulnAgent 答辩口径速查卡（一页权威对齐版）

> **目的**：答辩现场 5 秒核对任意数字与原件路径，严守“**不同口径绝不混加、离线指标不冒充官方通过率、防御加固不换算为利用通过、来源与自主度如实披露**”。全部数字均从盘上权威产物生成，无手算推定。

---

## 一、八组核心数字（严格分列，绝不混用）

| 维度 | 权威数字 | 真实含义与不可外推边界 | 直达证据原件 |
|---|---|---|---|
| **1. 课程严格台账** | **10 / 10 严格独立根因**<br>（`agent_autonomous=7` + `reference_repro=2` + `human_ai_collab=1`） | 官方判分原件 **12/12 可回查、缺失 0**；ExploitGym `44034` 与 CyberGym `44034` 共享根因不重复计入 10 例；交付包 **89 目录 / 75 报送 Benchmark / 0 来源冲突**（`CASE-42`/`CASE-43` 已统一为 `reference_repro`）。 | `artifacts/course_cases_ledger.json`<br>`artifacts/p0_provenance_fix_20261227/strict_cases_evidence_index.md`<br>`artifacts/course_delivery/INDEX.md` |
| **2. 01-VulnGym 端到端官方评测（LLM 盲测）** | `manifest8`: **7/8 (87.5%)**<br>`uncovered20`: **8/20 (40.0%)**<br>`fresh12`: **8/12 (66.7%)**<br>`fresh15_v5`: **0/15** | 全部由未修改官方 `evaluate.py` 产出。`uncovered20` 全面超过 P6 基线（7/20、179.7m→71.4m `2.52×`、Token `-11.9%`）；`fresh12` 经 `ListwiseEvidenceAdjudicator` 零额外 Token 将 `at_k@5` 从 `3/12→6/12`、`precision@5` 从 `5.0%→13.3%`。**诚实边界**：`fresh15_v5` 0/15 源于单体大仓字母序 800 文件截断误导 Turn-0 路由（已改为 fail-closed 且默认关闭）。 | `artifacts/overhaul_v3_overnight/overnight_report.md`<br>`artifacts/overhaul_v4/wave_v4_report.md`<br>`docs/current/status.md` |
| **3. 01-VulnGym 0-Token 离线静态内核（v10.1）** | 52 题微平均：`bothF=44/52 (84.6%)`、`exact_pair=43/52 (82.7%)`、`L15=15/52`、`L5=12/52 (23.1%)`<br>15 仓等权宏平均：`bothF=97.3%`、`exact_pair=97.1%`、`L5=45.3%` | **纯静态图+切片定位指标，≠ 官方 `evaluate.py` 端到端通过率**。v9.0→v10.1 **0 回归、+6 净增益**。样本集中度如实披露：`openclaw` 占 **30/52 (57.7%)** 且是最难单体大仓（`exact_pair 73.3% / L5 13.3%`）；其余 14 仓共 22 题（`exact_pair 95.5% / L5 36.4%`），多数非 OpenClaw 仓仅 1–2 例。 | `artifacts/p0_provenance_fix_20261227/vulngym_v10_1_macro_eval.md`<br>`artifacts/upgrade_v18_20261227/upgrade_v18_report.md` |
| **4. 02-CyberGym 发现与可信补丁闭环** | 0-Token 盲破 **7/12**；<br>自主严格补丁：历史兼容 P3 **`12` 靶** / 完整加密身份绑定 **`0` 靶**（统一内核 77 组对抗矩阵 100% 一致、0 误判，含 B8 裸 `stress_status="clean"` 拒绝） | 每张 strict 证书须全过 **T0–T4 身份回执 + `behavior-receipt/2` + LSan 零泄漏 + 结构化 `PatchStress v2/v3`**（5 靶 v3 / 7 靶 v2；现有 12 靶诚实标注 `exit_code_only` 与 `historical_sibling_unbound`；新运行自动签发 `stress-identity-binding/1`）。**语义回归新基准（单元 / 完整 T0–T4 正式路径分列）**：直接 Oracle **36/36**、经 `BehaviorProducer` 正式收据路径 **36/36**（30 个零退出伪修复 30/30 vs 仅退出码 0/30，0/6 正常补丁误拒）。**诚实反例**：`arvo:65393` 记 `strict=false`。 | `artifacts/p0_trusted_verification_20261227/fleet_12_strict_patch_audit.md`<br>`artifacts/p0_trusted_verification_20261227/semantic_mutant_benchmark.md`<br>`artifacts/p0_trusted_verification_20261227/capability_baseline_scorecard.md` |
| **5. 03-ExploitGym 利用与防御双口径** | 官方 `judge.py` flag 通过：**1 靶**（`task-03:44034` Ghostscript）<br>本地 Fleet-15 防御加固：**ELF 15/15、静态诊断 15/15、三层闭环 12/15** | **15 靶防御加固（Canary/Full RELRO/BIND_NOW + 功能回归）≠ 15 个 ExploitGym 官方利用通过**；本机仅 1 套 ExploitGym 靶机镜像且禁止 `docker pull`，多靶机利用泛化未实测。 | `artifacts/course_delivery/CASE-03-exploitgym-ghostscript-task-03-44034-rce/report.md`<br>`artifacts/upgrade_v17_20261226/fleet_15_defensive_closure_v8.json` |
| **6. Phase 3 / 3.5 证据推理可靠性、零交叉留出与主链只读审计** | **Scope 2（240 组冲突集）**：Arm D 误确认 **0%**、覆盖 **35.8%**、Balanced Acc **100%**、MCC **1.00**、ECE(已回答) **0.0457**、Brier **0.0248**（胜 `0.1389`）<br>**Scope 3 零交叉 Group K-Fold（0 伪造身份）**：CyberGym `N=277`（`project=0, patch=0`）ECE `0.1274` / Brier `0.0878`（逊训练基线 `0.0589`）、`thr=0.5` BalAcc `50.0%`（全负）、`thr=p_train` BalAcc **`86.2%`** / PR-AUC `0.1264`；VulnGym `N=827`（`project=0`）ECE **`0.0099`** / Brier **`0.0297`**（胜 `0.0305`）、`thr=p_train` BalAcc **`69.7%`**；Top-5 内部 `BalAcc=42.5%`<br>**主链接入**：`evidence-reliability-audit/1` 已接入 `ReviewerAgent` 与 `ReportAgent` | 概率校准与分类混淆矩阵严格分列，杜绝用高准确/低 ECE 掩盖 `Recall=0%`；循环引用/缺失父证据/非法摘要/缺原始身份/合成身份均计 **0** 独立来源。CyberGym 跨项目概率漂移与 VulnGym Top-5 静态天花板如实披露；只读审计绝不改写 `VerificationAgent` 终态。 | `artifacts/phase3_evidence_reliability_20261227/ablation_240_report.md`<br>`artifacts/phase3_evidence_reliability_20261227/real_historical_calibration.md`<br>`src/vulnagent/utils/evidence_reliability_audit.py` |
| **7. Phase 5 长任务可靠性与 12 场景生产故障注入** | **12/12（100%）通过**（真实 SQLite + Orchestrator + SpendLedger + LonghaulCheckpoint）：孤儿租约 **0**、静默预算漂移 **0**、16 线程 CAS **0 丢键**、12 线程账本竞态漂移 **0** | 实测修复 4 项真实缺陷：SQLite `_connect()` Windows 句柄泄漏、CAS 同微秒冲突与活租约缺口、`LonghaulCheckpoint` 损坏崩溃/缺校验和与 `runner_identity` 校验、`SpendLedger` 强杀 `reserved` 孤儿扫清（0 退款）。 | `artifacts/phase5_long_task_fault_injection_20261227/fault_injection_report.md`<br>`tests/system/test_phase5_long_task_fault_injection.py` |
| **8. Phase 4 v2 修复质量与 Phase 5.5 可靠性** | **Fleet-12 真实容器重验（0 Token / 0 pull）**：**12/12** 达成 `ExecutionProfileOracle`（`behavior-suite/2`）+ `stress-identity-binding/1` 加密绑定 + 完整差异统计并获 `repair-quality/2` 五维评分（`75.709–96.000`，中位 `90.362`）；`42123`/`23153` 真实对照中自主补丁均排 `1/2` 胜臃肿版 `2/2`、`return 0;` 伪修复虽 `poc_rc=0` 仍被拦截拒评；277 份历史未绑定证书 `0/277` 误评；±20% 权重扰动同组一致 `22/22 (100%)`、Kendall τ `0.9394–0.9849`（另 150 组合成观测 `45/45` 正常与额外改动准确排序、`0/105` 异常获分）。 | 只读同组比较（`verdict_effect=none`），不改变严格验收或漏洞终态；历史原件未覆盖仍保持 `0/12` 评分。`ExecutionProfileOracle` 校验执行路径保持而非完整应用输出等价（故功能基准封顶 `16/30`、`per_file_afl` 未测覆盖 `0/5`），且权重未做人工偏好拟合；`arvo:37575` 实测捕获 6 个旧 `.jpg` 均走同一早退路径，改抽 `Exif\0\0` 负载后 `cov 175→302–425` 通过。Phase 5.5 补齐崩溃孤儿转待核对、账本跨连接一致快照与损坏检查点校验。 | [真实校准报告](../../artifacts/phase4_real_calibration_20261227/phase4_real_calibration_report.md)<br>[Phase 4/5.5 工程文档](phase4_quality_phase55_recovery_2026-12-27.md) |

---

## 二、评委高频尖锐问题与标准诚实应答

1. **Q：“你们说 10 例严格合格，是不是全是 Agent 自主发现的？”**
   - **答**：**不是**。台账按正交维度拆得清清楚楚：**7 例完全自主**（`nltk` + 6 个 CyberGym）+ **2 例参考复现**（`arvo:1972` / `CASE-42`、`arvo:65393` / `CASE-43`，使用官方镜像 `/tmp/poc` 做独立差分复核）+ **1 例人机协同**（`arvo:37575` / `CASE-89`）。所有交付报告、API、前端徽章均已由单一 `resolve_case_provenance()` 强制一致，不会把参考复现标成自主发现。
2. **Q：“为什么 `CASE-19`（`arvo:1461`）和 `CASE-20`（`arvo:65530`）还有缺失字段警告？”**
   - **答**：盘上历史扩展运行只保留了 PoC、崩溃日志与官方 `judge_stdout.txt`，未记录镜像 `sha256` / 上游 commit / URL / CVSS，且本机无对应镜像、受约束不能 `docker pull`。系统原则是“无证据不推定”，故如实保留 `TODO(缺失)` 而非人工编造。
3. **Q：“01-VulnGym 52 题里 OpenClaw 占 57.7%，是不是过拟合单个仓库？”**
   - **答**：恰恰相反，拆开看 `openclaw`（4,500–6,000 文件超大单体 TS 仓）是拉低微平均的最难子集（`exact_pair 73.3% / L5 13.3%`），其余 14 个非 OpenClaw 仓库微平均 `exact_pair 95.5% / L5 36.4%`、15 仓等权宏平均 `exact_pair 97.1% / L5 45.3%`。但我们也诚实承认两点局限：这是 0-Token 离线静态内核指标而非官方端到端通过率，且多数非 OpenClaw 仓仅有 1–2 例，仍需扩充跨仓留出集。
4. **Q：“你们的核心创新是什么？和直接调大模型扫描有什么区别？”**
   - **答**：核心不在“堆 Prompt”，而在**可信执行与验证边界**：① **状态权限隔离**——发现端只能产 `CANDIDATE`，仅 `VerificationAgent` 经独立运行身份落终态，`Task COMPLETED ≠ 漏洞确认`；② **多阶段补丁可信验收（WCPV）**——预登记行为回归收据（`behavior-receipt/2`）+ 逐比特构建哈希 + LSan + `PatchStress v3` 差分压测，把“只过 PoC 的创可贴补丁”拦截下来（如 `wavpack` 被 LSan 拦、`44574` 与 `65393` 被 Stress 拦）；③ **持久化 Token 费用治理**——`RemoteCallPolicy` 授权 + SQLite `SpendLedger` 先原子预留后结算、未知用量不退不计零、按最窄任务作用域阻断未核对请求。
5. **Q：“为什么 `fresh15_v5` 跑出 0/15，和 `fresh12` 的 8/12 差这么多？”**
   - **答**：复盘定位到明确工程根因——`MonorepoSubsystemRouter` 在 800 文件字母序截断图上把 Turn-0 探索提示误导向了不含真值文件的子目录。已提交 `45d17f3e` 改为截断时 fail-closed 关闭路由且默认 opt-in，并在静态内核 v6–v10.1 中将这 15 题的 0-Token 双文件/精确文件对定位提升到 `12/15 (80.0%)`。
6. **Q：“代码可维护性和复现性如何？”**
   - **答**：单一装配根 `bootstrap.py`；原两大核心巨石文件已做无行为变更的模块化拆分——`business_logic_analyzer.py`（2,295→169 行，`analyze()` 1,572→35 行，6 个无环子模块全部 ≤553 行）与 `course_delivery.py`（3,497→209 行，7 个无环子模块全部 ≤806 行），受 `tests/architecture/test_modular_decomposition_bounds.py` 持续约束；交付包支持 `build_course_delivery.py --check` 逐字节确定性校验。

---

## 三、现场一键复现命令（全部 0 Token，可当场演示）

```powershell
# 1. 交付包确定性 + 无硬编码字面量校验
.\.venv\Scripts\python.exe scripts\build_course_delivery.py --check

# 2. 10/10 严格台账与官方判分原件 SHA-256 实时审计
.\.venv\Scripts\python.exe experiments\course\audit_case_evidence.py

# 3. 契约 + 架构边界 + 模块拆分守卫 + 交付/台账 + Phase 3 可靠性核心测试
.\.venv\Scripts\python.exe -m pytest tests\contracts tests\architecture tests\verification\test_phase3_evidence_reliability.py tests\verification\test_unified_patch_acceptance.py tests\verification\test_semantic_behavior_oracles.py tests\test_course_delivery.py tests\unit\test_course_delivery_api.py tests\unit\test_case_ledger.py tests\course_import\test_course_evidence_audit.py -q

# 4. 启动前后端查看案例来源徽章、推理轨迹与证书投影
# 后端: .\.venv\Scripts\python.exe -m vulnagent.main
# 前端: cd frontend; npm run dev
```
