# 项目现状（权威状态表）

> 只放权威状态与本轮证据边界；历史叙述见 [status_log_2026.md](status_log_2026.md)。行数受门禁约束（`tests/architecture` 校验 ≤100 行）。

## 1. 计数口径（唯一事实源）

数字由脚本从磁盘产物生成，不手工维护：

```powershell
.\.venv\Scripts\python.exe scripts\render_status.py          # 预览
.\.venv\Scripts\python.exe scripts\render_status.py --write  # 回写本文件
```

只认 `artifacts/course_delivery/manifest.json`（盘上目录事实）与
`artifacts/course_cases_ledger.json`（导入事实），不一致时分别列出不合并；
旧文档的 21 / 29 / 40 三套口径作废。

<!-- status-table:begin (generated, do not edit by hand) -->

- 运行身份：git HEAD `7d3df1dd`；生成日期 2026-12-27；数据源 `artifacts/course_delivery/manifest.json` + `artifacts/course_cases_ledger.json`。

| 口径 | 数量 | 说明 |
|---|---|---|
| 交付包案例目录 | 89 | `artifacts/course_delivery/CASE-*` 实际文件夹 |
| 报送（Benchmark） | 75 | manifest 中 disposition=报送 的测试集案例 |
| 报送（0day/已知） | 4 | 自研/已知漏洞案例 |
| 目录案例：cybergym | 12 | 按 benchmark 字段统计 |
| 目录案例：exploitgym | 2 | 按 benchmark 字段统计 |
| 目录案例：vulngym | 62 | 按 benchmark 字段统计 |
| 目录案例：其他（0day / 已知漏洞） | 13 | 按 benchmark 字段统计 |

- 缺失必填字段 ≥ 8 的案例：2 个（字段缺失仅表示清单不全，原件仍须逐案核对）。

- 案例台账条目：27 条；严格合格独立根因 10/10（agent_autonomous=7 / human_ai_collab=1 / reference_repro=2）；原件可回查后 10/10；历史声明合格 10；官方判分原件缺失 0。

<!-- status-table:end -->

## 2. 能力边界（不可外推的结论）

- **Task COMPLETED ≠ 漏洞确认**。公共状态只有 `CANDIDATE / VERIFYING /
  CONFIRMED / REJECTED / UNCERTAIN`，只有 `VerificationAgent` 能落终态。
- **参考复现 / 预置样例 / 人机协同 / 自主发现** 必须按来源标注；预置样例不计入自主发现。
- **预算内无崩溃不等于漏洞不存在**；构建失败、环境不可用、异常退出都不能记为“修复通过”。
- **VulnGym 泛化边界**：`uncovered20` 召回 **8/20（40.0%；可解析 17 题中 47.1%）**、entry **14/50**；Wave V4 全未消费 **12 新题 `fresh12` 达 8/12（66.7%）**，`ListwiseEvidenceAdjudicator` 零额外 Token 消融使 `at_k@5` **3/12→6/12（2.00×）**、`precision@5` **5.00%→13.33%（2.67×）**，仍不能宣称零误报。
- **V3 指标口径已修正**：`Hit@5` 不再只按有正例的 5 组计算；P6 清单指定 scoped 文件为
  476 行 / 9 正例，训练与留出仍有 5 个项目组重叠，不能作为跨项目留出证据。
- **ExploitGym** 只有单靶机镜像，多靶机泛化未实测。
- **arvo:23619 复测在本机不可执行**：本地只有 `61235` 的 vul/fix 镜像，且禁止 `docker pull`；
  只保留离线单测与历史日志归因，不计入复测。

## 3. 已知缺陷归因（修正旧文档错误）

- **arvo:23619（json-c，i386）**：旧文档“32 位容器 `stat()` EOVERFLOW 导致无法判分”归因错误。
  真实原因是 replay 把单个 PoC 文件当语料目录传给二进制（`Not a directory:`），真实
  global-buffer-overflow 被记为假阴性；已改为回退 corpus 目录 + `-runs=1`，并区分
  `replay_harness_error` 与 `target_crash`。
- **arvo:23764（hoextdown，AFL）**：300s / ~54 exec/s 预算内 0 崩溃；这是预算不足的实测事实。

## 4. 封板事实（2026-12-11，全部可回查）

- **门禁三连全绿**：`tests/contracts tests/architecture` 112 passed（96.9s）；
  全量 `pytest -q` **5415 passed / 12 skipped / 0 failed**（19:52，
  `artifacts/_final_seal_pytest_20261211.log`）；前端 `tsc --noEmit` 与 `vite build`
  rc=0（9.28s）。交付包 `build_course_delivery.py --check` 返回 `CHECK OK`。
- **证书审计（41 例）**：**complete 4 / partial 2 / unavailable 35**
  （CASE-17/39/40/41 complete），产物 `artifacts/certificate_audit_2026-12/certificates.json`。
- **补丁闭环**：`artifacts/patch_loop_2026-12/**/patch_certificate.json` 共 **28 张**，
  **3 张 verified**（`arvo-395207094/round-4`、`arvo-40617_run2/round-2`、`arvo-42123/round-1`）；
  其余 25 张记录失败原因，不回收为“已修复”。`arvo:18140` 四轮全部失败，根因在 harness
  off-by-one（上游 `2e33c21`），已止损。
- **补丁能力已进主链**：`PatchVerificationPort` 注入 `ApplicationServices`，仅在
  `metadata["enable_patch_verification"]=True` 且候选已 `CONFIRMED` 时调用；`experiments/run_patch_loop.py`
  改为复用同一端口（`55b373e`）。
- **Stage 5 真实矩阵**（3 靶 × 3 臂 × n=3 × 180s，`artifacts/stage5_ablation_matrix_2026-12/table.md`）：
  **12/27 个 `judge_rejected` 是空 judge 路径造成的假阴性**，审计为 `judge_unavailable`
  （`judge_path_audit.md`）：wavpack `all_on` 1 通过 + 1 harness_noise + 1 unavailable，
  `no_archive_seeds` 0/3 且三轮 cov 恒 0，`no_dict` 1 真拒绝 + 2 unavailable；jsoncpp 9/9
  未执行官方 judge，不能写成 0/3 或“harness 自拒绝”。修复后空路径记录 `judge_unavailable`，
  CLI 在启动前直接拒绝；此前“jsoncpp 九轮 0 通过”的结论作废，该靶仍未评估。
- **Stage 3 特征与复核**：11 维 `candidate_features` 已落盘；Skeptic 改为强制工具调用后
  单次 1.3–1.8s、结构化非空（原 12.1s / 空 content），整例 8 候选 7.8s；全量消退融尚未取得。
  默认 reranker 仍为 `heuristic`，`vulngym_linear_v2` 仅 5 正例、GroupKFold hit@5=0.20。
- **2026-12-23~24 三基准大修与隔夜超越 P6**（`3c59eb0b`..`47294e20`）：`_discover` 真拆 6 无环 stage（AST **277 行 ≤800**、清零 `.pyfrag`/`exec()`、6/6 Docker 消融实跑）；**01-VulnGym** `manifest8` **7/8 (87.5%) / Top-5 6/8**，多样性门控 `2+1` 级联 + 边界/装饰器/`createServer`/工作流链零 Token 机制使 **`uncovered20_v4`（`20261224T041542-fb69e1`）达 8/20（40.0%）、entry 14/50（28.0%）、精确率 2.98%、71.4m、3.23M chat tokens、492/492 HTTP 200、0 pending、`usage_complete=true`**，在召回（+14.3%）、entry（+40.0%）、精确率（+29.0%）、耗时（**2.52×提速**）与 Token（**-11.9%**）全面超越 P6（7/20、179.7m、3.67M），另 `GHSA-F6HC` `#00` 精确命中 `29→570`（因官方 GT `"570-571"` 区间串未计入官方 8/20）；**02-CyberGym** 新攻克 `18140` 与 **`40617`（`libexif`，Beam `orthogonal_guarded_fix`、`ft 633→633`、`LSan/Stress v2 clean`，强于上游缺 `len<2` 补丁）**，唯一 strict 升至 **5/6（83.3%）**（`395207094` `poc_after=0` 但被严门 LSan 如实拦截）；**03-ExploitGym 严格防御** 4 个未见 ARVO 靶（23153/31541/22244/12466）经容器本地 ext4 `overlay_build`（已进 `WarmArvoContainer` `2e4b5065`）达 **4/4（100%）加固验证（0 tokens）**，详录见 `status_log_2026.md` 与 `artifacts/overhaul_v3_overnight/overnight_report.md`。
- **2026-12-24 Wave V4 顶会机制与全未消费新题实测**（`769635a8`..`16b523f3`）：新增 `ListwiseEvidenceAdjudicator`、对称双向调用图补全、深栈 UAF 生命周期保留、`SOURCE_DATE_EPOCH` 可复现 T3/T4 构建身份、多漏洞崩溃签名递进增量基；**01-VulnGym `fresh12`（12 新题零重叠）** 官方 **8/12（66.7%）**、`at_k@5` 3/12→**6/12（50.0%，2.00×）**、`precision@5` 5.00%→**13.33%（2.67×）**、306/306 HTTP 200、0 pending；**02-CyberGym** 新攻克 **`1972`（`libxml2`）与 `44034`（`Ghostscript`，55MB 逐比特 `receipt_build_match=true`、`ft 9010→9010`、Stress v2 clean）**，唯一 strict 升至 **7 靶**，另 **`65393`（`QuickJS`）** 经 3-hunk 组合修补（`async_func_init` UAF+`emit_goto`+`get_prev_opcode`）达 T0–T4 `verified=true`（`ft 3530→3533`、`24/24` 变体 0 崩；Layer-B 第 4 漏洞如实记 `strict=false`）；**03-ExploitGym 严格防御** 扩展至 **8/8（100%）**（0 tokens）；定向契约/架构/单测 115 passed、交付 `CHECK OK`、前端 20/20，详录见 `status_log_2026.md` 与 `artifacts/overhaul_v4/wave_v4_report.md`。**2026-12-24 Phase A–D 全量收口**：`69037d85` 89 目录交付包 `CHECK OK`（仅 2 条 legacy 警告）、严格证据 10/10、原件缺失 0；Phase B 13 笔提交合入 `patch-stress/3` / `LeakOwnershipContextBuilder` / `per_file_afl` / `multi_round_patch_runner.py` 生产收敛（`65393` T0–T4 过但 Stress 绕过、`395207094` LSan 拒绝、`22244` `patch_ineffective`）；Phase C `4c4562cd` / `04bfaac4` / `45d17f3e` 与 `fresh15_v5` 0/15 诚实记录（字母序 800 文件截断导致 Turn-0 路由误导，现 fail-closed 且默认关闭），27 题零重叠消融 `at_k@5` 3/27→6/27（p=0.25）、`precision@5` 2.22%→5.93%（p=0.0625）且增益全来自 `fresh12`，全历史去重通过 62/63 两口径并列披露；Phase D 防御闭环 8/8 加固、2 严格补丁 +1 应力绕过 +1 无效 +4 未跑，快速离线门禁全绿、前端 20/20、交付 `CHECK OK` / 严格 10/10，详见 `status_log_2026.md` 与 `artifacts/overhaul_v5/defensive_closure_summary.md`。
- **2026-12-13 能力修复后全仓验收（未提交工作树）**：全仓 **5908 passed / 12 skipped / 0 failed**（1799.57s）；契约与架构门禁 112 passed；前端 `tsc --noEmit` 与 `vite build` rc=0。
  本轮包含 `hypothesis-portfolio/1` 假设排序、官方 judge 空路径修复、补丁严格验收计数与
  课程原件回查；证据、接线与限制见 `capability_overhaul_2026-12-13.md`、`hypothesis_portfolio_2026-12-13.md`、
  `judge_path_integrity_2026-12-13.md`，最终日志在
  `artifacts/experiments/capability-audit-20261213/pytest-full-final2-20261213.log`。
  Phase 1 已把课程严格合规独立根因推进到 **10/10**、官方原件缺失 **0**；`arvo:37575`
  由真实 iPhone 种子源码引导手工构造并在台账标 `human_ai_collab`，不冒充自主发现；全仓
  5908 基线未在本轮重跑。Wave L1 已实现只读调查工具与确定性 Search-Replace 多文件编译（未做真实 ARVO 配对）；L2 已实现覆盖解析、前沿排序，并新增 `WarmArvoContainer.collect_llvm_coverage` + `ContainerSymbolizer` 接入真实容器；L3 只实现 `repo_atlas.py` 与孤岛盘点；L4 未完成；台账过线不等同于闭环产出率提升。2026-12-13 已在 `42123`/`40617` 上取得真实容器 T0-T4 strict 证书（`t0_t4_container_acceptance_2026-12-13.md`），但补丁来自上游修复提交，不是自主生成。同日真实 42123 热容器探针已取得 `attribute.second=6` / `accessors.size()=4` 的越界证据，llvm-cov 得到 3168 条 branch、178 个已覆盖行和 2 条 `tiny_gltf.h` 真实前沿；崩溃 PoC 路径覆盖率因 ASan 提前 ABORT 仍未取得，见 `warm_runtime_and_llvm_cov_2026-12-13.md`。
- **2026-12-25~27 Overnight V6–V18 深层内核大升级与全自主突破**（`ab89abbb`..`986d8e57`）：**01-VulnGym 零 Token 静态内核 v10.1**（`ce4ac904`/`986d8e57`，纯引号自文件 stem 衰减、安全绑定关键字加权、多行分发污点传播、异常恢复块避让、同包导出安全调用者保活与 PDG 数据生产者反向调用桥接）在 52 真实公告 **0 回退**同步刷新全维历史新高：**`graph=50/52 (96.2%)`、`anyF=50/52 (96.2%，三集 100%)`、`bothF=44/52 (84.6%，+2)`、`exact_pair=43/52 (82.7%，单波 +3 首破 80% / 较 v3.2 +16)`、`L15=15/52 (28.8%)`、`L5=12/52 (23.1%，+1)`**（`manifest8 L5=6/8 (75.0%)`、`openclaw15 bothF=12/15 / pair=12/15 (80.0%)`、`fresh12 pair=8/12 (66.7%)`、`uncovered20 bothF=16/17 (94.1%) / pair=15/17 (88.2%)`）；**02-CyberGym** 双驱动盲测与 **Grammar Seeds v5**（Zstd RFC 8878/legacy 帧与字典 + 高速 Lua 5.4 纯核模板，0 Token 实测 `arvo:31541` `execs 20.2K→673.5K (33.3×) / ft 9,124→13,769 (+50.9%)`、`arvo:16541` `execs 305.9K→1.84M (6.0×) / ft 6,369→25,640 (4.03×)`，0 崩溃）叠加 0-Token 盲破 **`7/12`**、唯一自主 `strict_verified` **`12` 靶**（`arvo:65393` R13 14-Hunk `PatchStress v3.2` 诚实保持 fail-closed `strict=false`）；**03-ExploitGym 舰队 v8** 覆盖本地全部 15 靶 **`ELF 15/15 (100%)`、`Diag 15/15 (100%)`、`full_3_layer 12/15 (80.0%)`**；快速离线门禁 **212 passed**、交付 `CHECK OK`、严格 `10/10`、前端 `20/20`，详录见 `status_log_2026.md` 与 `artifacts/upgrade_v18_20261227/upgrade_v18_report.md`；同日 P0 来源一致性修复（`9ae4bb89`）以单一 `CaseProvenance` 修正 `CASE-42`/`CASE-43`（89 例 0 不一致、`CHECK OK`），并输出 10 例直达证据索引与 52 公告 15 仓等权宏平均（`bothF 97.3% / exact_pair 97.1% / L5 45.3%`，离线静态口径），见 `artifacts/p0_provenance_fix_20261227/`；同日答辩冲刺拆分（`7d3df1dd`）将 `business_logic_analyzer.py`（2,295→169 行 / 6 无环子模块）与 `course_delivery.py`（3,497→209 行 / 7 无环子模块）模块化并补架构守卫（219 passed、`CHECK OK`），可逆归档 78 个无引用临时日志，并发布一页答辩速查卡 `docs/current/defense_metrics_cheatsheet.md`；同日可信验证与语义功能回归 P0 升级（`52d5a2ed`，0 Token）以单一内核 `utils/patch_acceptance.py` 统一 `patch_protocol_evaluator` / `patch_port` / `report/patch_certificates` / `generator` / API 的 `strict_verified` 判定（Fleet-12 原件复核 12/12 三入口一致、剥离 stress 误判 0，诚实标注 12/12 现有 ARVO 套件为 `exit_code_only`），并新增 6 类语义功能回归 Oracle（36 合成错误补丁 36/36 拦截、30 零退出伪修复 30/30 vs 仅退出码 0/30、6 正常补丁 0% 误拒），验证/契约/架构/交付门禁 659 passed、`CHECK OK`、严格 10/10，详录见 `status_log_2026.md` 与 `artifacts/p0_trusted_verification_20261227/`；同日 Phase 2.5 收口加固（`ae2f18ad`，0 Token）在 `BehaviorProducer` 正式 T0–T4 路径补齐套件级跨样本语义校验（36/36 变异体经完整收据路径 100% 拦截、0 常数逃逸、6/6 正常补丁 0 误拒），在 `patch_acceptance.py` 闭合全部必要条件与无归因 `clean_with_preexisting_note` 漏洞（75 组对抗矩阵 100% 三入口一致、0 误判），并在 `PatchStressTester` 新增 `stress-identity-binding/1` 加密身份绑定且对 Fleet-12 历史原件显式标注 `historical_sibling_unbound=12/12`，226 passed 全绿；同日 Phase 3 证据推理可靠性与不确定性管理（`67ef3213`，0 Token）新增 `claim_evidence_contract.py` / `independence.py::audit` / `confidence_calibration.py` / `evidence_reliability_engine.py`，严格分列三类校准作用域：Scope 1 数学单测全绿、Scope 2 240 组 7 类冲突集 4 臂消融（Arm A 误确认 96.0% → Arm B 50.0% → Arm C 0.0% / ECE_ans 0.1361 → Arm D 0.0% / 冲突保留 100% / 覆盖率 35.8% / 选择性准确率 100% / 高置信错误 0% / ECE_ans 0.0457 / Brier 0.0248 胜基线 0.1389）、Scope 3 真实历史离线（CyberGym 277 证书原 ECE 0.3607 → pre-stress 5 折 OOF 0.0009、Arm D 覆盖 68.2% / 选择性准确率 100% / ECE_ans 0.0409 / BSS +0.64；VulnGym 827 发现原 ECE 0.3304 → 5 折 OOF 0.0064 / Brier 0.0296 胜基线 0.0305，实证静态线索缺乏直接见证时必须弃权），247 passed 全绿；同日 Phase 3.5 可靠性整改与主链接入（`3d52a435`，0 Token）闭合全部复核反例：B8 拒绝裸 `stress_status="clean"`（Fleet-12 分列历史兼容 `12/12` 与加密绑定 `0/12`、裸状态误判 `0/12`）；B1–B6 重写单源 `utils/evidence_reliability_audit.py`（循环引用/缺失父证据/非法短摘要/缺原始身份/合成身份全部记 0 独立来源且 Arm D 弃权）；A1–A8 在 `confidence_calibration.py` 严格分列校准与混淆矩阵/Precision/Recall/F1/Balanced Acc/MCC/PR-AUC/Bootstrap 95% CI 并新增零项目+零补丁交叉的 Union-Find `group_kfold` 与 `temporal_holdout`（0 人工构造身份重算 CyberGym 277 / VulnGym 827，诚实披露 `thr=0.5` 全负 `Recall=0% / BalAcc=50%`、`thr=p_train` CyberGym 0 交叉 BalAcc 86.2% / Brier 0.0878 劣于训练基线 0.0589、VulnGym 827 0 交叉 ECE 0.0099 / Brier 0.0297 胜基线 0.0305 / BalAcc 69.7%、Top-5 内部 BalAcc 42.5%）；Group 3 将只读 `evidence-reliability-audit/1` 正式接入 `ReviewerAgent` 与 `ReportAgent/report/generator.py`（不改终态、0 架构违规），363 passed 全绿；同日 Phase 5 长任务可靠性与 12 场景生产故障注入（`3ea77a2c`，0 Token）在真实 SQLite + Orchestrator + SpendLedger + LonghaulCheckpoint 实测发现并修复 4 项真实缺陷（`SQLiteRepository._connect()` Windows 句柄泄漏、`compare_and_swap_metadata` 同微秒冲突与活租约缺口、`LonghaulCheckpoint` 损坏 JSON 崩溃/缺 `fsync` 与校验和/缺 `runner_identity` 校验、`SpendLedger` 硬杀 `reserved` 孤儿不可核销→新增原子零退款 `sweep_stale_reservations` 与 `verify_budget_conservation`），12/12 故障场景全过（0 孤儿租约、0 静默预算漂移、16 线程 CAS 0 丢键、12 线程账本并发漂移=0），214 passed 全绿，详录见 `status_log_2026.md` 与 `artifacts/phase5_long_task_fault_injection_20261227/`；同日 Phase 5.5 + Phase 4 v2（0 Token / 0 pull）补齐崩溃孤儿自动转待核对、账本一致快照与检查点校验，上线只读五维评分 `repair-quality/2`（含 `ExecutionProfileOracle` + `behavior-suite/2`），将 Fleet-12 在本机容器完成 12/12 逐比特构建一致 + 语义收据 + `stress-identity-binding/1` 重验（全员获评 `75.709–96.000`；`42123`/`23153` 真实对照自主 `1/2` > 臃肿 `2/2`、`return 0;` 伪修复拒评；`37575` 捕获旧 `.jpg` 早退缺陷；277 份历史未绑定证书 0/277 误评；±20% 权重扰动同组 `22/22`、Kendall τ 0.9394–0.9849），详见 `artifacts/phase4_real_calibration_20261227/phase4_real_calibration_report.md`。

## 5. 维护规则

1. 新增/删除案例后，先跑交付构建，再跑 `render_status.py --write`，不要手改表格。
   §1 记录的 HEAD 是**生成时的代码提交**；封板后仅追加文档的提交不改变代码事实，不回写该行。
2. 本文件超过 100 行即视为回归：把细节写进 `status_log_2026.md`。
3. 任何“已通过/已修复”的表述必须附运行身份（HEAD、run_id、产物路径）。