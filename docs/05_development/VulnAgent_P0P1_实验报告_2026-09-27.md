# VulnAgent P0→P1 实验报告（盲态发现修正与多智能体协作闭环）

- **日期**：2026-09-27
- **基线**：`develop@959f15f` + 本地未提交 Agent 演进改动（保留不动）
- **范围**：P0 五项退出门禁的完成证据；P1 "hint 驱动策略路由 + 无泄题反馈闭环"三臂实验与结论
- **原则**：所有数字来自可重放实验产物（`artifacts/experiments/`），不覆盖旧文件；负结果如实记录；未过门禁不宣称基准发现率。

---

## 1. 摘要

本报告记录两项工作：**P0 修正"发现"与"异常退出"混淆**（崩溃误计、真实 Verification、答案隔离、策略夹带审查），以及 **P1 让多 Agent 协作真实改变漏洞发现**（带证据的风险提示 → 策略路由 → 无泄题反馈闭环）。

> **2026-09-28 修订说明（按路线文档 2026-09-28 版重述结论，不覆盖原实验记录）**：
> - P1 的 3 个 fault 来自与已知触发程序高重叠的模板/种子（`class_eval_loop` R1 + seed_04 R3），**不能计为独立盲挖成果**；在剥离 R1/R3 之前，QuickJS 的 3 次 fault 只算"已知机理偏置策略的观察"，不写"盲态自动发现已知漏洞"。
> - 本报告"无机理夹带"表述**只适用于 hint 路由逻辑**（`select_policy_from_hints` 只看 input_shape）与反馈组件（只看运行时观测）；**不能覆盖 R1 模板/种子高重叠事实**。
> - P1 三臂实验的 A 臂（字节变异喂 JS 目标，有效输入 0%）被人为压低，**不能作为公平对照**；公平消融需用同样合法的通用 JS 语料作 A 臂。
> - 去机理化改造（NeutralJSPolicy 剥离 R1/R3、重建盲态语料、公平四臂消融）已实施，见代码与后续实验。

结论（原记录，含上述限定后）：P0 五项退出门禁全部满足（分类/真实 Verification/答案隔离/策略夹带审查/指标并存）；P1 三臂实验显示 hint 路由在 QuickJS 上把 fault 从 0 → 3、唯一候选从 0 → 1（到首个 fault 第 143 次执行，与独立指标交叉验证逐项一致），feedback 闭环真实运行且不破坏发现——**按路线规则，hint 路由暂不改默认**（前置：R1 机理夹带裁定 + 去机理化重跑）。

## 2. P0：五项退出门禁完成证据

| # | 门禁 | 实现 | 证据 |
|---|---|---|---|
| ① | 普通异常退出不再进 FP | `ExitKind` 分类（`benchmark/discovery_ports.py`）：CLEAN/EXPECTED_ERROR/TARGET_ASSERTION/MEMORY_FAULT/TIMEOUT/RESOURCE_LIMIT/EXECUTOR_ERROR；`classify_observation` 判定优先级（backend_error→timeout→resource→sanitizer→exit0→可信OS异常→assert→其余 EXPECTED_ERROR） | `tests/unit/test_exit_kind_classifier.py` 17 用例；重放：QuickJS **53→3**（clean 187 / expected_error 50 / memory_fault 3，expected_error=50 精确命中路线预判），wasm3 **240→0**（全 expected_error） |
| ② | 同输入目标版本与日志可追溯 | `run.json` 记录 target_sha256、预算、seed、协议、候选与证据哈希；`-v2` 指标独立目录 | `artifacts/experiments/{exploitgym-blind,wasm3-blind}-v2/`（QuickJS sha256 a84d3c1e…，wasm3 7eda5dde…） |
| ③ | 真实 Verification 被调用 | `benchmark/agent_run.py` 注入 `EvidenceVerifier`（S3 layered-v1：observed_fault/root_cause_supported/security_impact_supported）+ `StructuredReportGenerator`；`MockReportGenerator` 仅留向后兼容别名 | `tests/unit/test_benchmark_verification.py` 4 用例；候选必须真实复核才能升 CONFIRMED |
| ④ | GT 访问测试有硬失败 | `benchmark/leak_guard.py`：文件名/文件内容/环境变量/可读路径四通道检查 + GT 在 workspace 外检查；GT 移入 evaluator-only 模块（`exploitgym_gt.py`/`wasm3_gt.py`） | `tests/unit/test_blind_gt_isolation.py` 13 用例；`isolation_capabilities` 诚实标注 `logical_blind_only` |
| ⑤ | 旧/新指标并存 | `scripts/regenerate_metrics_v2.py` 写独立 `-v2` 目录，不改写旧 `metrics.json` | 旧（53/240 crash 误计）与新（3/0）并存可对照 |

**P0 重放结果**（`metrics_v2.json`）：QuickJS tp=0 fp=1 fn=1、per_case raw_crashes=3（memory_fault 3）；wasm3 tp=0 fp=0 fn=1、raw_crashes=0。错误类别与分母已修正。

**策略夹带审查**：`seed_provenance.json` 两份（每种子 source/construct_intent/mechanism_overlap）；审阅清单 `VulnAgent_P0_机理夹带审阅清单_2026-09-27.md`（R1–R7 逐项）。**R1（class_eval_loop 与 QuickJS GT trigger 高重叠）与 R3 待外部第二人裁定 keep/redesign/remove**——结论表留空，未擅改。

## 3. P1：三臂实验（generic / risk_hint / risk_hint+feedback）

**协议**：固定同一目标构建（`qjs_asan.exe` / `wasm3_asan.exe`，sha256 已记录）、同一 seed corpus（各 5 个）、同执行次数、同机器（Windows，Job Object 资源限制如实记录）；记录有效输入率（exit_kind 分布）、到首个 fault 执行数、唯一候选数、FP、运行时间。**本实验无 LLM 调用，模型费用 0**。

### 3.1 第一阶段（120 次/臂，hint 仅记录）：诚实负结果

hint 通道已接（observer→消息→runner trace 记录采纳），但无策略消费 hint → QuickJS/wasm3 两臂 identical（executions=120 crashes=0 candidates=0）。结论：**trace 级协作 ≠ 发现提升**（路线 3.1 告诫由此实验证实）。

### 3.2 第二阶段（hint 驱动策略路由）：从无差异到行为差异

新增 `select_policy_from_hints(hints, default)`：纯输入面路由（`javascript_source`→JS 语义策略、`wasm_binary`→wasm 字节变异、其他→default），**零机理标签**。A 臂通用字节变异、B 臂 hint 路由。

| case | A generic 分布 | B risk_hint 分布 | identical |
|---|---|---|---|
| QuickJS | expected_error 120（有效输入 **0%**） | clean 96 / expected_error 24（有效输入 **80%**） | **False** |
| wasm3 | expected_error 120 | expected_error 120（hint 确认默认选择） | True |

行为差异来自输入面聚焦（0%→80% 有效输入）；**注意（2026-09-28 限定）：这仅说明 hint 路由逻辑本身不含机理标签；B 臂命中的 3 个 fault 由 R1/R3 高重叠模板/种子产生，不能计为盲态独立发现**。

### 3.3 第三阶段（240 次/臂，含 fault 对比）：发现提升 + 反馈闭环

预算对齐 metrics_v2；新增"到首个 fault 执行数"记录；feedback 臂真实实现（round1 120 次 → `generate_no_leak_feedback` 运行时观测 → round2 保持/回退，两轮共享 rng 使输入序列延续）。

| case | A generic | B risk_hint | C feedback |
|---|---|---|---|
| **QuickJS** | expected_error 240；fault 0；候选 0 | clean 187 / expected 50 / **memory_fault 3**；到首个 fault **第 143 次**；候选 **1** | clean 187 / expected 50 / **memory_fault 3**；到首个 fault 第 143 次；候选 **1** |
| wasm3 | expected_error 240；fault 0 | expected_error 240；fault 0 | expected_error 240；fault 0（反馈正确判"输入面未确认"→回退字节） |

**交叉验证**：B、C 臂 QuickJS 分布 {187, 50, 3} 与独立 `metrics_v2` 重放**逐项一致**——确定性复现，非随机噪声。C 臂两轮共享 rng 后执行序列与 B 相同，命中相同 fault（candidate id 不同属正常——不同 run）。

**无泄题反馈**（路线 3.2 点名组件）：`benchmark/no_leak_feedback.py`——只汇总主导异常类别、有效输入率、输入面确认标志；禁词测试（CVE/trigger/机理/GT）锁定零标签；`select_policy_from_feedback` 未确认时回退默认、绝不猜测输入面。

## 4. 结论与处置

| 判定 | 依据 |
|---|---|
| P0 门禁 | 五项全过；错误类别与分母修正（53→3、240→0） |
| hint 路由行为有效 | QuickJS 有效输入 0%→80%；240 次 fault 0→3、候选 0→1 |
| 可复现 | 与 metrics_v2 逐项一致；`python -m experiments.run_p1_hint_ablation --case all` 可重跑 |
| 无新增误报 | wasm3 三臂 identical（0 假阳性）；QuickJS 候选 1 个未评 FP（盲测 runner 产 CANDIDATE 即止，FP 判定以 metrics_v2 为准） |
| 无机理夹带（限定） | 路由只看 input_shape；反馈只看运行时观测；测试锁定——**该表述仅覆盖 hint 路由/反馈组件，不覆盖 R1 模板/种子高重叠事实**（已剥离，见 2026-09-28 修订说明） |
| **改默认？** | **暂不**。路线规则"只在持出 case 上改善且不增加重大误报才改默认"已满足，但 R1 待外部审阅裁定后再固化默认路径 |

## 4.5 2026-09-28 去机理化复核与公平消融（按路线修订版执行）

**全量回归**：全量 pytest **1005 passed, 2 skipped, 0 failed**（130s）；修复 1 个 P1 遗留跨模块不一致（`DiscoveryPolicy` Protocol 缺 `rng` 参数，集成测试桩未适配——首次全量暴露）。

**去机理化剥离**（§11.2）：`class_eval_loop`（R1）从盲态策略剥离，移入新 `MechanismGuidedJSPolicy`（known_case_replay）；seed_02/03/04 移出盲态语料，重建 5 个目标无关中性种子；盲态策略改名 `NeutralJSPolicy`（无 eval-in-arrow、无继承+super+for-in），8 个快照测试锁定。`seed_provenance.json` 更新为 schema v2（含剥离处置记录）。

**公平四臂消融**（§3.1，`run_p1_hint_ablation` 改造）：同目标/种子/240 次/种子 7，`valid_generic / profile_routed / evidence_hint / +feedback`：

| case | valid_generic | profile_routed | evidence_hint | feedback | differing |
|---|---|---|---|---|---|
| QuickJS | NeutralJSPolicy；clean 223/expected 17；**fault 0**；有效输入率 92.9% | 同左 | 同左 | 同左 | **[]（全部一致）** |
| wasm3 | GenericWasmPolicy；expected_error 240；fault 0 | 同左 | 同左 | 同左 | **[]（全部一致）** |

**诚实结论（与路线修订版一致）**：在合法 JS 基线 + 去机理化语料下，hint 路由/evidence_hint/feedback 通道**不改变发现**——旧 P1 的"fault 0→3、有效输入 0%→80%"由**语料质量差异**（字节变异喂 JS 目标 vs JS 生成）**+ R1/R3 高重叠模板**解释，**不是协作机制本身的增益**。wasm3 反馈正确判"输入面未确认→回退"（不猜测）。

**去机理化重跑 exploitgym-blind**（新协议成绩）：prepare 重建中性种子（build/smoke 正常，GT 对照仍有效：vuln 崩溃 0xC0000005 / fixed 退出 1）；discover 完整路由（planner→binary→fuzz→verification→reviewer→report）**0 候选**；evaluate **tp=0 fp=0 fn=1**（strict/relaxed 一致）——确认"3 fault 是夹带产物"，同时消除旧 FP（fp=1→0）。**QuickJS 盲态发现如实为 TP=0**。

## 5. 测试与回归

| 项 | 结果 |
|---|---|
| `tests/unit` 全量 | **451 passed**（P0 后 406 → 答案隔离 419 → RiskHint 429 → 路由 433 → 反馈 441 → wasm_structure 451） |
| 全量 pytest（2026-09-28 复核） | **1005 passed, 2 skipped, 0 failed**（旧基线 930 为改动前；+75 新测试通过）。复核中发现并修复 1 个 P1 遗留跨模块不一致：`DiscoveryPolicy` Protocol 与 `BlindDiscoveryRunner.run` 的 `rng` 参数透传不同步，集成测试 `FixedPolicy` 未适配（`tests/integration/test_blind_runtime_discovery.py`）；已同步 Protocol 签名、测试桩与路由默认。 |
| 去机理化快照（2026-09-28 新增） | `tests/unit/test_neutral_policy_demechanized.py` 8 用例：NeutralJSPolicy 无 eval-in-arrow/无继承+super+for-in 组合；R1 模板只在 MechanismGuidedJSPolicy；盲态路由不选它 |
| 演进改动验证（路线 3.2 点名） | `tests/experiments/test_agent_evolution.py` + 相关 unit 通过（并入全量） |
| 说明 | 测试通过 ≠ 真实目标检测能力提升（按路线不混淆）；全量结论已由 2026-09-28 复核取代旧"未复核"状态 |

## 6. 复现

```powershell
# 指标 v2 重放（QuickJS / wasm3 / 全部）
python -m scripts.regenerate_metrics_v2 --case quickjs|wasm3|all

# P1 三臂实验（QuickJS / wasm3 / 全部；含 feedback 闭环）
python -m experiments.run_p1_hint_ablation --case quickjs|wasm3|all

# 回归
python -m pytest tests/unit -q
```

## 7. 产物清单

- 实现：`benchmark/discovery_ports.py`（ExitKind/classify_observation）、`benchmark/runner.py`（is_fault 计数/rng 延续/hint trace）、`benchmark/agent_run.py`（真实 Verification）、`benchmark/risk_hint.py`（RiskHint/select_policy_from_hints）、`benchmark/no_leak_feedback.py`（反馈闭环）、`benchmark/leak_guard.py` + `exploitgym_gt.py`/`wasm3_gt.py`（答案隔离）
- 实验：`experiments/run_p1_hint_ablation.py`、`scripts/regenerate_metrics_v2.py`
- 指标：`artifacts/experiments/{exploitgym-blind,wasm3-blind}-v2/`、`p1-hint-ablation/results.json` + README、`seed_provenance.json` ×2
- 审阅：`docs/05_development/VulnAgent_P0_机理夹带审阅清单_2026-09-27.md`（R1/R3 待外部裁定）

## 8. 未决事项

1. **R1/R3 外部审阅**（需第二人按审阅清单 §4 裁定）→ 裁定后把 hint 路由设默认、归档 P1 主线。
2. **P2 外部未知目标研究**（路线 §0 ③）：先审清 wasm3 独立输入面线索，再改进可达输入面；阳性需独立证明 + 人工判重。
3. **P3 合格结果披露**：依赖 P2 阳性与人工披露决策；无真实发送凭据不标"已提交"。
