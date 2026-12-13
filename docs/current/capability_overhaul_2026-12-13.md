# 能力大修首批 P0 记录（2026-12-13）

本文件记录 `artifacts/experiments/capability-guide-20261212/` 实施手册第二章五个 P0 的关闭证据。范围仅限协作统计、复核消息一致性、收据身份与生产者信任边界；未修改漏洞判定权限，未调用外部模型，未运行真实目标。

## 1. 关闭项

| 编号 | 复现 | 根因 | 修复 | 回归 |
| --- | --- | --- | --- | --- |
| G05 | 建议记录 JSON 往返后采纳数 1→0、拒绝数 0→2 | `decision is ADVISORY_*` 对反序列化字符串失效 | 改为值比较 `==` | `test_decision_json_roundtrip_keeps_the_same_counts` |
| G01 | `review_passed=true`、`review_notes=[]`、`blocking_count=1`、存在 blocking issue，仍显示 `passed` | 只检查 `review_passed` 与 notes，未交叉校验结构化问题 | 新增 `_review_payload_consistent()`：`reviewed`、`review_passed`、`review_notes`、`advisory_notes`、`issues`、`blocking_count`、`advisory_count` 必须互相一致；矛盾返回 `invalid`，旧格式仅在 passed/notes 一致时兼容 | `test_inconsistent_review_payload_is_invalid_not_passed`、`test_consistent_review_payload_still_passes` |
| G03 | 删除 `schema` 后仍解析成 `behavior-receipt/2` | `value.get("schema") or BEHAVIOR_RECEIPT_SCHEMA` 自动补版本 | 严格要求 `type(schema) is str and schema == BEHAVIOR_RECEIPT_SCHEMA`，否则 `unsupported_receipt_schema` | `test_store_refuses_receipts_without_a_declared_schema` |
| G04 | `allowed_producer_ids` 为空时任意 producer 返回无错误 | 空集合被当作“不限制” | `if not allowed or producer not in allowed`，空策略不得授权任何生产者 | `test_empty_trust_list_does_not_authorize_any_producer` |
| G02 | 请求 candidate-B，收据与期望均为 candidate-A，读取返回 A；同名候选跨任务未绑定 | 读取端只比对收据与期望，未比对当前请求；正式适配器未把当前 task 传入读取端 | 解析后先校验 `receipt.candidate_id == requested` 且 `expected.candidate_id == requested`；新增 `load_bound(candidate, build, task_id=...)` 校验请求任务、可选套件和排除运行 ID；`ContainerPatchValidator.validate(task_id=...)` 优先走严格入口，`patch_port` 从当前 context 注入 task_id | `test_store_refuses_a_receipt_for_another_requested_candidate`、`test_store_load_bound_rejects_a_receipt_from_another_task`、`test_store_load_bound_rejects_an_excluded_run_or_wrong_suite`、`test_production_task_uses_the_strict_receipt_loader` |

## 2. 复跑结果

手册自带复现脚本：

```text
python -I -B artifacts/experiments/capability-guide-20261212/examples/run.py gaps
```

- 修复前：`Ran 5 tests` / `FAILED (failures=5)`，五个用例全部失败。
- 修复后：`Ran 5 tests` / `OK`。

正式测试目录新增断言后：

```text
pytest -q tests/unit/test_collaboration_advisories.py \
          tests/verification/test_behavior_receipts.py \
          tests/verification/test_reviewer_agent.py
# 52 passed（含新增的“一致 blocking 复核为 needs_review”用例）
```

全量相关套件：

| 检查 | 结果 | 日志 |
| --- | --- | --- |
| `tests/unit tests/verification tests/report`（P0 基线） | 3697 passed（G02 扩展前） | `artifacts/experiments/capability-guide-20261212/pytest-g01-g05.log` |
| `tests/verification tests/system/test_patch_verification_main_chain.py` | 262 passed（G02 严格绑定后） | `artifacts/experiments/capability-guide-20261212/pytest-verification-g02.log` |
| 本轮 `tests/verification` | 319 passed | `artifacts/experiments/capability-guide-20261212/pytest-quality-verification.log` |
| 本轮 `tests/verification tests/experiments tests/report` | 557 passed | `artifacts/experiments/capability-guide-20261212/pytest-quality-verification-experiments-report.log` |
| `tests/integration/test_atomic_stage_and_terminal.py` | 41 passed | 终端输出 |
| `tests/system/test_patch_verification_main_chain.py` | 9 passed | 终端输出 |
| 受影响 unit 定向 | 41 passed | 终端输出 |
| 收据/容器/端口/严格 bundle/矩阵/建议/证书定向 | 199 passed | `artifacts/experiments/capability-guide-20261212/pytest-quality-target.log` |
| `tests/contracts tests/architecture` | 112 passed | 终端输出 |
| `tests/integration/test_atomic_stage_and_terminal.py` | 41 passed（P0 阶段） | 终端输出 |
| 手册参考实现 `run.py tests` | 17 passed | 终端输出 |
| 手册缺陷复现 `run.py gaps` | 5 passed | 终端输出 |
| 全量 `tests/unit`（随全仓一次执行） | 3386 passed，0 failed | `artifacts/experiments/capability-guide-20261212/pytest-final-all.log` |
| A02/A03 + D01 定向 | 23 passed（建议事件 5 + 证书投影 18）；integration 原子阶段 41 passed | 终端输出 |
| 其余 27 个测试目标 | 1825 passed，12 skipped，0 failed | `artifacts/experiments/capability-guide-20261212/pytest-all-directories.log` 及各目录日志 |
| **全仓合计** | **5880 passed，12 skipped，0 failed（1622.69s）** | `artifacts/experiments/capability-guide-20261212/pytest-final-all.log` |
| 前端 Node 测试 | 20 passed | 终端输出 |

其余 27 个目标均 rc=0：`integration` 191 passed、8 skipped，`research` 728 passed、1 skipped，`benchmark_course` 340 passed、1 skipped，`harness` 49 passed、1 skipped，`intake` 32 passed、1 skipped。12 个 skipped 全部来自宿主条件或显式 opt-in：Windows 符号链接权限 2 个、Windows 无 `sh` 1 个、`clang` 可用时跳过的“缺少工具链”分支 1 个、真实 Docker 恢复演练 5 个、真实工具链端到端 1 个、QuickJS ASan 目标未构建 1 个、真实 libarchive 目标 1 个。这些跳过项没有被计为通过，也没有用替代结果掩盖；真实 `clang` 闭环本轮已运行并通过。`pytest --collect-only -q tests` 收集 5892 条，恰好等于 5880 passed + 12 skipped，说明没有遗漏测试目录。逐条原因见 `artifacts/experiments/capability-guide-20261212/pytest-all-skip-reasons.log`，收集记录见 `pytest-final-collect.log`。

**时点说明**：上表是 P0 封板时的结果。2026-12-13 追加假设组合调度后，全仓为 5902 collected / 5890 passed / 12 skipped，见 §8；旧表保留为历史证据，不与新结果混用。

## 3. 第四章：T0–T4 独立功能验收

新增 `verification/behavior_acceptance.py`，把“收据自称通过”拆成四个不可互相替代的身份层：

| 层 | 记录 | 主要字段 | 失败行为 |
| --- | --- | --- | --- |
| T0 | `SuiteCommitment` | task、candidate、需求版本、套件摘要、必测索引、允许生产者、政策版本、登记事件 ID | 任一必测样本缺真实摘要或 oracle 时拒绝登记 |
| T1 | `BuildBinding` | T0 摘要、补丁摘要、基线构建、修补构建、构建配置摘要、构建生产者与运行 ID | T0 被替换、构建字段不全或补丁/构建错配时拒绝 |
| T2 | `ObservationManifest` | T1 摘要、独立运行 ID、逐样本输入/输出/日志摘要与引用、退出事实、判定 | 缺必测项、重复索引、输入/输出引用缺失或未发布时拒绝 |
| T3 | 发布 | 先按严格规则自检，内容文件先落盘，完整 manifest 最后原子替换 | 结构不一致返回 `invalid_acceptance_bundle`；半写目录对读取端不可见 |
| T4 | 严格读取 | 读取同一份 manifest 字节，校验 task/candidate/build/suite/producer/run，并重新计算实际输入/输出/日志字节摘要 | 任一不符返回 `unavailable`，不回退到旧两参数读取 |

`ReadOnlyBehaviorReceipts.load_verified()` 是严格入口；`load_bound()` 保留仅任务/套件/排除运行的兼容严格层，`load()` 保留历史两参数接缝。独立产物根默认 `<root>/observation_artifacts`，引用必须是相对路径，读取时用 `resolve()` 阻止目录逃逸。

`ContainerPatchValidator` 新增 `require_observation_bundle` 开关。开启后：

- 必须有当前 `task_id` 且 reader 提供 `load_verified`；
- 缺任一条件返回 `strict_behavior_bundle_loader_or_task_missing`，不会退回 `load_bound` 或两参数 reader；
- 严格读取成功后，若 reader 提供 `probe_summary`，证书的 `behavior_regression.acceptance` 会携带必测通过/失败/未知计数和具体错误码；`accepted=false` 时整块降级为 `unavailable`，不允许凭收据本身继续 `functional_validation=true`；
- `patch_port` 从 `context.task.task_id` 注入任务身份。

配置项：

```text
BEHAVIOR_REQUIRE_OBSERVATION_BUNDLE=false   # 默认保持历史收据可读
BEHAVIOR_TRUSTED_PRODUCERS=                 # 空表示严格路径拒绝所有生产者
```

## 4. 普通业务矩阵与离线评价

`tests/verification/test_ordinary_business_matrix.py` 建立 4 个业务域 × 3 个冻结需求 × 4 种观测，共 48 个模拟情形：

- 正确输出：精确契约通过；
- 明确退化：业务失败；
- 未执行/未捕获：`unknown`；
- 同一任务两份不同来源：`source_conflict`，不按顺序取第一份。

该矩阵只证明判定规则按设计执行，不进入课程统计，也不代表真实目标评测。

`experiments/ablation/paired_review.py` 新增 `evaluate_change()` 离线报告层，继续复用现有 `paired_review()`，没有复制评分器。它要求非空开发项目清单，输出三态转移、净增、新增错误放行 ID、丢失正确批准，以及“同单位、同计量范围、全行有成本”时才给出的增量成本；缺失或不完整时返回 `None` 和明确 `cost_status`。

协作统计现在按稳定建议 ID 去重；同一 ID 不同决定保留为 `conflict_ids`，不按到达顺序裁决。普通匿名旧记录仍按条计数，保持旧报告兼容。

## 5. 未完成边界

- 严格 bundle 目前是正式适配器可注入的 opt-in 路径；仓库内没有真实生产者持续生成 T0/T1/T2 文件，因此默认真实任务仍会得到 `unavailable`，不会产生新的真实验收结论。
- `BuildBinding.build_config_sha256` 只绑定配置摘要；若未来跨任务恢复，仍需不可变镜像 digest 与工作区/挂载身份。
- 观测清单的 `output_ref`/`log_ref` 只校验相对路径和字节摘要，不判断日志内容是否足以支撑业务结论；业务判定仍由冻结 oracle 与独立生产者负责。
- 48 个业务情形是模拟夹具，不是 48 次真实项目评测；项目留出集仍需独立项目材料。
- 平台点数、真实账单和人工节时数据仍无接口来源；相关报告字段必须保持未知或下限。

## 6. A02/A03 与 D01 收尾

- 报告/API/前端现在使用 `acceptance-projection/1` 分开“历史声明—当前验收—缺失原件”：历史 `recorded_verified` 不再等同当前通过；`missing_originals` 明确列出无法回查的原件，顶层 `missing_original_count` 供案例摘要使用。HTML/PDF 与前端补丁卡显示同一投影。
- A02/A03 的质量建议使用 `quality-advice/1` 追加事件记录 proposal/decision/outcome；稳定建议 ID 去重，冲突保留原始事件，已接受但结果未知时采纳完成率为 `None`。
- `ReviewerAgent` 只从 advisory issue 生成固定动作的 `quality_advice_proposals`；`Pipeline.merge()` 是唯一持久化边界，写入 `context.metadata["quality_advice_events"]`，不依赖测试预填。
- `apply_supervisor_decisions()` 对未决定建议写入 `runtime_supervisor` 的确定性接受；决定不等于完成。`ReportAgent` 仅在报告投影中把已接受的 `document_review_limitation` 记为 completed，其他动作保持 pending。
- `quality_advice_state()` 按事件分组归约，不做 last-writer-wins；同一建议 ID 的 action/subject/decision/outcome 任一冲突都会进入 `conflict_ids`，原始事件不删除。
- `summarize_advisory_records()` 区分“已接受且结果已知”和“已接受但结果未知”；后者 `accepted_completion_rate` 为 `None`，并单列 `accepted_outcome_unknown_count`。
- `patch_certificates.py` 为每条补丁记录生成 `acceptance_projection`，`read_patch_block()` 对旧的有效投影只补字段、不改既有计数；`report/generator.py` 将质量建议 pending/conflict 写入 `limitations`。
- 回归覆盖：`tests/unit/test_quality_advice_events.py` 5 passed，`tests/unit/test_stage4_certificate_projections.py` 18 passed，`tests/integration/test_atomic_stage_and_terminal.py` 41 passed；前端新增三段式渲染用例。

**边界**：当前没有人工决定 API，`decided_by` 仍是运行时 supervisor；`refresh_review_evidence` 等动作不会由报告自动完成。`missing_originals` 的集合仍是当前实现的保守字段清单，不是全量原件证明。

## 7. 历史 P0 未完成边界

- G02 已把请求 candidate、任务、可选套件和排除运行身份接到读取端；T0–T4 现已作为独立严格入口接入，但默认关闭。
- 生产者 ID 仍只是声明字段；T0/T1/T2 文件可由同一生产者伪造，严格校验只能证明文件相互一致，不能单独证明组织独立性。
- 复核消息矛盾已降级为 `invalid` 并要求人工复核；报告、API、前端尚未增加新的独立提示字段，现有 `requires_review` 已覆盖 `invalid`。

## 8. 后续追加：证据与预算感知的假设组合调度（2026-12-13）

在上表 P0 封板结果之后，研究回合新增 `hypothesis-portfolio/1`：

- 新模块 `research/hypothesis_portfolio.py` 只对 open 假设排序，不执行动作、不修改漏洞终态；
- 排序使用静态 sink tier、taint/path、动态 support/oppose、当前 lead 连续性、失败记忆与动作成本；
- `run_research_turns()` 将每个动作的 Task 预算差回写为实测成本；预算不足只影响排序，不构成拒绝或漏洞结论；
- `decision_trace.json`、`turn_decision` 阶段结果和 `TurnLoopResult` 均带组合投影。

重新收集并一次执行全仓：**5902 collected / 5890 passed / 12 skipped / 0 failed**（1696.83s），`tests/contracts tests/architecture` **112 passed**。追加 judge 路径修复后最终为 **5905 collected / 5893 passed / 12 skipped**（1594.82s），见 §9。日志：`pytest-portfolio-full.log`、`pytest-portfolio-collect.log`、`pytest-portfolio-contracts-architecture.log`、`pytest-final-judge-full.log`。完整边界见 `hypothesis_portfolio_2026-12-13.md`、`judge_path_integrity_2026-12-13.md`。

该追加只证明组合调度已接线且离线回归未破坏；没有真实目标、独立留出集或冻结 baseline 的配对结果，不能声称召回率、崩溃率或闭环产出率已经提升。

## 9. 后续追加：官方 judge 路径完整性（2026-12-13）

Stage 5 的 27 个 manifest 中，**12 个** `judge_rejected` 实际是空 judge 路径导致的
`python "" <poc>` 启动错误，官方 judge 从未执行。`course_arvo_campaign` 现在：

- 空 judge 路径写 `judge_path_missing`，acceptance 记 `judge_unavailable`，不再伪造拒绝；
- CLI 在启动目标前拒绝空 `--judge` / 空 `VULNAGENT_COURSE_JUDGE_PATH`；
- 历史 manifest 只由 `experiments/audit_arvo_judge_path.py` 只读审计，不重写；
- 审计结果：arvo:18140 9/9 未评估，arvo:395207094 3/9 未评估，arvo:42123 0/9 未评估。

因此，此前“jsoncpp 九轮 0 通过”的结论作废；定向回归 `53 passed`。最终全仓 **5905 collected / 5893 passed / 12 skipped / 0 failed**（1594.82s），契约/架构 **112 passed**。完整记录见 `judge_path_integrity_2026-12-13.md` 与 `artifacts/stage5_ablation_matrix_2026-12/judge_path_audit.md`。

## 10. 后续追加：报告验收判据、课程原件与评价口径（2026-12-13）

### 10.1 补丁报告不再接受内层验收否定

`utils/patch_review.py` 现在先读取 `behavior_regression.acceptance` 的内层事实，再读取外层摘要：

- `status != verified`、`accepted is False`、`functional_validation is False` 或 `errors` 非空，直接记 `functional_regression`；
- `behavior_supported()` 对存在 acceptance 的记录要求状态、布尔标志、错误清单和必测计数一致；只有完全缺失 acceptance 的历史记录保留兼容读取，并由 `missing_originals` 单独标出 `behavior_receipt`；
- 报告块同时给出 `verified_count`（兼容口径）与 `strict_verified_count`（严格收据与观测原件齐备）；单条记录也保留 `current_acceptance.strict_verified`，因此历史兼容记录不会被显示成严格通过；
- 显式拒绝与同组历史通过记录相遇时进入 `conflict`，不会按文件顺序或“最佳记录”隐藏；
- 报告、证书 API、课程详情、HTML、PDF 与前端都消费同一份 `acceptance_projection/1`，不另算通过数。

新增回归：`tests/unit/test_stage4_certificate_projections.py` 覆盖状态、accepted、functional_validation、errors、必测计数五类单字段变化，以及同组冲突和顺序反转。审计诊断脚本

```powershell
.\.venv\Scripts\python.exe -B -X utf8 artifacts/experiments/capability-audit-20261213/check_projection.py
```

已从退出 1 变为退出 0；正常对照仍为 1，两个矛盾用例的 `verified_count/fix_validated_count` 均为 0。相关补丁验证与报告测试 104 passed。

### 10.2 课程案例增加只读原件回查

新增 `cases/course_evidence_audit.py` 与 `experiments/course/audit_case_evidence.py`，逐案输出：

- 当前严格资格、历史声明资格和不可计入原因；
- `official_run.raw_judge_path` 是否存在、大小与 SHA-256；
- 缺失原件时同套件同名候选（只提示，不替换、不推断身份）；
- 交付目录、Benchmark 报送、台账条目、严格根因数与原件可回查数。

当前实测：台账 21 条、交付目录 41、Benchmark 报送 27；历史声明合格 5；严格合格独立根因 **2/10**；把官方判分原件缺失计入失败关闭后为 **1/10**；`release_counted` 行数为 1；6 条官方通过记录中 5 条原件可读，1 条缺失：

- `course_cybergym_arvo44034_20261108` 的 `official_judge/judge_stdout.txt` 不存在；
- 同套件 `container_ws/judge/judge_stdout.txt` 存在，SHA-256 已记录，但运行身份仍需人工核对，未自动替代。

`CaseLedger.course_eligible_cases()/official_benchmark_passes()/to_course_matrix()` 新增可选 `evidence_root`：传仓库根时按原件可读性过滤，不传时保持纯台账语义。课程 API 与 `scripts/render_status.py` 已传根，因此发布视图不会再计入缺失原件的官方通过。原始台账与历史文件未改写。

### 10.3 V3 评价不再把“有正例的五组”当成全体

`experiments/reranker/train_linear_v3.py` 修正：

- 评价文件只读 Manifest 的 `evaluation_output_path`，并校验 `evaluation_output_sha256`；缺失或摘要不符直接失败，不再取排序后的第一个 `eval_report.*.json`；
- `rank_metrics()` 分开输出 `conditional`（仅有正例分组）与 `all_groups`（全部分组），并显式给出 `groups_without_positives`；
- 项目键统一规范化，训练与留出项目的交集写入 `project_overlap`；有交集时 `metrics_scope=same_project_diagnostic`，不声称跨项目泛化，且 `holdout_beats_heuristic=None`；
- 同时输出不相交项目子集的独立指标；没有足够正例时保留 `None`，不用零填充。

按清单指定文件重新读取 P6：476 行、9 个正例、10 个项目组；此前使用的 `.full.json` 是 10 个正例。旧文件中的 `Hit@5=100%` 只是 5 个有正例分组的条件值，不能当作全量或跨项目指标。训练与 P6 仍有 5 个项目组重叠，因此现有 P6 只能作为同项目新报告诊断，不能证明独立泛化。新增 `tests/experiments/test_reranker_v3_eval.py` 4 个测试。

**边界**：本轮没有重新训练模型、没有重跑真实目标、没有改写历史评价 JSON，也没有新增课程案例；1/10 是证据门禁后的当前事实，不代表剩余 9 个案例不存在，只代表尚不能按现行严格规则计入。

本轮最终全仓回归：**5908 passed / 12 skipped / 0 failed**（1799.57s），契约/架构 **112 passed**；日志 `artifacts/experiments/capability-audit-20261213/pytest-full-final2-20261213.log`。

