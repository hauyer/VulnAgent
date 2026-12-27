# 质量验收版本决策（2026-12-13）

本记录对应实施手册 F02 的离线决策部分。它只汇总本工作树内可复跑的工程证据；没有真实目标复测、外部模型调用、新镜像或付费账单，因此不能作为课程成绩或真实漏洞发现率的证明。

## 1. 本轮改变

- 关闭 G01–G05 五个已复现 P0。
- 增加 T0–T4 严格功能验收记录：预登记套件、构建绑定、独立观测清单、原子发布、字节级严格读取。
- 增加 48 个普通业务模拟情形，覆盖正确、退化、观测缺失和来源冲突。
- 协作建议按稳定 ID 去重，同 ID 不同决定保留冲突，不再按到达顺序裁决。
- 配对评价增加 `evaluate_change()` 外层，成本只在同单位、同范围且全行有测量时给出结论。
- 修补历史/当前证书投影：旧自报通过但无法由当前政策重算的证书保留历史声明，`verified_count` 仍为 0。
- 增加 `quality-advice/1` 建议事件链：Reviewer 只提案，Pipeline 统一持久化并由 supervisor 确定性接受，Report 只对文档限制动作写完成结果；同一建议 ID 的冲突保留原始事件，已接受但结果未知时采纳完成率为 `None`。
- 增加 `acceptance-projection/1`：报告/API/HTML/PDF/前端分开显示历史声明、当前验收和缺失原件，顶层 `missing_original_count` 不把旧自报通过提升为当前通过。

## 2. 已执行证据

| 检查 | 结果 |
| --- | --- |
| 手册 `run.py gaps` | 5 passed |
| 手册 `run.py tests` | 17 passed |
| `tests/verification` | 319 passed |
| `tests/verification tests/experiments tests/report` | 557 passed |
| frontend `npm run lint` | passed |
| frontend `npm run build` | passed |
| `tests/integration/test_atomic_stage_and_terminal.py` | 41 passed |
| `tests/system/test_patch_verification_main_chain.py` | 9 passed |
| 受影响的 unit 定向 | 41 passed |
| `tests/contracts tests/architecture` | 112 passed |
| 收据/容器/端口/严格 bundle/矩阵/建议/证书定向 | 199 passed |
| 48 个业务情形 | 50 passed（48 情形 + 2 个矩阵自检） |
| 配对评价 | 12 passed |
| 历史/当前证书投影与三段式 | 18 passed |
| A02/A03 质量建议事件 | 5 passed |
| `npm run test:frontend` | 20 passed |
| 全量 `tests/unit`（随全仓一次执行） | 3386 passed，0 failed |
| 其余 27 个测试目标 | 1825 passed，12 skipped，0 failed |
| **全仓合计** | **5880 passed，12 skipped，0 failed（1622.69s）** |

完整日志写入 `artifacts/experiments/capability-guide-20261212/`。本轮用一次 `pytest -q tests` 执行全仓：5892 条收集，5880 passed、12 skipped、0 failed，用时 1622.69s；`tests/unit` 的 3386 条全部通过，旧基线的单文件 180 秒超时没有复现。其余 27 个测试目标（31 个测试目录中排除 unit/verification/experiments/report/contracts/architecture，加根级 `test_course_delivery.py`）全部 rc=0；`integration` 191 passed、8 skipped，`research` 728 passed、1 skipped，`benchmark_course` 340 passed、1 skipped，`harness` 49 passed、1 skipped，`intake` 32 passed、1 skipped。没有失败或超时。

12 个 skipped 均为环境或显式 opt-in 条件，不是失败：

- 宿主环境不具备的条件 3 个：Windows 符号链接权限 2 个（`benchmark_course`、`intake`），Windows 无 `sh` 1 个（`harness`）。
- `clang` 可用时跳过的“缺少工具链”分支 1 个（`real_libfuzzer_loop::test_missing_toolchain_reports_not_run`）；真实 `clang` 闭环（`replay_job_formal_e2e`、`real_libfuzzer_closed_loop`）本轮已运行并通过。
- 真实 Docker 恢复演练需 `VULNAGENT_TEST_REAL_DOCKER_RECOVERY=1` 5 个。
- 真实工具链端到端需 `VULNAGENT_NATIVE_E2E=1` 1 个。
- QuickJS ASan 目标未构建 1 个（`test_candidates_come_from_execution_not_case_card`）。
- 真实 libarchive 目标需 `VULNAGENT_AUD15_REAL_TARGET=1` 1 个。

这些条件未开启时，对应的真实执行路径没有被伪装成通过；仓库内可离线执行的测试已全部通过。`pytest --collect-only -q tests` 收集 **5892** 条，恰好等于 5880 passed + 12 skipped，说明没有未执行的测试目录；汇总表见 `artifacts/experiments/capability-guide-20261212/pytest-all-summary.md`，收集日志为 `pytest-final-collect.log`。逐条 skip 原因和对应测试节点记录在 `pytest-all-skip-reasons.log`。上表中定向套件是回归证据，合计总数按去重后的全仓目标计算，不把重复套件相加。

**2026-12-13 追加**：假设组合调度落地后，全仓重新收集 **5902** 条并一次执行 **5890 passed / 12 skipped / 0 failed**（1696.83s），`tests/contracts tests/architecture` **112 passed**。随后官方 judge 空路径修复加入，最终全仓 **5905 collected / 5893 passed / 12 skipped / 0 failed**（1594.82s），契约/架构 **112 passed**。上表是 P0 封板时点快照，保留为历史；追加结果见 `hypothesis_portfolio_2026-12-13.md`、`judge_path_integrity_2026-12-13.md` 与 `pytest-final-judge-full.log`。该追加不改变 §3 的严格验收 opt-in 决定。

## 3. 发布决定

**保留严格验收为 opt-in，不默认开启。**

理由：

1. 当前仓库没有持续生成 T0/T1/T2 的真实生产者；默认开启会让所有历史任务变成 `unavailable`，但不会产生新的真实结论。
2. 严格路径已经证明能拒绝：跨任务、跨候选、替换套件、缺失输出、输出字节变化、未发布清单、空生产者策略、弱读取器回退。
3. 普通业务 48 情形只证明规则执行，不证明跨项目泛化；没有独立项目留出集。
4. 成本只完成离线口径校验，平台点数、真实账单和人工时间仍无来源，不能报告单位收益。

## 4. 继续前必须补的证据

- 由独立生产者实际写出 T0/T1/T2，并在正式服务路径运行一次“正确修复、错误修复、缺证、错绑”四情形。
- 对真实任务核对构建产物、输入、输出和日志字节，而不是只核对摘要字段。
- 独立项目留出集与冻结标签；当前 48 个夹具只能作为开发/回归矩阵。
- 若开启付费比较，预先冻结费用、样本、唯一变化项、缺失用量停止策略和计量边界。
- Stage 5 中 12/27 个 `judge_rejected` 已确认为空 judge 路径造成的假阴性；依赖这些拒绝数的负结论必须撤回或降级为 `judge_unavailable`，见 `judge_path_integrity_2026-12-13.md`。
- 报告/API/前端已有“历史声明—当前验收—缺失原件”三段式投影；但 `missing_originals` 为空只表示当前字段集齐全，仍需独立人工核对原件字节，不能把字段齐全当作重新验收。
- A02/A03 的运行时决定仍由 `runtime_supervisor` 写入，没有人工决定 API；`refresh_review_evidence` 等需要外部动作的建议保持 pending，不能被报告自动完成。

## 5. 回滚

- 关闭 `BEHAVIOR_REQUIRE_OBSERVATION_BUNDLE` 即回到历史收据读取；旧的 `load_bound` 仍要求 task/candidate/build/suite/排除运行。
- 不删除已发布的 commitment/build/manifest/receipt；回滚只停止新写入和严格读取，历史原件保留。
- 已确认的错误通过不得因回滚重新展示为通过；报告继续使用历史声明与当前结论分离。
