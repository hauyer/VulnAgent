# 证据与预算感知的假设组合调度（2026-12-13）

## 1. 升级对象

这不是新增一个 Agent 或一个报告字段，而是补齐研究闭环里“下一条实验该打哪条假设”的决策层。

现有实现已经有两块事实：

- `PreExecutionHypothesisSet`：有界、可证伪的静态假设，带 sink tier、taint 标注、reachability、callsite 身份；
- `HypothesisLedger`：每条假设的 support / oppose / unknown、状态、轮次和最近一次观测说明。

缺口是：`HypothesisLedger.lead()` 只按预执行顺序返回第一条 open 假设。静态优先级、动态支持、失败记忆、剩余预算和实测动作成本都没有进入“下一条打谁”的选择。`docs/current/approach_upgrade_2026-11-14.md` 已把“每条假设带证据、成本、优先级、失败原因”和“预算感知的实验选择”列为待补能力，本次落地这一项。

## 2. 实现

### 2.1 新调度器

新增 `src/vulnagent/research/hypothesis_portfolio.py`，公开 `hypothesis-portfolio/1` 投影：

- `HypothesisPortfolio.ranked()` 只对 `open` / `strengthened` 状态排序；
- `select()` 返回最高优先级 open lead，或 `None`；
- `summary()` 输出每条 lead 的排名、分数组成、动作成本、成本依据、预算可行性、失败原因和限制。

排序输入分为四类：

| 类别 | 作用 |
|---|---|
| 静态优先级 | sink tier、`path_found` + taint confidence、静态 reachable、store shape |
| 动态证据 | support 数、oppose 数、`strengthened` 状态、未探索轮次 |
| 连续性 | 当前 lead 获得有限 continuity bonus，避免一轮 plateau 就来回抖动 |
| 失败记忆 | plateau、mechanism 未触发、未映射 crash、控制路径未解析等只降权，不改变状态 |

### 2.2 成本与预算

- 默认动作成本是按 sink tier 乘以基准时长的启发式值，投影中明确标记 `heuristic_default_action_cost`；
- 显式传入的 `action_costs` 标记 `measured_override`；
- `run_research_turns()` 在每个动作结束后，把 `budget_before - budget_after` 写回 ledger，后续排名标记 `measured_budget_delta`；
- 该值只表示一次动作前后消耗的 Task 预算，不是 CPU 时间或目标运行时间；
- 剩余预算只作为排序键：可负担的 lead 优先，但“不可负担”不会被写成拒绝、失败或漏洞结论。真正的硬停止仍由原有 Task / turn budget gate 执行。

### 2.3 接线

- `HypothesisLedger.lead()` / `next_lead()` 改为消费组合排序，并接收 `remaining_budget_s`；
- `turn_policy` 在预算已知时传入 `obs.remaining_budget_s`，并在 ledger 存在但没有 open lead 时不再回退到 `hypotheses[0]`，避免把 switched / deferred / weakened 的 lead 静默复活；
- `run_research_turns()` 的 `decision` 事件带 `portfolio` 投影，`TurnLoopResult` 带最终 `portfolio`；
- `automation/discovery.py` 将同一投影写入 `decision_trace.json` 的 `hypothesis_portfolio` 和 `stages["turn_decision"]["hypothesis_portfolio"]`；
- `HypothesisLedger.to_dict()` 增加 `portfolio`，保持原有 `leads` / `open_leads` 字段兼容。

## 3. 边界

- 调度器只排序，不执行动作，不修改 `HypothesisState`，不写 `CONFIRMED` / `REJECTED`；
- 静态 sink tier 和 taint confidence 是排序先验，不是漏洞判定；`no_path` / `unknown` 也不会被当成“无漏洞”；
- 缺失证据保持 unknown，不按 0 分处理，不生成虚假成本；
- 预算可行性不是授权，不能绕过准入、目标授权或 Verification 的终态权限；
- 该能力不引入模型调用、网络、Docker、镜像或新依赖，纯标准库，可在离线测试中复现。

## 4. 验证

新增 `tests/research/test_hypothesis_portfolio.py`，覆盖 10 个行为：

1. 无动态证据时 sink tier 决定顺序；
2. 低静态优先级 lead 被真实 callsite support 提升；
3. unreached callsite 将 lead 标为 weakened 后不再被选中；
4. 预算不足时便宜 lead 先排，但昂贵 lead 仍保留分数和可见性；
5. 失败记忆降低 plateau lead，但不改变其 open 状态；
6. 实测预算差替换启发式成本；
7. 无 open lead 时 `lead()` 返回 `None`，策略不复活已 switched lead；
8. 投影包含成本依据、失败原因和限制；
9. 重复 ID / 非法成本 fail-closed；
10. `run_research_turns()` 真正把动作预算差写回组合。

已执行：

```text
pytest tests/research tests/unit/test_g2_lead_switch_targeted_probe.py \
  tests/unit/test_stage_c_closed_loop.py tests/unit/test_discovery_closed_loop.py -q
833 passed, 1 skipped
```

`tests/contracts tests/architecture` 中的 taint 注解守卫要求新读取点显式登记；已在
`tests/architecture/test_taint_is_annotation_only.py` 增加
`research/hypothesis_portfolio.py` 的说明，并保持“taint 不参与 keep/drop”的约束；
修复后该门禁 **112 passed**（109.31s，`pytest-portfolio-contracts-architecture.log`）。

## 5. 未证明与下一步

- 本轮**没有**运行真实目标、Docker、外部模型或新的课程测试；因此不能声称召回率、崩溃率或闭环产出率已经提升；
- 静态权重、continuity bonus 和失败惩罚是人工先验，尚未用独立项目留出集拟合或校准；
- 组合目前只覆盖单次 Task 内的假设；跨 run 的正/负记忆、真实动作时长分布和模型决策增量仍需单独实验；
- 真正的能力结论需要在冻结 baseline 上比较“旧顺序调度 vs 新组合调度”的同预算配对结果，并保留目标、构建、预算、run_id 与证据身份。

## 6. 本轮全仓验证

组合调度落地后的首次全仓：

```text
pytest -q tests -o cache_dir=<仓库外临时目录>
5902 tests collected
5890 passed, 12 skipped, 2 warnings in 1696.83s
```

随后追加官方 judge 空路径修复（见 `judge_path_integrity_2026-12-13.md`），最终全仓为：

```text
5905 tests collected
5893 passed, 12 skipped, 2 warnings in 1594.82s
```

- 日志：`artifacts/experiments/capability-guide-20261212/pytest-portfolio-full.log`、
  `pytest-final-judge-full.log`；
- 收集：`pytest-portfolio-collect.log`、`pytest-final-judge-collect.log`；
- 契约/架构门禁：`112 passed`（109.31s / 108.03s）；
- 新增 10 个组合调度测试全部通过；12 个 skip 仍是宿主条件或显式 opt-in，未计为通过。

因此可以确认“新能力已接线且没有破坏现有离线回归”，但不能据此确认真实目标上的召回率、崩溃率或闭环产出率提升。
