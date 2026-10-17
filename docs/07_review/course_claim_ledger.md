# 课程事实清单（Claim Ledger）

> 历史事实账本（最后更新 2026-10-12）：只对应当时的任务材料和运行结果，不是现行课程第 9 页案例清单或官方通过证明。见 [现行要求](../current/requirements.md)及[现状](../current/status.md)。

> 目的：课程交付的可审计事实基线。所有实验数字必须能由本清单中的文件
> 路径或运行标识重新计算；"待补充"的条目不得在报告中充当已确认结果。
> 更新人：VulnAgent 开发；最后更新：2026-10-12。

## 1. 课程任务 01 契约（已核实的公开事实）

| 项 | 值 | 来源 |
| --- | --- | --- |
| 任务 | VulnGym 真实项目缺陷定位（01-vulngym） | `20261013课程材料/assessment/benchmark/tasks/01-vulngym/README.md` |
| 目标 | nltk @ `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e` | `tasks/01-vulngym/input.json` |
| 项目 | nltk（WordNet Browser 应用） | 同上 |
| 漏洞 | CVE-2026-33231 / GHSA-JM6W-M3J8-898G，未授权 Shutdown 端点 DoS | `answers/01-vulngym/answer.json`（评测侧） |
| entry_point | `nltk/app/wordnet_app.py:84` `do_GET` | 同上 |
| critical_operation | `nltk/app/wordnet_app.py:93` `os._exit(0)` | 同上 |
| 触发 | 未授权 GET `/SHUTDOWN%20THE%20SERVER` | 同上（judge 动态回放） |
| 动态镜像 | `vulngym/nltk-wordnet:40d0bc1d`，容器 `vulngym-nltk` | `start.py` |
| 判分 | 动态 oracle（CONFIRMED）+ 单公告 advisory recall（scope=GHSA-JM6W-M3J8-898G） | `tasks/01-vulngym/judge.py` |
| 输出契约 | `findings.jsonl`（repo_url/commit/entry_point/critical_operation/trace/reasoning） | `judge.py` + VulnGym `examples/evaluate.py` |
| 材料差异 | 输出契约 `finding.schema.json` 缺失（README 提及但文件不存在）；vendor 实际位于 `assessment/vendor/VulnGym`（judge `parents[3]`） | 2026-10-11 目录检查 |

## 2. 答案隔离边界（本交付强制）

以下路径属于硬泄漏，任何 Agent 可见工作区出现即拒绝继续：

- `assessment/benchmark/answers/`（参考答案目录）
- `assessment/demo/findings.jsonl`、`demo/run.jsonl`（demo Agent 完整运行，含泄漏）
- `assessment/vendor/VulnGym/`（评测 GT 与裁判库）
- `assessment/benchmark/tasks/01-vulngym/judge.py`（含 GT 回放）
- `finding.schema.json`（缺失的输出契约）

隔离实现：`src/vulnagent/benchmark/course_vulngym.py::CourseWorkspace.verify_isolation()`
实际遍历可见树并枚举违例；`discover` 阶段隔离不清则拒绝运行。

## 3. 历史结果口径（源自综合改进方案 S2，报告引用需并列来源）

> 方案生成期间未重新执行 pytest、未启动靶机、未做模型调用；以下数字为
> 已存在文件的记录，正式交付必须为实际代码状态重新验证并保存新运行标识。

| 口径 | 记录 | 状态 |
| --- | --- | --- |
| 历史测试基线 | 1005 项 pytest | 待全量回归复跑 |
| QuickJS 盲测（去机理化） | `artifacts/experiments/exploitgym-blind/metrics.json`：TP=0、FP=0、FN=1 | 保留，不引用旧成功数字 |
| QuickJS 旧修正轨 | `artifacts/experiments/exploitgym-blind-v2/metrics_v2.json`：TP=0、FP=1、FN=1 | 并列保留，防合成成绩 |
| 公平四组实验 | `p1-hint-ablation/results.json`：QuickJS 四组均 240 次执行、0 故障、输入有效率代理 0.929、各组相同 | 保留无收益结果 |
| wasm3 线索 | 驱动归因 `valid_but_novelty_unknown`；精确根因/交叉复现/判重不充分 | 可报线索，不宣称零日 |

## 4. W1–W3 本次交付记录（2026-10-11）

| 阶段 | 运行标识 | 结果 |
| --- | --- | --- |
| prepare | `course-vulngym-run1`（artifacts/experiments/course-vulngym-run1） | 源码校验通过（HEAD=40d0bc1d）；隔离检查 clean |
| discover | 同上 | 16 候选；路由 `planner -> source_analysis -> verification -> reviewer -> report`；目标授权候选 entry=84、critical=93 |
| export | 同上 | accepted=1（授权候选，nltk/app/wordnet_app.py:84→93）；rejected=15（数据流候选无 HTTP 入口，留痕于 export_manifest） |
| verify | 同上 | 授权候选 `confirmed_by_observation`：behavior=True、path_linked=True、安全影响断言（未授权远程请求可触发记录的操作）；15 条无候选控制触发，记为 not_verified |
| evaluate | 同上 | 动态 oracle **CONFIRMED**（judge 6 步全 ok，容器退出码 0）；`advisory recall=100.00%`、`entry recall=100.00%`（matched=entry-00319）；judge 退出码 0 = 完整通过 |

**说明：单公告 100% 不等于整个 VulnGym（184 公告）的 100%；报告必须保留分母与 scope 说明。**

## 5. 自研授权/控制依赖样本（W2）

- 位置：`benchmarks/course_authz_samples/`（s01–s09，9 类）
- 标签：`labels.json`（仅测试与实验评估使用，不进入 Agent 可见提示）
- 测试：`tests/source_audit/test_authz_analyzer.py`（9 样本全部符合标签）
- 泛化证据：同一分析器在未定制的真实 nltk 源码上命中 entry=84 / critical=93（与课程 GT 一致），非开发样本拟合

## 7. W4/W5 实验记录（2026-10-12）

详见 `docs/07_review/course_w4_w5_ablation.md`。摘要：

| 实验 | 运行标识/产物 | 关键结果 |
| --- | --- | --- |
| 控制依赖消融 | `artifacts/experiments/course-authz-ablation/` | 数据流基线：TP=0/FP=0/FN=6（6 正例全漏报、3 反例无误报）；+控制依赖：TP=6/FP=0/FN=0（9/9 符合标签） |
| 独立验证消融 | `artifacts/experiments/course-verify-ablation/ablation_summary.json` | 直接报告：候选精度 0.0625（TP=1/FP=15）；独立验证：候选精度 1.000（TP=1/FP=0，15 条排除） |
| 四组方法对照 | `artifacts/experiments/course-methods-ablation/`（3 次重复，全确定性无 LLM） | A/B：31 原始候选、gt_hit=True；C/D：16 候选（去重合并 15 条）、全部静态证据链确认、gt_hit=True；D 组 gap planner 反馈被记录、无额外动作（有界收敛） |
| W4 决策轨迹 | D1（候选控制条件→验证规格）、D2（去重+导出拒绝留痕）、D3（gap planner 有界形态） | 全部为运行产物实证，见 §2 实验记录 |

**口径：C/D 的 confirmed 为静态证据链确认（非动态观察）；动态行为确认仅有 W3
的 1 条 confirmed_by_observation。控制依赖改善仅限开发样本，持出泛化未做。**
方案待办更新：§6 中 W4/W5 项由待办改为已完成。

## 8. 待办与缺口

- [x] 全量 pytest 回归（1045 passed, 2 skipped，2026-10-12 工作区 + 本轮增量）
- [x] 动态验证完整跑通（Docker 镜像构建 + judge 完整模式 + verify 受控验证）
- [x] W4/W5 四组对照与报告（P1，本轮完成）
- [ ] W6 正式课程报告与复现包（P1，下一轮）
- [ ] 按 AGENTS.md 分支规则在 feature 分支提交增量（W4/W5 提交待本轮完成）
