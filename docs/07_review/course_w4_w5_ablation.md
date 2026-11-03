# W4/W5 实验记录：证据驱动决策与公平消融

> 编制日期：2026-10-12。依据《VulnAgent 课程作业综合改进方案》§9（W4）、§10（W5）。
> 本文件记录 W1–W3 完成后的实验落地：可追踪的跨 Agent 证据驱动决策、三个
> 公平消融及其指标口径。所有数字可由 `artifacts/experiments/` 下冻结产物重算。

## 1. 方法约束（开跑前冻结）

| 项 | 冻结值 |
| --- | --- |
| 目标源码 | nltk @ `40d0bc1d`（`tasks/01-vulngym/src/nltk`，公开输入） |
| 消融样本 | `benchmarks/course_authz_samples/`（s01–s09）+ `labels.json`（sha256 `4742…119c`） |
| GT 位置（评分用） | 课程公开契约 `nltk/app/wordnet_app.py:84`（entry）/ `:93`（critical），line_tolerance=±5 |
| LLM | 全部四个方法组无 LLM 调用（本课程轨道为规则/证据驱动），`llm_free=true` |
| 确定性 | 全部 Agent/分析器确定性实现，重复运行结果一致（3 次重复全部保留） |
| 预算 | A/B 1 步；C/D 25 步上限（实际 5 步：planner→source→verification→reviewer→report） |
| 隔离 | 复用 W1 `CourseWorkspace.verify_isolation()`；评分标签不进入发现 Agent 可见提示 |

## 2. W4：可追踪的证据驱动决策轨迹

方案 §9 最低要求是一条可以追踪的决策：上游给出哪个新事实、下游如何使用、
动作与预算如何改变、随后观察到什么。以下三条全部为运行产物实证，非事后叙述。

### 决策 D1（上游候选 → 下游受控验证规格，§9.2 决策 2）

- **上游新事实**：`AuthorizationAnalyzer` 输出候选携带 `authz_verdict`、
  `course_entry_point`（handler 符号）与 `control_conditions`（输入控制分支条件）。
- **下游如何使用**：`experiments/run_course_vulngym.py verify` 对每条候选检查
  触发串是否与候选自身 `control_conditions` 关联；仅关联候选生成
  `VerificationSpec`（环境重置→前置→基线→候选→后置→三层结论），无关候选
  记为 `not_verified`，不把课程已知触发串机械套到无关候选上。
- **动作/预算变化**：验证目标从"泛化请求"变为"候选路径"；每条候选的验证
  预算固定（retries、spec 步骤），总预算 = 候选数 × spec 步数，有界。
- **随后观察到**：`verification/verification.jsonl` 16 条中 1 条
  `confirmed_by_observation`（behavior=True、path_linked=True、安全影响断言在
  可销毁课程环境内），15 条 `not_verified`；对应课程 judge 完整模式
  CONFIRMED、advisory recall 1/1（单公告 scope，不等于 184 公告全量）。
- **产物**：`artifacts/experiments/course-vulngym-run1/{discover,verification,export,evaluate}`。

### 决策 D2（重复簇去重与导出拒绝留痕，§9.2 决策 4）

- **上游事实**：auditor 输出 31 条原始候选（规则级，多规则命中同位置）。
- **下游动作**：`VerificationAgent.canonicalize_candidates` 按
  （target_id, vulnerability_type, location）合并精确重复 → 31→16（merged=15，
  合并记录在 `metadata.duplicate_ids`，不静默删除）。
- **动作/预算**：受理面从 31 缩到 16；`CourseFindingExporter` 只接受满足
  合法 HTTP 入口与路径约束的候选（accepted=1），15 条数据流候选无合法入口
  被显式拒绝并留痕于 `export_manifest.json`（拒绝原因逐条记录）。
- **随后观察到**：冻结 `findings.jsonl` 恰为课程 GT entry-00319 对应位置。
- **产物**：`course-vulngym-run1/export/export_manifest.json`。

### 决策 D3（证据缺口规划器，§9.2 决策 1 的有界形态）

- **上游事实**：候选携带鉴权三态，其中 `authz_verdict=unknown` 表示
  "鉴权路径不明"（证据缺口）。
- **下游动作**：`D_multi_agent_gap` 组注入 `EvidenceGapPlanner`，Supervisor
  在每次 source_analysis 后按证据缺口决策；路由元数据记录
  `gap_kind`/`plan` 理由。
- **有界收敛**：对已运行过的 source_analysis 缺口（guard 未在统一元数据键中
  表达、重跑同引擎无新事实），Supervisor 依设计回退到验证/复核，不制造
  无意义循环（方案 §9.4：同一路由重复到阈值且无新证据时转复核或结束）。
- **随后观察到**：D 组轨迹与 C 组一致（5 步），候选/确认数一致；差异仅在
  路由决策理由与 gap 元数据。**如实结论：本任务上证据缺口反馈被记录、
  未触发额外动作——这是有界收敛的设计行为，不是增益。**
- **产物**：`artifacts/experiments/course-methods-ablation/method_rows.json`
  （`gap_planner_used=true` 行）。

## 3. W5 消融一：控制依赖（§10.3，样本层，无 LLM）

`experiments/run_course_ablation.py authz`，9 样本 × 2 配置：

| 方法 | TP | FP | FN | Precision | Recall | 说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `dataflow_baseline`（默认 PythonSourceAuditor） | 0 | 0 | 6 | 0.000 | 0.000 | 6 个正例全部漏报（常量 sink 控制依赖/跨函数路径/鉴权顺序），3 个反例无 FP |
| `dataflow_plus_authz`（注入 AuthorizationAnalyzer） | 6 | 0 | 0 | 1.000 | 1.000 | 9/9 符合标签，无 FP；s04 判 ineffective、s02/s08/s09 判 clean |

逐样本明细：`artifacts/experiments/course-authz-ablation/labelled_results.json`。
**口径限制：改善仅出现在自研开发样本；按方案 §10.3，尚未证明对项目持出的
真实世界泛化。** 同一分析器在未定制真实 nltk 上命中 GT 位置，构成迁移性佐证。

## 4. W5 消融二：独立验证（§10.3，候选层）

`experiments/run_course_ablation.py verify-ablation --run-dir course-vulngym-run1`，
同一批冻结候选，两组对比：

| 方法 | 报告的候选数 | 候选层 TP | 候选层 FP | 候选精度 | 验证排除 | 说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `direct_report` | 16 | 1 | 15 | 0.0625 | 0 | 不经过验证直接当结论，15 条无合法入口候选成为 FP |
| `independent_verification` | 1 | 1 | 0 | 1.000 | 15 | 只报告独立确认候选；15 条 not_verified 被排除，不成为 FP |

验证开销（供报告）：16 条 spec 评估 + 1 次容器动态回放（6 步全 ok），
全部记录在 `verification/verification.jsonl`。候选层与案例层指标按 §10.4
分开命名，未混入同一张二分类表。

## 5. W5 消融三：四组方法对照（§10.2，nltk 真实源码，3 次重复）

`experiments/run_course_ablation.py methods --repeats 3`。四组配置唯一差异是
编排结构（同一 auditor 能力、同一预算、无 LLM）：

| 组 | 编排 | 候选数（3 次一致） | GT 命中 | 验证状态 | 平均耗时 s | 步数 |
| --- | --- | --- | --- | --- | --- | --- |
| A | 静态 auditor 裸跑 | 31 | ✓ | 无（原始候选） | 25.0 | 1 |
| B | 单 Agent（SourceAuditAgent） | 31 | ✓ | 无（原始候选） | 30.4 | 1 |
| C | 多 Agent 一次流程（7-agent runtime） | 16 | ✓ | 16 条均带独立验证结论（静态证据链确认） | 31.2 | 5 |
| D | C + EvidenceGapPlanner | 16 | ✓ | 同上 + gap 元数据 | 30.7 | 5 |

- 候选面差异（31→16）完全来自 Verification 边界的重复候选合并
  （canonicalize merged=15），已在 D2 记录。
- **C/D 的 confirmed 是静态证据链确认（EvidenceVerifier 对每个受理候选的
  SOURCE_LOCATION+CODE_SNIPPET 等 probative 证据判定），不是动态观察；
  动态行为确认单独记录在 W3 的 verification.jsonl（仅 1 条）。报告中必须
  区分"静态证据链确认"与"运行观察确认"。**
- 协作收益测得的结论：本任务上多 Agent 分工带来的可测变化是候选归并、独立
  验证状态与路由可追踪性；对"是否提高命中率"无差异（四组均 gt_hit=True），
  如实保留无收益维度（方案 W4 退出标准允许）。

## 6. 退出标准核验

| 方案要求（W4/W5 退出标准） | 状态 | 证据 |
| --- | --- | --- |
| 至少一条轨迹证明上游证据改变下游真实动作 | ✓ | D1（候选控制条件→验证规格选择）、D2（去重+导出拒绝留痕） |
| 公平对照即使无命中提升，也能测出并解释作用或缺失 | ✓ | §5 表格 + D3 有界收敛解释 |
| 第三人能从冻结候选、GT 和脚本重算表格 | ✓ | `run_course_ablation.py` 三个子命令可重跑，manifest 含 sha256 |
| 有阴性对照 | ✓ | 9 样本中 s02/s08/s09 反例；四组均无 FP |
| 无收益与失败记录 | ✓ | D3 无额外动作如实记录；p1-hint-ablation 历史无收益并列保留 |
| 指标可自动计算，无手工 TP/FP/FN | ✓ | `experiments/run_metrics.py` 自动聚合 + `ablation_summary.json` |

## 7. 复现

```powershell
cd D:\课程设计小学期\VulnAgent
# 控制依赖消融（9 样本 × 2 配置）
.\.venv\Scripts\python.exe -m experiments.run_course_ablation authz --output-dir artifacts/experiments/course-authz-ablation
# 独立验证消融（复用 course-vulngym-run1 冻结产物）
.\.venv\Scripts\python.exe -m experiments.run_course_ablation verify-ablation --run-dir artifacts/experiments/course-vulngym-run1 --output-dir artifacts/experiments/course-verify-ablation
# 四组方法对照（3 次重复，约 6 分钟，无 LLM）
.\.venv\Scripts\python.exe -m experiments.run_course_ablation methods --source-tree "D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks\01-vulngym\src\nltk" --output-dir artifacts/experiments/course-methods-ablation --repeats 3
```

## 8. 局限（如实声明）

1. 控制依赖消融的改善仅限 9 个自研开发样本；持出泛化未做（P1 之外）。
2. 四组对照全部无 LLM；"模型组固定模型/Token 预算"的消融维度在本轨道不适用，
   报告不得声称测出了 LLM 的协作收益。
3. C/D 的 confirmed 为静态证据链确认；与 W3 动态观察确认是不同证据层次。
4. 单任务单公告（GHSA-JM6W-M3J8-898G）分母 = 1，任何 recall/precision 高值
   都不能外推到整个 VulnGym（184 公告）。
