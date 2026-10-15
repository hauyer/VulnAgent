# 项目现状与近期工作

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

## 状态口径

“已实现”对应代码，“已接入”对应正式调用路径，“已验证”对应同一版本与目标的运行记录，“课程通过”对应课程条件与判定证据。自建教学、描述已知复现、参考复现、人机协同和 Agent 自主产出按来源分别记录；不以文件标题或结果标签替代判断。
