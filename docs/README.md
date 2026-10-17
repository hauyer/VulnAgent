# VulnAgent 文档入口

最后整理：2026-10-17。阅读顺序：

最新完成情况与开发优先级：[2026-10-17 课程高分指南](current/course_high_score_guide_2026-10-17.md)。已核查昨晚 W0–W9 与新运行：承认生命周期 Harness、索引/Campaign 接入和统计修复进展，同时列出版本化重放、改善回滚、研究动作消费者等剩余断点；自建教学池不能作为 CyberGym 成绩。课程测试继续暂缓。

[2026-10-16 整改方案](current/course_readiness_and_top_score_plan_2026-10-16.md)是前一轮基线，不能代替最新完成度判断。

2026-10-16 当前整改入口：[作业整体整改开发文档](current/architecture_repair_plan_2026-10-16.md)，针对多套流程、模块孤岛和重复实现给出收敛路径与逐步验收标准。

1. [现行课程要求](current/requirements.md)：以 2026-10-12《课程考核.pptx》为原始依据，标明页码、交付物及尚未验证的项目状态。
2. [项目目标](current/project_goal.md)：当前研究目标、能力闭环与授权边界。
3. [现状与近期工作](current/status.md)：带日期的代码审查摘要和能力建设顺序；属于快照，不是通过证明。
   [10 月 15 日高分指南](current/course_high_score_guide.md)为历史审查；最新课程完成矩阵和 R0–R10 开发方案见本页顶部入口。
4. [仓库协作规则](../AGENTS.md)：稳定的代码、协议、证据和安全约束。
5. [架构](01_architecture/)、[协议](02_protocol/)、[开发记录](05_development/README.md)、[评测方法](04_evaluation/)、[审查记录](07_review/)。

## 文档效力

课程要求以用户指定的 PPT 原件为准；`current/requirements.md` 是带页码的转写，若有差异应回到原件核对。`AGENTS.md` 管仓库工作方式和安全边界，不替代课程评分要求。`current/` 是维护中的项目目标和状态入口。旧书面要求、V0.1/V0.2 架构说明、WP 阶段记录、带日期的审查与路线图都是历史资料，见[归档说明](archive/README.md)。

文档中出现“计划”“原型”“Mock”“既有记录”时，不应改写为“已实现”或“已通过”。课程测试集与 Benchmark 当前按用户安排暂缓，不因本次文档整理启动。
