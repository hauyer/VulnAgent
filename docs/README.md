# VulnAgent 文档入口

最后整理：2026-10-20。阅读顺序：

当前仓库目录、正式主链、已归档文件及本机已有源码材料索引见[项目整理图](current/repository_organization_2026-10-20.md)。

`current/` 内现行依据和历史快照的完整区分见[当前文档索引](current/README.md)。

最新开发入口：[2026-10-20 作业复审与改进方案](current/course_robustness_and_discovery_plan_2026-10-20.md)。G 阶段增量交付已有实质修复；实施状态以该方案后续增量记录为准。课程测试集与 Benchmark 继续暂缓。

[2026-10-19 反思复审与 G 阶段计划](current/reflection_review_and_stage_g_plan_2026-10-19.md)为前一轮基线，不将其中旧缺陷直接当作 10 月 20 日现状。当前源码指纹见[10 月 20 日审查快照](07_review/course_review_2026-10-20.json)。

前一轮 [A–F 开发指南](current/course_development_guide_2026-10-19.md)和[作业进度复审](current/course_progress_review_2026-10-19.md)保留为实施与审查历史。用户的[反思原文](current/reflection_gap_assessment_2026-10-19.md)保持原样；其中测试失败归因、在线评测必要性及正式接线判断，需结合最新复审的源码证据阅读。

上一轮开发计划：[2026-10-18 详细开发指南](current/course_progress_and_development_guide_2026-10-18.md)。该日的接线缺口与课程计数不能替代 10 月 19 日复审。本轮只读取已有记录，课程测试与 Benchmark 的暂缓安排未改变。

机器可读审查快照：[2026-10-18 进度审计](07_review/course_progress_audit_2026-10-18.json)。

[2026-10-17 高分指南](current/course_high_score_guide_2026-10-17.md)保留为历史复审，不覆盖本页最新判断。

[2026-10-16 整改方案](current/course_readiness_and_top_score_plan_2026-10-16.md)是前一轮基线，不能代替最新完成度判断。

2026-10-16 当前整改入口：[作业整体整改开发文档](current/architecture_repair_plan_2026-10-16.md)，针对多套流程、模块孤岛和重复实现给出收敛路径与逐步验收标准。

1. [现行课程要求](current/requirements.md)：以 2026-10-12《课程考核.pptx》为原始依据，标明页码、交付物及尚未验证的项目状态。
2. [项目目标](current/project_goal.md)：当前研究目标、能力闭环与授权边界。
3. [现状与近期工作](current/status.md)：带日期的代码审查摘要和能力建设顺序；属于快照，不是通过证明。
   [10 月 15 日高分指南](current/course_high_score_guide.md)为历史审查；当前完成边界和开发顺序见本页顶部的最新指南。
4. [仓库协作规则](../AGENTS.md)：稳定的代码、协议、证据和安全约束。
5. [架构](01_architecture/)、[协议](02_protocol/)、[开发记录](05_development/README.md)、[评测方法](04_evaluation/)、[审查记录](07_review/)。

## 文档效力

课程要求以用户指定的 PPT 原件为准；`current/requirements.md` 是带页码的转写，若有差异应回到原件核对。`AGENTS.md` 管仓库工作方式和安全边界，不替代课程评分要求。`current/` 是维护中的项目目标和状态入口。旧书面要求、V0.1/V0.2 架构说明、WP 阶段记录、带日期的审查与路线图都是历史资料，见[归档说明](archive/README.md)。

文档中出现“计划”“原型”“Mock”“既有记录”时，不应改写为“已实现”或“已通过”。课程测试集与 Benchmark 当前按用户安排暂缓，不因本次文档整理启动。

2026-10-20 文档归位：未被当前入口或产物引用的研究综述与旧数据集目录移至 [`archive/`](archive/README.md)；WP0 调用清点和 LLVM 覆盖缺口记录移至 [`05_development/`](05_development/README.md)。仍被历史审查或机器记录引用的旧文档暂留 `current/`，待逐批更新链接后再归档，详见[目录整理记录](current/repository_organization_2026-10-20.md)。
