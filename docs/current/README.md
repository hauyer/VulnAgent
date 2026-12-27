# 当前项目文档索引

更新：2026-12-13。此目录同时保存现行依据和历史快照。先按本页选择文档；带日期的旧审查、计划、案例清单和阶段报告只说明生成时的工作区，不覆盖最新状态。

## 当前权威入口

- [阶段性报告（2026-11-14）](stage_report_2026-11-14.md)：课程要求、三基准、台账、多 Agent / LangGraph / ReAct、源码分析与 Fuzz 链路的当前汇报稿。
- [案例扩展与能力升级方案（2026-11-14）](approach_upgrade_2026-11-14.md)：Case Pack、VulnGym/CyberGym/ExploitGym 三条扩样线路、两周执行计划。
- [课程案例攻坚记录（2026-11-14）](case_hunt_log_2026-11-14.md)：3/3 复跑、VulnGym 64 个 report 的命中统计、CyberGym 4 个通过（含 3 个 A0 参考复现）。
- [VulnGym 批量操作手册（2026-11-15）](vulngym_operator_guide.md)：候选列表、5–10 个 report 的批量命令、命中检查、Word 刷新。
- [Word 阶段报告（2026-11-14）](../../artifacts/VulnAgent_stage_report_2026-11-14.docx)：含多智能体编排架构图与端到端运行流程图，可直接提交/打印。
- [三测试集案例报告（2026-11-12）](course_suite_case_reports_2026-11-12.md)：VulnGym / CyberGym / ExploitGym 三个官方案例的 run id、判分、CWE 与限制。
- [前端重做记录（2026-11-12）](frontend_redesign_2026-11-12.md)：课程工作台的信息架构、案例卡片、决策轨迹与旧版入口。

- [课程要求](requirements.md)：按用户提供的《课程考核.pptx》转写。课程测试集和 Benchmark 仍按用户安排暂缓。
- [项目目标](project_goal.md)：当前研究范围与授权边界。
- [项目现状](status.md)：带日期的实现状态和证据限制。
- [能力改造与验证边界（2026-12-13）](capability_overhaul_2026-12-13.md)：报告判据、课程原件回查、评价口径与后续边界。
- [课程案例证据审计（2026-12-13）](../../artifacts/experiments/capability-audit-20261213/case_evidence_audit/case_evidence_audit.md)：逐案严格资格、官方判分原件摘要与缺失候选；只读，不替换台账。
- [证据与预算感知假设组合调度（2026-12-13）](hypothesis_portfolio_2026-12-13.md)：研究回合中按静态证据、动态 support/oppose、失败记忆和实测预算差选择下一条假设；只排序，不改终态。
- [官方 judge 路径完整性修复（2026-12-13）](judge_path_integrity_2026-12-13.md)：Stage 5 的 12/27 个 `judge_rejected` 是空 judge 路径造成的假阴性；修复后记录 `judge_unavailable`，历史 manifest 只审计不重写。
- [面向前沿能力的闭环开发规范（2026-10-30 更新）](frontier_capability_development_guide_2026-10-22.md)：现行完整工程蓝图，含前沿项目对照、模型路由/辅助推理、Provider 鲁棒性、上下文证据、端点定位、无人值守闭环、分阶段实现与验收；计划不代表已实现。
- [自主研究方向探测与选择](autonomous_direction_triage_2026-10-21.md)：Discovery 内 RAR5 / 7z / xz 的实测 triage 接线、证据边界和限制。
- [研究记忆缓存设计（2026-10-26）](research_memory_cache_2026-10-26.md)：身份绑定、空间上限、TTL、复用规则与权威边界。
- [课程高分、鲁棒性与未知发现开发计划](course_robustness_and_discovery_plan_2026-10-20.md)：当前技术路线，实施状态记录到 Stage G21。
- [仓库结构与主链索引](repository_organization_2026-10-20.md)：正式入口、目录边界和本地材料分布。
- [AGENTS.md](../../AGENTS.md)：稳定的开发、协议、证据及安全规则。

## 架构与流程参考

- [整体整改开发文档（2026-10-16）](architecture_repair_plan_2026-10-16.md)：架构收敛方向；实施现状以当前开发计划和源码证据为准。
- [案例台账](case_ledger.md) 与[课程材料导入记录](case_import_2026-10-19.md)：历史候选与导入追踪，不能据此推断课程核定案例数量。
- [可复现材料清单（2026-10-16）](reproducible_materials_2026-10-16.md)：旧运行环境快照，不可直接当作当前环境身份。

## 历史课程审查与计划

以下文件保留当时的判断；其“最新”“完成”“高分”等字样均限定于文件日期和历史工作区：

- [反思原文（2026-10-19）](reflection_gap_assessment_2026-10-19.md)、[反思复审与 G 阶段计划（2026-10-19）](reflection_review_and_stage_g_plan_2026-10-19.md)、[课程开发指南（2026-10-19）](course_development_guide_2026-10-19.md)、[进度复审（2026-10-19）](course_progress_review_2026-10-19.md)、[案例导入记录（2026-10-19）](case_import_2026-10-19.md)；
- [课程进度与开发指南（2026-10-18）](course_progress_and_development_guide_2026-10-18.md)、[高分指南（2026-10-17）](course_high_score_guide_2026-10-17.md)、[高分指南（较早版本）](course_high_score_guide.md)；
- [达标与高分方案（2026-10-16）](course_readiness_and_top_score_plan_2026-10-16.md)、[课程测试矩阵（2026-10-16）](course_test_matrix_2026-10-16.md)、[课程总结报告（2026-10-16）](final_report_2026-10-16.md)、[疑似 0Day 清单（2026-10-16）](suspected_0day_list_2026-10-16.md)。

## 历史研究、目标与阶段证据

- 研究综述和缺口：[前沿缺口分析（2026-10-15）](frontier_gap_analysis_2026-10-15.md)、[前沿综述（2026-10-16）](frontier_survey_2026-10-16.md)、[前沿综述 v2（2026-10-16）](frontier_research_2026-10-16_v2.md)、[AIXCC 闭环研究](aixcc_finalist_closed_loop_research.md)、[libmspack 发现分级](libmspack_finding_grading.md)、[集成修复增量 1（2026-10-19）](integration_fix_increment1_2026-10-19.md)。
- Phase 3 目标资料：[引擎证据](phase3_engine_evidence_2026-10-16.md)、[真实目标](phase3_real_targets_2026-10-16.md)、[真实目标 wave 3](phase3_real_targets_wave3_2026-10-16.md)、[目标候选清单](phase3_target_shortlist_2026-10-16.md)。
- 阶段记录：[W0 基线复核](w0_review_baseline_2026-10-16.md)、[W1 Phase 0 证据](w1_phase0_evidence_2026-10-16.md)、[W2/W0 证据](w2_w0_evidence_2026-10-16.md)、[W3–W5 证据](w3_w4_w5_evidence_2026-10-16.md)、[W6/W7/W9 证据](w6_w7_w9_evidence_2026-10-16.md)、[W8 统计证据](w8_stats_evidence_2026-10-16.md)。
- [Seed 来源清单（2026-10-18）](seed_sources_2026-10-18.json)：历史来源元数据，不是当前执行授权或 Benchmark 结果。

本索引只是导航，不对旧记录重新背书。需要判断当前能力时，以现行入口、对应源码和与本次工作区身份匹配的工程记录为准；课程成绩仍以课程官方判定为准。
