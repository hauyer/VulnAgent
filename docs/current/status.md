# 项目现状与近期工作

状态基准：2026-10-15。此页依据当日只读源码审查和仓库已有运行记录摘要编写；本次文档整理没有重新运行 Python 测试、课程测试集、Benchmark、目标程序、容器、Fuzz 或模型。工作区存在未提交改动，因此旧日志只证明其记录时的状态。

## 可确认的基础

- 包元数据当前为 `0.4.0`；仓库已有多 Agent Runtime、统一候选与证据、源码与二进制分析路径、受控 Fuzz 适配、验证、报告和 FastAPI/React 界面。存在功能不等于贯穿正式生产主链。
- 既有受控教学样例留有真实故障、二次重放和同输入修复对照记录；初始假设与触发输入有预置部分，不能算未知目标自主发现。
- 既有完整测试日志记录 1854 passed、3 skipped、1 warning（2026-10-14）。这是历史工程回归，不是本次工作区的新验收，也不能代替课程案例通过证据。

## 阻碍自主能力的优先问题

| 优先级 | 现象 | 状态（2026-10-15 系统升级后） |
|---|---|---|
| P0 | AST 调用点跨文件聚合后可能缺少来源身份；去重粒度不足。 | **已接线**：`CallSiteRef` 携带 file/line/column/enclosing+快照 hash，缺来源标 `unresolved`；补了"可解析有身份/缺来源 unresolved/同行兄弟按列区分"单测（`f4c69cf`）。 |
| P0 | 正式 longhaul 的 ExperimentSpec 与真实入口映射没有一致接线。 | **已接线**：假设执行经 `locate_target` 取真实 callsite；探索运行标 `exploratory` 不冒充假设验证；修了 `run_spec` 漏传 run_class 的真 bug（`31e08cd`）。 |
| P0 | 正式服务验证路径弱于教学演示独立重放。 | **已接线**：`ReplayBackedVerifier` 在正式路径要求独立重跑；仅模型摘要/无 replay 降级 UNCERTAIN，env-failed replay 也降级（修了原保留 CONFIRMED 的不一致，`d99f9b9`）；独立重跑+修复对照才 CONFIRMED。 |
| P1 | 输入反馈/崩溃分析未形成生产 episode 连续决策。 | **已接线（单元级）**：`Observation→Decision→Input→新Observation` 三轮 parent-hash 链，轨迹 JSON 可回读（`daa554e`）。生产长程仍需一次真目标佐证。 |
| P1 | 课程案例数量、CyberGym/ExploitGym 通过情况无当前独立证据。 | **仍未验证**：按现行安排暂缓，不预填通过数。 |

仍未解决：①P1-D 对象级内存推理（分配结果→对象绑定）单测 `test_wp2_lifecycle_facts.py::test_oob...` 红灯（进行中）；②LLM seed loop 在 cjson 上配对实验 p=0.275 不显著，覆盖增益需未饱和目标+反馈演化+合法语料；③符号执行/AFLGo 仅接口预留。详见[系统升级批次记录](../05_development/16_capability_upgrade_batches.md)。

详细证据、代码位置和已修正与未修正事项见[2026-10-15 审查记录](../05_development/VulnAgent_当前作业复核与改进重点_2026-10-15.md)。该报告也是日期快照；若代码继续变化，需要再核对，不应自动继承为实时状态。

## 文档与报告口径

“已实现”应对应可调用代码；“已接入”应对应正式主链调用；“已验证”应对应同一目标和运行身份的原始记录；“课程通过”应对应课程条件与官方结果。计划、Mock、预置输入、参考 PoC、环境 smoke、旧版本报告分别标注，不能互换。
