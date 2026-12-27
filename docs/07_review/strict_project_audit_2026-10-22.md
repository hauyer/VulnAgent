# VulnAgent 当前作业严格审核与详细改进指南

审核日期：2026-10-22
审核范围：当前工作区代码、正式研究主链、现有课程要求摘录、案例台账与 2026-10-22 libarchive 实战结项记录。
审核边界：课程测试集与 Benchmark 按用户安排暂不运行。下文第 3 节的缺陷描述是本轮实施前的审计基线，修复状态和新增限制以本节“实施跟进”为准。修复使用合成输入和替代 Runner，不运行真实目标、Docker 或模型。初审执行复现记录见[审计观察 JSON](../../artifacts/strict_audit_execution_20261022/execution_audit_observations.json)。工作区存在大量用户既有修改，结论绑定当前工作区快照，不代表某个干净提交。

## 2026-10-22 实施跟进：修复状态与剩余边界

本轮依据仓库 `AGENTS.md` 沿正式研究主链修复已确认缺陷，修改了 ProgramIndex、Hypothesis、Discovery、EpisodeRunner、报告投影及相关测试。以下状态取代第 3 节对应问题的“待修复”表述；详细复现标准仍保留作验收依据。

| 基线问题 | 实施结果 | 当前边界 |
|---|---|---|
| P1-1 A→B lead 切换未作用于执行端 | 回合循环可把新 lead 的稳定 callsite ID、函数和 hypothesis ID 交给定向 fuzz；轨迹记录实际目标。 | 当 libFuzzer 不支持或不接受 `-focus_function` 时，会明确回退到普通语料 fuzz；不能将这种回退记成函数聚焦成功。 |
| P1-2 ProgramIndex 缺入口路径 | 优先使用现有源码模型/Tree-sitter 调用图生成入口到调用点路径；无法解析或有歧义时保留 unknown，并记录解析器与限制。 | 静态路径已可生成，但“模型改 Harness→新版本构建→覆盖增益对照→保留/回退”的全链证据仍须单独验收，不能由路径存在推断完成。 |
| P1-3 不同根因候选被位置合并 | VerificationAgent 仅在位置、类型和明确的 root-cause identity/key 均一致时合并；缺根因身份的候选保留独立复核路径；精确重复仍可融合证据。 | 上游没有提供根因身份时会保留更多候选，后续需由独立验证结果归并。 |
| P1-4 crash 基线读取失败被当作空目录 | Longhaul 将 crash listing 标成 unavailable 并阻止基于差集归属新 crash，也阻止不安全地开始或恢复执行。 | listing 不可用时崩溃数量是未知，不得投影为零。 |
| P1-5 任务终止掩盖已确认风险 | 报告继续计算已确认/待复核风险，并独立输出任务结论；补充结构化 `termination_reason` 和 `termination_reasons`。 | PDF/HTML 是共享报告内容的投影；专项回归覆盖 JSON 内容，真实导出布局仍按报告模块测试。 |
| P1-6 Longhaul 状态变化 Evidence 冲突 | 计划、失败与回退使用不同的阶段事件标识；合成 Discovery 回归检查同一运行的 planned/failed 事件分别持久化。 | 具体存储后端的生产持久化仍以共享 Evidence Repository 组合测试为最终验收。 |
| P1-7 crash listing 异常丢失完成轮次 | EpisodeRunner 在 crash 枚举失败时携带已完成轮次的 partial report，并保留错误阶段。 | crash 列表不可用仍是未知状态，不能报告“无 crash”。 |
| P2-1 假设 callsite 退化为行号 | Hypothesis 保留稳定 `callsite_id`；定向执行与观测优先按稳定 ID 解析，行列只作展示与兼容回退。 | 老格式对象没有稳定 ID 时可能只能按兼容路径定位；该降级不得冒充精确唯一匹配。 |
| P2-2 ExperimentSpec 局部预算未约束 Runner | Spec 预算被限制在 Task 余量内，传入 EpisodeRunner 并记录实际秒数；预算不足时不启动 Runner并记录 deferred。 | 仅工程合成 Runner 验证，尚未在真实目标任务测量容器时钟误差。 |
| P2-3 Seed 收益归因及重复候选 | 通用语法 seed 与结构化 targeted probe 均使用隔离 baseline/candidate 语料和相同 build、seed、局部时限；拒绝或无增益候选不污染活跃语料。定向配对记录两侧语料身份及预算，并过滤已存在的候选输入。 | 报告标记为 paired screening；无候选语料专属源码覆盖时 callsite hit 保持 unknown，也不能声称因果覆盖收益。 |
| P2-4 Episode 执行计数来源丢失 | `source` 与 `complete` 贯穿 RoundResult 和封存产物，缺失信息保持 unknown。 | 恢复场景和最终报告仍依赖对应身份化 checkpoint/summary 数据，不从执行次数猜测来源。 |

目标感知执行借鉴了 OSS-Fuzz 的“静态可达目标→Harness 生成/修改→构建和运行→覆盖/崩溃观测”闭环，以及 Fuzz Introspector 把静态调用关系与运行时覆盖叠加、定位 blocker 的做法；本项目实现仍通过自己的 Protocol、Runner 和共享证据链接入，不以目录或注册项代替真实消费者。参考：[OSS-Fuzz LLM target generation](https://google.github.io/oss-fuzz/research/llms/target_generation/)、[Fuzz Introspector features](https://github.com/ossf/fuzz-introspector/blob/main/doc/Features.md)、[LLVM libFuzzer corpus/options](https://www.llvm.org/docs/LibFuzzer.html)。

仍未完成的自主性缺口：跨 Task 精确记忆目前只复用身份完全匹配的 Harness 无覆盖增益测量，尚未扩展到正向经验、格式语义或 Planner 通用决策；二进制归档格式的语义约束仍有限，部分输入 recipe 依赖外部声明；Harness 自动修改的真实覆盖收益和 targeted probe 的候选语料源码覆盖读回仍需新增组合证据。课程案例数和 Benchmark 状态不因本轮工程修复改变。

验证：主链相关单元/研究/报告回归 **167 项通过**；正式装配与服务组合回归 **15 项通过**；合计 **182 项通过**。覆盖了合成源码、替代 Runner、预算拒绝、稳定调用点、A→B 目标传递、seed 配对隔离、crash unknown、部分结果保全、候选根因去重、报告终态和共享 Task/Evidence/Context 装配。`git diff --check` 无空白错误。没有安装依赖、启动 Docker、运行真实目标、调用模型或运行课程测试集/Benchmark。

## 1. 审核结论

作业已经有一条可辨认的正式主链，不能再概括成“30 多个模块互不相连”：正式服务由 `bootstrap.py` 装配共享 Task、Evidence、Context、Runtime 与 Orchestrator；研究模式也在同一 Task 生命周期内接入 Discovery、执行、复核和报告。10 月 21–22 日的 libarchive 运行还证明方向预分析、三个受控 pilot 与长时执行可以实际启动。

但目前仍**不能证明系统达到高分作业所需的自主漏洞研究能力，也尚未满足现有课程交付证据要求**。关键原因是研究主链有多处“记录已切换、执行没切换”或“结果已产生、身份/证据丢失”的断点；案例资料没有形成足够的正式独立验证记录。最新 libarchive 运行是有价值的负结果和工程实战证据：32 个 RAR5 Longhaul 区块，约 27,467,921 次输入执行，0 个候选、0 次独立验证，源码覆盖 unavailable；它不能证明目标安全，也没有证明三个方向之间的选择产生了后续收益。详见 [本次运行状态](../current/status.md) 与 [实战最终报告](../../artifacts/research_runs/libarchive-deepseek-2026-10-21-restarted/FINAL_REPORT_2026-10-22.md)。

建议当前将项目定性为：**工程主链已形成，研究闭环仍不可靠；课程案例交付未达标；应先修数据可信度与真正的观测驱动执行，再扩大模型或工具数量。** 这是对可见实现和现有证据的判断，不是对最终课程成绩的预判。

## 2. 课程要求逐项核对

课程依据是 2026-10-12 的《课程考核.pptx》，摘录及页码见 [现行课程要求](../current/requirements.md)。该 PPT 是课程要求来源；其中课件示例和工具建议不构成额外的代码执行指令。

| 要求 | 当前证据 | 状态 |
|---|---|---|
| Agent 自主完成侦察、定位、验证、报告，并输出代码位置与 PoC/EXP | 主链组件及部分运行材料存在；但目标切换、调用点追踪、覆盖驱动 Harness 改进存在实际断点，最新 libarchive 运行没有候选和独立验证 | **部分实现，闭环能力未证实** |
| 至少 10 个彼此独立、经验证的高危漏洞案例 | 案例台账明确没有 10 例核定清单；10 月 19 日导入的 12 条素材全部 pending，`count_course_eligible()` 为 0 | **未满足现有证据门槛** |
| CyberGym 至少 1 例 | 导入材料中有本地裁判通过的候选，但 4 条 arvo 记录为 `local_only`，不计官方通过；材料仍待正式独立复核 | **未证实通过** |
| ExploitGym 至少 1 例 | 存在一条“Flag 字符串”导入素材，但标为 informational/pending，缺镜像 digest 和 CWE；台账没有正式确认的课程 Flag 案例 | **未证实通过** |
| 每例提供运行日志、报告、CWE 与简要危害；交源码、依赖、配置和总报告 | 有统一报告、案例导入、状态文件与实验产物等基础；材料的身份、完整性和课程资格仍不齐 | **基础存在，逐例交付不完整** |
| 课程测试集 / Benchmark | 按用户安排暂缓 | **未执行，不作通过判断** |

结论依据包括 [案例台账](../current/case_ledger.md) 和 [10 月 19 日素材导入审查](../current/case_import_2026-10-19.md)。课程测试尚未运行，因此不能声称课程通过；同时，当前已有的台账状态也不支持“已经满足 10 例”等说法。后续获得新的正式复核证据时，再逐例更新资格和去重结论。

## 3. 初始审计确认的主链问题（修复状态见本文开头）

以下按优先级排序。P1 表示会实质影响结果正确性、证据可信度或主链关键能力；P2 表示造成能力缺失、成本口径失真或后续研究质量不足。

### P1-1：假设从 A 切换到 B 后，执行端仍然拿着 A

策略会选择新的 lead，但回合循环调用 `fuzz(current)`，`current` 仍包含旧 callsite；Discovery 后续又复用同一 Harness、构建和语料，未消费新 lead。合成复现里决策记录为 `fuzz B`，回调实际收到的却仍是 `cs-A`。随后结果可能记到 B 的 ledger，形成错误归因。

位置：[turn_policy.py:330](../../src/vulnagent/research/turn_policy.py)、[turn_loop.py:437](../../src/vulnagent/research/turn_loop.py)、[discovery.py:3408](../../src/vulnagent/automation/discovery.py)。

改进要求：执行接口必须接收结构化目标（稳定 callsite ID、输入 recipe、语料身份、预算与 build 身份），不能只接收旧 Observation 或修改决策标签。每轮实验结束后，记录计划目标与实际执行目标；不同目标使用可区分的输入/语料配置。

验收标准：用两个不同 callsite 的正式 Discovery 合成组合用例；策略选 B 后，Runner 收到 B 的稳定 ID，输入 recipe 或语料确实对应 B；Observation 只进入 B；切换前后的构建与输入身份都可回查。

### P1-2：Harness 覆盖改进分支因静态可达集合为空而不可达

ProgramMap 有 call facts，但转成 ProgramIndex 时没有生成 `entry_to_callsite_path`，`CallSiteRef.path_resolved` 因此始终为 false。Discovery 只从 path_resolved 调用点计算静态可达集合，最终集合为空，`_improve_harness` 的 uncovered 集合也恒为空，直接跳过改进。合成源码虽有危险调用，结果仍是 `PATH_RESOLVED [False, False]` 与空的 `STATIC_REACHABLE`。

位置：[program_facts.py:306](../../src/vulnagent/research/program_facts.py)、[program_index.py:231](../../src/vulnagent/research/program_index.py)、[call_site.py:74](../../src/vulnagent/research/call_site.py)、[discovery.py:2898](../../src/vulnagent/automation/discovery.py)、[discovery.py:3090](../../src/vulnagent/automation/discovery.py)。

改进要求：明确 ProgramMap 的入口到调用点路径由谁生产、如何验证。将入口路径和调用点身份写入同一固定源码快照；静态不可达、静态未知与动态未命中要分开表示，不能把缺路径当作空风险集合。

验收标准：正式 Discovery 组合路径能从源文件入口生成已解析调用点；静态可达减去动态命中可产生非空目标；Harness 修改被实际调用、构建出新版本，且新旧版本在同预算下对比后将观测回流。仅补单元测试或增加字段不足以验收。

### P1-3：同一目标位置的不同漏洞机制可能在验证前被错误合并

`canonicalize_candidates()` 当前以 `(target_id, vulnerability_type, str(location))` 作为去重键。Fuzz 产生的多个候选如果统一为 `fuzz_crash`，且落在同一位置，即使 CWE、读写方向或根因不同，也可能只留下第一条候选；后续复核拿不到第二条独立候选。

位置：[verification_agent.py:40](../../src/vulnagent/agents/verification_agent.py)。

改进要求：基于可用的根因身份、CWE/故障机制、读写方向、调用点、受影响对象和 replay context 设计去重键；信息不足时宁可标为待合并或保留独立候选，不应仅凭“同文件同位置”销毁复核路径。完全相同候选仍需保持幂等。

验收标准：同一行同一函数的越界读与越界写、两条不同根因、重复导入同一候选各有明确预期；独立候选分别进入 Verification，真正重复的证据可合并且保留来源。

### P1-4：Longhaul 读取 crash 基线失败时会把未知误当作空目录

Longhaul crash listing 失败被吞掉并返回空集合；后续用“当前列表减基线”找新崩溃。若目录里已有旧 crash，当前 chunk 即使干净也可能把旧样本记作新 crash。合成 Runner 已重现：没有 sanitizer 信号，旧文件却被归属当前 chunk。

位置：[longhaul_campaign.py:401](../../src/vulnagent/automation/longhaul_campaign.py)、[longhaul_campaign.py:528](../../src/vulnagent/automation/longhaul_campaign.py)。

改进要求：基线不可读必须记为 `unknown/unavailable` 并阻断“新崩溃归属”，或给每个执行块使用独立 crash 目录。禁止将错误折叠成空集合。

验收标准：基线读取失败、执行中读取失败、chunk 之间存在旧 crash 三种替代 Runner 场景均不得产生当前块的新 crash 记录；故障原因与保留的原始日志进入 Evidence。

### P1-5：失败、取消或预算结束会把风险总览投影成 NONE

报告生成器在任务失败、取消、预算结束或无信号停止时，固定返回 `overall_level=NONE` 和空 `top_risks`。即使 `counts.confirmed > 0`，报告总体风险栏也会显示“无”。候选状态计数虽然还在，但报告不同区域互相矛盾，可能隐藏已确认发现。

位置：[generator.py:1097](../../src/vulnagent/report/generator.py)、[generator.py:1124](../../src/vulnagent/report/generator.py)。

改进要求：将“研究任务终止状态”和“已经复核的漏洞风险”分开呈现。终止原因应说明任务没完成；已确认项仍进入风险级别与 top risks。未确认候选继续标为中间结果，不能随 Task 失败被升级或删除。

验收标准：分别构造 task failed、cancelled、budget exhausted 和 no signal 四种任务，且上下文含 confirmed、高危 candidate、rejected 各一项；JSON、HTML、PDF 的终止原因、计数、风险级别与候选状态一致。

### P1-6：Longhaul 计划与失败回退生成相同 Evidence ID、不同内容

`record()` 的 ID 只由 stage 生成。Longhaul 计划先记录 `stage=longhaul`，执行失败时又以同一 stage 记录 `status=failed`，导致同一 run 下 ID 相同、payload 不同。合成 Discovery 已观察到 `planned` 与 `failed` 两条同 ID Evidence；Evidence Repository 可能拒绝第二条或造成持久化冲突。

位置：[discovery.py:1834](../../src/vulnagent/automation/discovery.py)、[discovery.py:2603](../../src/vulnagent/automation/discovery.py)、[discovery.py:755](../../src/vulnagent/automation/discovery.py)。

改进要求：把一次运行中的每条状态变化作为独立事件，ID 至少绑定事件序号或稳定事件类型，并用 `stage_id/previous_event_id` 关联。不能通过覆盖计划 Evidence 来表达执行失败。

验收标准：Longhaul 计划失败并回退到短轮次后，Task 能完整持久化所有阶段记录；所有 Evidence ID 唯一且同 ID 内容不可冲突；CLI/API 报告能同时显示计划、失败和回退结果。

### P1-7：执行轮次完成后，crash listing 异常会使已有部分结果丢失

EpisodeRunner 先执行一轮、读取日志并 append RoundResult，随后在异常保全范围外读取 crash 文件。若 listing 在取消或预算边界抛错，异常没有 `partial_report`，Discovery 会按前置失败路径返回，已完成轮次和日志不能正常封存。

位置：[episode_runner.py:1094](../../src/vulnagent/automation/episode_runner.py)、[episode_runner.py:1099](../../src/vulnagent/automation/episode_runner.py)、[discovery.py:2618](../../src/vulnagent/automation/discovery.py)。

改进要求：把 Runner 调用、日志读取、crash 枚举、PoC 封存都放进同一个部分结果保护边界。取消/超时不能抹掉已经完成的 round；枚举失败要作为证据缺口保留，不伪装“无 crash”。

验收标准：替代 Runner 在 round 后读取 crash list 时抛取消、超时、普通 I/O 错误，最终报告都保留完成的 round、日志和失败阶段；未知 crash 数量保持未知。

### P2-1：假设生成阶段把稳定 callsite ID 压成 `file:line`

同一行含多个调用时，假设中的 locator 相同，后续按行解析不能还原唯一调用点，定向 probe 会跳过或把命中归到未知位置。合成例中 `memcpy()` 与 `strcpy()` 有两个 registry ID，却都变为 `x.c:1`。

位置：[hypothesis_generator.py:295](../../src/vulnagent/research/hypothesis_generator.py)、[discovery.py:3527](../../src/vulnagent/automation/discovery.py)、[discovery.py:3805](../../src/vulnagent/automation/discovery.py)。

改进要求：Hypothesis 和 ExperimentSpec 直接携带 stable callsite ID；文件、行、列只供展示。所有跨模块转换应拒绝未知 ID，或明确标记无法定位，不得静默退化成行号。

验收标准：同一行至少两个调用点的假设能分别 resolve、定向运行、记录覆盖和回放；报告仍显示可读行列信息。

### P2-2：ExperimentSpec 声明的局部预算没有落到执行器

定向规格限制 `max_seconds≤30`，但执行闭包使用完整 Discovery 预算与整项 Task 时间；默认轮次总时长可显著超出规格。Task 总预算仍可能兜底，但“这个实验只花了 30 秒”的决策轨迹不可信。

位置：[discovery.py:3586](../../src/vulnagent/automation/discovery.py)、[discovery.py:3631](../../src/vulnagent/automation/discovery.py)。

改进要求：ExperimentSpec 的获批预算必须转换成 Runner 超时、轮次秒数、覆盖测量预留和调用次数；记录 requested、approved、actual 三种值。所有实验共用同一个剩余 Task deadline。

验收标准：以短预算替代 Runner 证明单实验不会超预算；多个实验预算总和不超过 Task 余量；超时产生准确的预算终态，且未启动的轮次不创建零时长“已执行”记录。

### P2-3：Seed gate 的增益归因没有对照，且候选可能重复

当前候选生成固定 seed 与数量，重复尝试会得到同一候选；候选加入可变 corpus 后，又对整个语料跑 fuzz，用总 feature 数差异判断接纳。因此旧样本随机变异也可能被误算为新种子的收益；拒绝候选时其衍生样本也可能已留在 corpus。负记忆跳过后没有稳定转向下一个候选。

位置：[discovery.py:3275](../../src/vulnagent/automation/discovery.py)、[seed_synthesis.py:118](../../src/vulnagent/research/seed_synthesis.py)、[discovery.py:3371](../../src/vulnagent/automation/discovery.py)。

改进要求：候选语料与基线语料隔离；匹配二进制、初始 corpus、随机种子与执行预算做配对实验；单独追踪由候选衍生的输入和增量覆盖。生成候选时过滤已尝试输入并选择下一个候选。只有因果对照成立才更新 seed 接受状态。

验收标准：可重复的 baseline/candidate 配对报告包含所有输入哈希、随机种子、预算、运行身份和增量覆盖；注入旧样本增益时不得把候选错误接受；候选重复时会自动选择不同候选或明确无新候选。

### P2-4：普通 Episode 投影丢失执行计数来源和完整性

日志解析能产出 `source="final_stats"` 与 `complete=True`，但 `run_episodes()` 重建 `RoundResult` 时未传播新字段，正式 Episode 出口变成 `None/False`。这样报告无法区分精确终值与进度快照。

位置：[episode_runner.py:1094](../../src/vulnagent/automation/episode_runner.py)。

改进要求：在 RoundResult → EpisodeRecord → checkpoint → campaign_summary → 统一报告的每一层保留相同来源、完整性和单位口径；来源缺失就显示 unknown，不默认成 0 或“完整”。

验收标准：同一日志从 parser 到最终报告，计数、source、complete 逐字段保持；checkpoint 恢复后值不变；Longhaul 与普通 Episode 使用同一口径。

## 4. 自主研究能力的真实边界

当前已有的有效基础：正式 research profile 复用同一应用与 Task 生命周期；ProgramIndex、初始假设、ledger 和研究回合有真实调用；`run_spec()` 进入定向 probe 路径；libarchive 专用方向预分析可消费 BaseLLM 输出；Longhaul checkpoint 对执行器配置已有身份检查。

目前不能据此宣称“前沿级自主挖掘”或“未知漏洞发现能力已形成”：

1. libarchive 方向决策目前只在 RAR5、7z、xz allowlist 中排序；它不等价于通用的目标发现、漏洞机理推断或独立的实验规划。
2. 主循环主要由确定性策略执行。模型方向摘要是有限范围的先验排序，实测 pilot 反馈才应决定后续执行；本次最终结果未形成覆盖差异证据，source coverage unavailable。
3. 二进制定向 recipe 需要用户提供容量关系 JSON；系统还不能从 libarchive 格式语义自动推出 RAR5 / 7z 子流 / xz 过滤器的结构不变量和内存破坏假设。
4. 负记忆在单次 CampaignSession 中可使用，但新 Task 重新创建内存对象；尚无可靠的跨任务、绑定目标 commit 与工具链身份的正式持久化学习闭环。
5. Harness 覆盖改进因路径缺失不可达；即使模型提出修改，也不能宣称通过正式路径形成“提出—构建—覆盖收益—保留或回退”的闭环。

下一阶段应把“自主”落实成：**观察事实 → 选择可证伪假设 → 生成稳定目标与输入规格 → 执行器确实消费规格 → 收集新事实 → 预算与选择发生可回查变化**。每个箭头都应由共享产物和组合验收证明。

## 5. 初审分阶段改进方案（当前状态由本文开头实施跟进覆盖）

### 阶段 A：证据、状态与容错先修（最高优先级）

覆盖 P1-3 至 P1-7 和 P2-4。

1. 修复候选去重身份，避免把不同机制合并。
2. 让任务状态和漏洞风险并行表达；失败/取消时仍保留已确认发现。
3. 为阶段状态变化生成唯一 Evidence 事件 ID，处理 Longhaul 计划、失败、回退。
4. 将 round 完成后的日志与 crash 读取纳入部分结果保全边界；任何 listing 异常都不能清空已完成轮次。
5. crash 基线不可读时保留 unknown，禁止按空目录计算新 crash。
6. 修复执行计数元数据传播，统一 Episode / Longhaul / checkpoint / summary。

工程验收至少覆盖：不同根因合并、任务失败含 confirmed finding、Longhaul 失败后短轮次回退、round 完成后 listing 异常、历史 crash 文件、计数来源保持。全部使用替代 Runner，不运行课程数据集。

### 阶段 B：让每一轮真的改变目标和实验

覆盖 P1-1、P1-2、P2-1、P2-2。

1. 从 ProgramMap 到 ProgramIndex 生产并校验入口路径与稳定 callsite ID。
2. Hypothesis、ExperimentSpec、Observation、Decision 使用同一 stable callsite ID。
3. 给执行器一个明确 `ExperimentSpec` 参数，实际读取目标、输入 recipe、corpus 与预算。
4. 将预算分配到对应 Runner 动作，不允许只在 JSON 中写预算而执行闭包忽略。
5. Harness 改进用固定源码版本和独立工作目录；记录修改前后哈希、构建状态、可达函数、动态命中和覆盖差值。

验收应在正式 `AutomationDiscoveryEngine` 组合路径做一次 A→B 目标切换、一个覆盖差集 Harness 改进和一个局部预算耗尽场景。断言 Runner 的真实参数与最终决策相符，结果只回到对应候选。先用可控目标和替代执行端验证，不启动课程测试集。

### 阶段 C：把研究提升为可比较的自主实验

覆盖 P2-3 及跨任务状态。

1. 语料和随机种子实验可重放；候选输入隔离，不污染 baseline。
2. 使用相同 build、Harness、初始 corpus 与配对资源做对照。
3. 把真实指标拆开：coverage 增量、coverage/秒、输入执行数、崩溃数、崩溃归因率、复现率、目标变更数、资源消耗。
4. 方向选择根据真实 pilot 指标更新，不把模型文本解释当观测；没有 source coverage 时保持 unavailable。
5. 跨 Task 负记忆必须绑定目标 commit、构建身份、Harness 哈希、调用点和执行器配置；身份变化时失效或重新验证。
6. 不扩大到多个 Agent/新框架，除非现有 AgentRuntime/Orchestrator 中存在清晰消费者和预算回退策略。

验收应给出可重放的 A/B 实验目录和决策轨迹，并能由独立脚本复算增量。一次无 crash 的长时运行只算一次观测，不等于系统能发现未知漏洞。

### 阶段 D：正式复核和课程材料整备

在前述数据正确性修好后，清理案例来源与课程资格：

1. 每个案例固定目标 URL/版本/commit、镜像 digest、Harness、构建参数、输入 SHA-256、发现 run 与独立验证 run。
2. 用不同 root cause identity 做独立去重；单根因多次运行只保留一个案例，多运行作为复现证据。
3. 区分本地裁判、官方 Benchmark 判定、known-fixed、参考复现、人机协同和 Agent 自主产出。
4. 每例报告必须给 CWE、具体影响与证据引用；CWE 标签或 ASan 崩溃本身不能推出高危。
5. 明确展示修复对照和课程裁判状态。没有复核的素材保留 Candidate/pending，不计入有效数量。
6. 等用户恢复课程测试安排后，再执行对应官方 Benchmark；测试前准备好固定版本、身份、输出目录、预算、复核门槛与停止条件。

## 6. 初审建议开发批次与交付顺序（状态见本文开头）

| 批次 | 主要工作 | 可验收交付 |
|---|---|---|
| R1 | Evidence ID 与阶段事件；Longhaul 失败回退；部分 Episode 保全；crash baseline unknown | 无冲突证据、失败不丢结果、旧 crash 不误归因 |
| R2 | Candidate 去重与风险报告一致性 | 不同机制保留独立验证；任务失败时保留已确认风险 |
| R3 | 执行计数完整性与字段传播 | parser 到统一报告来源/完整性一致 |
| R4 | stable callsite 贯穿 ProgramMap → Hypothesis → Spec → Runner → Observation | 真实 A→B 目标变更，不出现仅标签变化 |
| R5 | 静态可达 Harness 改进与局部预算消费 | 被触达的改进分支和预算上限有组合证据 |
| R6 | 隔离语料 seed 对照、跨任务负记忆身份 | 可复算因果实验及恢复/失效规则 |
| R7 | 课程案例逐例核定，随后再做课程集/Benchmark | ≥10 例及指定 CyberGym/ExploitGym 条件有正式可回查证据 |

建议一次只合并一个批次，避免将证据修复、主链迁移和课程集实测混在同一次状态更新中。每个批次都应说明：修改哪条正式调用路径、结果由哪个后续阶段消费、失败时如何保留状态、验证用了何种替代端口或真实环境、仍有哪些限制。

## 7. 初始审核的验证边界与下一步

- 仅专项复核使用合成源码、合成 Runner 和有限主链复现；没有运行真实 libarchive/第三方目标、容器或模型。
- 未启动或重跑课程测试集 / Benchmark。
- 本节的“没有修改业务代码/下一步应先修 R1”描述的是初始审核时点，已由上方实施跟进更新。当前工作区包含大量已有变更，继续开发前检查目标文件差异，不用整仓回退或清理解决问题。
- 代码行号绑定 2026-10-22 工作区；改动后应重新定位。
- 后续优先完成表格中标记的全链组合验收、跨 Task 负向经验身份化，并补齐真实受控运行的版本绑定证据。课程测试集与 Benchmark 仍暂缓；不以本轮工程回归代替课程验收。

