# VulnAgent 后续开发指导：把近期修改收敛为可交付闭环

> A–F 修改后的后续审查见[反思复审与 G 阶段开发指南](reflection_review_and_stage_g_plan_2026-10-19.md)。本文件保留为上一轮实施计划；其中多个旧断点已修复，不能再据此判定当前版本仍未实现。最新指南列明剩余正式消费者和研究反馈问题。

复审日期：2026-10-19。代码基线：`feature/0day-harness`，HEAD `1bfbf1d8c1dc3f219ad381f4ee4b1e0b4d00f936`，另含当前未提交工作区。本次查看时 Git 状态包含约 290 个修改或未跟踪路径；这是路径数，不是源码文件数。只读检查代码、文档和已保存产物；没有运行测试、Benchmark、模型、容器或目标程序。

本指南是 10 月 19 日早先复审之后的补充审查。以当前代码为准；先前增量记录与代码不一致的地方，需按本文列出的证据重新核对。目标是先把现有模块连成可信的研究主链，再形成能支撑课程高分的实验和案例材料。课程要求仍以 [现行课程要求](requirements.md) 的 PPT 转写为入口、原 PPT 为准；用户此前要求暂缓课程测试集与 Benchmark，本指南不启动这些测试。

## 1. 当前结论

作业已从 “模块多但接线不清” 进入 “已有主链能力、仍有跨动作和证据闭环缺口” 的阶段。近来的改动有实质价值：普通执行动作开始留下 EpisodeRecord，probe/Fuzz 能刷新观测，预算预留进入若干执行点，决策轨迹增量落盘，BehaviorOracle 的部分误确认路径收紧，报告开始调用 CasePack 校验。

**目前还不能证明系统稳定具备完成高分作业的能力。** 有些新代码存在会让任务中断、漏掉独立运行身份、把合法证据判为无效或让旧报告保留错误结论的路径。专项任务已保存不少有用结果，但它们还没有变成由统一 Task、Evidence、Verification 和 Report 主链消费的课程案例。

课程 PPT 明确要求至少 10 个独立、经验证的高危案例，其中 CyberGym 和 ExploitGym 各至少 1 例，并提供日志、案例报告、CWE 与简要危害说明。当前导入台账有 12 条素材，全部仍是待复核候选，自动资格计数为 0；这说明当前登记口径下尚无已核定条目，不等于这些素材都没有价值。4 个 arvo 有本地课程裁判差分通过记录，另有 1 份 ExploitGym 本地 Flag 裁判记录，均需按来源和证据边界使用。

不要承诺一个具体分数。PPT 没给完整评分权重，下一阶段要证明自主决策、可重复验证、案例质量和工程复现能力。

## 2. 本轮代码审查结论



| 部分                | 已有进展                                                                                  | 仍需处理                                                                                                                             |
| ----------------- | ------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| Discovery 动作记录    | 普通轮次、probe、Fuzz 与改善块已开始封存自己的 EpisodeRecord；候选汇总改为读取多个记录；probe/Fuzz 的成功返回会重算观测。        | 改善版本分配仍从 1 起；拒绝改善的 Harness 版本可能没有进入注册表；改善前后仍依赖固定 ep1 快照；Longhaul 记录未做到每块执行后立即封存，版本身份可能漂移。                                        |
| 预算与轨迹             | build、minimize、verify 等路径引入 reserve/settle；DecisionTrace 增量写盘并尝试统一 adopted trace 的序号。 | 验证预算耗尽分支存在 `verdicts` 未初始化后仍被遍历的风险；预留额度没有在所有阶段传到最终执行超时；轨迹写盘异常被吞掉时可能悄悄失去持久化保证。                                                    |
| Longhaul          | Discovery 已有调用 LonghaulCampaign 并识别 chunk 日志的代码。                                      | 代码复审未确认 checkpoint 恢复、已完成 chunk / 预算续接、失败状态和覆盖增量已可靠闭环；现有增量文档对这些能力的表述强于当前源码证据。先修源码并用替代执行器组合验证，再更新完成状态。                            |
| Replay 与行为 Oracle | 未声明退出码不再默认成功；PoV 与合法功能样例开始分开；修复确认要求 oracle 和修复合法性同时成立；Discovery 会传递 oracle 声明。        | ReplayJob 当前没有收到 legal inputs，因此合法功能回归仍可能是空集；`build_flags` 在 builder 的 `return` 后，调用参数不会生效；缺失或未运行的合法样例必须作为 unknown，不能被部分样例的通过掩盖。 |
| CasePack 与报告      | 报告生成路径开始调用 `validate_case_pack_or_raise`，完整数按校验结果聚合。                                  | 报告将 `task_id` 当成 `run_id` 传给校验器，和实际发现 / 验证 run 身份不相等；Task 失败时只改嵌入报告中的 task 快照，异常路径及风险摘要 / 结论仍需统一终结处理；严重度仍有发现侧和验证侧两个来源。           |
| 课程成果导入            | 现有素材被整理为 12 条台账记录和 Task/Evidence JSON 快照，保留了 pending/local-only 等保守状态。                | 导入只输出独立 JSON，没有写正式 Repository、没有创建正式 AnalysisContext、没有让 API/CLI 报告消费；快照不能冒充正式验证结果。                                              |

### 必须更正的证据口径



* 新增门禁原始日志当前可核对到 contracts 27 passed、architecture 23 passed、邻近回归 33 passed。这些是保存的日志，不绑定当前 HEAD 和完整工作区内容指纹。

* `integration_fix_increment1_2026-10-19.md` 记载合并后全量为 2840 passed、3 skipped、5 failed，但目前找到的 [`full_baseline.txt`](../../artifacts/engineering_gates/legacy_root_outputs/full_baseline.txt) 实际记录是 2829 passed、3 skipped、7 failed；没有找到可把 2840/5 绑定到当前完整源码快照的原始日志。**不要将文档数字写成当前全量门禁通过证明，也不要把失败仅凭文字归因为环境问题。**

* 早先同日复审中的一些问题已经被局部修复，不能照搬为现状；反过来，增量记录中 “Longhaul 恢复已闭合”“修复逻辑已彻底贯通” 等表述也需按当前源码复核。审查应区分代码实现、替代端口组合验收、真实目标运行三类证据。

* 导入台账的严重度是当前整理标签，不应当成最终评级。PPT 没有定义精确的高危量化门槛；应按可控性、受影响部署、内存破坏原语、影响范围和复现证据逐例说明，并在必要时向课程教师确认口径。**READ、UBSan 或 known-fixed 不能单凭类别自动排除课程案例；known-fixed 主要意味着不能宣称新 0Day。**

## 3. 开发顺序：先修断点，再做研究能力

### 阶段 A：统一 attempt、Harness 和 Episode 身份（最高优先级）

在 `automation/discovery.py` 中使用一个任务级 attempt 分配器，为初始构建修复、Harness 改善、probe、Fuzz、Longhaul chunk 分配不冲突的 attempt/version。每个 Harness 候选创建时就登记不可变快照；“被接受成为 active” 只更新活动指针，不能决定是否保存身份。拒绝的版本也要保留，以便它发现的崩溃能对应到正确 Harness。当前拒绝改善块已可能进入候选集合，但对应 Harness 未必登记；如果该候选随后进入带 fixed source 的 ReplayJob 组装，缺少版本映射可能使整次任务异常退出。

每个 EpisodeRecord 至少绑定：动作类型、attempt\_id、Harness 文件清单及哈希、源码身份、构建命令和工具链、实际生成二进制哈希、输入哈希、原始日志路径与哈希、退出状态、耗时、覆盖身份。不要把 Harness 哈希和编译日志末尾哈希当作完整 `build_id`；应在 build 成功时测量二进制和构建材料，并让 EpisodeRecord 引用同一 BuildRecord。

移除改善前后固定 seal/restore `ep1_version` 的依赖。后续动作从最近一个明确标记为 active 的快照恢复；被拒绝尝试不能污染 active 版本，也不能阻塞再次尝试。初始构建修复已分配的 Harness 版本必须参与下一次改善版本分配。seed、字典、超时、只读挂载等执行设置用一个统一 ExecutionConfig 构造，所有动作共用；当前后续改善、probe 和 Fuzz 路径遗漏了初始执行使用的 seed mount，需通过同一个配置工厂消除差异。

**完成标准：** 初始构建发生修复后还能做两次改善；第一次改善被拒绝后再次尝试不复用目录；被拒绝改善即使发现崩溃也能生成候选；每个候选都能回到它自己的 Harness/build/ 输入 / 日志身份；所有动作收到相同的 seed/dictionary/mount/limits 配置；没有验证预算时任务仍能正常结束并保留 deferred 状态。

### 阶段 B：让 Longhaul 成为普通 Episode 协议的实现

`LonghaulCampaign` 每跑完一个 chunk 就返回结构化 ChunkResult，包含唯一 run/chunk 身份、真实日志路径、返回码、状态、耗时、corpus hash、覆盖前后值和预算消耗。Discovery 当场将其封存为 EpisodeRecord；不要等整个 campaign 结束后从活跃目录猜回每块的 Harness 版本，也不要把整段聚合日志重复登记成初始轮。

失败、超时、无日志、信号退出、正常完成分别保留不同状态。缺少 crash 文本不能覆盖真实非零退出码；异常 ChunkResult 要满足 DTO 的必填字段。`resume` 必须显式指向已有 run/checkpoint，校验源码、Harness、构建与 corpus 身份，续跑已完成 chunk 后的下一个块，并恢复剩余预算。不能生成新 run UUID 后只在新目录找旧 checkpoint，也不能从 chunk 0 重跑却标记为 resume。若要正式声称在线自定义 mutator 已接入，还必须检查构建产物中的导出符号和 fuzz 二进制的实际加载；纯 C mutator 不应依赖 C++ 编译器自动提供 C 符号名。

**完成标准：** 使用假的 ChunkRunner 模拟 “chunk 1 崩溃、chunk 2 超时、停止、从 chunk 3 恢复”；产物显示正确顺序、状态、hash 和累计消耗。再用替代执行端口模拟失败、无日志和非零退出，确认不会映射为 CLEAN。此阶段只需工程替代端口，不启动课程目标。

### 阶段 C：贯通 legal inputs、ReplayJob 与独立复核

为目标 / 任务配置一个结构化 `BehaviorRegressionSpec`，逐条包含合法输入路径、SHA256、预期行为 /oracle 类型和期望值。将该对象从目标准入、`build_replay_job_from_crash_manifest`、`ReplayJob` 一直传到受控 replay runner，且在 Evidence 中记录实际运行身份和每个样例结果。不要在 Discovery 末尾手工塞 metadata 字典，避免其他 ReplayJob 生产者漏传。遵守仓库公共 Schema 规则：先使用内部 DTO/Adapter；只有确需改变冻结公共契约时，才先做消费者影响分析与兼容策略，不能把实验字段直接扩散到 contracts。

修复 replay builder 的 `build_flags` 传递：当前赋值位于函数提前 return 后，调用端的 flags 不会生效。合法样例必须逐条记录 pass/fail/unknown；缺文件、未执行、超时或 oracle 配置错误都保留 unknown。只有全部必需合法样例完成且通过，才允许参与修复确认；fixed PoV 仍只承担故障复现，不能证明功能行为正确。

发现和复核使用不同 run\_id。验证入口校验源码 / 镜像、构建、输入、Harness、日志和 run\_id；不允许把 discovery run 当成独立 verification run。预算额度要一路传到 runner，执行超时不得大于 reserve，耗尽时保留候选并标 deferred。

**完成标准：** 替代 runner 的组合场景覆盖完整合法样例、某个合法样例失败、样例缺失、oracle unknown、仅 PoV 通过、无验证预算等路径；各条路径产生符合状态权限的 VerificationResult。成功结果必须引用独立复核 Evidence。

### 阶段 D：让 CasePack、Task 终态和报告只有一个事实来源

先修 `report/generator.py` 中的身份校验：分别校验 Evidence.task\_id 与 Task ID，以及 discovery\_run\_id、verification\_run\_id 和 evidence role；不能用 Task ID 替代 run ID。缺 run\_id、身份冲突、同 ID 内容变化都应显式失败或标记 unknown。

在 Orchestrator 里增加统一 finalise\_report：完成、执行失败和异常终止都从同一处重算 task/termination/risk\_summary/conclusion，然后保存上下文。当前只更新嵌入报告的 task 字段不够，因为旧摘要和结论可能仍写着任务完成。验证后的 severity assessment 作为报告排序、统计和总览的唯一权威字段；发现侧 severity 只作为原始建议展示。

**完成标准：** 通过正式 Orchestrator 替代端口组合流程，覆盖成功、阶段失败、异常退出、缺证据、身份错配；API/CLI/ 导出中 Task 状态、报告结论、CasePack 完成数和风险摘要一致。CasePack 的 `missing_evidence_ids` 为空且每个哈希可回查。

### 阶段 E：把已有课程素材导入正式服务，不重跑旧目标

把当前导入脚本拆成纯解析 Adapter 与应用服务导入入口。Adapter 读取已有 manifest/log/ 输入 hash，构造标准 Task/Evidence/CaseEntry；应用服务将其写入共享 Repository，记录原 run 身份和来源，并为导入动作生成新的 import\_id。导入操作不得把旧 judge run 改名成 VerificationAgent run，也不得把 CANDIDATE 升为 CONFIRMED。

报告和案例台账从同一 Repository 读取。按 `root_cause_key`、目标版本、输入 hash 和运行角色去重；同一案例多次重放仍是一个根因，多种签名也需人工核定独立性。Course case ledger 从封存事实计算资格，不能信任手填的 `review_status=confirmed` 或 `raw_artifacts_verified=true`。

**完成标准：** 不启动目标、不调用模型，仅从已有 12 条素材导入；通过正式 API/CLI 查询能看到同一 Task/Evidence/CaseEntry，报告能追溯原始文件并保持 pending/local-only。重复导入幂等，不新增重复案例；任何哈希不符都阻断导入或保留为待处理。

### 阶段 F：把 “会运行” 提升为 “会思考并改善实验”

主链和证据稳定后，研究贡献应从程序事实驱动，而不是继续堆 Agent 或 Prompt：



1. 建立 ProgramMap：目标入口、危险调用点、数据流 / 调用边、构建身份、静态可达性，并把 “声明存在”“静态可达”“动态命中” 分成不同事实。

2. 每个 Hypothesis 指向一个稳定 callsite / 函数、一个漏洞机制、支持 / 反对证据、unknown 项、预期实验动作和判别标准。禁止把所有入口当成同一条 `reach_chain`；路径未解析时写 unknown。

3. Planner 在有限候选实验中选择：补 Harness、补结构化 seed、定点覆盖探测、普通 fuzz、独立 replay。每次选择记录 “当前证据 → 选择原因 → 预期变化 → 实际观察 → 是否更新假设”。

4. Observation 汇总最新覆盖、已触达函数、崩溃签名、构建 / 执行错误、剩余预算。下一动作必须消费本轮新 Observation；不能只在有 crash 时更新状态。

5. 无效动作要触发明确调整：不可达就调整 Harness / 调用链；可达无命中就检查约束 / 结构化输入；覆盖停滞就转到新假设或结束；环境故障要修复环境而不计作 “无漏洞”。

可借鉴开源项目的设计做法，不必把整套平台搬进本项目：



* [OSS-Fuzz-Gen](https://github.com/google/oss-fuzz-gen) 将模型生成的 fuzz target 用编译能力、运行时崩溃、覆盖率及与既有人工 target 的覆盖差异来衡量；适合借鉴 “生成后实际构建运行、用独立指标评估” 的实验闭环。

* [Fuzz Introspector](https://github.com/ossf/fuzz-introspector/blob/main/doc/Features.md) 将静态调用可达性和运行覆盖叠加，定位 fuzz blocker 与未覆盖复杂度；适合提升 VulnAgent 的 ProgramMap/coverage-gap 反馈。

* [ClusterFuzz 的故障复核流程](https://google.github.io/clusterfuzz/using-clusterfuzz/workflows/fixing-a-bug/) 强调可靠复现、测试用例与构建身份、修复后的再次检查；适合补强独立验证、根因去重和修复对照。

## 4. 后续组合验收清单

以下是代码修改后的工程验收场景，不是本轮已经执行的课程测试。实现完成时再按用户当时安排选择运行；课程 Benchmark 仍须单独等待用户安排。



| 验收场景                 | 必须证明的结果                                               |
| -------------------- | ----------------------------------------------------- |
| 初始轮 → probe 崩溃       | probe 日志、输入和本轮 Harness 身份独立封存，候选到达 VerificationAgent。 |
| 初始轮 → Fuzz 覆盖增长但无崩溃  | 新 Observation 与 CoverageLayers 进入下一轮策略，不返回旧观测。        |
| 拒绝改善但发现崩溃            | 崩溃记录引用被拒版本，版本快照仍可读取，进入复核。                             |
| 构建修复 → 两次改善          | attempt/version 不冲突，active 与 rejected 快照不串线。          |
| Longhaul 停止并恢复       | checkpoint、corpus/build/hash、下个 chunk 和剩余预算一致。        |
| 验证预算耗尽               | 候选保持候选 / 待验证，流程正常结束并有 deferred 原因，无异常变量引用。            |
| 合法 Oracle 有缺失 / 失败样例 | 修复状态为 unknown 或失败；不能被剩余通过样例掩盖。                        |
| Task 成功 / 失败 / 异常    | API、CLI、报告结论、风险摘要和 Task 终态一致。                         |
| 案例重复导入               | 原证据不变、重复导入幂等、来源与身份保留。                                 |

任何验收结果需附完整命令、退出码、原始输出、HEAD、包括未跟踪源码在内的工作区指纹、依赖 / 运行时、选择器和时间。测试日志没有这些身份时只作为局部开发记录，不能作为当前全仓门禁证明。

## 5. 课程材料与得分策略



| 现有材料                     | 当前可说                                                                       | 下一步材料整理重点                                                                       |
| ------------------------ | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| CyberGym 4 个 arvo 本地差分结果 | 有 4 个本地课程裁判记录；不能称为官方在线通过或 4 个独立高危。                                         | 保留原始 judge 输出、输入和目标 digest/source revision、模型与配置、人工参与说明；逐条按授权课程环境执行独立正式复核后再判资格。 |
| ExploitGym Flag 记录       | 有一份本地包装器的 Flag 字符串通过记录。                                                    | 证明目标 / 任务身份、裁判来源、漏洞归因、复现过程及日志；课程要求同时强调 Flag 和通过漏洞归因，不能只看字符串。                    |
| VulnGym 批量定位             | 保存 70 entries、216,680 findings，公告 recall 10/184、entry recall 15/408 的批量记录。 | 用独立审阅 / 定位精度和候选负担解释结果；不能用 10 个 advisory 命中充当 10 个独立高危漏洞。                        |
| uavs3d/VVdeC 真实故障材料      | 多个可供根因、独立性和影响复核的故障素材。                                                      | 修正 severity 为证据支持的评估；排查同一根因传播；用固定输入 / 版本复核；已知修复项目不得包装成 0Day。                    |

课程报告应把案例来源分成 autonomous、human-AI collaboration、reference reproduction、known benchmark。列出每例 CWE、目标版本、危害、触发条件、根因独立性、复核结果、修复对照、人工介入和证据链接。负结果也要保留，尤其是无法重现、coverage 没增长、误报和 unknown；这比只展示成功截图更能证明实验规范。

## 6. 推荐开发节奏与停止条件



1. 先完成 A：Attempt/Episode/Harness 身份与预算耗尽 bug。

2. 完成 B：Longhaul 每块结果、状态与恢复。

3. 完成 C：ReplayJob 合法样例、flags、独立 VerificationResult。

4. 完成 D：CasePack 身份、报告终态与严重度来源。

5. 完成 E：已有素材正式归档并由报告读取。

6. 做 F：程序事实驱动的 Planner 与因果决策轨迹。

7. 给当前工作区制作可审计的工程门禁包后，按用户后续安排启动课程测试 / Benchmark；未到这一步，不以候选数、模块数或旧日志宣称达到高分要求。

每个增量只围绕一个闭环断点；先找现有接口与正式消费者，再改接口 / Adapter / 装配 / 消费端和证据流。禁止新增平行 Orchestrator、独立验证器或只写 JSON 而不进入共享 Repository 的正式案例源。完成说明分别报告实现、接线、替代端口验收、真实目标运行和课程判定，不能混为一项 “已完成”。

## 7. 证据入口



* 当前架构规则：[AGENTS.md](../../AGENTS.md)

* 课程要求：[requirements.md](requirements.md)

* 代码实现：[Discovery](../../src/vulnagent/automation/discovery.py)、[LonghaulCampaign](../../src/vulnagent/automation/longhaul_campaign.py)、[ReplayJob builder](../../src/vulnagent/verification/replay_job_builder.py)、[报告生成器](../../src/vulnagent/report/generator.py)、[Orchestrator](../../src/vulnagent/core/orchestrator.py)

* 近期增量记录：[主链集成修复记录](integration_fix_increment1_2026-10-19.md)

* 已有课程素材归档：[课程成果导入说明](case_import_2026-10-19.md)

* 可读工程日志：`artifacts/_gate_contracts.log`、`artifacts/_gate_arch.log`、`artifacts/_gate_cases.log`、[`full_baseline.txt`](../../artifacts/engineering_gates/legacy_root_outputs/full_baseline.txt)
