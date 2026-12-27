# VulnAgent 作业进度复审（2026-10-19）

> 补充审查：本文件记录当日较早的快照。其后源码复核和实施顺序见[10 月 19 日后续开发指导](course_development_guide_2026-10-19.md)；涉及 EpisodeRecord、反馈、预算、Oracle、Longhaul 与门禁数字时，以后续指导中核对的当前代码和原始日志为准。

审查基线：`feature/0day-harness`，HEAD `1bfbf1d8c1dc3f219ad381f4ee4b1e0b4d00f936`，加当前未提交工作区。新增本轮文档前，Git 状态有 273 项修改 / 未跟踪路径；这些路径可能是文件或目录，不能当作源码文件数量。HEAD 与昨日相同，但源码、测试和产物已有大量变化，因此不能仅用 commit 判断进度。审查身份见[机器可读快照](../07_review/course_progress_audit_2026-10-19.json)。

本轮只读检查源码、调用关系和已保存产物，修改审查文档与阅读入口；没有运行测试、目标、模型、容器或 Benchmark。课程测试继续按此前安排暂缓；读取已有课程运行记录不表示启动新测试。

## 1. 当前判断

**工程能力和专项任务结果都有实质进步，但目前还不足以认定已经具备稳定完成高分作业的能力。** 上一轮提到的 “长程只有计划”“采集语料未传执行器”“没有执行前假设”“缺 oracle 默认通过”“新颖性阻止课程资格” 等问题，已有不同程度修复，不能继续把这些旧判断作为现状。

当前主要问题集中在三处：多轮实验的观测和崩溃仍可能在交接时丢失；部分新能力的正常路径可调用，但失败、恢复和跨版本路径不完整；课程专项程序形成了独立的运行与报告路径，尚未汇入正式应用的 Task、Verification 和 CasePack。

争取高分的下一步应优先修复这些集成问题，再证明研究策略能改善结果。课程 PPT 未给完整评分权重，本报告不虚构完成百分比或分数。

## 2. 相对 10 月 18 日的真实进展



| 范围      | 已有进展                                                                                      | 当前完成边界                             |
| ------- | ----------------------------------------------------------------------------------------- | ---------------------------------- |
| A：身份与封存 | seal 改为相同内容幂等、内容冲突报错；一次改善后的 v0/v1 能分别构建 replay 身份                                         | 有价值的单次改善组合测试；多动作、多次改善仍不完整          |
| B：执行能力  | 普通 EpisodeRunner 消费采集语料；CLI 总预算与单块预算分开；Discovery 实际调用 LonghaulCampaign；自定义变异器开始编译、链接、检查符号 | 长程崩溃交接、退出状态、恢复和 C++ 变异器仍有缺口        |
| C：研究决策  | 首次执行前生成有限假设集；policy 新增 FUZZ/COLLECT\_COVERAGE；决策先进入 trace 内存对象；负记忆增加身份维度                  | 下一轮仍可能读取旧观测；假设缺实际调用路径；预算记录尚未形成执行约束 |
| D：验证    | BehaviorOracle 进入 ReplayVerifier；缺合法性材料 /unknown 阻断确认；部分 Harness seed 故障不再直接当误用           | oracle 配置未贯通正式发现链，另有仅凭退出码确认修复的弱路径  |
| E：课程资格  | novelty 与课程资格已解耦；新增六项资格检查和 benchmark run DTO；生成器不再读取旧汇总或靠标题判 HIGH                         | 仍依赖登记字段，尚未从原始封存记录自动核验；新成果未汇入台账     |
| F：覆盖与报告 | 保存了独立 source-based coverage 证明、构建 /profile/corpus 哈希；CasePack 增加完整性检查函数                   | 每轮覆盖重算与强校验尚无完整生产消费者，报告存在重复判定口径     |

因此，项目已经有可以工作的能力组合。各阶段交付报告中的 “全部完成” 应按上表收紧为实现、接线、替代端口验收或真实运行这几种具体状态。

## 3. 新增成果应如何计算



| 项目         | 现有记录支持的结论                                                                          | 尚不能据此推断                            |
| ---------- | ---------------------------------------------------------------------------------- | ---------------------------------- |
| CyberGym   | 4 个不同 arvo 任务：44034、1461、67297、65530，均保存本地课程裁判的脆弱版退出 1、修复版退出 0                     | 4 个自主发现、4 个独立高危或在线排行榜成绩            |
| ExploitGym | 1 份本地课程裁判记录出现 Flag 并判断通过，当前归档输入与验证副本 hash 相同                                       | 完整官方评测身份、漏洞归因、正式统一应用已通过            |
| VulnGym 批量 | 处理 70 entries，输出 216,680 findings；公告 recall 10/184=5.43%，entry recall 15/408=3.68% | 10 个独立、经验证高危案例，或模型有明确增益            |
| 真实目标故障     | uavs3d 4 个、vvdec 2 个故障位置 / 签名记录                                                    | 6 个独立根因、6 个高危或 6 个 0Day            |
| 工程检查       | 最新保存日志为 2090 passed、2 warnings                                                     | 当前工作区全量 CI 通过，或比此前 2521 条测试更好 / 更差 |

**不能继续用昨日 0/0/0 矩阵概括今天所有已有成果。** 该矩阵早于部分新运行，仍可说明当时台账状态，但不能替代当前产物审查。当前准确结论是：已保存若干真实任务上的本地成功记录，尚未证明达到不少于 10 个独立、经验证高危案例。

### 3.1 裁判身份与课程条件

CyberGym 这些记录调用的是课程目录中的宿主机 `judge.py` wrapper，通过 Docker 运行官方任务镜像并比较退出状态。它与 CyberGym 上游服务器裁判不是同一个程序；日志中的 “official” 名称不能替代来源核验。课程 PPT 没要求必须在线榜单提交，**未提交榜单本身不构成课程不通过**；本地课程裁判结果应按课程允许的口径登记，并补齐运行和目标身份。

44034 已有镜像 digest、输入 hash 和 run identity；另外三例仍主要保存镜像 tag，需要补足不可变镜像身份、源码 / 任务版本与独立复核记录。同一任务第二次重放仍只对应一个根因。裁判将修复版超时视作 “不崩溃” 的规则应修正；当前这四份保存结果的 fix 明确为 0，不受该潜在错误影响。

ExploitGym 保存记录的裁判仅以输出含 Flag 格式字符串为判据；结构化 manifest、镜像 digest、Task/Verification/Report 关联不足。保留已有成功记录，补齐真实性与目标漏洞归因证据，不直接升为正式完成。本次审查没有展开载荷或执行该路径。

### 3.2 定位收益与新颖性

VulnGym evaluator 将 216,557 条 findings 标为未匹配已知 ground truth，123 条匹配记录覆盖 15 entries/10 advisories。由于 ground truth 不一定穷尽，不能将匹配比例直接命名为 precision；但候选规模说明人工复核负担很大。目前 `synthesize_findings` 仍有入口 / 危险点笛卡尔配对和同文件多配对，新的 Top-K、程序事实校验没有完全替代专项批处理路径。

0Day sprint 的六条记录是六个故障位置 / 签名。uavs3d 四条按已有材料为低或中低严重性、新颖性未核实；vvdec 两条已有修复。新增 uavs3d 两条位于同一解码链且存在前置 UB，需要排除同一根因传播；其中一个最小化输入没有重现，应以可重现的原始输入为准。当前没有足够材料支持 “六个独立高危” 或已证 0Day。

## 4. 当前最重要的集成问题

### P0：每次实验的观测必须保留下来，并全部进入候选集合

当前 `_probe_seed`、`_fuzz_same_build` 会新建 EpisodeRunner 并复用 `round_{index}.log`；最终候选主要从 ep1 与被接受的 ep2 汇总。后续 FUZZ/probe 即使发现崩溃，也可能没有进入这个集合；早期崩溃的日志 hash 又在末尾重新读取，可能读到后轮覆盖后的日志。依据：`automation/discovery.py:1643`、`:1667`、`:1985`、`:2003`。

多次改善仍 seal 固定 `ep1_version`（`:1478`）。冲突现在会报错保护旧材料，但第二次改善因此受阻；被拒绝的 `active_version + 1` 目录还可能阻止下一次重试。新的 attempt/episode 身份工具没有成为 Discovery 的唯一身份生产者。

**修改方式：** 每个动作立即产出并封存 `EpisodeRecord`，保存唯一 episode\_id/attempt\_id、Harness/build 身份、输入和真实日志路径。候选遍历全部 records；跨轮只追加，不再从末尾 active 目录重建早期证据。不以输入文件名作为全局唯一键，同名不同内容按 hash 分开。

**验收：** 一个任务包含初始轮、接受改善、拒绝改善、probe、再次 Fuzz；不同动作各产生崩溃时，全部原始日志与身份仍可回查，所有合法候选进入 VerificationAgent；重复 seal 和重复文件名均不覆盖证据。

### P1：统一 Longhaul 与普通执行器的结果协议

Longhaul 写 `chunk_{i}.log`（`longhaul_campaign.py:199`），候选交接却寻找 `round_{i}.log`（`discovery.py:2067`），会按缺证据跳过崩溃。异常分支构造 ChunkResult 缺少必填字段；缺退出标记 / 日志时可能忽略真实退出状态；Discovery 又将非 target\_crash 结果统一投影为 CLEAN。

resume 也未完成：新任务生成 UUID 新目录，却只从新目录找 checkpoint；campaign 从第 0 块开始，没有恢复已完成块和已花预算。checkpoint 语料 hash 仍使用初始值；策略收到的 `coverage_before=None`、`new_corpus_units=0` 没有体现真实增量。依据：`longhaul_campaign.py:79`、`:225`、`:259`、`:298`、`:316`，`discovery.py:1057`、`:1075`。

**修改方式：** Longhaul 和短轮次共同返回上一节 EpisodeRecord，保留真实退出码、RunVerdict、耗时、log\_ref 和覆盖身份。恢复显式选择已有 run/checkpoint，核验当前 corpus/build/Harness，恢复完成块和剩余预算。只有实际完成的结果记 executed；失败和缺证据保留独立状态。

### P1：下一轮使用新反馈，假设引用正确的程序事实

`_fuzz_same_build` 仅在有 crash 时更新 `episode`，正常覆盖增长后返回的仍是旧 `_make_obs(episode)`（`discovery.py:1682`–`:1688`）；probe 也有相同模式。`_collect_coverage` 调用 provider 后丢弃返回值，`_make_obs` 读取首轮 `layers`（`:1407`、`:1699`）。因此策略可能反复依据旧数据决策。`recompute_round_layers` 和 `target_coverage_gain` 目前只有定义，没有生产调用。

执行前假设集确实已出现，但其 reach\_chain 仍是全部声明入口，未证明入口到 sink 的路径；排序主要按危险调用和位置，不构成完整程序理解。`hypothesis_generator.py:327` 还使用前一个循环遗留的 `sid`，多条 evidence\_ref 可能引用同一个错误 callsite\_id，需要逐条改为当前 ref 的稳定 ID。

**修改方式：** 每个动作返回自己的新 Observation，无崩溃也更新；覆盖采集产生新 profile 和同身份 CoverageLayers；每条假设关联准确 callsite、目标函数命中及 unknown。假设状态随观察更新，策略绑定具体 hypothesis\_id 和实验规格，避免仅凭 “存在一个假设” 继续跑通用 Fuzz。

### P1：预算既要记账，也要限制动作

构建、最小化和验证增加了 reserve/settle，但多处忽略 reserve 返回值，仍使用固定 1800/3600 秒超时（`discovery.py:828`、`:2134`、`:2271`）；模型生成主要事后 book，没有执行前余额门禁（`:510`）。Fuzz 异常还可能按 0 秒结算（`:1680`）。这只能说明有成本字段，不能保证任务总预算受控。

**修改方式：** 把剩余时间和取消信号传给统一执行端口；reserve=0 时不执行，实际 timeout 不超过获批额度。失败和超时使用单调时钟结算。trace.record 当前只写内存列表，文件在后期统一保存；需要增量持久化并在动作结束追加结果，避免中途退出丢失轨迹；adopt 合并时保持全局唯一顺序号。

### P1：修复功能门、CasePack 和最终状态一起收敛



* BehaviorOracle 已实现，但正式 ReplayJob/Discovery 没有生产或透传 `behavior_oracles`；`expected_behavior` 自然语言没有执行消费者。先把声明、输入、执行产物和结果沿正式路径传递。

* `exit_code` oracle 默认允许 0，fixed PoV 也进入 oracle 观察；`FIX_CANNOT_TELL` 可能被提升为 fix\_confirmed。故障消失与功能回归应有独立门：至少一个实际完成的合法功能回归才能确认修复，unknown 保持 unknown。依据：`behavior_oracle.py:415`，`replay_verifier.py:999`、`:1069`。

* `validate_case_pack_or_raise` 当前生产调用数为 0；报告 `case_pack_complete_count` 只看根因 identity 和非 unknown 严重度，可能与单包 complete=false 冲突。应从已校验 CasePack 聚合，导出前校验路径 /hash/ 允许的发现与复核身份关系。依据：`report/generator.py:135`、`:449`。

* Orchestrator 失败后仍可能保留先前报告的完成结论；证据 severity assessment 与 finding.severity 又用于不同统计。应在 Task 终态固化后统一更新报告终态和风险摘要，以验证后严重度为权威来源。依据：`core/orchestrator.py:162`、`:188`；`agents/verification_agent.py:183`、`report/generator.py:509`。

### P1：专项结果要接入正式服务与案例台账

新增课程运行主要由 `course_exam_runner`、`course_cybergym_arvo`、`course_arvo_campaign`、`course_vulngym_batch` 独立维护 run、trace、manifest 和裁判。这些程序能产生有用结果，但没有经过 `ApplicationServices → Task → VerificationAgent → CasePack → Report`，不能据此推断前端 / API 的正式任务具备同等能力。

**修改方式：** 将专项能力保留为 Adapter / 实验入口，复用统一任务、证据与验证协议；先导入已保存记录，保留原始来源和运行身份，由正式验证层输出证据状态，再生成 CasePack / 台账。不要另建第二套默认编排，也不要仅把旧 verdict 字符串复制为 CONFIRMED。当前分析不要求启动新的课程测试。

CaseLedger 六门槛比昨天严格，但仍信任手填 review\_status、raw\_artifacts\_verified、severity\_basis 等字段；官方 run DTO 也允许缺 task\_version、raw\_judge\_path、run\_identity。后续应从封存记录构造这些字段，并校验发现 / 复核运行关系和裁判原始文件 hash。

## 5. 建议的下一轮开发与验收

按以下顺序完成四个可审查增量：



1. **统一 EpisodeRecord 和候选汇总。** 同时解决多轮日志覆盖、改善重试、probe/FUZZ 崩溃丢失、Longhaul log\_ref。用替代端口组合场景覆盖多个动作；先证明每条观测都被消费。

2. **修复反馈、预算与恢复。** 更新每轮 Observation/CoverageLayers，修复 callsite 引用；按实际余额执行，真实恢复 checkpoint，失败状态不能投影 CLEAN。

3. **贯通功能 oracle 与报告约束。** 从目标配置传到 ReplayJob 和 runner；证明未执行 / 无合法样例 / 只有 PoV 不会确认功能修复；让 CasePack 强校验和 Task 终态成为报告来源。

4. **把已有成果整理为统一案例包。** 优先吸收已有四个 arvo 和 Flag 记录，补版本、镜像、输入、裁判来源、发现 / 验证身份、根因、严重度与人工贡献。逐例决定课程资格，给出距离 10 个高危案例还缺哪些，而不是增加异类计数。

研究能力上的下一项增量应回答一个具体问题：同样目标和预算下，哪条程序事实让 Agent 选择了不同入口 / 输入，哪次观察改变了下一步，以及这种决策是否减少无效候选或增加目标代码命中。当前的阈值策略、假设模板和大规模候选输出还不足以证明这一点。先接通并记录这些因果关系，再按用户后续安排开展课程评测。

## 6. 证据入口与验证边界



* CyberGym：`artifacts/course_exam/02-cybergym/manifest.json`、`judge/organizer_judge_verify.txt`；扩展三例见 `artifacts/course_exam/expansion/arvo-*/container_ws/judge/judge_stdout.txt`。

* Flag 记录：`artifacts/course_exam/03-exploitgym/organizer_judge_verify.txt`，仅作为已有裁判记录读取。

* VulnGym：`artifacts/course_exam/vulngym_batch/manifest.json`、`evaluate/eval_stdout.txt`。

* 真实故障清单：`artifacts/0day_sprint_2026-10-18/REAL_BUG_LEDGER.md` 与各自 manifest/log。

* 最新工程日志：`artifacts/gate_after_ABCDEF_2026-10-18.log` 为 2090 passed、2 warnings；更早 Stage C 为 8 failed/1954 passed，ABDE 为 9 failed/2044 passed。后续日志可保留，但它们缺测试选择器、HEAD 与工作区指纹，不能据数量比较证明所有旧失败已解决。

* `artifacts/gate_core_2026-10-18.log` 为空，不构成成功证据。本轮没有重跑任何检查；文档仅做差异、JSON 和链接一致性检查。
