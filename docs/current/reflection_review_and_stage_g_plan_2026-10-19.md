# 反思复审与下一阶段开发指南：让证据真正改变实验

> 后续完成的 G 阶段六个增量已在[10 月 20 日作业复审](course_robustness_and_discovery_plan_2026-10-20.md)重新核对。本文件保留为实施基线，当前源码状态与优先级以新复审为准。

复审日期：2026-10-19。基线为 `feature/0day-harness`，HEAD `1bfbf1d8c1dc3f219ad381f4ee4b1e0b4d00f936` 加当前未提交工作区；写入本指南前，Git 状态有 310 个修改/未跟踪路径，路径数不代表源码文件数。本次阅读用户的[反思](reflection_gap_assessment_2026-10-19.md)、当前源码、测试定义和保存的元数据；只修改指导文档及阅读入口，没有运行测试、目标、模型、容器或 Benchmark。

与本次结论对应的源码及反思文件 SHA256 见[审查指纹快照](../07_review/reflection_followup_audit_2026-10-19.json)。它用于识别审查版本，不构成测试通过证明。

本文接替[上一轮 A–F 开发指南](course_development_guide_2026-10-19.md)作为后续开发入口。A–F 中若干旧问题已经修复，不能继续照旧清单返工。课程要求见[现行课程要求](requirements.md)，开发边界见[AGENTS.md](../../AGENTS.md)。本轮未重新提取原 PPT，使用此前逐页核对的转写；反思中的执行建议是审查对象，不作为启动真实目标或课程测试的指令。

## 1. 对当前作业的判断

这次改动确有进展。Harness 版本分配、拒绝改善版本登记、活动快照恢复、零验证预算异常、Longhaul 当场封存、legal samples 透传、builder flags 和报告终态收敛，都能在当前代码中找到对应修复。系统已有可用的工程基础，后续应该以小范围修改完成正式消费者接入。

**当前仍处在“主链有实现、部分正式路径有缺口、研究收益尚未证明”的阶段。** 反思把重点转向真实闭环是对的，但下一步不能直接归结为运行容器或打开几个动作开关。源码中仍存在可在不运行目标的情况下确认的问题：覆盖反馈没有随本轮输入重新测量，失败被旧正常观测遮蔽，假设 ID 变化没有进入实际实验，正式验证预算和证据角色仍有断点，导入的数据库也还不是默认应用所用的事实源。

争取高分最有价值的下一项成果，是从正式入口展示一次可回查的因果链：**某个目标分支未到达 → 系统根据观测选择不同实验 → 执行输入或 Harness 确实改变 → 新观测确认是否到达 → 对应假设更新 → 候选交给既有 VerificationAgent → 报告使用同一证据。** 先让这条链成立，再扩大目标数量。

## 2. 你的反思中哪些结论应保留，哪些应调整

| 反思判断 | 复审意见 |
|---|---|
| 替代端口不能证明真实目标研究成绩 | 正确。A–F 的结构与规则验证有价值，但不等于当前工作区真实源码、工具链、模型和容器组合已通过。 |
| 上轮版本冲突、拒绝改善身份、零预算崩溃已修 | 当前源码支持这些修复。Discovery 现用已有版本最大值分配新版本，创建即登记，按 pre-active 恢复；零预算分支不再遍历未初始化 verdicts。 |
| “工程主链基本接对”“失败不被美化” | 需要限定。Chunk 层已分档，但 `_make_obs` 仍硬编码 clean，部分异常回退旧 Episode；这些失败没有完整进入 Planner。 |
| 四个失败全部来自真实外部依赖 | 不成立。replay evidence persistence 的两个用例及 research service connectivity 使用替代编译/运行端口；只有 c119 formal e2e 使用真实本地工具链。不能统一归因为环境。 |
| 全量约 2907 passed、4 failed 是当前门禁事实 | 当前能找到该数字的反思文字，未找到绑定完整工作区、命令、退出码和时间的原始全量日志；本轮不重跑，因此记为自报待核实。旧 2840/5 和更早日志同样不能代替。 |
| 没有真实执行端口曾跑通 | 应收紧为“本轮 A–F 工作区尚无绑定代码身份的真实主链成功记录”。仓库保存有历史 c119 独立复核结果和其他真实运行材料，不能由本轮未运行推断全项目历史从未执行。 |
| 没有在线正式复核是课程硬差距 | PPT 要求指定任务结果与可复核材料，未要求必须向公开排行榜在线提交。应核对课程裁判来源、目标身份和结果规范，避免额外增加课程门槛。 |
| 12 条 pending 素材都已进入统一报告 | 素材已能写入专用 SQLite，这是进步；但 bootstrap、正式 CLI/API 没有装配导入服务，导入 Context 也没有报告。不能把相同 Repository 类当成同一个数据库或实例。 |
| 开启 INDEPENDENT_REPLAY 就能补独立验证 | 该动作和 CONTINUE 当前均交接候选后停止；正式独立复核仍在下游 VerificationAgent。开标签不增加复核能力，也不应在发现侧另建验证流程。 |

`import_report.pending=0` 表示没有材料卡在解析导入分类，不等于 12 条案例已经完成复核。案例 `review_status=pending` 和导入分类应分别展示。

## 3. 已完成的修改应怎样认可

| 范围 | 当前源码支持的进展 | 证明边界 |
|---|---|---|
| A：实验身份 | Harness 创建即登记；版本分配考虑初始修复；拒绝尝试仍封存；回退最近 active；各动作共用 EpisodeRunner 构造器。 | 真实二进制身份和挂载效果仍需对应运行证明；manifest 中 attempt 仍有赋错语义的问题。 |
| B：Longhaul | on_chunk 在下一块前封存；ChunkResult 可区分 timeout/no_log/signal/failed 等；campaign 内有 checkpoint 续接实现。 | 正式 CLI 仍在新 run 目录找 checkpoint；身份冲突会回退 smoke；不能标为生产 resume 已完成。 |
| C：复核输入 | legal_samples/oracles 已传到 builder 和 ReplayJob，build_flags 死代码已修；ProjectReplay 有合法样例运行与哈希复查。 | 正式 VerificationAgent 未传预算；逐样例 oracle 和全局 oracle 还存在重复门禁冲突。 |
| D：报告 | bootstrap 注入统一 finalise；成功、阶段失败、异常收敛；摘要与排序开始用验证侧严重度。 | CasePack 仍误分证据生产角色；HTML/PDF 单条严重度仍使用发现建议。 |
| E：归档 | 解析 Adapter 与服务分开；保存已有素材并保持 pending；支持部分幂等检查。 | 实验脚本自建专用数据库；未成为 ApplicationServices 能力；正式报告读取尚未接通。 |
| F：研究决策 | 执行前产生有限假设，规则策略实际驱动改善、探测、Fuzz 和覆盖重读；有负记忆与决策轨迹。 | 没有逐轮 callsite 事实；static_reachable 语义不成立；lead 切换未实际驱动不同目标实验。 |

这些进展已经足以支持下一轮有针对性的修复，不需要再创建一套 Agent 框架。当前规划器应准确称为“规则决策与模型辅助 Harness 改进”；源码还不支持“模型自主完成研究规划”的整体表述。课程并未要求规划器必须由模型决策，关键是自动决策有真实依据并有效改变实验。

## 4. 下一轮先固定一个可交付的支持范围

先以一个源码项目、已有构建 Adapter、普通短块 Fuzz、可测覆盖和正式 VerificationAgent 构成默认受支持路径。保留现有 HTTP/CLI 的同一应用装配与 Task 生命周期。

Longhaul 恢复、自动修环境、在线自定义 mutator、通用约束求解和大范围二进制能力可以继续保留为明确标注的可选能力。当前任务不需要同时实现它们。未完成的模式应在正式入口被清楚拒绝或标为不可用，不能默默退回另一个会执行目标的流程。只要默认受支持路径能够完成课程要求，不必为所有可选能力补齐分布式平台级功能。

对在线 mutator，保留 `runtime_loading_proven=False` 是诚实的；在完成真实加载证明前，也可不使用它。对 FIX_ENV，在没有允许列表内的有界修复 Adapter 前，准确 STOP_BLOCKED 是可接受的行为。对 resume，在身份和工作区恢复未完成前，明确返回 unsupported/blocked 比隐式启动 smoke 更符合现有协议。

## 5. 阶段 G 的具体开发包

### G0：先统一判定语义和回归用例

第一项改动针对四个红灯的解释和 fixtures，而非安装更多外部工具。阅读 `tests/integration/test_replay_evidence_persistence.py:128` 的 compile/run fixture 和 `test_research_service_connectivity.py:57` 的注入端口；它们可以在不运行真实目标的情况下分析和修复。

当前 fixture 在没有可执行合法功能 oracle 时仍期待 CONFIRMED；新验证门禁则要求更多功能证据。这是契约未同步或实现问题。应保留“缺 oracle → 修复功能 unknown”的反例，再建立带合法样例和实际语义 oracle 的完整正例。不要把所有期待改成 UNCERTAIN 来消除失败，也不要放松验证规则恢复旧数字。

保留 VerificationRecord 的不同维度：故障是否独立重现、根因是否支持、修复是否保留合法功能、课程裁判是否通过。补丁功能未知不等于没有故障；Task 完成也不等于漏洞确认。明确公共状态如何由这些维度投影，并遵守现有契约变更规则。课程 judge 的结果单独保存，不把内部补丁功能门误写成教师新增要求。

交付物是更新后的判定表、完整正反例 fixtures 和同一工作区的原始工程日志。每个失败应写“实际状态、期望状态、触发该状态的门、证据缺项”，而非笼统归类为环境。

### G1：让每轮 Observation 成为最新且真实的事实

修改 `automation/discovery.py` 的 `_make_obs`、`_fuzz_same_build`、`_probe_seed`、`_collect_coverage`。统一从本次 Episode/Chunk 的真实终态投影：正常、目标故障、超时、环境失败、缺日志、预算延后分别保留。当前 `_make_obs:1892` 固定 clean；Fuzz/probe 的异常分支还会返回旧 Episode，这两处应先处理。

每次动作都更新 `current_episode`，无崩溃的正常增长也更新；候选继续只从 append-only EpisodeRecord 聚合。动作读取传入 Observation 与对应的不可变身份，不再从“最近一次有 crash 的闭包 episode”找基线。失败不能写入 no-gain 负记忆；没有成功完成的观测，不得拿来反对漏洞假设。

覆盖刷新必须有测量动作。目前初始 cov binary prime 之后，provider 主要重读旧 profile；新 Fuzz 输入未在对应 cov binary 中重放，Harness 改进也未同步重建 coverage binary。增加一个已有执行 Adapter 下的有界覆盖采集步骤：按本轮 build-family 和 corpus/input 清单运行匹配的 cov binary，写独立 profile 目录，再合并导出。ASan binary 和 coverage binary 允许不同哈希，但须绑定同一源码/Harness/构建家族，不能互相冒充。

`episode_runner.py:119` 的 Python 导出代码被 shell 单引号包住，其中 `$BIN_SHA/$PD_SHA/$PR_SHA` 不会展开。通过明确的 argv/env 传值，并检查导出哈希与实际文件一致。旧 profile、缺身份或含字面占位符时，覆盖保持 unknown，不进入增量比较。复用已有 `recompute_round_layers(expected_identity=...)` 的身份校验，避免只重算数字。

完成标准：替代 runner 只有在收到“本轮 corpus 覆盖重放”命令后才产生新 profile；重复读取不制造进展；更换 Harness 后旧 profile 被拒绝；环境失败进入新的错误 Observation；下一策略和执行动作都消费这一个新 Observation。

### G2：让假设切换真正改变实验

先修程序事实语义。当前 `static_reachable_names:1813` 是危险调用所在函数与声明入口的并集，并不是入口可达搜索。没有已解析调用路径时，`static_reachable` 应为 unknown；扫描结果记为 declared/candidate。优先适配既有解析器产生的调用图，只对有证据的路径标记可达，不必先实现完整跨语言指针分析。

每轮覆盖更新后、策略决策前构建 CallsiteFact，并填入当前 lead 的 `callsite_reached`。目前这些事实到循环结束后才生成，无法影响当轮选择。函数命中、具体危险调用分支命中和故障机制触发要区分；只有函数级信息时明确标注精度，不能把同名函数命中当成某个具体 callsite 已执行。

唯一当前 lead 由 HypothesisLedger/研究调度状态选择。修改 `turn_policy.py:156` 始终优先 hypotheses[0] 的行为，停滞切换后不能下一轮又退回第一项。全局 ft 增长只记录全局探索收益；只有与该 callsite/路径有关的证据才能增强该假设。无关位置的 crash 形成另一个候选，不自动支持当前 lead。

复用已有 `research/experiment_spec.py` 的 ExperimentSpec，不再建同义模型。把 hypothesis_id、stable callsite ID、输入策略、约束、predicate、来源证据和预算交给执行器。当前同构建 Fuzz callable 不消费 hypothesis ID，所以标签切换不改变运行；要让至少一个执行 Adapter 实际使用目标条件生成并筛选 seed，或选择对应 Harness 配置。

本轮只实现一种有界 targeted_probe，例如一个解析输入格式的结构化 seed 改进。输入经过现有 gate，接受后进入同一语料，并在下一动作中实际被消费。暂不同时引入符号执行、约束求解框架和新的 Agent。模型可以提供有结构的输入建议，策略仍由可校验事实约束；公开轨迹保留决策摘要和证据，不保存模型私有推理。

完成标准：停滞 lead A 切到 B 后，执行器收到 B 的 ExperimentSpec，输入/目标配置能观察到变化，B 的命中结果更新 B；A 保留自己的 unknown。仅检查日志出现 B 的 ID、Prompt 变长或动作名改变不算完成。

```mermaid
flowchart LR
    E[本轮 Episode 与原始日志] --> C[匹配本轮构建和语料的覆盖测量]
    C --> O[新 Observation 与 CallsiteFact]
    O --> H[更新对应 Hypothesis]
    H --> D[选择下一 ExperimentSpec]
    D --> X[执行器消费目标与输入条件]
    X --> E
    E --> V[候选交给正式 VerificationAgent]
    V --> R[统一 Evidence 与报告]
```

### G3：让预算在正式发现与复核之间连续生效

预算需要同一 Task 的 deadline/预算端口，而不是每个阶段或候选各自读一个数字。现有 task_budget 可作为适配基础；在正式服务装配中绑定同一任务预算，Discovery 和 VerificationAgent 消费它，公共 Context 只保存身份与必要快照，避免复制另一个可变业务状态源。

当前 ReplayVerifier 从 VerificationContext.metadata 读 `verification_reserve_ms`，但 VerificationAgent 构造 Context 时未传。Discovery 内部的可选 verifier 分支不能替代这一正式 producer。把额度从正式任务交接到 VerificationAgent，再传到构建、脆弱版、修复版和每个合法样例；多个候选共享余额，缺少额度不能默认为无限。为需兼容的 legacy 行为配置明确策略。

初始构建、模型调用、smoke、coverage 构建/重放和 Fuzz 也要先获取可用额度，timeout 不超过批准额度；结算真实 monotonic 耗时，计划秒数单独展示。deadline 到期要通过执行 Adapter 取消并回收实际进程/容器，仅让 future 等待超时不足以证明目标停止。是否预留独立验证时间由一个清楚的策略决定。

完成标准：从 bootstrap 正式任务入口设置小预算；构建消耗后其他动作只拿剩余额度；零余额不启动进程/模型；多个候选不会各获得完整任务预算；超时资源有回收证据。先使用替代执行器组合验证。

### G4：修复 Oracle 聚合、证据角色与报告投影

Oracle 配置需要一个聚合规则。当前逐样例 oracle 可以全部通过，但 ReplayVerifier 又要求独立的全局 oracle suite PASS；只声明逐样例 oracle 时，全局空集 UNKNOWN 会让结果长期 UNCERTAIN。区分“样例的有效 oracle”和“额外必须满足的全局不变量”：所有必需样例用各自或继承的 oracle 完成；只有配置为必需的全局不变量才另外阻断。缺必需样例、超时和不可执行继续为 unknown。

输出文件要在每个合法样例执行后封存，并按样例隔离。当前 produced_files 在合法运行前建立，不能证明后续样例输出；也不能让上一样例残留文件使下一样例通过。

CasePack 的引用列表和证据生产角色要分开。ReplayBackedVerifier 会把发现证据和验证证据合并为 verdict 的引用，VerificationAgent 也会给 finding 追加验证结论引用；因此 generator 不能把 finding.evidence_ids 整体当 discovery、verdict.evidence_ids 整体当 verification。角色应由可信的生产者/封存 manifest/verification_record 定义，允许结论引用其他角色的证据。显式验证 discovery_run_id 与 verification_run_id 不等，分别校验 Task、候选、源码和产物身份。

报告摘要已使用验证严重度；JSON 单条、HTML/PDF 徽章、CasePack 和 UI 也应消费同一 assessed severity。原发现标签保留为次级建议，并明确未核定；发现 HIGH、验证 UNKNOWN 时各投影不能一个 HIGH、一个 UNKNOWN。严重度结论须带来源和证据支持，不能仅信任 metadata 中一个 grade 字符串。

完成标准：走实际 ReplayBackedVerifier → VerificationAgent → Pipeline → Report 的组合路径，使用混合证据引用，确认不同生产角色不会被误报；同 run 冒充独立复核被拒绝；逐样例 oracle、全局 oracle 及缺样例场景有一致结果；各报告投影显示一致。

### G5：将已有素材接入同一应用服务

CourseImportService 现能写 Repository，脚本却自行创建 `artifacts/case_import/course_cases.db`，正式应用默认存储配置不同。把服务放入 bootstrap，用 ApplicationServices 的同组 Repository 和明确的 canonical ledger 配置装配；实验脚本和正式 CLI/API 都只薄调用这一服务。

导入 Context 当前只有 task/evidence/metadata，正式报告接口会因 reports 为空返回 404。导入时应构造带 provenance 的待复核候选或材料记录，再生成同一报告系统的“素材待复核摘要”，列出缺失项；不能伪造 VerificationResult。后续复核仍交给原 VerificationAgent，不把旧 local judge 改名成 verification run。

处理已有专用 DB 时保留原记录、来源与哈希，明确迁移或同库配置方式。事务/恢复至少保证中途写入失败可检测、重试不重复；ledger 说 already_present 时也应检查对应 Repository 对象存在。秒级 import_id 改成不冲突的运行身份。

完成标准：正式服务导入 → 同一 API 查询 Task/Evidence → 报告展示 pending 与缺项 → 进程重启仍能查询 → 重复导入无重复。此验收无需重新执行任何课程目标。

## 6. 可选模式的缺口如何处理

| 可选能力 | 当前问题 | 本轮可接受的最小处理 |
|---|---|---|
| Longhaul resume | CLI 只有布尔标志；新 Task/run 目录找不到旧 checkpoint；冲突被捕获后回落 smoke；当前 corpus 哈希与 checkpoint 算法/时点也不一致。 | 先明确 blocked，或实现显式 resume_run_id、统一哈希、内部身份校验和历史 Episode 恢复；两者择一，不能继续默默重跑。 |
| 无模型 Longhaul | 构建与模型可用性耦合，直接 chunk 路径可能执行尚未生成的二进制。 | 所有执行路径共享构建/产物门，模型只控制是否尝试修复；构建失败保持 blocked。 |
| 只读 seed mount | DTO 进入 EpisodeRunner，但默认 Docker runner 未收到真实 RO mounts。 | 将同一个 ExecutionConfig 传到真实 runner argv，验证 `:ro`；在此之前不声称挂载条件已证明。 |
| Crash manifest attempt | 当前写 `attempt_id=hver`，同 Harness 的多个动作共用 attempt。 | 使用 EpisodeRecord 自己的 attempt_id；Harness version 与 attempt 各保留本义。 |
| Longhaul 多输入故障归因 | 同 chunk 的多个输入可能共用合并日志和一个 reason。 | 无逐输入归因时保持 unattributed，交正式逐输入复核；不据此合并成一个或多个已证根因。 |

这些条目不要求同时扩展为完整功能。默认短路径可先交付，但所有已暴露入口的错误语义都需清楚，避免选择一个选项就进入未经核对的替代流程。

## 7. 后续内部能力验证：先证明因果，再谈案例数量

本轮只给出设计，不执行。下一次进入内部工程验证时，选择一个自有小型解析程序，包含两个受不同格式条件保护的路径，提供构建说明、正常用法和合法输入，保留正确修复版。不要向发现侧提供触发输入、漏洞行号和补丁；它们可以作为独立验证侧的对照材料。该样例用于验证反馈能力，不能算真实未知漏洞或课程高危案例。

按递进方式验证，失败就停在该阶段分析，不一次打开全部可选组件：

1. 替代执行器跑正式服务组合，检查状态、预算、证据、报告和 import。
2. 自有程序只做真实构建与正常执行，记录实际 binary/source/Harness 身份。
3. 同程序测量真实覆盖，确认目标代码与包装器分别记录、profile 随输入改变。
4. 使用前一轮覆盖产生下一次实验，观察是否真正改变目标分支命中。
5. 产生受控候选后，由正式 VerificationAgent 在不同 run 中复核，并做合法功能对照。
6. 从同一 Repository 经 API/CLI/报告读取结果，检查每条证据可回查。

建议记录的最小场景如下：

| 场景 | 验收证据 |
|---|---|
| 只跑到 Harness，没有到目标入口 | 系统不记 target tested；下一实验改变 Harness，目标命中由新 profile 证明。 |
| 到达函数但未到危险调用分支 | 保持函数级事实；targeted probe 使用特定输入条件，单独报告分支精度。 |
| lead A 停滞后切 B | Planner、ExperimentSpec、执行命令/语料与 B 的新观测形成连续记录。 |
| 工具异常或超时 | 新 Observation 记录错误，假设保持 unknown；无 no-gain 记忆或正常低覆盖结论。 |
| 故障发生在另一条路径 | 新候选归因于实际位置，原 lead 不被错误增强。 |
| 无功能 oracle 或某合法样例缺失 | 故障重现与补丁功能状态分别保留；不虚构修复成功。 |
| 发现与验证共用同一 run_id | CasePack 明确拒绝“独立复核”主张。 |

内部对比在同一目标、同一预算和预先固定的输入/随机条件下比较“普通 Fuzz”“当前规则策略”“G 阶段策略”。优先看目标分支到达率、到达耗时、有效实验比例、重复无效动作、复现一致性和总模型/执行成本；全局覆盖只作辅助指标。保留失败与负收益，后续再用多个目标检验是否可推广。

真正有说服力的研究材料是一两条完整轨迹和可比较结果：哪条程序事实导致哪次选择，输入为何改变，变化是否带来目标代码命中。模块数、测试数、长 Prompt 和大规模 finding 数都不能代替这个结果。

## 8. 课程高分交付应怎样安排

课程当前仍未证明满足至少 10 个独立、经验证高危案例。现有素材要保留：4 个 arvo 本地差分记录、1 个本地 Flag 记录、批量定位统计和真实目标故障材料。它们具有不同来源和证明能力，不宜相加成一个漏洞总数。

课程测试集与 Benchmark 继续暂缓。前述 G 阶段的代码审查、替代端口组合和自有样例设计不会改变这一安排；已有课程案例的重新执行、正式复核与新增课程任务运行也应留在用户后续恢复安排之后。

在此之前可以完成源码与材料整理：逐例补原目标版本/镜像 digest、原始日志路径与 hash、CWE、危害依据、根因去重、模型配置、人工参与和来源。导入、根因分析和报告可读性改进不要求重新运行目标。READ/UBSan/known-fixed 不能仅凭类别自动排除课程资格；已知修复主要限制 0Day 主张，高危程度要按具体影响证据和教师口径核定。

后续恢复课程运行时，分别记录课程裁判结论与系统验证结论。是否需要在线提交以教师要求为准；PPT 没有给完整评分权重，也没有要求全部案例是 0Day。不要把可选研究特性变成额外硬门槛。

## 9. 建议提交顺序与每次的停止条件

| 增量 | 范围 | 完成即停止扩展的条件 |
|---|---|---|
| 第 1 个 | G0、正式验证预算、CasePack 角色 | 完整正反例经正式服务交接；预算没有丢失；引用混合不等于角色混合。 |
| 第 2 个 | G1、静态可达 unknown、当前 Episode | 失败不回用旧观察，profile 与本轮构建/语料匹配，逐轮事实先于决策。 |
| 第 3 个 | G2 的单一 targeted probe | 当前 lead 真正改变 ExperimentSpec 与执行输入，目标相关反馈更新同一 lead。 |
| 第 4 个 | Oracle 聚合、各端严重度、正式导入 | 报告同一事实源，导入保持 pending，重启/幂等/缺证据可回查。 |
| 第 5 个 | 用户后续安排的内部真实端口验证 | 一个自有程序从正式入口到报告的完整记录；不扩展为课程 Benchmark。 |

每次交付注明源码/未跟踪文件指纹、命令、退出码、原始输出、依赖、模型配置、目标身份和 run_id；每次只对该快照作结论。文档不再维护漂浮的“约多少测试通过”数字。失败若源自新契约，要保存与旧契约的差异解释；工程门禁和课程成绩继续分别记录。

## 10. 源码证据导航

下列行号对应本次工作区，后续修改可能移动；应同时依据符号名定位。

| 问题/进展 | 当前位置 |
|---|---|
| 当前版本分配、创建即登记、active 恢复 | `automation/discovery.py:1979`、`:2005`、`:2082` |
| Longhaul 当场封存及入口恢复问题 | `automation/discovery.py:1399`、`:1409`、`:1543`；`automation/longhaul_campaign.py:622` |
| 覆盖只 prime、hash 字面占位 | `automation/discovery.py:1334`、`:1900`；`automation/episode_runner.py:119` |
| 假静态可达、观测 hardcoded clean、事后 CallsiteFact | `automation/discovery.py:1813`、`:1871`、`:2329` |
| 首项假设与执行器未消费目标 | `research/turn_policy.py:156`；`automation/discovery.py:2214`、`:2306` |
| 已有结构化实验、假设状态 | `research/experiment_spec.py:35`；`research/hypothesis_state.py:69` |
| 正式验证预算缺 producer | `agents/verification_agent.py:166`；`verification/replay_verifier.py:555` |
| 样例/global oracle 重复门禁、输出封存时点 | `verification/behavior_regression.py:227`；`verification/replay_verifier.py:1129`、`:1230`、`:1288` |
| CasePack 证据角色混合 | `verification/replay_backed_verifier.py:124`；`agents/verification_agent.py:224`；`report/generator.py:543`；`cases/case_pack.py:390` |
| 严重度投影未全端统一 | `report/generator.py:128`、`:449`；`report/html.py:125`；`report/pdf.py:313` |
| 独立导入数据库与无报告 Context | `experiments/course/import_existing_cases_to_ledger.py:63`；`cases/course_import_service.py:248`；`api/routes/reports.py:28` |

