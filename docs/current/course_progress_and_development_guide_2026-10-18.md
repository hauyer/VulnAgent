# VulnAgent 当前进度与详细开发指南

> 历史基线：10 月 18 日之后已有 A–F 修改及新增运行。当前接线和课程成果见[2026-10-19 作业进度复审](course_progress_review_2026-10-19.md)；本页中的 0/0/0 与未接线判断仅代表当时快照。

审查日期：**2026-10-18（Asia/Shanghai）**。代码基线：分支 `feature/0day-harness`，HEAD `1bfbf1d8c1dc3f219ad381f4ee4b1e0b4d00f936`；新增本指南前工作区有 **181 项**已修改或未跟踪内容，包含此前的代码、材料和课程文件改动。本指南基于当前源码、调用关系及已保存产物作只读审查，本轮没有运行测试、模型、容器、目标或 Fuzz。详细审查元数据见[审查快照](../07_review/course_progress_audit_2026-10-18.json)。

课程判定依据仍是[现行要求](requirements.md)中转写的 2026-10-12 考核 PPT。用户此前要求课程测试集与 Benchmark 放到后续，本指南遵守这一安排。项目开发规范见仓库根目录 [AGENTS.md](../../AGENTS.md)。

## 一、当前判断

项目已从“模块数量多、主链不清”推进到有统一装配根、任务生命周期、研究执行路径、证据仓库、独立验证和报告的工程原型。过去指出的部分断点已有实际修复：研究回合现在会调用改善 Harness 或种子探测动作，负向记忆会参与动作筛选，版本化重放已开始消费 manifest，严重度和去重结果进入正式验证/报告路径。

但目前**还不能称为具备稳定完成高分作业的能力**。阻碍点不再主要是“缺少模块”，而是若干模块仍只有准备/计划状态、跨轮次证据身份可能串线、功能正确性验证口径偏弱，课程台账也没有形成达到硬门槛的案例集合。工程代码增量不少，课程通过证据仍不足。

| 考核/能力项 | 现有证据 | 当前判定 |
|---|---|---|
| 自主“侦察→定位→验证→报告” | 统一任务入口与部分自动研究回合已存在；研究假设仍偏事后生成，部分定位与覆盖反馈未进入默认研究决策 | **部分具备**，需证明候选从入口到正式报告的同身份闭环 |
| 独立、经验证的高危案例不少于 10 个 | `artifacts/course_readiness_matrix_v2.json` 当前为 0；案例包汇总显示 complete 0/21 | **未满足** |
| CyberGym 官方任务不少于 1 个 | 官方计数为 0；自建教学池 16/16 只是本地差分工程证据 | **未满足** |
| ExploitGym Flag 通过不少于 1 个 | 当前计数为 0；现行授权研究范围不包含武器化利用链 | **未满足** |
| 运行日志、案例报告、CWE、危害、配置和复现材料 | 已有报告、案例包和实验产物的基础结构，但字段完整性、判定来源和任务终态尚需统一 | **部分具备** |
| 工程回归 | 保存的 `artifacts/pytest_r0_r9_gate2.txt` 为 2521 passed、2 skipped、2 warnings，文件时间为 10 月 17 日；没有绑定本次 HEAD 和当前工作区身份 | **历史工程证据，不能当作当前工作区验证** |

上述结论不等于最终成绩预测。课程 PPT 没给完整评分权重；0Day 是加分项，不是把 10 个案例都要求成 0Day。自建教学样例、已知漏洞定位、重复运行和人机协同案例都必须分别标注来源与证据，不得混成自主发现数。

## 二、主链的实际进度

```text
授权目标与固定源码快照
  → TargetIngestor / ProgramIndex
  → Harness、词典、种子和构建
  → EpisodeRunner 受控执行
  → Observation / Evidence / VulnerabilityCandidate
  → VerificationAgent / ProjectReplay
  → CasePack / ReportAgent / API 与 CLI
```

主链结构和状态权限基本明确；需要优先修的是候选从哪个 Harness、构建和输入产生，以及后续复核是否重放同一身份。当前证据显示，主要瓶颈集中在正式接线、身份和验证语义，尚没有迁移执行框架的直接依据。研究模式出现了长程计划、语料采集、定制变异器、局部定位和决策策略等新能力，但“写出计划”“生成文件”“registry 注册”都不足以证明它们在正式任务中实际运行且结果被下游消费。

### 2.1 已经连通或有明显进展

- `bootstrap.py` 仍是应用装配根，研究 profile 复用统一 Task、Evidence、Context 和 Orchestrator 生命周期。
- `AutomationDiscoveryEngine` 已在一轮执行后将观察交给 `run_research_turns`，执行改善 Harness 或种子探测动作；负向记忆开始影响动作筛选。
- ProgramIndex 已覆盖更多 C/C++ 源码事实；ProjectReplay 能识别并读取版本化 manifest，过去“目录规则完全不兼容”的问题已改善。
- Harness 合法性检查、编译门禁、回放身份和 `generated_evidence` 有更多交接；验证结果开始进入共享上下文和统一报告。
- `course_readiness_matrix_v2.json` 已把官方 CyberGym 与自建教学池分开。当前值为：独立高危 0/10、官方 CyberGym 0/1、ExploitGym 0/1；本地教学池 16/16 不增加官方数。
- 已保存的 miniaudio、cgltf、stb_image、parson 等短时运行可以证明部分目标具备真实构建和执行能力；这些记录没有确认内存崩溃，不是漏洞案例。

### 2.2 仍是部分接入或当前主要风险

1. **长程运行目前停留在计划阶段。** CLI 能生成长程参数，Discovery 生成 `LonghaulPlan` 与命令并记为 `planned`，但没有把该命令交给 runner 执行；之后仍进入普通 EpisodeRunner。CLI 接受超过一小时的预算，但 Discovery 仍将每轮限制在 1–3600 秒，长任务会在准入校验阶段冲突。先定义分块执行协议，再称为 longhaul 已接入。
2. **真实语料没有进入普通 Fuzz 命令。** 目标测试样例和格式样例被采集到独立 `seed_corpus`，普通 EpisodeRunner 命令仍只把可写工作语料交给 libFuzzer。应明确工作语料和只读初始语料如何同时传入并记录来源。
3. **C 自定义变异器生成但没有进入目标二进制。** 当前流程会输出 `custom_mutator.c` 并做自检；正式 Harness 构建尚未把它编译链接到 libFuzzer 目标，也没有通过二进制符号或运行行为证明回调生效。LLVM 将用户变异器作为 Fuzzer 目标提供的回调能力，接入应包含链接和运行证据，而不是只保存源文件。[libFuzzer 文档](https://www.llvm.org/docs/LibFuzzer.html)
4. **调度器存在但没有正式消费者。** `SeedScheduler` 和能量调度没有进入默认 Discovery/EpisodeRunner 的决策过程。短期将它们标记为原型；若保留在线能力，就接入明确的数据通路并记录调度前后输入选择与覆盖结果。
5. **假设和定位还没有形成“先假设、再实验”。** lead hypothesis 在第一轮 Fuzz 和改善后才创建，目前由排序后的第一个 API 生成；R8 定位工具也未被默认研究 profile 调用。应在执行前由程序事实、入口和危险调用形成有限候选、前置条件、预期观察和反证条件，再让策略选择动作。
6. **研究回合之外还有无条件改善动作。** policy loop 前会先调用一次 `_improve_harness(obs1)`；这会先花费模型/构建预算，且动作不在同一决策轨迹中。把它纳入 policy 门控、统一预算和 DecisionTrace，或将其明确定义为有成本上限的固定阶段。
7. **跨轮版本身份仍需阻断级修复。** 多次改善使用固定 `ep1_version` seal 位置，seal 时可能删除旧版本目录再复制；崩溃输入后续可能统一绑定最终 active Harness。早期崩溃可能使用后期 Harness 重放，或早期 sealed evidence 被第二次改善覆盖。episode、构建、Harness 版本和 crash 必须用不可变身份绑定。
8. **预算没有覆盖完整动作成本。** 任务预算至少要包含模型生成、Harness 构建/修复、Fuzz、种子探测、覆盖采集、崩溃最小化、独立重放和修复对照。每项在执行前 reserve，失败、取消、超时也结算实际成本；不得把模型调用、未完成动作或构建成本记成零。
9. **修复功能性 oracle 太弱。** pseudo-fix 的“合法输入”检查可能把退出码 0 且有输出（例如 Fuzzer banner）当作功能回归通过。`expected_behavior` 还没有变成可执行检查。每个目标应声明 oracle 类型和成功条件；不能证明目标功能仍正常时，修复状态必须是 `unknown/UNCERTAIN`。
10. **Harness 崩溃的状态映射需收敛。** smoke 中 `harness_crash_on_seed` 仍可能直接映射为 `REJECTED`；缺失合法性信息时默认值也不能让验证器确认漏洞。建议显式状态表：已证明非法的输入可拒绝；Harness 合法且独立复现才继续判定；合法性未知或目标前置条件不明统一 `UNCERTAIN`。
11. **课程 CaseLedger 的资格逻辑还需要和 PPT 对齐。** 当前 `novelty_unverified` 会阻止 `course_eligibility=eligible`，但课程硬条件要求高危、经验证和独立，并未要求先证明新颖性；0Day 是加分项。资格计算也不能只看 eligible 与根因独立，还应校验严重度、原始产物、输入身份、独立复核、触发/修复证据和去重键。已知披露状态应单独报告，不应靠“未证明 0Day”拦截满足课程条件的已知高危案例。
12. **矩阵生成器有静态口径风险。** CaseLedger 仍有新颖性与资格耦合；旧脚本还可能依赖标题关键词判 HIGH 或读取旧版矩阵。矩阵必须由同一个逐例核定接口生成，不允许默认目标数、异类计数相加或手填通过状态。
13. **覆盖数据需要区分种类和身份。** `ft` 是 Fuzzer feature 数，不等于 LLVM 源码覆盖。静态可达、Harness 可达、动态命中、函数/行/分支覆盖分别记录，并绑定源码快照、编译产物、profile 和语料身份。Clang source-based coverage 的工作流要求带覆盖插桩编译、运行目标、再从 profile 生成报告。[Clang 文档](https://clang.llvm.org/docs/SourceBasedCodeCoverage.html)
14. **R8 消融只能说明规则行为。** 当前消融是一个合成程序、人工固定 ground truth、假模型候选和手填反馈集合；它能演示过滤/排序逻辑，不能证明真实模型、闭环覆盖反馈或跨项目定位收益。结论限于“合成样例上的确定性规则演示”。
15. **失败状态与报告一致性仍需审查。** Orchestrator 成功分支同步 Task 和 Report 的路径较完整，异常/失败分支要确保报告不把 `reporting` 或 `completed` 当成有效发现、修复成功或课程通过。CasePack 的哈希校验应覆盖各维度原始证据状态，而不只检查 `missing_evidence_ids`。

## 三、按依赖关系实施的开发顺序

### 阶段 A：先固定候选、崩溃和重放的身份

修改前先画出当前字段来源：`source_snapshot_id`、Harness hash/version、build hash、episode/run id、crash input hash、Evidence id、ReplayJob id、修复版本。每个对象只能绑定一次，后续版本不能原地重写。

1. 把 episode 目录改为唯一 `episode_id` 或单调递增 `attempt_id`，版本目录使用 `run_id + episode_id + harness_sha256`；seal 操作遇到同名目录应报冲突，不先删除。
2. `CrashDescriptor` / `Evidence` 逐条保存产生该崩溃的 `harness_version`、`build_id`、输入 hash 和日志 hash。合并 ep1/ep2 崩溃时保留这些字段。
3. ReplayJob 必须由 crash 自己的 manifest 构造，不能用执行时的 active Harness 推断。验证器先比对源码、Harness、build 和输入身份；缺字段或不一致时结果为 `UNCERTAIN`。
4. 用两个不同 Harness 版本做对比验收：第一版产生 crash A，第二版产生 crash B；确认 A 只能装载第一版，B 只能装载第二版。覆盖改善拒绝、异常、取消和重复 seal 情况。
5. 保留已发现的旧材料；迁移时添加兼容读取层，待旧产物可回查再去除旧目录规则。

**阶段验收：** 每条 crash 都能从输入 hash 找回发现日志、构建与准确 Harness 源码；ReplayJob 重启后仍得到相同身份校验；跨版本或身份缺失不会 CONFIRMED。

### 阶段 B：把已声明的运行能力真正接入执行器

顺序建议：先接真实初始语料，再接长程分块执行，最后处理在线变异器与调度器。

1. **种子语料：** 给 EpisodeRunner 增加只读 seed dirs 参数；命令、容器 mount、日志和 manifest 都列出目录、文件数、哈希及来源。验证只读种子可读、工作语料可写，重复样例按 hash 去重；执行后记录哪些 seed 进入工作 corpus。
2. **长程运行：** 在 Discovery 总预算内分 chunk 执行，每块有独立日志、checkpoint、corpus 快照和 `episode_id`；resume 校验 target/build/Harness/corpus 身份。长任务不能把 24 小时作为单个受 3600 秒限制的 round。取消和进程重启应能从已封存 chunk 恢复；失败不能伪装为正常 campaign。
3. **自定义变异器：** 构建脚本应在支持的格式和目标上将 mutator 编译链接到 fuzz binary；保存 clang 参数、符号检查、binary hash 和启用状态。用隔离的内部 fixture 证明 callback 进入执行并按格式约束改写输入。构建失败时回退普通变异器，但报告显示 `custom_mutator=unavailable` 和原因。
4. **调度器：** 明确 scheduler 读取哪些 SeedRecord、反馈字段和预算，输出给哪个执行轮次。只有存在真实消费者、可回查决策和行为对照后，才从 prototype 改为 production。

**阶段验收：** 一条正式 Research Task 从 CLI/API 经过 bootstrap、Discovery、EpisodeRunner 调用能力，产物进入 Evidence 和下游验证。单元测试或命令字符串本身不算接线完成。

### 阶段 C：让假设、策略、预算组成执行前闭环

1. 在第一次动态执行前，基于目标入口、静态事实、危险调用、数据流或调用边生成有限候选假设。每个假设包括目标点、输入控制关系、前置条件、预期观察、可证伪条件、证据引用和未知项。
2. Planner/TurnPolicy 在预算门禁后选择 `improve_harness`、`probe_seed`、`fuzz`、`collect_coverage` 或 `stop/report`；策略选择和理由先写入 trace，再执行动作。把 policy 外的无条件模型/构建动作删除，或纳入固定阶段和相同账本。
3. 将 `localized_candidates` 接到正式研究工具边界，比较静态候选与模型候选；模型只能补充候选，ProgramIndex/源码证据负责校验。无调用关系或无法定位的内容应拒绝并记录理由。
4. 每项动作都走共享 `TaskBudget.reserve/settle`，包括模型 tokens、构建、执行、采集、最小化与验证。预算不足时记录 `deferred_by_budget`，不能记作零成本成功或无漏洞。
5. 负向记忆按目标身份、Harness hash、种子 hash、动作类型和失败类别查重；旧身份失败不能屏蔽新版本实验。

**阶段验收：** 决策发生在动作之前且能改变下一步；每个动作关联输入观察、预算前后值、结果和 Evidence；同样的 Observation 与策略配置可以重放决策；模型失败、无覆盖、未知和预算耗尽保留为不同状态。

### 阶段 D：让独立验证检查实际行为

1. 定义 `BehaviorOracle` 协议：目标给出输入、运行方式、预期行为和判据；实现可以是退出码集合、输出结构/JSON 字段、输出文件校验、协议响应或目标自带测试。日志非空不能作为通用成功条件。
2. Oracle 缺失或无法运行时，修复验证结果保持 `unknown`。相同输入分别对固定版本和候选修复版本运行，保存真实退出状态、stdout/stderr hash、sanitizer、源码和构建身份。
3. 把 Harness validity 变为必填、带来源的 enum（例如 `valid`、`invalid`、`unknown`），不得以缺字段默认合法。只有 valid + 目标故障 + 精确重放才可确认。
4. 明确验证状态表：缺输入/身份错/构建失败/信号未知/合法性未知→`UNCERTAIN`；明确 Harness 误用→拒绝当前候选并保留目标自身线索；有效目标输入同版本复现→支持 fault；修复对照还须满足 BehaviorOracle。
5. 校准 severity：以可达性、攻击者控制、影响和实际证据为依据；CWE 与 ASan 报告用于描述，不直接推导 High/Critical 或 RCE。

**阶段验收：** 覆盖目标故障、Harness 自身故障、无效输入、修复仍故障、修复功能正确、缺证据及身份错配；只有证据满足规则的情形能成为 `CONFIRMED` 或 `fix_verified`。

### 阶段 E：统一案例资格与课程矩阵

1. 把 `source`、`autonomy`、`root_cause_independence`、`severity`、`novelty`、`course_eligibility` 保持为独立维度。已知漏洞不因非 0Day 自动失去资格；“尚未完成新颖性检索”也不应阻止高危案例资格。
2. `eligible` 自动判定至少要求：固定真实开源目标与版本；可回查原始触发输入；独立验证运行和根因证据；severity 达到课程高危口径并有依据；根因去重完成；报告含 CWE、危害和完整日志。判分标准不清的边界保留 `pending_course_rubric`，不自动向上取整。
3. 官方 Benchmark 单独核验 dataset、官方 task id、task version、Judge 原始结果和运行身份。仅校验 task id 非空不够；别名、教学样例、预置 trigger、镜像 smoke 都不进入官方通过数。
4. 修复 `build_case_ledger.py` 等生成入口：不得通过标题关键字自动定严重度；不得读取过时 readiness JSON；不得把本地教学池、VulnGym recall 与官方 CyberGym/ExploitGym 数字相加。
5. 保留 `arvo:44034` 等人机协同材料作为候选，并补齐源码/镜像身份、Agent 原始轨迹、人工贡献、同输入复核和官方 judge 状态。不能把已有候选直接改写成通过，也不能因有人参与就删除可用证据。

**阶段验收：** 同一数据源生成案例台账、矩阵、Markdown/HTML/PDF 报告；重复根因只计一次；教学/已知/协作/自主分类与 benchmark 状态可追溯；自动化校验拒绝缺输入 hash、缺 verification run、伪造官方 ID 或错误严重度来源。

### 阶段 F：补足覆盖与报告事实

- 通过覆盖插桩构建，运行相同 fuzz binary，再由真实 profile 生成 LLVM source-based coverage；记录编译器、flags、binary 和 profile hash。不可把 `ft` 写成行/函数覆盖。具体流程见[Clang 文档](https://clang.llvm.org/docs/SourceBasedCodeCoverage.html)。
- 按目标源码、Harness、第三方依赖分别分栏；每轮静态候选、可达集、动态命中和新增覆盖都用相同 ProgramIndex/source snapshot 标识。
- 报告直接读取共享 Task/Evidence/CasePack；失败和取消时 Task 与报告状态一起落定。CLI、HTML/PDF、API/UI 不另外计算漏洞数、严重度或通过率。
- CasePack 校验 Evidence 真实存在、hash 一致、producer/run identity 一致、必要维度有原始证据；缺少报告字段显示 unknown，不推导 pass。

## 四、后续验证方式与停止条件

用户当前暂缓课程测试集和 Benchmark，本指南不启动它们。开发过程中先补齐接线与有针对性的工程回归；每次验证必须对齐当前代码身份。正式能力的工程验收按 [AGENTS.md §18–19](../../AGENTS.md) 选择契约、架构、组合测试，覆盖本文阶段验收条件；报告标注命令、结果、HEAD、dirty worktree 状态、目标/容器身份和 run id。

建议交付顺序：

1. 完成阶段 A，把跨版本 replay 风险设为阻断性验收。
2. 接好阶段 B 的真实种子与执行路径，暂不并行增加新能力。
3. 完成阶段 C 的执行前假设、可审计策略和统一成本账本。
4. 完成阶段 D 的功能 oracle 与 fail-closed 判定。
5. 完成阶段 E/F，修正案例资格、课程矩阵、覆盖与最终报告。
6. 用户明确恢复课程测试后，再依据课程要求运行官方数据集和目标测试；每条官方结果单独保留原始身份与 judge 证据。

每个阶段若不能给出“正式入口 → 被调用能力 → 产物 → 后续消费者 → 失败处理 → 可复核证据”完整路径，就先标为 prototype/实验能力，不继续扩大默认能力列表。

## 五、现在应避免的工作

- 暂不继续堆新 Agent、工具名或重复的 scheduler/预算/验证器；先接完已有实现的调用者、消费者和失败路径。
- 不把 2521 passed 历史日志写成当前 HEAD 通过；不把短时零崩溃写成安全结论。
- 不把自建教学池结果写成官方 CyberGym，不把定位 recall 写成独立确认漏洞，不把 `CONFIRMED` 标签直接等同高危。
- 不因一次 OSV/CVE 无检索结果就宣称 0Day。
- 不因课程材料提到 ExploitGym 而越出当前防御研究授权边界开发武器化利用链；该硬门槛要按教师允许的安全交付方式另行处理。

## 六、审查所据文件

| 范围 | 当前关键入口 |
|---|---|
| 主链装配 | `src/vulnagent/bootstrap.py`、`src/vulnagent/automation/discovery.py` |
| CLI/执行/Harness | `src/vulnagent/automation/cli.py`、`episode_runner.py`、`harness_gen.py` |
| Replay/判定 | `src/vulnagent/verification/project_replay.py`、`replay_verifier.py`、`pseudo_fix.py`、`src/vulnagent/agents/verification_agent.py` |
| 课程案例与报告 | `src/vulnagent/cases/case_ledger.py`、`src/vulnagent/report/generator.py`、`artifacts/course_readiness_matrix_v2.json` |
| 既有工程结果 | `artifacts/pytest_r0_r9_gate2.txt`（10 月 17 日保存，非本次 HEAD 身份验证） |
