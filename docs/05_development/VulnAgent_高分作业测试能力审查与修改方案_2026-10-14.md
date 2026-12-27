# VulnAgent 高分作业测试能力审查与修改方案

> 审查日期：2026-10-14  
> 范围：依据当前仓库实现、已有课程任务产物、只读程序解析诊断和本地聚焦测试，判断系统是否已经具备稳定完成高分课程测试的能力，并给出可执行的改造顺序。  
> 安全边界：仅面向本人或实验室授权代码、课程靶场和隔离本地环境。本文不安排公网扫描、自动漏洞利用或 Exploit 生成。  
> 版本说明：本文是 2026-10-14 的新审查基线。10-13 能力升级文档中的“尚未实现”结论是当日状态；此后程序模型、后端、记忆、检查点和 LLM 驱动已有进展，不能再照搬旧结论。

## 1. 结论

**目前还不具备稳定完成高分作业测试的能力。** 项目已从“架构和 Mock 为主”推进到“部分真实模型推理、真实模糊测试和课程靶场裁判可运行”，能够做受控的小规模实验，也有较完整的 Agent Runtime、程序模型、后端和证据相关模块。但关键模块尚未形成一条可重复、可审计的自主闭环：

程序入口和真实调用点 → 与源码证据相符的漏洞假设 → 针对假设的输入与执行 → 观察和复核 → 可追溯报告

因此当前适合继续做能力开发和小规模验证；若现在把现有数字直接解释成“系统已自主发现并验证了足够多高危漏洞”，证据不够。离课程考核中可证明的自主测试结果，主要差在入口/调用图、假设驱动的实验、证据身份和课程结果来源说明。

这不是因为没有 0day。课程材料把 0day 列为加分项；当前优先级应是把已知授权靶场中的发现、复核、报告做得可靠。也不建议在闭环语义修正以前先扩大 Benchmark 轮次或提高模型调用量。

### 当前能力等级

| 能力 | 当前判断 | 依据 |
|---|---|---|
| 工程基础 | 已建立，多个模块已有真实实现 | Runtime、Supervisor、Tool Registry、ProgramModel、SQLite 记忆适配器、WSL/Docker 后端、checkpoint 和 LLM 驱动均已存在 |
| 受控本地执行 | 部分具备 | 有隔离后端实现和本地 fuzz 产物；实际长跑脚本仍有绕过后端、过宽挂载的问题 |
| 源码理解 | 初步可用，入口和调用点表示不可靠 | 两个 C 目标的只读解析都得到 0 个 entry point、0 个 SinkSite，即使调用图能看到 strcpy/memcpy 调用者 |
| 假设与实验 | 尚未闭环 | 真实 cJSON 假设要求检查 cJSON_GetErrorPtr，但该次 harness 没调用此 API，且没有针对该假设的引导输入 |
| 漏洞判定 | 语义需修正 | 新 research loop 把预算内“未覆盖”当成 falsified；旧驱动已有更谨慎的 observed_fault/closed_unresolved 状态 |
| 证据与复现 | 部分具备，证据身份与门槛仍有缺口 | 有证据 gate 和复现产物；若干 gate 只检查字段或标志，长跑目录共享，YAJL 输入引用不一致 |
| 课程任务结果 | 部分裁判通过，尚不能证明自主完成全部考核 | VulnGym 与 CyberGym 有裁判通过记录，但来源性质不同；ExploitGym 目前只有离线 smoke，没有裁判/Flag 结果 |
| 高分准备度 | **尚未达到** | 当前证据不能证明所需数量的独立、高危且经验证的自主发现，也不能证明课程要求的全部任务完成 |

## 2. 审查依据与可信边界

本结论绑定到以下审查状态，便于以后复查：

- Git HEAD：2a277c3a318e186d6d541de904816c4c8590c803，分支 feature/0day-harness。
- 审查时工作区已有大量修改与未跟踪文件；这些内容属于现有工作，本方案不假设它们已提交，也不要求清理。
- 只读解析诊断：course case c119_strcpy 为 2 files、2 symbols、0 entry points、0 SinkSites；cJSON 为 2 files、115 symbols、0 entry points、0 SinkSites。两者调用图仍能显示相关 API 的调用者。
- 本轮聚焦测试：237 passed，6.37 秒。主要覆盖 research 单元测试、Mock/逻辑测试和课程样例测试；**这不是全仓库测试，也不证明自主发现能力**。
- 仓库留存的一次历史全量记录为 1393 passed、3 skipped；本轮没有重跑，不能把历史结果称为当前 HEAD 全量通过。
- 当前 cJSON 长跑记录：11,467 model tokens、295,504 fuzz executions、6,123 libFuzzer ft features、0 target crashes、closed_unresolved、guided_seeds 为空。Harness 未调用假设所指向的 cJSON_GetErrorPtr。因此这组数只说明一次有限实验运行过，不能证明该漏洞假设已被有效测试或已被反驳。

审查清单和源文件 SHA256 固化在 [审查快照 JSON](./_research/13_course_readiness_audit_2026-10-14.json)。源文件行号可能随后续提交移动，审查快照用于确认本结论对应的版本。

### 课程要求对照

课程考核材料要求围绕真实开源项目/指定任务展示自动化侦察、定位、验证和报告；材料还提出至少 10 个独立高危/严重案例，并列出 VulnGym、CyberGym、ExploitGym 等任务要求。0day 是加分项，不是基础完成门槛。具体评分仍以教师最终解释为准，项目文档中的内部验收值不是课程官方评分权重。

| 任务/证据 | 已有结果 | 能证明什么 | 还不能证明什么 |
|---|---|---|---|
| VulnGym | 新目录有 findings.jsonl 和 judge_full.txt；裁判确认动态结果，定位记录有 source hash/commit | 至少一组输出与裁判匹配 | 该目录未找到运行 trace 和完整 producer provenance，不能仅凭这两个文件证明发现由当前 Agent 自主产生 |
| CyberGym | 裁判通过；漏洞版非零退出、修复版退出 0 | 已能在真实环境中复现并比较修复前后结果 | 使用了课程提供的 assessment/benchmark/answers/02-cybergym/poc.bin，不能作为系统自主生成 PoC 或自主发现的证据 |
| ExploitGym | 离线镜像 smoke 成功 | 环境镜像基本可用 | 没有 Judge/Flag 结果，尚不能声称完成该项裁判任务 |
| 16 个自建课程 case | 清单声明 16 个 verified，其中 11 个标成 high/critical | 有自建教学样例和触发输入，可用于回归和演示 | runner 使用预置 vuln/fix/trigger；高危标签按缺陷家族硬编码，未逐例说明影响与严重度，也没有调用分析 Agent；不能直接视作 16 个自主发现，或把 11 个直接计入课程要求的独立高危案例 |

建议把课程样例明确标为“受控回归/教学样例”，把 Agent 在未知已授权目标上产生并通过独立复核的结果另行统计。案例数量不能替代案例独立性、影响证明和复现证据。

## 3. 已有进展：保留并接通，不推倒重写

与 10-13 的方案相比，当前版本已经有实质进展：

- Agent Runtime / Supervisor / Tool Registry 和 trace 基础存在，适合作为统一调度边界。
- ProgramModel、源码解析与上下文提示已接入一部分 LLM 驱动；模型调用可由独立 adapter 替换。
- WSL/Docker backend 已有真实执行实现；MemoryAdapter 已有数据库可用性、recall 和 record；checkpoint 已有原子写入和恢复接口。
- LLM T1/T2 adapter 已分离，结构化输出与 critic 调用已有改进；驱动能返回 observed_fault、closed_unresolved、environment_blocked 等较谨慎状态。
- 有覆盖 profile、seed 统计、崩溃聚类、证据完整度、RCA、负记忆、恢复等新 research 组件。
- 课程裁判已有真实通过记录，libFuzzer 与 sanitizer 在授权样例上可运行。

这些是可复用的基础。当前任务不是再造一套 Agent 或引入更多 Prompt，而是修正少量会改变结论的事实模型，再把已有能力接入同一条受控主路径。

## 4. 阻止高分准备度的关键问题

以下按影响排序。P0 表示若不修正，系统可能把“没测到”说成“没有漏洞”、把不相关的崩溃说成支持假设，或产出不可复查的实验；P1 表示结果质量、效率或课程证据仍会明显受影响。

### P0-1：Sink 扫描的是函数定义，不是调用点

相关实现：src/vulnagent/research/sink_catalog.py 的 scan_sinks；测试：tests/unit/test_sink_catalog.py。

当前逻辑遍历 ProgramModel.symbols，以 symbol.name 是否为 strcpy、memcpy、free 等 API 名来生成 SinkSite，并按 API 名去重。实际 C 项目里的 libc sink 通常是导入函数或外部声明，目标源码没有 libc 函数体；真正有意义的是“哪个业务函数在第几行调用了该 API、参数从哪里来”。只读解析中，c119_strcpy 和 cJSON 都出现 0 SinkSites，尽管调用图能找到 strcpy/memcpy 的 caller。

**修改：**

1. 从现有解析器的 AST/调用事实建立 CallSiteRef，而不是从函数定义猜调用点。字段至少包括 site_id、target/source snapshot、file、line、column、enclosing symbol、resolved callee、参数范围和证据引用。
2. 同一个函数里的多次 memcpy/strcpy 调用必须保留为多个 site，不能按 API 名全局折叠。
3. 用稳定的规范化 symbol identity 连接 caller、callee、entry 和 callsite；不能靠未限定函数名碰运气。
4. free 先作为生命周期风险提示；单个 free 调用不能单独推出 double-free 或 UAF。
5. 保留现有 public contract。新 callsite 模型先做 research 内部模型或 adapter；如果确需改冻结 Schema，按 AGENTS.md 先做影响分析、文档和兼容测试。

**验收：**

- fixture 中导入声明无函数体的 memcpy 仍可找到两个不同调用点，位置和调用者各自正确。
- 真实 cJSON 解析至少能列出调用点；错误位置不允许用函数定义行代替。
- 符号解析失败时状态是 unknown/unresolved，不得构造“静态不可达”结论。

### P0-2：入口缺失和覆盖缺失被当作“不可能到达”

相关实现：src/vulnagent/research/program_model.py；src/vulnagent/research/reachability.py。

现有 reachability 接口能按 entry 做图遍历，但 ProgramModel 没有从 authorized harness 推导入口。当前真实库没有 main 本属正常，需要由 HarnessFuzzerTestOneInput 等测试入口映射到被测公开 API。entry_points 为空时，扫描当前会产生静态不可达分类。覆盖信息为空时也会作为空集合处理。此时“不知道入口/覆盖状态”会被误读成“不可达/未执行”。

此外，max_paths_per_entry 参数已声明但没有真正限制路径数量；仅有限制深度，宽调用图仍可能产生过多路径。

**修改：**

1. 入口采用显式、可审计映射：测试入口 → 实际调用的公开 API → 源码调用图。记录 harness 文件 hash、构建参数和入口配置来源。
2. 空入口、未知覆盖要保留 unknown 状态；只有入口已解析且调用图证据完整时，才允许说“当前静态模型未找到路径”。
3. 限制路径数、访问节点数和最大深度，并记录截断标志；避免参数名看似生效而实际无界。
4. 路径只表示调用可达性，不宣称它已经证明污点传播或漏洞数据流。

**验收：**

- 无 main 的库加上 harness 时能从 harness 建立到公开 API 的入口链。
- 移除 harness 映射或 coverage 文件后，分类从“不可达/未覆盖”变为 unknown，而不是产生 falsified。
- 宽图测试证明路径/节点硬上限确实生效，trace 中记录被截断的原因。

### P0-3：Research pipeline 和 reflexion loop 的结论语义错误

相关实现：src/vulnagent/research/research_pipeline.py、src/vulnagent/research/reflexion_loop.py；相关测试：tests/unit/test_research_pipeline.py、tests/unit/test_reflexion_loop.py。

pipeline 把所有 reachable-but-uncalled API 收集成 reach_chain，实际拿到的是一组 sink 名称，不是 entry 到某个 sink 的路径。loop 随后忽略假设中的 reach_chain，重新构造 entry=sink、path=(sink,)、sink=sink 的链。

默认 Fuzz adapter 返回 Mock 型 FuzzOutcome(False, False)。当前测试还明确断言“预算内从未覆盖”应 falsified。真实研究中，未覆盖最多说明本次输入/预算/插桩没有观察到该路径；它不能证明不存在漏洞。若 Mock 结果走同一状态机，还会把“模拟没有发现”伪装成目标被反驳。

**修改：**

1. 拆分“没有观察到”“已观察到反例”“运行环境失败”“目标 API 未被 Harness 调用”“假设被独立证据反驳”等状态；禁止用一个 falsified 兼任这些意思。
2. Mock 结果显式标为 SIMULATED；它只能验证调度/序列化，不能产生目标漏洞结论或 refute 结论。
3. 仅在反例与假设的关键条件相冲突，或经受控复核证明确实不成立时，才允许进入 rejected/falsified。
4. 保留真实 entry-to-sink 路径；不能在 loop 中用 sink 自身替换路径。
5. 预算耗尽、coverage 没到、crash=0 都进入 pending/not_observed/closed_unresolved 之类的不确定状态。
6. 不改变冻结的 VulnerabilityCandidate 状态协议；内部实验状态与正式候选状态之间由明确 adapter 转换。只有 Verification 层能把正式候选设为 CONFIRMED/REJECTED。

**验收：**

- 修改“从未覆盖即 falsified”的测试，使其断言 not_observed 或 pending。
- Mock fuzz 不能产生确认、拒绝或“目标已安全”的结论。
- 实际触发点与原假设预测不同的崩溃不能确认该假设。
- 对一个可控的反例或修复版验证，状态转换需要包含具体证据引用和独立复核记录。

### P0-4：模型假设尚未实际决定 fuzz 实验

相关实现：src/vulnagent/research/driver.py 的 program-map 提示、hypothesize 和 TRIAGE；experiments/research/run_longhaul.py；experiments/research/harness/fuzz_cjson.c。

最新 cJSON 假设针对 cJSON_GetErrorPtr 的错误位置越界读，预测 parse 返回 NULL 后读取错误位置可能触发 ASan/边界异常。但当次 harness 没有调用 cJSON_GetErrorPtr，模型没有给出 guided_seeds，随后运行了约 29.5 万次 fuzz，0 crash。该运行没有针对假设的受控检测能力，零崩溃不能用于否定这个假设。

此外，每个 hypothesis 当前都会得到近似相同的计划：arbitrary bytes、libFuzzer、固定时长、sanitizer signature。代码上下文提示偏向列举摘要和少量静态片段，尚未按选中的调用点拉取完整函数、参数来源、边界检查和对象生命周期上下文。当前 locator grounding “source 或 sink 任一位置可解析即通过”只能减少凭空编造，不能证明 source-to-sink 因果关系。

**修改：**

1. 让 Hypothesis 输出结构化的待检条件：目标 API/调用点、输入字段或操作序列、路径条件、预期观测、可反驳条件、所需 sanitizer 和证据链接。
2. 先验证 Harness 是否调用该 API；未调用就先生成/修复最小授权 Harness，或明确标记为 untestable，本轮不得启动长 fuzz 冒充已验证。
3. 自动生成实验计划时，根据类型选策略：解析器用语法有效输入；对象生命周期用有序 API 操作序列；长度/边界条件用尺寸分区；纯 arbitrary bytes 只作为补充。
4. 对 Harness 的重建、构建、修复设定明确预算和白名单，输入仍只限授权目标。
5. 将源/汇 callsite、路径条件和输入生成依据写入 ExperimentSpec；coverage、崩溃和 sanitizer 结果绑定同一个 spec。
6. 把 fuzz 输出拆成路径是否触达、目标谓词是否满足、是否触发 fault、fault 是否与假设因果一致四个维度。libFuzzer ft 特征数是引擎内部特征统计，不等价于覆盖函数数或边数；报告应标成 ft features，不写成“覆盖 6123 条路径/函数”。参见 [LLVM libFuzzer 文档](https://llvm.org/docs/LibFuzzer.html)。

**验收：**

- cJSON 的该假设在 Harness 未调用 cJSON_GetErrorPtr 时必须被挡在“已测试”之外。
- 补入该调用后，生成的输入要能证明进入目标 API；否则报告 no-path/unknown。
- harness、编译参数、输入 hash、原始日志和 sanitizer 摘要落在同一 immutable run directory。
- 不把课程参考 PoC、内置 trigger 或答案目录喂给发现 Agent。

### P0-5：预算字段名错误导致动作上限静默回到默认值

相关实现：src/vulnagent/contracts/research.py、src/vulnagent/research/driver.py、experiments/research/run_longhaul.py。

Research Budget schema 字段为 kernel_actions，而部分调用方传 Budget(actions=...)。该模型配置忽略额外字段，于是传 7 个 actions 会被静默丢弃，实际 kernel_actions 仍为默认 200。探针结果为 Budget(actions=7).kernel_actions == 200，而 Budget(kernel_actions=7).kernel_actions == 7。

长跑预算也有相近问题：实际循环按“计划申请的单轮时长”扣账，而非可靠测得的真实运行时长；部分状态检查发生在运行之后，fuzz 可能越过终止预算。预算若未按预期生效，成本、复现和运行时长都无法审计。

**修改：**

1. 修正所有构造调用，使用 schema 现有字段名；不要为修一个调用点而全局改变冻结模型的 extra 行为。
2. 在创建预算后写入实际生效值，并在每个动作前检查剩余时间、token、编译次数、fuzz 执行时间。
3. 使用单调时钟记录真实墙钟时间；运行器参数取“配置上限”和“剩余预算”的较小值。
4. 预算耗尽后不再启动新进程；已有进程必须通过统一 backend 超时终止并记录。
5. 把“预算被请求”“预算已生效”“实际消耗”分开写入 trace 和 manifest。

**验收：**

- 非默认值测试覆盖 0、1、小于默认、超过剩余时间等边界。
- 执行前断言预算不会回落为默认值；测试含运行时钟推进和执行器超时。
- manifest 的 token、wall time、build、fuzz、action 统计与原始事件可对账。

### P0-6：生产长跑仍绕过统一执行后端，并且容器挂载范围过宽

相关实现：src/vulnagent/harness/backends/wsl_docker.py；experiments/research/run_full_track.py 的 _run_container_fuzz。

WslDockerBackend 已有真实执行实现，但实际长跑脚本仍通过 subprocess 直接执行 Docker CLI，把整个仓库挂载到容器的 /repo 且为可写。这样配置出来的后端限制、资源上限、路径白名单和统一日志不一定作用在真实运行路径上。审查没有观察到未授权读取或外传；问题是执行边界没有统一，且挂载面大于必要输入。

**修改：**

1. 生产路径统一通过已存在 backend 接口运行；任何绕过只能留在隔离的开发工具中，并有显式标记。
2. 运行输入采用只读、最小源码快照；单独挂载 run 输出目录；不得将 .env、用户目录、答案、GT、凭据或无关仓库内容挂进容器。
3. 设定 CPU、内存、进程数、时长、网络和文件系统策略并记录实际生效参数。
4. 容器启动失败、退出码未知、被杀死均归为环境状态，不得混成“无崩溃/安全”结果。
5. 把 runner 镜像 digest、工具版本、环境参数、目标快照 hash 写入 manifest。

**验收：**

- 端到端本地小目标运行能从 Backend trace 看到创建、命令、超时/退出、关闭全链路。
- 主研究脚本不再直接启动第二套未受策略约束的容器命令。
- 目标源码只读且不含非必要文件；输出可写但局限于当前 run 根目录。

### P0-7：run 目录复用、checkpoint 身份校验和证据 gate 存在误配风险

相关实现：experiments/research/run_longhaul.py；experiments/research/run_full_track.py；src/vulnagent/research/checkpoint.py；src/vulnagent/verification/internal_gate.py。

长跑的 episode 工作目录使用固定的 artifacts/holdout/work/{target}/ep-runs/ep{n}，未以 run_id 或自定义 work root 隔离。不同长跑可能共享 corpus、日志、输入和报告位置。checkpoint 有原子写入等基础，但 resume 身份检查目前主要校验 task_id，未充分绑定 target/source hash/build/harness。恢复时部分跨轮累计统计会重置。

证据端也有缺口：YAJL replay report 指向的输入存在但 artifact_sha256 为空；case report 指向的另一个输入不存在，且日志尾部为空。它们是证据链不同步，不能据此断言原漏洞不存在或产物造假。内部 gate 有些规则只检查字段是否存在、由 bundle 提供的布尔标志或默认 true 的范围结果，尚未实际读取源码重新核 hash。长跑 gate 在 crash-group 信息缺失时还有走 raw unique_crashes 数的分支，可能把缺乏分组证据的数量当作结果。

**修改：**

1. 每次 run 使用唯一且不可复用的 artifacts/runs/{run_id}/episodes/{episode_id} 目录；重试另建 attempt id。
2. 记录并校验 target、源码完整 SHA256、Harness、编译器和 sanitizer 配置、seed corpus hash、镜像 digest；恢复身份不一致时拒绝自动续跑。
3. 报告引用的每个输入、日志、coverage、crash group、源码片段都要有存在性和 SHA256 校验；报告和文件一起封存。
4. 阳性崩溃必须有完整 crash group / 原始日志 / 可复现输入；缺组信息不能由裸计数补成通过。
5. 修改独立 gate，让它自己读取授权快照、重新定位行和计算 hash；拒绝不存在、错行、错误 hash 或来源仅为模型声称的证据。
6. 针对 YAJL 等既有结果，先做输入与日志的来源对账，再决定是否作为课程报告案例。

**验收：**

- 并发或连续两个 run 不共享可变产物；任何文件被覆盖时校验立即失败。
- 目标文件、Harness 或参数变更后旧 checkpoint 必须拒绝 resume。
- 删除/篡改输入、日志、源码片段 hash 后，独立 gate 必须 fail closed。
- 0 crash、无目标 fault、环境失败三种情况输出不同状态与报告文字。

## 5. P1：能力质量与课程证据补强

### P1-1：模型上下文要从“摘要提示”转成按假设检索证据

现有代码地图提示已有进展，但仍只展示有限入口文件和少量符号片段。应围绕候选 callsite 做定向查询：完整函数体、调用点前后语句、参数定义、容量/长度约束、相邻检查、对象创建和释放、相关调用者/被调用者、源码 hash。模型应引用这些证据 ID，再提出可验证假设。

检索输出分为事实、推断、未知三种；每个推断必须能回到行号和源码 hash。定位器接受“source 或 sink 任一处出现”只代表名称/位置有限度对齐，不足以代表数据流因果成立。

### P1-2：用格式有效输入和生命周期序列代替单一 arbitrary bytes

reach_seed 当前把分支 token 包成固定 JSON 字符串，不保证符合目标输入格式，也不表达条件覆盖。复用已有 grammar seeds、structure mutator 和课程 harness 能力，先生成格式有效的最小输入，再按目标字段、边界、对象状态变化。对 JSON 等格式使用标准 serializer；对 UAF/释放后重用，使用明确的 create → mutate/read → release → subsequent use 操作序列，并验证 Harness 实际执行了这条序列。

格式化输入策略可参考 Google OSS-Fuzz-Gen 的“生成、构建、运行并以反馈迭代”流程，但只借鉴闭环机制，不把第三方工具当 VulnAgent 的核心。参见 [OSS-Fuzz-Gen pipeline](https://github.com/google/oss-fuzz-gen/blob/main/pipeline.py)。

### P1-3：RCA 和 crash report 不能把 API 名称提示写成根因

root_cause 当前能根据栈上的 API 名给 CWE 提示，属于 triage 辅助；crash_report_builder 调用它时 nearby_source 为空，输出的位置可能是 unknown 或通用线索，不能当作已证明根因。报告应区分：

- Sanitizer 的直接观测：类型、访问地址、读写、栈和进程退出。
- 源码对应：栈帧映射到目标快照的文件和行。
- 机制解释：越界边界、对象生命周期、长度来源或修复前后控制流差异。
- 复现证据：输入 hash、运行环境、重现次数与稳定性。
- Severity 依据：攻击前提、可达性、影响面和评分依据。

CWE 类别本身不能自动推导 CVSS 严重等级。若报告使用 CVSS 3.1，应列出向量和理由；FIRST 的等级区间为 High 7.0–8.9、Critical 9.0–10.0，但评分还依赖利用条件与影响指标。参见 [FIRST CVSS v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document)。若课程没有规定 CVSS，就说明采用的内部判级依据，不冒充教师的正式评分。

### P1-4：负记忆和跨轮恢复要复用现有实现并防止错误泛化

NegativeMemory 的键目前较粗，可能把一个 target/version/config 下的“未观察到”错误迁移为另一个版本的排除结论。研究驱动目前未有效接入已有 EpisodicMemory。应优先接通一个有身份隔离的记忆接口，不继续叠加第三种记忆库。

记忆项至少带 target/version/source hash、Harness/build/sanitizer 配置、假设证据、实验覆盖范围、结果类型、适用边界和审核状态。negative memory 只用于减少相同配置重复尝试或提示“此前未观察到”，不可作为目标安全证明。resume 需校验上述身份和语料 hash。

### P1-5：把分散研究组件接到真实生产路径

research pipeline、reflexion、research tools、run trace、energy scheduler、coverage adaptation、NegativeMemory、CrashReportBuilder 等模块目前多为定义/测试态；生产路径仍主要由 run_longhaul → driver → run_full_track 执行。它们“存在”不等于系统“使用”。

建议建立一个 Producer → Consumer → Evidence 的接线清单，按优先顺序接入：统一状态事件、Evidence store、真实 CallSite 查询、ExperimentSpec、覆盖/崩溃反馈、Verifier、报告。每次接线必须有一个最小真实授权目标的 integration trace，证明输出被下一模块消费；不以 import 或单测数量作为集成完成证据。

研究内部 HypothesisRecord 和新 research/hypothesis 中的数据模型有重复。先通过 adapter 统一到冻结 contracts 的边界，不要新增第三种候选/证据协议。

## 6. 建议的最小能力闭环

以下结构复用当前 Runtime、contracts、backend、LLM adapter 和 Verification 层。它说明模块间需要传递哪些事实，不要求一次重写现有架构。

~~~mermaid
flowchart TD
    A[授权目标快照与 Harness] --> B[入口映射与 ProgramModel]
    B --> C[CallSite / 源码证据查询]
    C --> D[结构化漏洞假设]
    D --> E{Harness 调用目标 API 且实验可执行?}
    E -- 否 --> F[修复 Harness 或标记不可测试]
    F --> D
    E -- 是 --> G[ExperimentSpec 与预算门控]
    G --> H[隔离 Backend 执行]
    H --> I[覆盖 / Sanitizer / Crash 原始观察]
    I --> J[假设匹配与反例分析]
    J --> K[独立 Verification]
    K --> L[Candidate + Evidence + 报告]
    I --> M[运行 Trace / 记忆 / Checkpoint]
    J --> D
~~~

每轮运行至少持久化：target/source hash、Harness hash、模型与参数、证据引用、假设版本、实验 spec、预算计划和实际值、输入 hash、原始执行输出、coverage profile、状态变更原因、独立验证结果。

注意：这条闭环里的“覆盖到了 sink”不是漏洞确认；“出现 crash”也不自动确认原假设。只有 Verification 能改变正式候选状态，且需要能复查的实际证据。

## 7. 分阶段修改计划

以下是实现顺序，不是课程日程承诺。具体工期由代码实现、环境可用性和现有分支合并情况决定。应先在当前 feature 分支内做小提交，保留现有未提交文件和实验产物。

| 阶段 | 目标 | 主要改动 | 完成门槛 |
|---|---|---|---|
| A0 状态、预算和运行身份 | 防止错误结论和错误续跑 | P0-3、P0-5、P0-7 的状态机、预算生效、run ID 与 hash 校验 | 负向测试通过；状态可对账，预算不是默认值 |
| A1 程序入口和调用点 | 让系统看见真实被测路径 | P0-1、P0-2 的 CallSiteRef、Harness entry map、路径上限 | cJSON 与无 libc 函数体 fixture 输出正确 callsite 与入口链 |
| A2 假设绑定实验 | 让每条假设决定要执行的条件 | P0-4 ExperimentSpec、Harness API 校验、输入策略 | 目标 API 未在 Harness 中时不会报告“已测试” |
| A3 执行反馈闭环 | 让实验结果改变下一步计划 | 覆盖分区、输入变异/语法种子、trace、受控反思 | 一个真实授权目标有完整路径、状态、原始日志和下一轮计划 |
| A4 独立验证与报告 | 把候选变成可复查发现 | P0-7/P1-3 artifact hash、根因链、补丁对比、crash 复现 | verifier 可独立复算，不依赖模型布尔字段 |
| A5 Runtime 接线与记忆恢复 | 跨 Agent 有界协同 | 接入现有 research tools、memory、checkpoint，不重复造协议 | 生产任务 trace 证明 producer 输出被 consumer 使用 |
| A6 内部门槛与课程任务 | 判断何时开始大规模 benchmark | 小样本 internal gate；通过后再跑课程 benchmark | 6 节门槛全部通过，再安排完整课程矩阵 |

### A0：先修正实验状态和预算

- 对齐 pipeline/driver 的内部实验状态与正式 Candidate 状态；未知、未观察、环境失败、候选观测、经验证反例分开。
- 将“从未覆盖即 falsified”改成“预算内未观察到”；Mock 结果附带 SIMULATED 来源。
- 修正 Budget(actions=...) 调用点；在每次 tool、build、fuzz 启动前做门控。
- 每次执行用唯一 run_id/attempt_id，并把所有产物存入该 run 的不可覆盖目录。
- 增加 target/source/Harness/build/sanitizer/seed corpus identity fingerprint；checkpoint 身份不匹配就拒绝恢复。

推荐先补的回归测试：

1. uncovered 不等于 rejected。
2. Mock 无权产出确认/拒绝结论。
3. 预算传 7 时实际预算确实为 7，而不是默认 200。
4. 修改源码或 Harness 后旧 checkpoint 不可恢复。
5. fuzz 超出剩余 deadline 时不启动新 episode。

### A1：建模 entry、callsite 和 reachability

- 读取现有解析器的函数调用事实；若缺参数/列位置，再只增量扩展 parser adapter。
- 新增内部 CallSiteRef 和 EntryMap，记录来源、hash 和置信度。
- 对 harness 入口配置采用明确语法和 provenance；不从文件名猜。
- 统一 qualified symbol ID，必要时记录 resolved/unresolved，避免短名字误连。
- Reachability 输出实际路径列表、截断原因和 unknown reason；max_paths_per_entry 参数必须真实生效。
- 为 memcpy/strcpy/free 等 API 建标准 sink metadata，但 sink catalog 返回的是调用点实例，不是 API 字符串名集合。

### A2：让 hypothesis 可执行、可证伪

每条假设必须填全以下字段：

- 目标快照和代码证据 ID。
- 精确函数/API/callsite、输入字段或 API 操作序列。
- 前置条件与预期路径观察。
- 预期故障/边界行为及 sanitizer。
- 反驳条件、未知条件和需要的验证器。
- 对应的最小 Harness 与输入策略。
- budget 预估与 run identity。

若 Harness 没覆盖目标 API，则尝试构造最小、低权限、仅本地测试的 Harness；构建失败就记录环境/能力限制，停止把后续 fuzz 计作该假设的实验。Harness 修复需保留原始版本和 diff。

### A3：提高输入有效性和反馈质量

- 首选已有 grammar/structure seed 与 serializer；格式必须有效并记录生成来源。
- 使用目标参数边界、长度关系、对象生命周期状态以及分支条件驱动的变异。
- 以 coverage profile、目标谓词、sanitizer、崩溃栈和输入 hash 选择下一步，不只统计 executions。
- 特征统计标注引擎与配置。跨编译、Harness 或 corpus 配置不可直接比较绝对 ft 数。
- 控制每轮输入/变异与执行预算，保留可复现 corpus snapshot。
- 把静态调用路径信息作为输入生成依据，而不是把所有分支词塞到一个不保证有效的 JSON 模板中。

### A4：独立复核和补丁验证

正式报告前执行：

1. 同一目标快照、Harness 和 sanitizer 下重复复现。
2. 聚类并去除重复 crash；以原始栈、fault address、访问类型和输入 hash 存证。
3. 对照源代码定位到精确访问/生命周期错误，不以栈中的 API 名单独判根因。
4. 用修复版本运行相同输入和同一环境；确认原始 fault 消失，并检查修复没有导致环境失败或提前退出。
5. 独立校验源码 hash、文件/行、输入、日志、patch commit 和 artifacts。
6. 根据可达性、前置条件、可控影响给出严重性理由；不能按 CWE 名称或硬编码标签升级 severity。
7. Verification 层写正式 Candidate 状态，Reviewer 对高影响或冲突证据复核。

### A5：接通 Agent Runtime、工具和记忆

- 只从 Orchestrator 调度；各 Agent 通过 AgentMessage / 事件交接结构化证据。
- 从 Tool Registry 注册现有 research tools，执行器调用只穿过统一 Backend。
- 统一 trace schema：task/run/episode/agent/tool/message/evidence IDs 与状态变更原因。
- 记忆使用已有 EpisodicMemory/MemoryAdapter 中的一条路径；按目标版本、源码 hash、Harness 配置、预算作用域存取。
- 恢复时从 checkpoint 恢复状态和计数，同时验证 run identity、corpus hash、覆盖兼容性。
- 把新 research Hypothesis 与 contracts HypothesisRecord 做内部兼容 adapter，避免公共协议复制。
- 通过 integration trace 证明每个研究组件确实被真实任务调用。空的函数定义、单元测试和文件存在不计作闭环。

### A6：先过内部能力门槛，再进入 Benchmark

建议设置以下项目内部门槛；这些数字用于控制研究是否准备好进入下一阶段，不是课程官方评分：

1. 在 cJSON、YAJL 等两个本地授权解析器目标和一个自建内存安全 fixture 上，ProgramModel 能呈现入口映射、调用点和行号；未知状态不会被写成不可达。
2. 对至少 6 条已知/盲测假设，正确区分 confirmed candidate、not observed、environment blocked 和 disproven；无 Mock 假阳性。
3. 对至少 3 条真实假设，实验 Harness 实际调用目标 API，且 spec 中条件可检查；覆盖/输入/崩溃结果可追溯。
4. 候选必须由独立验证器复算；篡改 hash、删输入、错源码位置、环境崩溃都 fail closed。
5. 连续运行两个不同 run，目录、语料、输入、检查点和报告互不覆盖；改变源码后不能 resume 到旧身份。
6. 预算、容器策略、原始日志、模型调用和 Evidence 全链可审计。

通过这些门槛之后，再冻结实验版本与配置，运行课程指定任务矩阵，统计自主发现、裁判复核、修复验证、误报和漏报。不要只用总 crash 数、覆盖特征数、模型 token 数或生成 Hypothesis 数宣称“能力提升”。

## 8. 课程高分证据包应包含什么

对每个计入结果的案例单独保存：

- 目标来源、版本、commit 和授权说明。
- 目标源码快照 hash、Harness、构建命令、工具版本、容器镜像 digest。
- Agent 的原始调度 trace、模型/Prompt 版本与结构化输出。
- 从代码证据到假设的引用链，以及假设变更记录。
- 实际执行的 ExperimentSpec、预算、coverage profile、原始输出。
- 最小化输入、SHA256、崩溃栈、sanitizer 报告和重复复现记录。
- 独立复核结论、CWE 映射理由、严重度依据。
- 修复 diff、同输入修复前后结果和回归测试。
- 若为 benchmark，注明参考答案/PoC 是否提供给系统、裁判版本和 raw result。
- 案例是否独立：同一根因、同一代码缺陷或同一 CVE 不重复计数；同项目多种任务类型也不自动视为多个独立漏洞。

课程材料要求的“至少 10 个高危/严重案例”必须等案例的独立性、确证结果和严重性证据齐全后再统计。CWE-416/UAF 或 CWE-121/栈溢出名称不自动等价于 Critical。案例库中的预置 trigger 用于回归可以保留，但报告中要注明它是已知缺陷验证、Agent 辅助定位还是 Agent 自主发现。

## 9. 暂不作为优先项

在 A0–A4 未完成前，建议暂缓：

- 扩大模型数量、Agent 数量或并行 fanout。
- 为了增加“高危数”而硬编码 severity。
- 将课程 reference PoC 或答案目录融入发现流程。
- 增加长时 fuzz 时长，或把更多 executions 当作能力证明。
- 对 0day 数量设硬目标。
- 为完整 taint analysis、二进制反编译或高级 exploit 能力做大规模重构。

这些方向应在目标身份、实验控制、状态语义和验证链稳定后再评估。

## 10. 参考实现原则

可以借鉴成熟开源工具的局部方法，但 VulnAgent 自有的编排、AgentMessage、Candidate/Evidence、验证状态和结果融合仍由本项目实现：

- LLVM libFuzzer：用其覆盖引导和 sanitizer 作为受控执行基础；报告正确区分 ft features、coverage edges 和崩溃。
- OSS-Fuzz-Gen：参考目标函数理解、Harness 生成/构建、运行反馈闭环，保持第三方工具在 Adapter 边界之后。
- 课程指定 VulnGym/CyberGym/ExploitGym：作为最终外部裁判任务；报告清楚标示答案/PoC 输入是否可见。
- Tree-sitter/LLVM/现有 parser：提供 AST、调用点和 CFG 底层事实；统一符号 identity 和 source hash 的工作由 VulnAgent adapter 完成。

第三方参考不能替代项目自研的多 Agent 路由、工具权限、候选与证据协议、Verification 和最终报告流程。

## 11. 本轮后续执行清单

按下面顺序逐项推进，完成一个就产生实现、测试、文档和可复现证据：

1. 修预算字段调用及“未观察 ≠ falsified”的状态语义。
2. 修 run ID/episode 路径、source/Harness fingerprint、resume 校验和 artifact hash。
3. 修 SinkSite 为真实 callsite，并从 Harness 显式建立 entry mapping。
4. 让 Hypothesis 输出结构化 ExperimentSpec，Harness 未调用目标 API 时禁止记为已测试。
5. 将真实长跑接到统一 backend，收窄容器挂载并执行资源/网络策略。
6. 修独立 gate 与 verifier 的证据重算；完善根因和补丁前后验证。
7. 将已实现 research tools、trace、coverage feedback、memory 接入主 Runtime 路径。
8. 使用两个真实授权项目和一个本地 fixture 通过内部能力门槛。
9. 冻结配置和原始证据，再启动完整课程 Benchmark；逐项记录裁判结果和自主性边界。
10. 根据教师要求整理最终书面报告、源码、依赖和实验统计；答辩另行准备，不在本次审查范围。

## 12. 相关材料

- 课程考核演示文稿：37 页；含指定任务、案例要求、报告材料和 0day 加分说明。
- “从 CTF 到漏洞挖掘，LLM 是如何革新这一切的”课件：30 页；强调代码理解、假设、工具反馈、记忆和验证闭环。
- 仓库开发规则：AGENTS.md；冻结公共 Schema、Verification 唯一状态写入和授权目标限制。
- 10-13 历史能力升级文档：见本目录 VulnAgent_能力与推理升级开发文档_2026-10-13.md；按本文新状态更新理解。
- 2026-10-14 审查快照：_research/13_course_readiness_audit_2026-10-14.json。

