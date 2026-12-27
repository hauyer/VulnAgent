# VulnAgent 当前作业复核与改进重点

审查日期：2026-10-15（Asia/Shanghai）  
审查对象：feature/0day-harness 当前工作区，包括未提交和未跟踪代码  
Git HEAD：2a277c3a318e186d6d541de904816c4c8590c803  
方法：只读源码、调用关系与已有运行产物核查；保存本报告与审查快照。  
本轮未运行：课程测试集、benchmark、pytest、目标程序、Fuzz、容器及模型调用。

## 1. 当前判断

项目已经有相当完整的课程工程基础：结构化任务与消息、多 Agent 运行时、源码解析、Fuzz 适配、统一候选和 Evidence、报告，以及真实教学样例复现。最近一轮修改也确实修正了若干关键问题。

但“WP0–WP6 全部完成、所有新能力均接入主循环”的最新验收表述超过当前代码和运行证据。当前更准确的状态是：**内部模型和局部能力已经增加，部分消费路径完成替换；实际研究主链仍有阻断、绕过和未接线的模块。稳定的自主内存漏洞发现能力尚未建立证据。**

本次判断来自当前源码及已保存记录，不是新一轮运行结果。课程要求的测试集继续暂缓；当前优先完成主路径接线和验证可信度。

## 2. 已有进展：哪些应保留，哪些不能重复算作缺陷

| 项目 | 当前核查结果 | 证据边界 |
|---|---|---|
| 修复版异常退出 | ReplayVerifier 已分类执行终态，仅正常退出支持 fix_confirmed；未知退出、断言或加载错误保留待复核。 | 上次“非零无签名也判修复成功”已修，不应继续列为未修复。 |
| 内存故障候选证据 | loop_executor 已增加按 CWE 规定的 input + sanitizer/stack 等必需集合。 | 已修复“任意一个产物即可创建内存破坏候选”，但产物归属和归档完整性仍有缺口。 |
| AST 调用点消费 | coverage_profile 的主 profile 已改为使用 extract_call_sites。 | 旧消费链有实质修正，但调用事实文件身份丢失，不能直接认定定位已完整可靠。 |
| 生命周期身份 | 新增 ObjectRef/object_id、function、order，并按对象分组构建生命周期链。 | 修复了旧链按全局裸变量名直接拼接的主要问题；分配结果识别、对象版本及后续消费者仍需补齐。 |
| 恢复任务与 checkpoint | longhaul 先验证历史身份再写新身份；checkpoint 已采用原子替换。 | 旧恢复顺序缺陷已修；指纹内容仍未涵盖完整构建/执行配置。 |
| 容器限额 | full_track 已把 CPU、内存、PID、网络限制写进 Docker 参数。 | 不再只是声明；但挂载验证器和跨系统输出路径仍不完整。 |
| 工程回归 | 最新留存 25 号全量日志为 1854 passed、3 skipped、1 warning，736.83s。 | 本轮只读取该记录；它证明当次已收集用例通过，不证明所有生产入口接通或新能力具有发现效果。 |
| 教学样例 | c119_strcpy 既有记录包含真实 ASan 故障、第二次重放及同输入修复对比。 | 是受控复现证据；输入/假设有预置部分，不能据此证明自主产生触发条件。 |

最新全量记录：[25 号测试日志](<D:/课程设计小学期/VulnAgent/docs/05_development/_research/25_wp_frontier_0day_full_pytest_2026-10-14.txt>)。

## 3. 当前最重要的实际缺口

### P0-A：AST 调用点的来源身份仍会丢失

原生解析器构造事实时有行、列、函数等字段，但没有文件字段；ProgramModel 聚合时知道外层文件 rel，却只做 dict(fact)，没有补齐该来源。extract_call_sites 随后以 file=unknown 消费这些事实，仍标为 resolved。

去重键又只包含 file、line、callee，未包含 column、所属函数和源码快照。同一行两个同名调用，或两个文件同一行的同名调用，可能合并成一处。该问题会继续影响候选定位、去重、入口判断和假设接地。

源码位置：

- [ProgramModel 聚合](<D:/课程设计小学期/VulnAgent/src/vulnagent/research/program_model.py:365>)
- [CallSite 来源与去重](<D:/课程设计小学期/VulnAgent/src/vulnagent/research/call_site.py:79>)
- 原生事实产生点：src/vulnagent/analyzers/source/parser/native_parser.py:438。

应先在转换边界补齐 file、snapshot 和 qualified function，以源码快照、文件、函数、字节范围/行列标识调用点。缺少来源时必须 unresolved。不要仅改一个消费者，使不同轨道继续各自猜测来源。

### P0-B：ExperimentSpec 在 longhaul 中存在“有入口反而跳过，没入口反而执行”的分支

longhaul 仍然用 presumed_path[0] 文本与 API 名比较，并把 target_callsite_id 固定传为空字符串。新的 build_experiment_spec 明确把空调用点判为 unknown；有 EntryMap 的目标因此会得到 unknown 或 untestable，随后跳过 runner。

相反，EntryMap 不存在时走 entry_map_unavailable 特例，该状态被当作可执行。这样无法证明执行的是当前假设对应实验，也不能用“非 ready 不运行”描述整个生产路径。

这是当前分支逻辑的静态推导，本轮未启动目标验证。

源码位置：

- [空调用点与状态判断](<D:/课程设计小学期/VulnAgent/experiments/research/run_longhaul.py:325>)
- [规格拒绝空调用点](<D:/课程设计小学期/VulnAgent/src/vulnagent/research/experiment_spec.py:119>)

应由统一定位 Adapter 从 ProgramMap 的实际调用事实得到 CallSiteRef，再创建完整 ExperimentSpec。现有 locate_target 读取的 program_map.call_sites 并不存在于当前 ProgramMap，需要先统一模型接口。探索性 Fuzz 可以保留独立模式，但不能用它宣称某条假设已被检验。

### P0-C：正式服务的验证强度仍弱于演示脚本

bootstrap 的正式 source profile 仍注入 EvidenceVerifier，而非独立重放服务。EvidenceVerifier 只按 Evidence 类型和 reliability 选出 runtime proof，随后直接 CONFIRMED；这条路径没有读取原始文件、校验其哈希或执行第二次重放。

ReplayVerifier 目前的实际接线主要在 closed_loop_verify 教学演示脚本。独立验证能力已经写出，不等于正式 API/Orchestrator 的验证流程使用了它。

源码位置：

- [正式能力注入](<D:/课程设计小学期/VulnAgent/src/vulnagent/bootstrap.py:165>)
- [按类型与可靠度确认](<D:/课程设计小学期/VulnAgent/src/vulnagent/verification/evidence_verifier.py:256>)

应让正式验证服务先检查 Evidence 原始产物和身份，再对适合动态复核的候选执行独立重放。模型摘要、调用方声明的 runtime Evidence 和可靠度数值不能独立支持 observed fault。所有升级仍由 Verification 层完成。

### P1-A：输入反馈和“0day 升级”还没有进入实际 episode

Driver 新增了 plan_next_input、analyze_crash、enumerate_surface、run_zero_day 方法。当前源码与 experiments 的调用检索只发现方法定义和内部委托；外部调用主要来自测试。Driver.step、longhaul、full_track 未消费这些方法，实际仍使用 guided/stall 模板种子。

因此，这些能力目前属于内部可调用模块，不能写成“已接入主循环并验证有效”。

输入选择器还存在确定性功能缺陷：Observation 没保存当前输入长度；_index_of 固定返回 0，_next_length 固定返回 lengths[1]。第三轮无法继续走向下一个边界，故障发生在第二/第三边界时也不能据此重复同一输入。materialize 目前主要输出重复填充字节，没有消费 recipe 的结构、字段偏移、变量范围和语法要求。

源码位置：

- [Driver 能力方法](<D:/课程设计小学期/VulnAgent/src/vulnagent/research/driver.py:686>)
- [输入选择器](<D:/课程设计小学期/VulnAgent/src/vulnagent/research/input_recipe.py:224>)
- [实际种子路径](<D:/课程设计小学期/VulnAgent/experiments/research/run_longhaul.py:362>)

应先打通一次 Observation → Decision → materialized input → runner → 新 Observation，再让它贯穿三轮。保存实际 recipe 实例、输入 hash/长度、父输入、输入变更及其依据。Critic 需要消费相关源码证据和竞争解释，并提出经过同一 Spec 门控的区分实验。

旧 Gate5 仍预置 benign 和 trigger.bin 两个输入，并以长度差标记反馈驱动；旧真实模型 trace 不能替代新反馈模块的运行证据。

### P1-B：新崩溃分析存在结论过强和自证稳定性问题

crash_analysis 依据栈中出现目标符号就归为 target_vuln；符号匹配是子串匹配，不能排除 Harness 传参错误导致目标库崩溃。heap-buffer-overflow 被固定映射成越界写，而同一 ASan 类别也可能是越界读；access=read 仍可能因为签名含 overflow 被视为写原语。当前 not_exec 集合未被用于后续判断。

zero_day 汇总邻近观察时把原始故障自己也纳入 neighbors，attribute_root_cause 只需一条同签名观察就 stable=true。因此，单个原始故障就可能被当作“邻近探测已证明稳定”；测试也允许单条预填观察产生 exploitable 结果。

源码位置：

- [崩溃归属与访问类型](<D:/课程设计小学期/VulnAgent/src/vulnagent/research/crash_analysis.py:50>)
- [稳定性判断](<D:/课程设计小学期/VulnAgent/src/vulnagent/research/crash_analysis.py:136>)
- [原始观察被纳入邻近集合](<D:/课程设计小学期/VulnAgent/src/vulnagent/research/zero_day.py:185>)

应解析完整 sanitizer 访问类型、故障帧与分配/释放栈；先区分“目标代码中的观测故障”与“归因成立的目标缺陷”。重复运行和邻近输入实验要有独立 run/input 身份，原始故障不得充当自己的复现实验。可利用性保持保守的影响评估，缺少控制性和目标机制证据时为 unknown。

目前 patch_diff 是源码行集合差分，deep_path_inputs 只是容量边界值加 depth 标签；run_zero_day_study 消费外部预填 observations，没有安排目标执行。它们可以作为研究原型，不能据模块命名认定具有深路径探索或未知漏洞发现能力。语法推断和变异也需要解析接受性检查；括号数相等、替换分隔符或改变关键字大小写不能保证输入有效。

### P1-C：独立复核与补丁验证仍缺少完整身份绑定

ReplayVerifier 已修正异常退出，但 expected_signature 仍主要检查非空，后续只做宽泛 CWE 家族匹配；未绑定目标故障位置，输入/源码/Harness 快照哈希也未完整固定。第二次执行虽然落盘日志，VerificationResult 仍复制原候选 Evidence IDs，没有登记独立重放的新原始 Evidence。

PatchValidation 仍主要依赖非空引用容器；不存在路径或空字符串元组都可能满足真值条件，从而升级 verified。

此外，loop_executor 在归档目标已存在时跳过复制，又没有重新校验归档文件的哈希；被改写的同名归档可能继续作为 stored=true 被引用。

源码位置：

- [预期签名与重放](<D:/课程设计小学期/VulnAgent/src/vulnagent/verification/replay_verifier.py:247>)
- [验证结果 Evidence 关联](<D:/课程设计小学期/VulnAgent/src/vulnagent/verification/replay_verifier.py:460>)
- [补丁引用条件](<D:/课程设计小学期/VulnAgent/src/vulnagent/verification/patch_generator.py:51>)
- [归档文件复用](<D:/课程设计小学期/VulnAgent/src/vulnagent/research/loop_executor.py:146>)

应统一 ArtifactRef 解析与校验服务，验证存在性、内容摘要、task/target/run/source/build/patch 归属，并将第二次运行的输入、构建日志、sanitizer 和栈登记成新 Evidence。

### P1-D：对象级内存推理仍停留在部分事实与摘要

ObjectRef 的引入有实际价值，但分配事实优先取调用实参中的标识符，malloc(size) 可能把 size 识别为被分配对象，而没有使用 assigned_to。definition_version 仍默认 0，无法区分同函数重新分配/重赋值。部分 lifecycle 查询和 bounded propagation 仍按裸变量名连接。

传播模块新增了 truncated/total/kept 状态，但 ProgramMap 只保留 facts，LLM 看到的摘要不会知道前 200 条之后还有未展示事实。

应先正确绑定分配结果、定义版本、别名和作用域，再补容量、偏移、长度、释放状态和分支约束。传播完整性标志必须贯穿 ProgramMap 与模型上下文。当前适合称“有界事实线索”，不宜称完整对象级内存状态分析。

### P2：运行可靠性和交付可复现性仍有欠账

- longhaul 的 Windows 宿主绝对 episode 路径被传给 Linux 容器，full_track 输出挂载仍固定于默认工作根，run_holdout_track 又追加 target；自定义根与证据搜索路径未形成一致映射。建议宿主每个 run 只映射到固定容器输出根，由统一 PathMap 管理。
- longhaul 仍按申请 episode_seconds 扣预算，连跳过项也扣；Driver TRIAGE 另固定扣 60 秒。full 已改用实际耗时，但执行前还需按剩余预算裁剪 runner 时限。
- ContainerPolicy 验证未使用完整 policy，也未核对目标挂载路径与读写模式；恢复身份未涵盖全部链接源、include、mutator、脚本和镜像 digest。
- 当前 480 条工作区状态记录，HEAD 没包含大量新能力。以 HEAD 单独复原无法保证复原当前工程。建议将已完成工作分批提交到功能分支，并保存源码与配置摘要；本轮未作提交或清理。

## 4. 作业完成度应如何表述

| 维度 | 当前可支持的判断 |
|---|---|
| 自研架构 | 基础较强，结构化运行时、公共协议、候选/Evidence/Verification 边界和工程文档较完整。 |
| 代码正确性 | 最新留存全量回归为 1854 passed；当前审查仍发现生产接线与身份缺陷，不能凭测试数判定闭环完成。 |
| 内存安全分析 | 有 AST 与生命周期/传播线索，尚未形成可靠的对象、容量、约束、释放状态驱动的自主实验链。 |
| 自主思考 | 真实 T1/T2/Critic 参与已有记录；源码证据检索和反驳后的实验调整尚未贯通。 |
| 动态复核 | 自建教学 fixture 有真实复核；正式服务默认路径尚未执行同等强度的独立重放。 |
| 开源发现结果 | 最新留出记录 4/5 目标运行，确认内存破坏阳性为 0；YAJL 相同断言双版本均出现，保持 needs_review。 |
| 高分作业能力 | 具备继续建设的工程基础；稳定完成自主发现、独立验证和案例规模要求的能力尚未证明。 |

课程相关记录目前还有自相矛盾之处：

1. 最新证据账本定义真实开源固定版本、自主输入等门槛，却把自建、预置 trigger 的 c119 计作“真实开源独立 CONFIRMED 高危=1”；该计数不成立。教学复现应单列。
2. VulnGym 目录确有多 Agent route、16 项发现、1 项导出接受、dynamic oracle CONFIRMED 和 1/1 recall 的既有记录，不能抹掉。但它是一条特定任务证据，不能扩成 16 个高危案例；仅凭该文件夹也无法推出完整的无答案泄漏/自主输入来源结论。
3. 旧 CyberGym 参考 PoC judge 记录存在，而部分新文档写“未做”；应统一为“有参考复现记录，自主生成未证明”。ExploitGym smoke 仍只是环境 smoke。
4. 21 号 trace 的 4B 文案与实际 5B 不符；固定输入序列和 fix.c 进入发现上下文的问题也没有因新增输入模块自动消失。

因此，“≥10 个独立高危案例”目前没有足够一致的证据支持。课程测试集继续暂缓，这一结论只用于校正当前材料和确定开发优先级。

## 5. 下一阶段建议

第一步修程序事实来源与唯一调用点，贯通 locate_target、ExperimentSpec 和生产 runner；一个已解析的授权教学目标应能从正式入口走过整条路径，unknown 则明确停止对应假设实验。保留三条入口所需外壳，但复用同一实验服务。

第二步将完整性校验和 ReplayVerifier 接入正式 Verification 服务；补全独立运行 Evidence、输入/源码/Harness/编译身份和目标故障位置比较。先保证结果可靠，再扩展候选数量。

第三步修 InputRecipe 的输入状态、边界推进和物化，在真实 episode 中接入 Observation→Decision。用内部自编受控样例形成至少三轮可追溯的记录，证明第二、三轮输入确由上一轮观测决定；这项功能开发不使用暂缓的课程测试集。

第四步收紧崩溃归因、内存访问类型、稳定性和影响评估，避免读越界自动变写原语、原始故障自己证明稳定。未验证的推断保持 unknown。

第五步统一 Windows/容器路径、预算、完整运行指纹和报告账本。让源码快照、日志与结论一一对应，再进入后续课程验收阶段。

本轮只生成审查文档和快照，没有修改业务代码，也没有产生新的测试成绩或漏洞发现结果。
