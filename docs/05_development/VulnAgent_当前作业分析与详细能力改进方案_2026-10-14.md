# VulnAgent 当前作业分析与详细能力改进方案

日期：2026-10-14

适用阶段：V0.2 多 Agent 研究闭环能力建设

范围：根据当前工作区代码、课程考核材料的既有摘录和已保存运行记录进行只读审查

明确约束：**本轮不运行课程要求的测试集、课程 benchmark、目标程序、Fuzz、容器或模型调用。**

## 1. 结论摘要

VulnAgent 的工程底座和受控教学样例闭环比早期版本明显完整：已经有 AST 调用点、Harness 入口映射、结构化假设与 Critic、原始产物校验、独立二次重放、修复版同输入对照，以及可留存的运行轨迹。现有工作能支撑继续做能力升级，也能演示一条受控的分析与验证链。

\*\* 当前还不能据此认定系统已具备稳定完成高分作业所需的自主漏洞挖掘能力。\*\* 关键缺口不在于 “有没有 Agent 或 Fuzz 引擎”，而在于一条可审计的因果链尚未贯通：目标入口和真实调用点 → 有源码证据的内存安全假设 → 能执行的实验规格 → 根据上轮观测产生的新输入 → 对机制一致性的独立验证。现在有些模块已经存在，但消费端仍绕回旧逻辑，或字段虽被写入却没有控制实验执行。

课程要求的测试集本轮按要求暂不运行。本方案也不把 “下一步” 写成启动课程测试集；接下来先完成内部能力和证据门控。任何后续课程测试集工作应作为独立阶段安排。

## 2. 当前证据与能力判断



| 能力               | 已有证据                                                                                                                                 | 当前判断                                                                                                                                                  |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| 工程回归             | 仓库留存的 2026-10-14 最新全量日志记录 1796 passed、3 skipped、1 warning。该日志是先前运行结果，本轮没有重跑。                                                         | 证明当时的工程回归通过，不等价于当前未提交工作区刚刚通过，也不证明发现能力。                                                                                                                |
| AST 与 Harness 入口 | 18 号入口映射记录中 cJSON 与 libyaml 的入口映射较完整；miniz 的 Harness 调用了多项 API，但映射只覆盖其中一部分。AST CallSiteRef 已有实现，部分旧 sink/profile 消费链仍调用 scan\_sinks。 | 解析基础存在，统一入口和调用点覆盖尚未完成。未匹配的符号应明确标为 unknown/unresolved，不能静默略过。                                                                                          |
| 自研漏洞样例           | 16 号记录中的 c119\_strcpy 脆弱版本有真实 ASan heap-buffer-overflow；输入、sanitizer 日志和运行日志有完整性记录。之后已有独立二次重放和修复版同输入对照。                              | 是一条有价值的受控证据链；触发输入和初始假设是预置的，因此验证的是检测 / 复现链路，不是自主生成触发条件。                                                                                                |
| 真实模型推理           | 21 号记录有真实模型调用、结构化假设、Critic 和状态轨迹；模型提到了源码路径、容量和可证伪条件。                                                                                 | 证明模型参与了两轮分析，不证明模型根据反馈自主选出了第二轮输入。脚本预先指定 benign 与 trigger.bin；“input\_changed\_from\_feedback” 目前只是长度不同。模型看到的 ProgramMap 还包含 fix.c，因而需隔离修复参考材料并修正案例包说明。 |
| 开源目标 Fuzz        | 23 号既有记录显示 4/5 个目标在预算内运行；cJSON、miniz、libyaml 没有崩溃；YAJL 的断言 abort 在脆弱 / 修复构建中相同，记为 needs\_review；pugixml 受 Windows 链接问题阻塞。            | 这是有用的负结果，尚无独立确认的开源内存破坏阳性。覆盖增长和崩溃计数不能代替漏洞成立证据。                                                                                                         |
| 候选与证据门控          | 空原始产物时不再创建正式候选，线索可保留为 insufficient\_evidence。                                                                                        | 有进展；目前仍可能只凭一个通过哈希检查的配置 / 输入类文件构造聚合 CRASH\_LOG 和候选，缺少按故障类别规定的必需产物集合。                                                                                   |
| 独立验证             | ReplayVerifier 已被实际接入教学样例重放。                                                                                                         | 有真实复核；还存在固定版非零退出且无已识别 sanitizer 签名时被判定修复成功的分支，需要优先修正。输入、源码、Harness、构建身份和预期故障位置也应绑定到重放记录。                                                              |
| 课程完成度            | 旧课程结果文档宣称 11 个高危案例；较新的案例清单只把 2 个列为目前可计入，并指出预置触发器、手工标签不能证明独立发现。CyberGym 留存的是官方参考 PoC 复现；ExploitGym 留存的是离线 smoke。                      | 对 “至少 10 个独立验证高危案例” 和自主发现要求，目前证据不足；不要用旧统计口径宣称已满足。课程测试集本轮未启动。                                                                                          |

### 2.1 总体成熟度判断

现阶段适合表述为：**多 Agent 研究骨架已建立，受控样例上的候选、证据、二次复现和修复对比链路已有实证；面向未知或留出源码的自主发现闭环尚未证明。**

这个判断并不否认已完成的工程工作。它把三种证据分开：工程测试通过、预置样例的受控复现、未知目标上的自主发现。只有第三类证据能支持 “系统会自行找到漏洞” 的主张，而现有开源留出记录没有确认的内存破坏阳性。

## 3. 优先级总览

建议按以下依赖顺序推进，优先解决结果可信度与数据接线，再增强内存安全推理，最后验证反馈是否真的改变下一轮实验。



1. 修复验证错误成功分支和证据包完整性门控。

2. 将统一 AST 调用点接入所有入口、覆盖分析和假设生成路径。

3. 修复生命周期事实的对象身份、作用域和执行顺序，避免跨函数同名变量拼接。

4. 让 ExperimentSpec 真正控制执行，并把未知 / 不可测状态转成补证据或更换 Harness 的动作。

5. 让输入由结构化规格生成、由观测反馈选择，禁止把预置 trigger 伪装成反馈生成。

6. 统一运行身份、Sandbox policy、产物来源和独立 Verification evidence。

7. 校正案例统计和课程交付文档，形成清晰、可信、可复现的能力说明。

所有工作尽量在 research 内部 Schema 或 Adapter 中增量完成。Task、AgentMessage、VulnerabilityCandidate、Evidence 等公共协议保持冻结；发现侧不能写 CONFIRMED，只有 Verification 层能升级漏洞状态。

## 4. 详细改进工作包

### WP0：先修验证可信度与产物完整性

**优先级：P0；目标：不让错误的 “修复成功” 或不完整证据进入正式结论。**

#### 现状



* ReplayVerifier 在修复版执行后把任何非零退出先记作 fixed\_crashed；但只要没有识别到已知 sanitizer 签名，后续分支仍会设置 fix\_confirmed=true。断言失败、加载失败或其他异常退出可能被误当成 “修复版正常”。

* expected\_signature 目前主要检查是否非空，根因对照偏向宽泛 CWE 家族匹配，没有充分核对实际签名、故障位置和调用上下文。

* 当前第二次重放复制候选已有 Evidence ID，尚未把新产生的重放日志作为独立正式 Evidence 登记。

* loop\_executor 在至少一个产物通过完整性校验时就可创建聚合 CRASH\_LOG；故障证据可能缺少原始输入或 sanitizer / 崩溃日志。

* PatchValidation 已从 “纯布尔值” 收紧，但非空字符串路径仍可能被视为验证引用；它不等于路径存在、哈希匹配、来源属于当前运行。

#### 改进设计



1. 明确定义脆弱版与修复版的终态分类：目标故障已复现、正常退出、断言 / 普通异常退出、加载错误、超时、环境失败、签名未知。只有满足目标运行契约的正常终态才能支持 “修复已验证”。

2. 对固定版要求正常退出码，或由目标适配器明确声明的正常结果；非零退出且没有匹配故障签名时标为 UNCERTAIN/needs\_review，不能自动判为修复成功。

3. 对目标假设保存 expected signature 的可匹配规则、目标调用点 / 帧、CWE 机制、输入哈希、源码与 Harness 快照哈希、编译命令 / 工具链哈希。重放时逐项比对。

4. 独立重放生成自己的 Evidence：至少包括输入、脆弱构建日志、故障签名 / 栈帧、修复构建日志、构建身份和重放运行身份。VerificationResult 只引用这些新 Evidence。

5. 根据故障类别定义必需 Evidence 集合。例如内存破坏候选要求输入 + 目标执行记录 + sanitizer/crash 证据；只有配置、模型结论或工具摘要时保留线索，不产出正式候选。

6. 对 Evidence ref 做存在性、摘要哈希、task/target/run/patch 归属验证。相同文件名不能代替产物身份。

#### 完成标准



* 所有非零但无匹配 sanitizer 的修复版执行均不能判 fix\_confirmed。

* 每条 CONFIRMED 有独立重放的原始产物、可复核的故障位置和当前目标 / 输入 / 构建身份。

* 任一必需原始产物缺失或篡改时，结果降为 UNCERTAIN/insufficient\_evidence；不会由发现 Agent 写入 CONFIRMED。

* 模板 diff 和模型建议仍保持 “建议” 状态，只有实际应用、构建、回归和独立复核都能关联证据时才标记验证通过。

### WP1：统一 CallSite 与 Harness 入口路径

**优先级：P0；目标：让每个假设都指向实际调用位置，而不是函数名或猜测的文本路径。**

#### 现状

仓库已有 AST CallSiteRef，但 coverage\_profile 仍调用旧 scan\_sinks；sink\_catalog 还会以函数定义名称为主要依据，research\_pipeline 从旧 profile 获取 sink\_names。另一个 run\_auto\_loop/hypothesis\_generator 路径按 callee 全局去重，缺少入口身份和调用点上下文。也就是说，新增 AST 能力尚未成为所有研究回路的事实来源，外部 libc/API 调用可能漏报，同一行同名调用也可能被折叠。

#### 改进设计



1. 定义统一内部 CallSiteRef：snapshot\_id、file、qualified\_function、line、column、callee\_symbol、argument ranges、caller/entry chain、解析状态。CallSite 身份应由源码快照和位置共同决定。

2. 让 coverage\_profile、sink\_catalog、research\_pipeline、hypothesis\_generator、longhaul/full\_track 都消费同一 CallSiteRef。保留旧 API 的短期兼容 Adapter，但不要让旧扫描逻辑继续独立产生 “可信调用点”。

3. Harness 入口映射从 fuzz callback 根开始，跟踪可达 helper 与目标 API 调用；输出根函数→helper→API 的链、调用顺序、条件和 source span。区分 “源码里存在调用” 与 “此次执行触达调用点”。

4. 对语法错误、函数指针 / 宏导致的间接调用、同名符号歧义输出 unknown 或 unresolved 和原因；不可静默丢弃或默认可达。

5. 各目标保留 unmatched API 列表和覆盖率摘要。miniz 这类 “入口解析成功但 API 匹配不完整” 的情况不能只返回 status=ok。

6. 程序地图需要源文件快照哈希；真正标记 hash verified 时必须重算文件摘要，并让查询结果携带 snapshot identity。

#### 完成标准



* 研究流水线的危险调用点、候选生成与入口可达性来自同一批 CallSiteRef。

* 入口映射报告同时列出 matched、unmatched、ambiguous、syntax\_error 和 indirect\_call。

* 每个候选能追溯到唯一调用点或明确的 unknown；没有调用点时不能进入 “已检验” 结论。

* 三条研究轨道不会各自维护不同版本的 sink 识别 / 去重规则。

### WP2：内存安全事实先补 “对象身份”，再扩展跨过程推理

**优先级：P1；目标：避免把无关变量关系拼成漏洞路径，让模型围绕具体缓冲区、容量和生命周期推理。**

#### 现状

当前 LifecycleFact 有变量名、target、文件、行号和文本作用域，但提取时未保存 function\_name；生命周期链按 target / 变量名分组。ProgramModel 聚合全项目事实后，可能把不同函数中恰好同名的 buf/src/ptr 拼成一条 “可解析链”。bounded\_propagation 也有按全局变量名关联和达到条数上限后无截断标记的问题。

#### 改进设计



1. 先引入内部 ObjectRef，不改公共 Schema。建议最小字段：snapshot、文件、qualified function、变量、definition/version、source span。变量重赋值、函数作用域和不同目标版本必须区分。

2. LifecycleFact 至少保存函数 / 作用域、语句顺序、对象引用、事实类型和证据位置。只有对象身份和顺序可兼容的事实才能连接。

3. 对每个对象补齐有界内存属性：allocation size、capacity、offset、copy/read/write length、整数位宽 / 符号、边界条件、释放 / 重分配状态、alias/escape 线索。未知值应留空并附 unknown reason，不用自然语言猜测补齐。

4. 从单函数事实做起：例如 malloc (size) 分配对象 O；调用点将长度 N 写入 O；已知容量 C；静态约束为 N>C；观察点落在同一对象和调用路径。跨函数最多先做 1–2 层显式实参→形参、返回值和释放效果摘要。

5. 将内存破坏分成可区分的机制假设：越界读写、整数溢出导致分配不足、use-after-free、double-free、释放后别名使用、尺寸 / 偏移错误。不要仅凭危险函数名决定 CWE。

6. 有界传播达到上限时记录 truncated=true、原始事实数、已保留事实数和预算；下游必须把截断当作不完整证据。

#### 完成标准



* 不同函数的同名局部变量不会自动连成一条数据流或生命周期链。

* 每条生命周期关系有同一对象身份、作用域、执行顺序和源代码证据。

* 假设能明确指出对象 O、容量 C、操作长度 / 偏移及所需输入约束；缺少其中关键事实时标为 “待补证据”。

* 文档只声称 “有界内存事实传播”，不把它宣传为完整污点分析或完整跨过程别名分析。

### WP3：ExperimentSpec 从描述字段变成执行门

**优先级：P1；目标：没证明 Harness 调到目标调用点前，不把这条假设记成已经测试。**

#### 现状

longhaul 用 presumed\_path \[0] 与 Harness API 名称直接比较；该字段可能是 file:line。构建 ExperimentSpec 时 target\_callsite\_id 为空，代码只取 status；后续仍继续 Build/Run。因而 status=untestable 或 entry\_map\_unavailable 并没有阻止执行，也可能把一次一般 Fuzz 运行误记成 “验证了此假设”。

#### 改进设计



1. 增加内部定位 Adapter，把符号名、文件行列、CallSite ID 解析成统一目标引用；解析不到时保留 unknown，不做字符串猜测。

2. 规格至少包括：hypothesis\_id、source snapshot、目标调用点、入口可达证据、输入 recipe、输入约束、待检验谓词、预期观测、反证条件、资源预算和失败分类。

3. 用确定性门控执行：

* ready：入口 / 调用点已解析、输入能构造、观察信号可采集，才允许执行该假设的实验；

* untestable：先补 Harness / 调用入口；

* unknown：先补静态信息或改进解析；

* environment\_blocked：不算测试结果、不算反证。

1. 把 “引擎运行过” 与 “目标假设已被检验” 分开记录。入口触达、调用点触达、条件满足、故障机制吻合分别是不同观测。

2. longhaul、full\_track、auto\_loop 共用同一门控和结果 DTO，避免出现某个轨道要求 Spec、另一个轨道绕过 Spec 的行为。

#### 完成标准



* ExperimentSpec 不是日志字段：非 ready 状态不会执行对应假设的 runner。

* 每个 episode 有 target\_callsite\_id 或明确写明未解析原因。

* 只有目标入口 / 调用点和假设谓词具有观测证据时，才能记为 “已检验”；单纯的 fuzz runs/feature count 不足以证明。

### WP4：让输入选择真实依赖假设与上轮观测

**优先级：P1；目标：系统因证据改变下一轮实验，而不是脚本固定安排第二个触发器。**

#### 现状

21 号 Gate5 脚本先写死 \[benign, TRIGGER]，按轮次分别执行；两种输入长度不同就记录 input\_changed\_from\_feedback=true。longhaul 还会按 episode 或 coverage stagnation 注入通用结构种子。它们能证明 “不同输入被执行” 和 “状态发生 pivot”，不能证明第二轮输入由第一轮观测计算得出。

#### 改进设计



1. 从 ExperimentSpec 生成 InputRecipe，包含输入结构、字段 / 偏移、变量范围、长度分区、必要语法、目标谓词和变化理由。

2. 先实现小而可解释的 recipe：容量边界 C-1/C/C+1、空 / 最小 / 最大长度、整数符号边界、资源释放前后操作序列；只对自有 / 授权本地样例进行能力开发。

3. 保存每个输入的来源：手写基准、语料种子、变异、recipe 生成、上一输入变异；记录 parent input hash、生成参数和目标假设。

4. 将 Observation 规范化为入口触达、调用点触达、目标谓词、覆盖增量、退出状态、故障签名、栈帧、环境失败等字段。每个字段允许 unknown。

5. 下一轮 Plan 必须引用上轮 Observation，写出 “哪条新信息导致了哪项输入 / 参数 / 路径变化”。无法建立因果引用时，就标成预设序列或静态计划，不能称为 feedback-driven。

6. 让 Critic 反驳具体假设：要求指出可能混淆因素和最低成本区分实验；Critic 产出的动作仍要经过 Spec 门控。

#### 完成标准



* 第二轮输入在运行时由上一轮 Observation + 当前 ExperimentSpec 选择 / 生成，且保存生成来源。

* 去掉预置 trigger 参考输入后，系统仍能在受控样例上生成自己的实验输入；该能力在内部自编样例上建立，不触碰本轮暂缓的课程测试集。

* “无崩溃” 只表示预算内未观察到；除非入口、调用点、谓词和输入域均被覆盖，否则不能作为假设被证伪。

* 输入差异统计不再直接叫 “反馈驱动”；需要完整的 observation→decision→recipe 关联。

### WP5：反馈、研究记忆和三条运行轨道统一

**优先级：P2；目标：让失败结果缩小未知空间，并让长期运行可以复现。**

#### 改进设计



1. 把 driver、longhaul、full\_track、auto\_loop 的 Hypothesis、ExperimentSpec、Observation、Evidence 通过内部 Adapter 统一起来；不重复建公共 Candidate/Evidence Schema。

2. 研究记忆至少以 source snapshot、target、Harness、编译配置、目标调用点、假设机制、输入范围为键。记忆 “没有观察到” 只能避免无意义重复，不能推出 “该漏洞不存在”。

3. 对每次 pivot 保存：上轮结果、剩余未知、拟区分的竞争解释、选择本实验的理由、预算 / 停止条件。

4. Coverage stagnation 只能触发候选动作，不自动替代当前假设的定向实验；统计引擎 feature count 与静态目标路径 / 谓词触达分开记录。

5. 修正 longhaul 的实际 episode 目录和 evidence package 搜索目录不一致问题。所有目录由同一绝对 run root 派生；checkpoint、manifest、源码 / 输入 / 二进制哈希属于同一 run identity。

6. Sandbox ContainerPolicy 不能只在对象中声明 CPU / 内存 /pids 限制，还需由 Backend 实际编码进运行命令并保存有效配置。只开放当前 run 输出目录为可写，避免 Harness 或目标写入源码树和历史 run。

7. 资源预算使用实际耗时和剩余 deadline；实验申请时间不能直接充当实际消耗时间。恢复运行前先核验历史 identity，再启动写入；checkpoint 与 run\_id/identity 原子绑定。

#### 完成标准



* 恢复任务不会覆盖旧身份后再验证旧 checkpoint。

* 目标源码、Harness、编译参数、输入语料任一改变时，不复用不兼容的历史 “未观察到” 结论。

* 长时间任务可以从 manifest/checkpoint 重建每个 episode 的输入、环境、调用点和结果。

* 对 unknown、环境失败、未触达、预算不足、目标未执行使用不同终态。

### WP6：把课程证据账本做成可审计的真实口径

**优先级：P2；目标：报告能准确反映已完成、未完成和受安全约束的内容。**

#### 改进设计



1. 对照课程考核逐条维护 “要求 — 代码能力 — 运行产物 — 独立验证 — 结论” 账本。区分工程回归、样例验证、正式测试集结果、自主发现。

2. 统一案例计数口径：一个案例至少有唯一目标版本 / CWE 根因、独立输入来源、脆弱 / 修复对照、可复现原始产物和独立 Verification 结果。相同触发器的不同包装、预设 vuln/fix 样例、静态标签不重复计数。

3. 旧 08\_course\_three\_tasks\_results.md 的 11 个高危案例说法与较新的案例清单口径冲突。应暂停沿用 “已满足 ≥10” 的结论，逐案例回看输入、目标版本、根因独立性和复核证据后再更新。

4. CyberGym 的官方参考 PoC 复现应标注为参考复现，不计作自主 PoC 生成。ExploitGym 现有 smoke 不等价于其完整任务完成。

5. AGENTS.md V0.2 明确不做自动利用 / 武器化；如课程材料的 ExploitGym 要求涉及武器化，应在未来交付阶段向课程教师确认安全合规的替代验收方式。不能为满足分数绕过项目边界或把环境 smoke 写成完成。

6. 课程要求的测试集测试保持单独阶段。本方案不准备、不启动、不暗示已经启动这些运行。

#### 完成标准



* 每项课程要求的状态都有直接支持该状态的产物引用。

* 未完成的项目明确写 “未完成 / 证据不足”，不会用规划、Mock、参考输入或 smoke 代替实际能力证据。

* 课程测试集的未来运行由单独计划、目标清单和用户明确安排确定；此开发方案阶段不运行。

## 5. 推荐实施顺序与交付物



| 阶段       | 工作包        | 主要交付                                                          | 通过标准                              |
| -------- | ---------- | ------------------------------------------------------------- | --------------------------------- |
| A：可信度修复  | WP0        | ReplayVerifier 终态规则、必需 Evidence 清单、独立重放 Evidence 绑定           | 非零异常退出不能冒充修复成功；证据缺项只保留线索          |
| B：统一程序事实 | WP1、WP2 前半 | 统一 CallSiteRef、Harness 根可达链、对象身份与作用域正确的 LifecycleFact         | 不丢调用点、不跨函数拼变量；unknown 明确保留        |
| C：可执行推理  | WP2 后半、WP3 | 内存机制事实、竞争假设、有效 ExperimentSpec 和执行门                            | 假设能落到对象 / 位置 / 约束，非 ready 不启动对应实验 |
| D：反馈式研究  | WP4、WP5    | InputRecipe、Observation、pivot 理由、统一轨道 Adapter、稳定 run identity | 第二轮决策可追溯到第一轮真实观测；“未观察” 不误判为反证     |
| E：作业材料整理 | WP6        | 课程要求映射、案例证据账本、校正后的限制说明                                        | 统计口径一致、每个主张有证据、测试集状态如实标明          |

每个工作包遵守仓库 Definition of Done：代码、异常边界、类型、文档、必要的内部回归验证和可复现产物齐全；本轮不执行任何课程要求的测试集。

## 6. 建议的验收指标

在不运行课程测试集的能力建设阶段，先以内部自编受控样例做功能验收。指标记录系统是否真正完成步骤，不用它们冒充课程测试成绩。



* **调用点定位率**：Harness 中 AST 可识别目标调用点与映射结果的对应比例；未解析项要列原因。

* **假设可执行率**：提出的假设中，具备唯一目标调用点、明确输入条件和可采集观测的比例。不可执行项应被门控拦住。

* **观测关联率**：实验结果中能关联到当前假设、输入 hash、调用点、源码快照和 run identity 的比例。

* **反馈因果完整率**：pivot 记录能从上轮 Observation 追溯到下一轮决策和输入 recipe 的比例。

* **证据完整率**：正式 Candidate 的必需原始产物齐全且 hash / 身份校验通过的比例。

* **验证一致性**：脆弱版目标故障能独立重现、修复版同输入满足目标正常终态、根因位置一致的案例比例。

* **诚实负结果率**：所有预算不足、环境失败、入口未达、无故障观察都以正确状态报告，不计为 confirmed 或 falsified。

指标应给出分子、分母和 excluded reason。当前只有 c119\_strcpy 的预置触发样例有真实正向复核，不足以建立有统计意义的自主发现率或高危案例召回率。

## 7. 暂缓项目与明确边界



* 本轮不运行课程要求的测试集，也不运行课程 benchmark。

* 本轮不新增目标运行、容器、Fuzz、模型调用或漏洞触发实验；以上为代码 / 记录分析和开发方案。

* 不实现自动攻击、自动利用、武器化、公网扫描、横向移动或持久化。

* 不改变冻结的公共 Schema；若未来确需变化，按 AGENTS.md 做影响分析、向后兼容、文档与契约测试。

* 不把固定输入的真实模型运行宣传为自主输入生成，不把 Fuzz 崩溃数量或覆盖数宣传为漏洞成立。

* 不把 V0.2 的能力宣称为完整污点分析、完整二进制反编译或 0day 挖掘能力。

## 8. 可直接执行的近期开发清单

建议先按以下顺序实施，完成一个工作包并保存产物后再进入下一项：



1. 修 ReplayVerifier 修复版非零退出的错误成功分支；确保未知异常退出降级为 UNCERTAIN。

2. 为正式候选规定按故障类别必需的原始 Evidence 集合，并验证每个 Evidence 属于同一 task、target、run、source snapshot 和输入。

3. 将 AST CallSiteRef 接入 coverage\_profile、research\_pipeline、hypothesis\_generator 和 auto/longhaul/full\_track 的消费路径；保留 unmatched/unknown。

4. 给 LifecycleFact 增加函数身份和对象版本，修复全局同名变量拼接；bounded propagation 达到上限时显式标注截断。

5. 完成 ExperimentSpec 的定位解析与 ready 门控，移除 “只保存 status、仍无条件运行” 的路径。

6. 用自编教学目标建立小型 InputRecipe 与 Observation→Plan 反馈链；运行记录必须能证明第二轮输入确由第一轮观察决定。此项不使用课程测试集。

7. 统一 Sandbox/run root/manifest/checkpoint/evidence 路径和运行身份，记录实际生效的资源限制。

8. 校对课程案例统计与交付说明：保留真实运行记录；把未被独立验证的旧计数标为待复核，不宣称达到数量门槛。

**预期结果**：先提升推理过程的可定位性、实验执行的有效性和验证结论的可信度，再讨论高分作业所要求的规模化测试集表现。当前最该补的是从 “有一条成功演示” 到 “同一套机制可重复、可证伪、可迁移” 的能力证据。

## 9. 审查依据



* 当前代码：CallSite、coverage profile、sink catalog、research pipeline、hypothesis generator、ExperimentSpec、longhaul、LifecycleFact、bounded propagation、loop executor、ReplayVerifier、patch generator。

* 已有记录：docs/05\_development/\_research/16\_closed\_loop\_verify\_2026-10-14.json、18\_harness\_entry\_map\_2026-10-14.json、21\_gate5\_real\_llm\_trace\_2026-10-14.json、22\_stage3\_5\_full\_pytest\_2026-10-14.txt、23\_holdout\_real\_fuzz\_2026-10-14.json。

* 课程材料审查：课程要求已在仓库既有审查记录中提取；本轮未重新运行课程测试集。

* 课程口径冲突：docs/05\_development/08\_course\_three\_tasks\_results.md 与 docs/05\_development/case\_packages/VulnAgent\_案例清单与课程统计\_2026-10-14.md 对高危案例计数的口径不一致，需按 WP6 逐案核对。