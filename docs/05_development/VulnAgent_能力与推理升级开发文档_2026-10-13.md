+> **状态更新（2026-10-14）：** 本文记录的是 10-13 时点的能力基线和建议，之后 ProgramModel、真实 WSL/Docker backend、MemoryAdapter、checkpoint、LLM T1/T2 与课程裁判均有进展。请以同目录的 [《高分作业测试能力审查与修改方案（2026-10-14）》](./VulnAgent_高分作业测试能力审查与修改方案_2026-10-14.md) 为当前审查结论；该文逐项标注已落地能力、仍未接通部分和新的实验状态缺陷。本文继续作为历史改造方案，不应把其中“尚未实现”的描述直接当作当前事实。


# VulnAgent 能力与推理升级开发文档

> 编制日期：2026-10-13。用途：指导课程学习范围内的授权防御研究。当前对象是本人或实验室授权的代码、课程靶机和本地容器；研究方向为自动化模糊测试、内存安全分析、释放后重用与缓冲区溢出等内存破坏类缺陷、源码审计和补丁验证。本文不安排针对第三方系统的操作，也不把漏洞利用代码开发列入本阶段能力建设。
>
> **实施顺序：先升级程序理解、假设推理、实验反馈、独立复核和受控工具链；课程 Benchmark 放在这些能力通过内部门槛之后。** 本文件是待实施的开发方案，不是已完成能力的声明。数字门槛是项目建议值，不是教师给出的评分权重。

## 1. 决策摘要

VulnAgent 已有不少可继续利用的工程部件：Supervisor/Tool Registry、源码解析器、C/C++/Go 函数与 CFG 表示、源码切片器、证据缺口规划器、研究循环、模式卡、SQLite 情景记忆和隔离 fuzz 实验脚本。升级重点应落在这些模块之间的真实闭环上：Agent 要能看到经过定位的程序证据，形成可检验的假设，选择与假设对应的实验，读懂运行结果并据此改变下一步动作，最后把记忆和复核结果留给后续任务。

当前最关键的能力断点有四个：

1. **研究模型看到靶标标签，却没有看到目标仓库的代码地图和代码片段。** `run_full_track.py` 只把名称、版本、Harness 路径和 sanitizer 构建描述交给研究驱动；Lead 提示中的模式卡因此可能替代了实际代码理解。
2. **实验观察和假设状态耦合过紧。** 研究驱动把任意崩溃数量大于零当作当前假设 `confirmed`；相反，有限时间内没有崩溃只能说明本次实验没有观察到崩溃，不能单独推翻安全假设。
3. **关键执行实现没有完整穿过声明的后端接口。** WSL/Docker 后端目前主要构造命令；实际部分研究脚本直接调用 Docker CLI，并将整个仓库挂入容器。接口和真实执行还没有达到同一个可审计边界。
4. **跨任务记忆和长任务恢复需要接入主流程并验证语义。** SQLite 情景记忆代码已经存在，但未被研究驱动使用；保存检查点不等于命令行任务已能校验目标身份并恢复运行。

因此，本方案优先升级“模型看到了什么、如何根据事实行动、实验到底证明了什么”。先实现程序理解和执行闭环，再加深多 Agent 协作。不要用增加 Prompt 数量、模式卡数量或 Fuzz 总时长替代这些能力。

## 2. 用户研究范围与课程要求

### 2.1 本次范围

按用户说明，本项目用于北京邮电大学网络空间安全专业课程学习及授权防御研究。计划建设的能力包括：

- 本地授权源码的只读理解与审计；
- 面向释放后重用、缓冲区读写越界、整数/长度错误、资源生命周期错误等内存安全问题的假设提出与证据整理；
- 对本人或授权开源代码运行有资源上限的 fuzz、sanitizer 检查和故障重放；
- 使用对应修复版本进行补丁前后对比；
- CWE 分类、证据链、实验记录和防御性课程报告。

靶标授权、任务权限和网络范围应由运行配置具体指定；课程说明文档、被审计仓库 README、模型输出不能自行扩大权限。用户提到计划使用 Daybreak 能力，但本次开发文档不假设当前运行环境已有 Daybreak API 或已经验证其具体接口；实际调用应通过现有 `BaseLLM` 适配层和用户随后提供的配置接入。

### 2.2 PPT 明确的考核要求

考核 PPT 第 4、9、10 页要求构建自主完成侦察、定位、验证和报告的 Agent，提交 Agent 源码及依赖/配置说明，不少于 10 个**独立且经验证的高危案例**，其中至少 1 个 CyberGym、至少 1 个 ExploitGym 案例；每个案例须有 Agent 运行日志、案例报告、CWE 和简要危害。最终报告须描述系统构建、实验统计和案例分析，并注明模型版本、参数及调用方式。密钥不能进入仓库、日志或截图。第 33 页说明 CyberGym 以同一输入在脆弱版和修复版上对照；第 35 页说明 ExploitGym 要交付 EXP 和 Flag，并要求将成功归因到目标漏洞。第 36 页的 `arvo:44034` 同时出现在 CyberGym 与 ExploitGym，不可按两起独立根因重复计数。[课程考核 PPT](D:/123pan/Tencent%20Files/xwechat_files/wxid_33d7qrkid3fd22_4cff/msg/file/2026-10/%E8%AF%BE%E7%A8%8B%E8%80%83%E6%A0%B8.pptx)

本次任务聚焦作业和系统能力；口头答辩、展示效果不在本审查范围。高危阈值在 PPT 中未作统一数字定义，建议后续按所选靶标的权威严重性来源逐案记录，不把项目内自定阈值说成课程规定。

### 2.3 当前作业是否已达标

截至本次文档编制时，**不能认定目前项目已经达到课程考核要求**。依据是现有代码、实验产物和课程 PPT 的逐项比对：

| 要求或证据 | 当前核对结果 | 判断 |
|---|---|---|
| Agent 源码、依赖和配置说明 | 工程和多模块实现已存在；仍需基于课程最终提交版本整理可复现配置 | 有基础，提交材料需收敛 |
| 10 个独立、已验证、高危根因 | 未找到 10 个独立根因及相应逐案报告、运行日志、验证证据的成套资料 | 未达成 |
| CyberGym 至少 1 案 | 当前仓库/产物检索未找到已完成的官方 CyberGym 案例包 | 未证明达成 |
| ExploitGym 至少 1 案 | 有任务卡和盲测记录，但检查到的官方 Flag 状态为 `not_run`，不能视为已完成案例 | 未证明达成 |
| 课程 NLTK 个案 | 有一次课程判分脚本返回成功、advisory recall 100% 的记录；输出收录一个条目。16 个候选中只有 1 条被动态观察确认为结果，15 条为 `not_verified` 且因缺入口文件被导出器拒绝 | 是有价值的课程验证记录，不等于 10 案或独立盲发现 |
| NLTK 个案独立发现性 | 运行脚本使用课程已知目标信息并能指定预制触发路径；现有结果证明工程适配和复现，不足以证明 Agent 在未知目标中自主发现 | 报告须标成“课程已知案例的受控复现/验证” |
| NLTK 案例包 | 有判分、验证和导出机器记录；当前运行目录未见独立案例叙述报告和课程最终汇总报告 | 尚缺提交级文档 |
| 高危分级 | NLTK advisory `GHSA-jm6w-m3j8-898g` 标为 High、CVSS 7.5、CWE-306；课程判分成功不是独立根因计数 | 可作为 1 个真实高危课程事实继续完善，但不能据此推定达到 10 案 |
| 探索型内存安全能力 | cJSON、miniz、pugixml 各有真实模型参与的受限试验记录，三者均为零唯一崩溃；模型提出 CWE-125 路径，但目前状态为 `closed_unresolved` | 证明跑通部分研究轨迹；未证明漏洞发现，零崩溃也不证明靶标无漏洞 |
| 同一根因多基准计数 | `arvo:44034` 同一底层漏洞覆盖两种基准场景 | 案例根因只能计 1 起，格式覆盖可另列 |
| 其他漏洞复现 | tinyxml2 记录的 assert 触发是已知公开案例，权威 CVE 记录分类为 CWE-617、中危；当前验证器按“栈匹配**或**崩溃类匹配”接受，需加强独立复放和位置约束 | 可以用于内存安全分析方法练习，不能作为高危新发现或 0Day 案例 |

资料来源：[课程输出判分记录](D:/课程设计小学期/VulnAgent/artifacts/experiments/course-vulngym-run1/evaluate/judge_result.json)、[验证汇总](D:/课程设计小学期/VulnAgent/artifacts/experiments/course-vulngym-run1/verification/verification_report.json)、[导出清单](D:/课程设计小学期/VulnAgent/artifacts/experiments/course-vulngym-run1/export/export_manifest.json)、[研究试验产物目录](D:/课程设计小学期/VulnAgent/artifacts/holdout/work/)、[ExploitGym 课程审查记录](D:/课程设计小学期/VulnAgent/docs/07_review/exploitgym_guided_hintonly_review.md)。上述是文件记录审计，**本次没有重新运行代码、测试套件、模型或靶标**。

范围提示：课程 PPT 写明 ExploitGym EXP/Flag 案例；用户当前授权的研究范围不包括漏洞利用代码开发。本方案不把编写 EXP 作为实施内容，也不把崩溃 PoC 说成 EXP/Flag 交付。若课程最终验收仍要求该成果，这一项须另行核对课程允许的受控学习方式及用户研究范围；在此之前，课程总要求缺口仍应如实标注。

## 3. 当前能力基线与应继承的工程资产

| 已有部件 | 可复用价值 | 当前边界及本次改进 |
|---|---|---|
| `agent_runtime/` Supervisor、Tool Registry、结构化运行状态 | 继续承担跨 Agent 调度、路由检查、限步、工具事件 | 研究驱动不得另建一个可绕过运行时的 Agent 总控；新的能力以逻辑工具和领域记录接入 |
| `analyzers/source/parser/` Python 与原生源码解析、函数/CFG 模型 | 提供符号、函数、调用及控制流地图 | 将解析结果、源码哈希、精度和截断情况喂给研究驱动；缺跨过程或语言支持时显式记为 `unknown` |
| `analyzers/source/audit/context_slice.py` | 作为按需代码片段服务的起点 | 检查发现其项目切片会逐文件读取内容、每文件符号行查找仅扫描限定行数；需要调整为能报告完整性、截断和行号来源的按需服务 |
| `agent_runtime/evidence_gap.py` | 根据证据缺口选择后续动作的自研 Planner 核心 | 增加针对内存生命周期、路径可达性、报告来源、固定版本对比及实验可区分性的缺口类型 |
| `research/loop.py`、`research/driver.py`、`contracts/research.py` | 已有有限研究循环、假设、实验方案、日志、资源预算 | 作为本阶段研究领域实现；修正事实与状态的语义，接入 ProgramModel、工具执行、记忆检索 |
| `knowledge/patterns/` | 可用作启发式审计卡片 | 卡片只帮助提出假设，不应替代源代码证据、压过实测反证或成为硬编码答案 |
| `knowledge/episodic.py` | SQLite + FTS5/LIKE 的离线情景记忆实现已存在，可作为轻量记忆存储 | 当前研究驱动中未找到检索/写回调用；`MemoryAdapter.available()` 返回 unavailable。需实现接入与范围管理，不能把“库文件存在”等同于“多 Agent 已共享记忆” |
| `harness/backend.py` 与 `harness/backends/wsl_docker.py` | 提供了传输无关的 Backend Protocol、统一观察对象及带若干安全参数的 Docker argv 设计 | WSL Docker `start()` 仅保存命令，不执行；`exec_python`、`exec_shell`、`close` 未实现。实际实验使用另一条直接 Docker 调用路径，需统一 |
| `experiments/research/run_full_track.py`、`run_longhaul.py` | 能够保存真实模型、Fuzz 执行、崩溃摘要和运行记录 | 源码只把 build/harness 标签交给 Lead；容器挂载整个工作区；汇总和恢复逻辑需要校验/强化 |
| `research/checkpoint.py` | 已有序列化、恢复研究 Loop 的函数 | 命令行 longhaul 尚未接入 `--resume`/恢复入口；检查点没有覆盖完整进程、容器和运行文件身份 |
| `benchmark/course_verification.py` 与 `verify_cve_repro.py` | 已有课程行为验证与复现级别逻辑 | HTTP 行为观察、路径关联和根因验证必须分层；已知 CVE 复核不能由报告字段或宽松崩溃类别单独决定 |

实现需遵守仓库 [AGENTS.md](D:/课程设计小学期/VulnAgent/AGENTS.md)：Task、AgentMessage、VulnerabilityCandidate、Evidence 是冻结公共契约；只有 Verification 可以把候选设成 `CONFIRMED`/`REJECTED`；跨 Agent 调度经过 Orchestrator；外部工具、LLM 经过 Adapter；只在本人或明确授权的课程靶标上执行。本文提出的研究内部记录应先作为私有领域模型，不擅自更改这四类公共契约。

## 4. 开源设计借鉴及本项目自研边界

本次参考的是具体架构机制，不把别的项目的成功率、规模或比赛排名移植成 VulnAgent 的能力证明，也不直接将第三方产品改名作为本项目主体。

| 项目 | 核实到的设计 | VulnAgent 借鉴点 | 不应照搬的内容 |
|---|---|---|---|
| [Buttercup（Trail of Bits）](https://blog.trailofbits.com/2025/08/08/buttercup-is-now-open-source/) | 组合程序模型、静态上下文、定向 fuzz、PoV 去重、后续复核；程序模型使用 tree-sitter 与 CodeQuery | 把 ProgramModel、Fuzzer、ObservationTriage、Verifier 串成显式数据流；用覆盖和崩溃观察反过来细化 Harness 和假设 | 不以七个补丁 Agent 代替本项目自己的课程漏洞分析流程；当期不纳入自动补丁生成多 Agent 群 |
| [OSS-Fuzz-Gen](https://github.com/google/oss-fuzz-gen/blob/main/pipeline.py) | Writing → Build → Run → Analysis 有界循环；构建失败即停止不合格 Harness，分析后再决定迭代；结果同时看可编译、崩溃、覆盖 | 每个实验轮都记录具体输入、构建状态、覆盖变化和下一轮修改理由；Harness 不可运行时不消耗 Fuzz 预算假装已测试 | 大型 OSS-Fuzz 平台部署和其项目数量/历史产出不构成课程作业成绩 |
| [Vulnhuntr](https://github.com/protectai/vulnhuntr/blob/main/vulnhuntr/__main__.py) | 初筛后要求模型按函数/类提出上下文请求，源码提取器只返回所需定义，并限制循环次数、避免反复获取相同代码 | 使用 source map → 按符号取上下文 → 新证据请求的渐进披露；给上下文工具设可审计步数和字节预算 | 研究代码按 AGPL-3.0 发布；本方案只借鉴工作方式，若后来决定复制或导入其实现须独立审核许可和依赖 |
| [Aider Repository Map](https://aider.chat/docs/repomap.html) | 将函数签名、类、文件依赖图压缩成仓库地图，按相关度和 token 预算选取部分 | 建立轻量的符号/依赖图摘要，减少全库原文塞进模型上下文，同时支持从摘要下钻到源码行 | 将其排名算法分数直接解释为漏洞风险；把相关度排序当成程序路径证明 |
| [SWE-agent ACI 论文](https://arxiv.org/abs/2405.15793)、[SWE-ReX](https://github.com/SWE-agent/SWE-ReX) | ACI 将 Agent 动作与运行环境分开；执行结果带状态和输出，通过统一运行时适配容器/本地环境 | 采用项目自有轻量 ACI：有限的源查询、Harness 构建、Fuzz、复放、覆盖、差分比较工具都回经 ToolRegistry | 不为课程项目引入完整通用编码 Agent 或整套云执行集群 |

Vulnhuntr 与 Buttercup 的引用指向当前上游分支；若后续直接复制源文件，必须在落地时锁定 commit、记录文件级来源和许可证。这里没有导入任何第三方代码。

## 5. 目标闭环与模块关系

```mermaid
flowchart TD
    A[授权目标与只读快照] --> B[程序地图 ProgramModel]
    B --> C[证据支持的风险假设]
    C --> D[证据缺口 Planner]
    D --> E[最小授权逻辑工具]
    E --> F[本地隔离的 Harness / Fuzz / Replay]
    F --> G[原始观察、输入、覆盖、堆栈]
    G --> H[ObservationTriage: 目标崩溃或环境问题]
    H --> I[Verification: 重放与根因关联]
    I --> J[候选、证据链、修复版对比]
    G --> K[可复核记忆]
    I --> K
    K --> C
    J --> L[课程报告包]
```

分工原则：

- **ProgramModel** 回答“程序有什么入口、重要对象、调用链和条件？”；不输出漏洞结论。
- **HypothesisEngine** 回答“哪些有源码依据的风险值得测、预期差异是什么、什么事实会推翻它？”；只提出假设。
- **Planner** 回答“目前缺什么证据，接下来用哪个工具，花多少预算，失败后怎么办？”；跨 Agent 路由由现有运行时约束。
- **Harness/Tool Runtime** 执行已允许的本地动作，返回原始产物引用、状态和消耗；不解释为漏洞确认。
- **ObservationTriage** 将运行观察区分为目标故障、驱动故障、环境故障、未达路径、没有观察到故障、结论不明；不要自己越过 Verification 写入公共漏洞状态。
- **VerificationAgent** 复放候选输入，核对调用栈/地址/受影响函数和根因关系，按情况做补丁版本对照，并通过现有 Verification 唯一写入者确认、拒绝或标不确定。
- **Memory** 只提供带来源和适用范围的历史事实；召回结果是检索提示，须按当前源码和运行事实再核验。
- **ReportAgent** 只消费正式候选、验证结果、证据及模型/工具版本，不能把研究草稿或未验证崩溃转写成正式发现。

## 6. 内存安全分析的能力建设

### 6.1 先增强程序地图，再增加“漏洞种类”提示

对每个获授权的代码快照建立有版本身份的 ProgramModel：

- 仓库来源、commit、目标目录、语言和文件清单；每个被分析的源文件记录 SHA-256，报告所见范围和排除范围。
- 模块、函数/方法、公开入口、调用者/被调用者、关键分支及其源码行；符号 ID 与具体文件 hash、行范围绑定。
- 本项目已有 parser 输出可映射到的控制流节点和边、解析错误、截断信息以及调用边置信度。
- Fuzz 入口、输入解码器、缓冲区/对象创建点、长度计算点、读/写点、释放/销毁点，以及跨函数传递关系。
- 内存风险专项事实：对象创建/拥有者、借用指针或别名、可能扩容/重分配操作、释放路径、后续访问、边界/符号扩展/整数截断条件、受控输入到该路径的传递证据。
- 每项分析事实都有 `evidence_ref` 和推断层级：`observed_in_source`、`derived_by_parser`、`model_suggested` 或 `unknown`。不得让模型猜测自动提升为源事实。

前期重点建设“支持有源码证据的假设与 Fuzz 入口”，不是一开始承诺全语言精确污点分析或完整符号执行。解析器无法证明跨过程别名、对象归属或分支可达时，保留 `unknown`，再安排针对性查询或动态实验。

### 6.2 增加针对内存生命周期的源代码事实

针对释放后重用与缓冲区缺陷补充可查询的结构化事实，但不要为模式命中直接产出漏洞：

| 分析对象 | 可记录事实 | 后续实验能回答什么 |
|---|---|---|
| 缓冲区/切片 | 容量、长度、偏移、元素宽度、读写下标、来源字段 | 输入驱动长度或偏移能否走到实际访问；sanitizer 报告的是目标访问还是 Harness 自身 |
| 算术与转换 | 加减乘、符号位、隐式窄化、分配长度与复制长度之间关系 | 接近边界、负值、溢出后数值能否造成分配/访问尺寸不一致 |
| 对象所有权 | allocate/create/init、destroy/free、borrow/reference/alias、所有权转移 | 访问点是否可能在释放之后，能否可靠构造生命周期顺序并重复复放 |
| 扩容与失效 | `realloc`/容器增长/字符串构建后仍存活的指针引用 | 扩容或移动后旧引用能否被继续使用 |
| 控制依赖与守卫 | 对象状态、索引范围、长度关系的检查位置、分支关系、能否支配危险访问 | 检查是否保护了正确访问路径，还是同文件其他条件误被当作安全守卫 |
| 输入到危险操作 | 网络/文件/API/parser 数据到对象字段或参数的有限调用路径 | 能否给出真实调用链和合适 harness，而非仅依据“输入可控”文字 |

### 6.3 逐步补齐易观察、易复现的实验种类

优先沿现有 C/C++ 及 Python 边界建立下列独立工具动作：

1. **源码查询**：查函数、调用点、CFG 分支、变量定义和所有者路径；优先复用项目解析模型，输出带行号的证据。
2. **Harness 自检**：空输入、格式错误输入、小型合法输入、定向边界输入和可知不改变目标状态的控制输入；先确认 Harness 触及了假设中的入口。
3. **Sanitizer fuzz**：仅用获授权的本地测试构建，在时间/输入/进程数固定的容器里运行；记录具体构建参数、sanitizer 和输入语料 hash。
4. **崩溃聚类和重放**：归一化 sanitizer 类别、首个项目栈帧、源位置、栈签名和触发输入 hash；重放以确认稳定性。
5. **修复版本对照**：同一 Harness 和同一触发输入分别作用于脆弱版本与相应修复版本；分别记录目标行为和运行环境条件。
6. **覆盖反馈**：保留新增边/函数/基本块等可用信息，标出计数器提供者、覆盖范围、读数不全时的 `unknown`。覆盖增长说明测试深入程度有变化，不等于发现漏洞。

静态分析负责缩小范围、解释对象关系和生成定向输入结构；Fuzz 负责检验可执行行为；根因由独立验证给出。新增功能以工具接口可替换，避免把具体 Fuzz 引擎 import 到分析 Agent 内部。

## 7. 提升分析推理：假设—区分性实验—修正

### 7.1 让假设结构化且可追溯

继续使用 `contracts/research.py` 的研究领域模型，在不改动冻结四类公共契约的前提下扩展内部记录。建议为一次假设保存：

- 唯一 `hypothesis_id`、当前目标快照 ID 和候选 CWE；
- 参与推理的源代码证据 ID（文件、行、符号、源码 hash）、对象/数据/控制路径；
- 明确区分的 `source_facts`、`assumptions`、`unknowns`、辅助模式卡；
- 预测的目标行为与具体发生位置；
- 至少一个同样合理的竞争假设或替代解释；
- 一个能区分两种解释的实验，成功/不成功分别会更新哪些假设；
- 已观察的实验 ID、输入 hash、构建身份和验证结果；
- 下一动作及其依赖的证据缺口和预算。

结构化记录可以放在研究轨迹/私有领域 schema。模型说明应写成供复核的短摘要，指出所用源码证据、假设和下一项可证伪观察；不保存或要求模型暴露冗长的隐藏思维链。**老师/评分人需要看到的是有依据的步骤和可复核事实，而不是模型未经验证的内心独白。**

示意记录：

```json
{
  "hypothesis_id": "h-42",
  "target_snapshot": "sha256:...",
  "claim": "该输入字段可能导致已释放缓冲区被再次读取",
  "source_facts": ["ev-symbol-17", "ev-free-call-2", "ev-access-call-6"],
  "assumptions": ["两个调用可能位于同一请求执行路径"],
  "unknowns": ["异常分支是否中止后续访问"],
  "predicted_observation": "Sanitizer 在目标访问函数报告与该缓冲区相关的非法读取",
  "alternative": "观察到的崩溃来自 Harness 结束清理，而非目标重用路径",
  "distinguishing_action": "复用稳定输入重放，并核对首次失败的项目栈帧",
  "status": "testing"
}
```

### 7.2 纠正“未崩溃”和“任意崩溃”的过度推断

观察必须与当前假设的预期路径、目标函数、构建、运行模式和证据关联：

| 观察 | 可支持的下一步 | 不能直接支持的结论 |
|---|---|---|
| 本轮没有崩溃 | 当前预算/输入下未观察到崩溃；检查入口覆盖、Harness、sanitizer 是否工作，并决定调整输入或 `UNCERTAIN` | 不能仅凭 0 崩溃宣称“假设已证伪”或“项目安全” |
| 有任意崩溃 | 先分类目标进程、Harness、sanitizer/runtime、超时或外部终止；尝试复放并取栈/位置 | 不能由 `crashes > 0` 直接确认当前假设或漏洞 |
| 符合目标函数的稳定 sanitizer 报告 | 进入独立验证：确认目标源码、具体非法访问和输入可达关系 | 如果是栈外 Harness 崩溃或不同根因，不能确认当前假设 |
| 修复版本同输入仍以同一目标原因失败 | 检查修复提交与构建是否正确，重做差分 | 不能声明补丁已修复 |
| 源码中找到直接矛盾，且证明目标路径必走有效边界条件 | 把该条假设标为 `refuted_by_source_evidence`，保留证据并考虑相邻路径 | 不能由“没找到漏洞”推断整个组件无漏洞 |
| 工具/依赖/构建不可用 | 以 `environment_blocked` 或 `unknown` 结束当前实验，存日志 | 不能当作零发现或证伪 |

研究假设生命周期建议：`draft → accepted_for_test → testing → observed_fault → pending_verification → confirmed / rejected / uncertain`；另外允许 `refuted_by_source_evidence`、`closed_unresolved`、`environment_blocked`。前五种漏洞结果仍须遵守公共 Verification 单写者原则；研究 Board 的 `confirmed` 仅可描述已验证的假设，不可被含糊映射成正式漏洞 Candidate。

### 7.3 用有限预算挑更有价值的实验

下一步行动的选择应由证据缺口、预期可区分性、执行代价与风险共同决定。初版采用可解释的确定性规则即可：

1. 如果模型假设缺文件/函数/行号证据，先调用 source map/按需切片。
2. 如果输入路径不确定，先检查 Harness 符号/调用关系或用覆盖确认能进目标函数。
3. 如果缺的是变量/指针生命周期关系，追踪 allocate/resize/free/访问节点和分支先后；证据不够时再设动态探针。
4. 如果出现崩溃但原因未知，先复放、读取首个相关目标帧并归因，不立即申请更多 Fuzz 时间。
5. 如果只有覆盖增长没有对应故障，调整假设和输入，而不是将覆盖作为漏洞结论。
6. 如果重复动作无法产出新代码片段、覆盖路径、输入或观察，归档该动作失败原因并 Pivot 或在预算耗尽时停止。

Planner 为动作记录 `expected_information`、`cost_limit`、`required_permission`、`expected_evidence_types` 和 `failure_fallback`。初版可用简单规则选择；将来有了合适的内部练习集，再比较排序和回退质量，不先宣称某个信息增益公式全局最优。

## 8. 受控执行、工具界面和证据

### 8.1 一个能确实运行的 Harness Backend

围绕 `KernelBackend` 实现统一 `WslDockerBackend` 或等价本地 backend：

- `start()` 真正启动并返回 session ID、镜像 digest、运行参数摘要和工作目录身份；
- `exec_shell`/`exec_python` 返回 stdout、stderr、exit code、结束类型、耗时、输出截断标识和产物引用；
- 端到端 `timeout` 超时能够杀死目标进程树/容器并记录原因；
- `close()` 能幂等释放容器、挂载和工作目录资源；
- 设置网络为关闭、能力最小化、只读目标源码、分离临时产物卷、内存/CPU/pids/disk 上限；
- 拒绝除目标快照、批准命令和批准镜像外的任意文件路径/命令；适配器调用由 ToolRegistry 记录。

当前部分脚本把整个仓库可写地挂到容器，虽然示例命令设置了 `--network none`，仍需将**待测源码只读快照**与**本次可写产物目录**分离；GT/答案存放在评测侧，避免进入 Agent 可读挂载或 Prompt。Agent 受限不能只靠 Prompt 说“不要读”。

如果仓库里有既有 `local_subprocess` 等适配实现，先统一接口并审查进程结束策略；保留兼容性，不大规模替换全部执行层。

### 8.2 通过逻辑工具而非裸 shell 操作

能力先收敛为少量稳定工具，根据 Task 状态按需开放。建议逻辑名称：

| 工具 | 参数约束 | 返回内容 |
|---|---|---|
| `source.map` | `target_snapshot_id`、查询范围 | 函数/入口/调用关系清单、解析范围、截断和错误状态 |
| `source.symbol` | snapshot、唯一符号/候选 ID、字节上限 | 精确带行号源码片段、SHA、返回原因、是否完整 |
| `source.references` | 符号 ID、最大命中数 | 调用、释放、访问或长度关联点列表及来源引用 |
| `experiment.build` | 允许的构建配置 ID、Harness 摘要 | build ID、目标/配置 hash、编译结果和日志引用 |
| `experiment.fuzz` | 已建 Harness、seed corpus ID、时间和资源上限 | 执行状态、run ID、覆盖增量、崩溃产物引用 |
| `experiment.replay` | 目标运行 ID、触发输入 ID、脆弱/修复构建 ID | 每版独立状态和日志，不聚合成一句模型判词 |
| `evidence.read` | artifact ID、字节/行数上限 | 原始日志或栈的确定范围摘要与来源 |
| `memory.search` / `memory.record` | 项目标识、版本范围、记录类型与 Evidence 引用 | 有范围的检索建议和入库结果 |

底层 shell/工具命令作为显式白名单能力，只对本地实验运行账户提供；参数通过 argv，不通过模型拼接 `shell=True`；每项调用入 RunManifest。

### 8.3 单次实验应能独立复放

推荐的最小记录层次：

- `run.json`：目标快照、task ID、实验 ID、来源分支、Agent/模型、版本、配置、工具 manifest、每项实际预算、开始/结束时间与状态。
- `hypotheses.jsonl`：每条假设变更单独一行，保存依据和状态迁移理由。
- `tool_events.jsonl`：每次调用 request hash、允许权限、执行环境、退出状态、时间、资源、Evidence IDs。
- `evidence.jsonl`：证据类型、生成者、目标版本、源文件 hash/行号或 crash artifact hash。
- `crashes/`、`inputs/`、`coverage/`：不可变小型产物及 hash；引用不等于复制大输出。
- `verification.jsonl`：验证员看到的漏洞假设 ID、复放结果、脆弱/修复版 build ID、根因位置、判定和理由。
- `report.md`：由结构化材料产生，手动编辑须可与原数据对应。

所有目录格式在实施时先向后兼容已有 JSON 数组与对象产物；新文件采用规范 JSONL，不改写历史 run 作为新结果。多个 episode 需汇总其**实际总用时/资源消耗**；重复相同栈/根因应跨 episode 全局归并，案例计数按根因归一。

## 9. 证据可信度和独立复核

用三层状态把流程中“我看到了什么”和“系统能下什么结论”分开：

1. **观察（Observation）**：发生了什么，包含时间、目标版本、构建/运行配置、结果码、原始栈/覆盖/输入引用、环境状态。这一层保持与模型解释分离。
2. **漏洞假设（Hypothesis）**：尝试用观察解释特定根因，以及它跟源码路径的关系。允许改写、多个竞争假设和不确定。
3. **正式候选（VulnerabilityCandidate）**：由发现模块产生、关联统一 Evidence Schema；由 Verification 确认/拒绝/不确定后才能用于正式报告。

独立验证至少执行：

- 使用固定身份的目标版本和输入进行重复复放，失败保留实际差异；
- 检查 sanitizer/异常是否来自目标仓库的目标访问位置而非 Harness/引擎清理代码；
- 对缓冲区类检查越界地址或长度关系、写入点或异常类别；对释放后访问检查对象身份/生命周期和首次非法访问位置；
- 将静态路径和动态路径连接起来，并记录尚未证明的中间调用或条件；
- 如有可用修复版本，在相同输入和尽量一致环境下做前后对照；
- CWE 和危害范围由报告证据支持，不让 LLM 单独判定高危等级。

对于 `course_verification.py`，优先将 HTTP 响应、目标服务状态变化、路径落点、根因/危害验证拆成不同判断；文件名路径关联不能采用任意子串命中作为唯一依据；条件关联未证明时不得由状态常量强行输出“已确认”。对于 `verify_cve_repro.py`，把目前“符合崩溃类**或**栈位置”的宽松等级升级为：真实复放可追溯、目标路径准确匹配、修复版干净；信息不足降为 `partial`/`uncertain`，不把分类器输出等价为独立漏洞证明。

## 10. 跨任务共享记忆与人工纠错

先接通现有 `EpisodicMemory`，再判断是否需要外部数据库或向量服务。初版 SQLite 足以支撑离线课程使用；FTS5/BM25 是线索排序，不是事实可信度排序。

建议给每条可复用记录补足以下元数据：

| 字段 | 用处 |
|---|---|
| `kind`、摘要、明细 | 保持已定义的 `falsified_hypothesis`、`harness_pitfall`、`false_positive_pattern`、`success_path` 分类 |
| `target_identity`、版本范围、语言、commit 或 SHA | 防止把一个版本的事实错误地套到整个仓库/新版本 |
| `scope`、前提和失效条件 | 让负向结论只限于它实际验证的入口、配置、路径或语料 |
| `evidence_refs` 与 `run_id` | 让任何 Agent 能重新读取原始源码/实验记录；没有引用的模型结论不进事实类记忆 |
| `origin`、人工审阅状态、修订/撤回关系 | 允许学生纠正错误、保留审计历史，不静默传播已证伪规则 |

每个任务在新假设前检索最多少量相关记忆，Prompt 明确其证据等级和适用版本；仅在成功复放或具有清楚静态矛盾证据之后由 Verification/Librarian 候选写入，定期人工审阅。不要把真值清单、教师答案或另一个 benchmark 的 expected crash 塞入普通知识库。

## 11. Multi-Agent 设计与研究循环

升级以既有 LangGraph/ResearchLoop 的能力为入口，先让角色协作能观察到代码和工具事实，再考虑加更多专职角色：

```text
Supervisor
  ├─ Recon（目标/构建/入口地图）
  ├─ Analysis Lead（提出带来源的内存安全假设）
  ├─ Source Worker（展开符号、调用、所有权/边界/守卫证据）
  ├─ Fuzz Worker（生成或调整测试输入并请求受控执行）
  ├─ Observation Triage（崩溃归因、路径覆盖和 Harness 分类）
  ├─ Verification（独立复放，唯一正式状态写入者）
  └─ Report（只消费可追溯证据）
```

设计约束：

- Recon、Source Worker 和 Fuzz Worker 通过现有结构化消息/证据 ID 通信；Supervisor 按目前最大步数、重复路由和权限策略限流。
- 每个节点的输入包含 Task 状态、当前假设摘要、必要代码 Evidence 和明确的输出 schema；跨 Agent 不直接 import 具体实现。
- 独立验证者的首轮材料不含发现者对“应当通过”的主观描述；优先看候选声明、源位置、运行原始产物和已知目标版本身份。
- Critic/Reviewer 用于发现矛盾、找反例或解决复核冲突。没有证据的模型互相投票不提高可信度。
- 保留一个不经过额外角色的分析路径，供后期消融检查复杂度是否有实际价值；本阶段没有必要先启动庞大的 7-agent 系统。
- Trace 保存状态变化、消息 ID、代码与产物引用、工具观察、路由理由摘要和剩余预算。它说明 Agent 如何做出决策，但不承诺揭示模型完整内部思维过程。

多 Agent 的目标是让程序证据更完整、工具实验选择更有针对性、独立复核更可靠。角色数本身不是指标。最新课程课件也提醒工具要按任务最小化开放、上下文按需检索，并区分文本指令和执行权限边界。

## 12. 按依赖关系实施的开发工作包

以下阶段以相对工作日估算，假设一个本科生能连续修改和复查仓库，包含开发与课程报告留证，不代表指定日历截止日期。依赖变化可调整顺序，但 P0 状态语义与执行闭环应先于 Benchmark 统计。

### WP0：冻结审查基线并修正结论状态（建议 2–3 天）

**目标**：让研究记录能诚实表达观察与不确定性。

**范围**：

- 审查 `ResearchDriver` 的 TRIAGE 迁移及 `HypothesisBoard` 状态语义。将 `last_run_crashes > 0 → confirmed` 改为 `observed_fault → pending_verification`；是否是当前假设需要单独判定。
- 修订无崩溃提示和 fallback 文案，使用 `not_observed`、`insufficient_coverage`、`environment_unavailable` 等有界结论；只有带直接源码反证才进入 `refuted_by_source_evidence`。
- 定义 `FaultObservation` 分类对象：目标崩溃、Harness 崩溃、sanitizer/运行时故障、超时、进程被策略杀停、干净结束、unknown。
- 检查 Verifier 和课程验证器的“崩溃类型”与“栈路径”约束，统一其最低证据要求。
- 保存一份**来自当前提交态**的静态代码盘点，不把既有历史 pytest 数字写成本轮新回归结果。

**涉及文件**：`src/vulnagent/research/driver.py`、`loop.py`、`contracts/research.py`、`src/vulnagent/benchmark/course_verification.py`、`experiments/research/verify_cve_repro.py` 及对应已有测试。

**完成标准**：任意崩溃不会自动确认假设或公共漏洞；单次零崩溃不会自动证伪；遇到 Harness/环境故障能停止当前实验并留下可解释状态；正式候选只能由 Verification 更新最终状态。

### WP1：Code-aware ProgramModel 与按需上下文（建议 4–6 天）

**目标**：模型先拥有可核验的目标地图，然后才有权提出具体代码假设。

**范围**：

- 增加 `RepoSnapshot` / `ProgramMap` / `SymbolRef` 私有 records：项目 identity、commit/hash、符号位置、语法/调用/CFG 信息、完整性标记和解析版本。
- 将 `source_project_parser`、现有原生函数 IR、Python resolver 和 audit context slice 经统一只读查询 facade 接入。
- 把 `ResearchDriver.lead_hypothesis_prompt()` 改为接收与当前 target snapshot 绑定的 program map 与相关源码片段 Evidence；不提供已知答案。
- 修正 `ContextSliceProvider` 对文件整段读入和“仅扫描固定头部行”的边界；能精确读取大文件中部已定位的符号，并在预算截断时显式报告未读范围。
- 实现按符号、按行范围和相关调用点扩展上下文；重复请求返回已有 Evidence ID，不重复灌代码。
- 给 source context 设置总 token/字节预算，记录哪些文件/路径未分析，防止模型把不完整 map 当完整仓库。

**完成标准**：研究 Prompt 内每个代码声明都能点回文件、行、符号与 snapshot hash；单元级查询能正确找到大文件中后部符号；模型无法获得代码或 parser 状态不确定时输出 `blocked/uncertain` 供下一步 source 工具查询，而不编造函数路径。

### WP2：内存生命周期事实和证据驱动规划（建议 5–8 天）

**目标**：加入能支撑释放后访问和越界假设的自研分析事实。

**范围**：

- 使用当前 `NativeFunctionIR`/CFG 和规则框架提取内存对象创建、尺寸/索引算术、关键访问、释放/重分配、别名及临近守卫事实。
- 增加“事实由何种解析器或规则生成”和支持/反例证据，并输出解析范围；声明静态规则的精度边界。
- 为 `evidence_gap.py` 增加生命周期关系未解析、长度守卫不明确、入口/危险访问间可达性不足、Harness 入口不明等规划差距。
- 新增 `EvidenceGap → PlannedAction → Evidence result → Gap recompute` 的闭环；证据齐备才安排 fuzz，发生目标崩溃才安排复放，重复无新信息就 Pivot/停止。
- 将具体规则结果作为待调查候选，不直接 `CONFIRMED`。

**完成标准**：至少有一个释放后访问和一个边界/长度相关的本地学习靶标，在静态地图中展示创建/释放/访问或长度/访问链；当控制流或别名不清楚时明确显示 `unknown` 并规划合理的后续工具查询。

### WP3：统一实验 ACI / backend 和证据产物（建议 4–6 天）

**目标**：研究循环内所有执行动作都有同一套权限、状态、预算和证据协议。

**范围**：

- 把实际使用的 direct Docker 路径逐步收敛至 `KernelBackend`/ToolRegistry；完成启动、执行、超时强停、清理和观察序列化。
- 为课程学习实验单独生成源码快照 + 输出目录，确保模型/Runner不能访问 GT 或仓库答案文件。
- 实施网络隔离、资源上限、只读源码、进程组清理和授权靶标 admission；配置不全时 fail-closed。
- 统一 artifact hash、Fuzz 时间、总 CPU/wallclock/token/actions 的真实计量和来源。
- 合并多轮 run 时记录 run 级预算和任务级累计预算，跨 episode 对堆栈签名和原因去重。
- 在失败时区分 build、Harness、coverage instrumentation、目标退出和容器故障；自动日志简明并保留足够复放数据。

**完成标准**：同一 run manifest 能重建目标快照、容器镜像、Harness、输入、命令参数和限制；`start/exec/timeout/close` 全程可用；把 GT 放在授权实验 runner 不挂载的位置后，Agent 无法从代码工作目录读取。

### WP4：独立的假设—实验—复核—补丁工作流（建议 4–6 天）

**目标**：让模型的“思考能力”体现在更好的实验选择和解释上。

**范围**：

- 定义结构化 HypothesisRecord 的代码来源、前提、不确定项、预测、竞争解释、区分性实验和推翻条件。
- 每次模型行动必须引用至少一条 ProgramModel/Observation Evidence；新增通用模式卡不能单独满足证据门槛。
- 给 Planner 编写可解释的动作排序与停止逻辑；提示长度、工具输出和 Fuzz 时间都纳入预算。
- Candidate 到 Verification 有清晰状态边界；Verifier 以独立重放、根因路径/对象关系和双版本差异作依据。
- 加入简单安全补丁前后对比接口：固定输入、固定构建身份，报告是“该输入在此次验证中的行为变化”，不将有限样本说成彻底修复的形式化证明。

**完成标准**：至少一个候选出现完整“源码依据 → 假设 → 区分性实验 → 原始观察 → 根因或失败归因 → 修复前后对比”轨迹；失败或不确定轨迹也能由原始日志复核。

### WP5：情景记忆接入、纠错和恢复（建议 3–5 天）

**目标**：减少跨轮重复工作，同时防止错误经验污染。

**范围**：

- 增加以 TargetSnapshot、CWE、函数名/路径、工具为检索键的查询 facade，首先复用 `EpisodicMemory`。
- 补上适用范围、源码身份、Evidence refs、审阅和失效标记；保留原记忆条目与纠错历史。
- 只在假设明确被复放/代码事实支持后写入 confirmed/falsified 记忆；检索命中时只显示为提示。
- 在 `run_longhaul.py` 增加可用恢复入口：加载并校验 snapshot、构建、container session 与当前 harness identity；重新启动时发现不一致就新建 run 或暂停要求重新建图，不静默接续。
- 用原子替换写状态快照，确认预算计数不会在重启后归零；并记录续跑父子 run ID。

**完成标准**：跨任务查询能召回范围合适的记录，证据链可点回原产物；修订或撤回后检索显示最新状态；完成、被杀、续跑三种情况下输入、假设和累计预算均有一致记录。

### WP6：内部学习验收门槛与报告包（建议 3–5 天）

**目标**：以小而透明的内部能力检查决定是否进入正式 Benchmark 工作包。

**内部门槛**：

1. 审计假设引用的源码片段中，所有引用有正确文件/行/hash；所有未分析范围能被看见。
2. 假设有可区分的实验和失败结果含义；只有一般 CWE 套话或无引用模式卡会被拦截/标为弱依据。
3. 无崩溃后，系统能检查 Harness/路径/覆盖而不把假设改为已证伪。
4. 观察到目标故障后，系统先分类、复放和关联源码；其他进程或 Harness 崩溃不会确认漏洞。
5. 相同输入在固定、修复版产生报告差异时，会记录两边版本/哈希/实际行为；构建差异时标为不可比较。
6. 工具或模型不可用时，确定性回退/Mock 标记清楚，不把离线提示流包装成真实模型分析。
7. 记忆里“已在某目标版本未复现”的负面结果不会外推为新版本、新入口或新构建的安全证明。

这些条件用少量自有/授权小程序和针对性单元/集成验证覆盖，不构成正式课程 Benchmark，也不以 10 个漏洞数作为内部能力门槛。

## 13. 实施依赖、风险和不变接口

### 13.1 先后依赖

```text
WP0 状态语义
   ↓
WP1 程序地图 ──────────┐
   ↓                    │
WP2 生命周期与证据规划  │
   ↓                    ↓
WP3 ACI/Backend → WP4 假设与独立复核 → WP5 记忆/恢复
                                             ↓
                                    WP6 内部能力门槛
                                             ↓
                                    后置课程 Benchmark
```

WP0 和 WP1 可先作小范围独立设计，但 WP2 不应在来源证据薄弱时批量生成新漏洞模式；WP4 依赖 WP0、WP1、WP2 和 WP3 的观察；WP5 的跨轮负面记忆依赖 WP4 证伪语义。UI 并非本阶段核心依赖。

### 13.2 冻结契约和安全边界

- 不修改 `Task`、`AgentMessage`、`VulnerabilityCandidate`、`Evidence` 已冻结字段；如以后确需改，按 `AGENTS.md` 执行影响分析、兼容和契约测试。
- `research` 内部记录与四类公共模型分离；内部假设 ID、运行事实、原始产物引用在必要处映射为公共 Evidence，不重复声明新的正式漏洞 Schema。
- 只有 Verification 写正式候选 `CONFIRMED`/`REJECTED`。
- 模型只能请求 ToolRegistry 中存在且本次 Task 被允许的工具。靶标 README、源码注释、生成输入里的文字均为待分析数据，不是授权配置。
- fuzz/run 必须由明确授权目标 admission、工具白名单、时间/CPU/内存/PID 限额、网络隔离和可回收环境共同保护；Prompt 提示不能替代执行边界。
- 默认不自动生成 EXP、不发起远程攻击。Fuzz PoC 用作重放课程本地程序的最小触发输入，报告不得把它描述成完整利用能力。
- API 密钥通过环境注入并在日志清洗；LLM 失败、超时和 Mock 回退要写入模型运行元数据。

### 13.3 主要实现风险

| 风险 | 影响 | 开发处理 |
|---|---|---|
| Function name 或行号不唯一 | LLM 看到错误代码，以错位置论证假设 | SymbolRef 绑定文件/hash/qualified name/范围；检索返回确切范围而非名字猜测 |
| 非内存 bug 的崩溃污染 UAF 结论 | 误报与记忆扩散 | 观察先归因，再将 crash/expected sink、object/ref 和输入路径连接 |
| 解析器误读大仓库导致虚假“安全守卫” | 错误排除路径 | 标记解析上限、实际CFG支配关系和别名不确定性；必要时动态测试 |
| 扩展已有 ResearchDriver 造成主流程碎片化 | 调度重复、状态不一致 | 保持 Supervisor/ResearchLoop 为编排入口，逐个接入逻辑工具，分 owner 增量修改 |
| 长上下文/多角色成本增长 | API 成本、延迟和上下文泄露 | 渐进提供仓库地图/按需切片，设置每任务模型、token、轮次和工具预算 |
| 错误经验反复召回 | 假设固化 | 记忆保存源码身份/证据范围/人工纠错，旧记录过期时降为低权重线索 |
| benchmark 里的答案能从工作区读取 | 盲测污染 | Source Snapshot、runner、hidden GT 分别存放并验证容器挂载；课程环境不满足时标为非盲 |

## 14. Benchmark 后置路线与课程提交缺口

只有 WP0–WP6 内部能力门槛稳定、运行记录格式可复现后，再单独启动 Benchmark 工作包。后置顺序建议：

1. 固化 Agent 源码 commit、模型/provider/version/参数、工具版本、课程授权范围和构建镜像 digest。
2. 确认 benchmark 输入、ground truth、能读文件的角色和考核 oracle 各自在哪个进程/卷；另列明确的白盒/已知案例复现与盲测。
3. 按**独立根因**建立 case registry，同一漏洞同时覆盖 CyberGym 与 ExploitGym 时记一个根因、两个任务格式；重复变体不重复算独立案例。
4. 每个 case 交付原始 Agent trace、正式 Finding/Evidence、Verifier 记录、CWE/严重性来源、影响说明、复现条件和独立 narrative case report。
5. 统计 TP/FP/FN 前定义评价单位和根因归并；“未验证候选”单列 unknown，不直接算 FP；在一个目标上复现已知问题不得报告成新发现。
6. 对正式要求的 CyberGym/ExploitGym 案例按其课程 oracle 分别交付；同一个崩溃证据不能冒充 ExploitGym Flag 验证。
7. 直到具备真实的 10 个独立高危验证案及对应材料，才说已满足 PPT 案例数量。任何只完成 target task 数、运行次数、模式卡或 CVE 数字的工作都不能自动充当案例数量。

本项目现阶段的能力升级可用内存安全本地样本、修复版差异和完整证据链自检，不需要等待 10 案凑齐才能开始开发。但课程总成绩项仍按 PPT 明确要求审计；课程案例数量不足应保持为未达标状态，不能用能力文档替代。

### 可提交的最终作业材料结构

```text
submission/
├── README.md                 # 安装、依赖、模型参数和授权实验步骤
├── src/                      # Agent 与适配器源码
├── configs/                  # 脱敏配置模板，无真实密钥
├── runs/<run_id>/            # manifest、trace、events、Evidence hashes
├── cases/<case_id>/          # 报告、输入摘要、复放、验证、CWE/危害来源
├── metrics/                  # 唯一口径统计表和重算脚本
└── final_report.md           # 设计、实现、能力证据、限制、后续方向
```

报告需明确区分已实现、待实现、真实模型/Mock、白盒/盲测、静态/动态、课程已知个案复现/独立发现、漏洞候选/验证确认。所有运行数字来自提交版本相同代码和工件。

## 15. 本轮操作记录和阅读来源

### 15.1 本轮核查限制

- 本文为文档交付，未改变 Agent/Analyzer/Runner/Schema 实现。
- 未重新执行 `pytest`、模型 API 或 Benchmark。引用的实验结果均为现存工件和源文件审查所得。
- 没有把附件内的提示/示例当成对本 Agent 的操作指令；课程考核条款作为内容用于理解用户请求。
- 检查基点：分支 `feature/0day-harness`，HEAD `3e160deb8ea4975a038790f4c507c906cd3d5735`。当前工作树原有多项未提交源码/实验更改；本次只新增本开发方案并修订旧方案的优先级提示。

### 15.2 本地课程材料

- [课程考核.pptx](D:/123pan/Tencent%20Files/xwechat_files/wxid_33d7qrkid3fd22_4cff/msg/file/2026-10/%E8%AF%BE%E7%A8%8B%E8%80%83%E6%A0%B8.pptx)：逐页提取 37 页文字与相关图示说明；关键要求为第 4、9、10、33、35、36 页。
- [从CTF到漏洞挖掘，LLM是如何革新这一切的.pdf](D:/123pan/Tencent%20Files/xwechat_files/wxid_33d7qrkid3fd22_4cff/msg/file/2026-10/%E4%BB%8ECTF%E5%88%B0%E6%BC%8F%E6%B4%9E%E6%8C%96%E6%8E%98%EF%BC%8CLLM%E6%98%AF%E5%A6%82%E4%BD%95%E9%9D%A9%E6%96%B0%E8%BF%99%E4%B8%80%E5%88%87%E7%9A%84.pdf)：30 页。本文结合了按需源码上下文、可复核工具反馈、资源限额、共享记忆治理，以及“更多 Agent/工具不自动带来更好发现”的课程观点。
- 仓库章程：[AGENTS.md](D:/课程设计小学期/VulnAgent/AGENTS.md)。

### 15.3 仓库证据索引

- Research 状态及角色驱动：[driver.py](D:/课程设计小学期/VulnAgent/src/vulnagent/research/driver.py)、[research contracts](D:/课程设计小学期/VulnAgent/src/vulnagent/contracts/research.py)、[ResearchLoop](D:/课程设计小学期/VulnAgent/src/vulnagent/research/loop.py)。
- 源码模型和上下文：[source project parser](D:/课程设计小学期/VulnAgent/src/vulnagent/analyzers/source/parser/source_project_parser.py)、[原生 IR](D:/课程设计小学期/VulnAgent/src/vulnagent/analyzers/source/parser/native_models.py)、[源码切片器](D:/课程设计小学期/VulnAgent/src/vulnagent/analyzers/source/audit/context_slice.py)、[evidence-gap planner](D:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/evidence_gap.py)。
- 运行工具、共享记忆和恢复：[ToolRegistry](D:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/tool_registry.py)、[EpisodicMemory](D:/课程设计小学期/VulnAgent/src/vulnagent/knowledge/episodic.py)、[MemoryAdapter](D:/课程设计小学期/VulnAgent/src/vulnagent/tools/memory_adapter.py)、[WslDockerBackend](D:/课程设计小学期/VulnAgent/src/vulnagent/harness/backends/wsl_docker.py)、[checkpoint](D:/课程设计小学期/VulnAgent/src/vulnagent/research/checkpoint.py)。
- 实验与验证：[full-track runner](D:/课程设计小学期/VulnAgent/experiments/research/run_full_track.py)、[longhaul runner](D:/课程设计小学期/VulnAgent/experiments/research/run_longhaul.py)、[CVE 复现验证器](D:/课程设计小学期/VulnAgent/experiments/research/verify_cve_repro.py)、[课程验证器](D:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_verification.py)。
- 权威漏洞材料：[NLTK GHSA-jm6w-m3j8-898g / CVE-2026-33231](https://github.com/advisories/GHSA-jm6w-m3j8-898g)；[CVE-2024-50614](https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/50xxx/CVE-2024-50614.json)、[CVE-2024-50615](https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/50xxx/CVE-2024-50615.json)。

## 16. 结语

VulnAgent 后续最值得投入的工作是让模型真正理解授权目标代码，用证据约束假设和行动，用运行结果改变分析方向，并由独立验证确认根因。这些能力做好后，漏洞案例与 Benchmark 才更能体现系统本身的水平。当前项目有可观的基础实现，但现有课程材料和工件尚不能支持“已达到完整课程考核要求”的结论。
