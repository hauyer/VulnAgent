# VulnAgent 开发 Agent 指南

更新：2026-10-16。本文件面向修改本仓库的开发人员和 Coding Agent，规定正式主链、模块边界、扩展方式与完成标准。适用于整个仓库；更具体的子目录规则只能在其范围内补充，不能绕过公共契约和状态权限。

## 1. 项目定位与阅读入口

VulnAgent 是面向自有或明确授权软件目标的多智能体漏洞研究系统，目标是完成“目标准入 → 程序理解 → 假设与实验 → 观测反馈 → 独立验证 → 报告”。

修改前按需阅读：

- [README.md](README.md)：安装、启动和基本入口。
- [项目目标](docs/current/project_goal.md)、[项目现状](docs/current/status.md)：目标与带日期的证据边界。
- [整体整改开发文档](docs/current/architecture_repair_plan_2026-10-16.md)：孤岛、重复流程和后续迁移方案。
- [现行课程要求](docs/current/requirements.md)：用户指定 PPT 的要求；旧课程文档和历史版本标题不代表当前目标。

本文不维护阶段完成率、案例数量和测试通过数；这些数据放入带版本与运行身份的状态/实验记录。代码与文档不一致时，先核对实际调用与产物，再修正文档，不把计划补写成已完成。

## 2. 总体开发原则

### 2.1 自研与复用

自研重点是任务编排、研究决策、统一协议、证据关联、独立复核和报告。第三方模型、解析器、反汇编器、Fuzz 引擎可通过 Adapter 复用。不能以单次模型判断、扫描器包装或顺序 Prompt 数量证明系统创新。

### 2.2 先连通，再扩展

每个正式能力必须有明确调用者、输入、输出、后续消费者和失败处理。优先扩展已有接口、合并重复实现；不要为一个新功能另建顶层程序、Task 生命周期、模型客户端、验证器或报告系统。没有正式消费者的原型不得进入默认能力清单。

## 3. 正式应用入口与主链

应用装配根是 `src/vulnagent/bootstrap.py`。`ApplicationServices` 持有同一组 Task/Evidence/Context Repository、EventBus、AgentRegistry、ToolRegistry、Runtime 与 Orchestrator。

```text
HTTP / 前端：main.py → api/app.py:create_app → build_profile_application
CLI：automation/cli.py → build_research_application
                         ↓
                  ApplicationServices
                         ↓
              TaskManager 创建/读取 Task
                         ↓
                  Orchestrator.run
                         ↓
          AgentRuntime：Supervisor + Router + 有界状态图
                         ↓
       Pipeline.execute_stage → BaseAgent.run → AgentResult
                         ↓
               Pipeline.merge → AnalysisContext
                         ↓
       VerificationAgent → ReviewerAgent → ReportAgent
                         ↓
  Orchestrator 保存 Evidence、Context、Task 终态与终止原因
                         ↓
             API / CLI / 前端读取同一事实与报告
```

`Pipeline` 是单阶段执行与结果聚合器，不是另一套全流程调度器。`AgentRuntime` 负责跨 Agent 路由，`Orchestrator` 负责 Task 生命周期；研究回合只能在此 Task 内部运行。

当前 profile：

| profile | 用途与真实边界 |
|---|---|
| `mock` | 确定性的替代能力，供架构、契约和无外部工具环境使用；不能作为真实发现证据。 |
| `v03-source` | 既有源码/二进制分析、可选受控动态测试、正式验证与报告的兼容路径；名称不是当前发布版本判断。 |
| `research` | 复用同一应用图，接入项目准入、Harness、构建、回合执行和项目重放 Adapter；默认不暴露实验工具清单。 |

研究任务由 `metadata.analysis_mode="research"` 选择；profile 只选择实现，不创建第二套生命周期。准备、动态执行和模型生成要分别控制，不能因选择研究模式就默认执行目标或调用模型。

兼容分析分支仍由同一 Supervisor 选择：源码任务经 SourceAudit，可按需要进入 CodeAudit/Fuzz；二进制任务经 BinaryAnalysis，可按目标启用 ProgramRestoration/CodeDeobfuscation，再交给验证和报告。无候选、阶段失败或预算耗尽时可按现有回退规则直接报告；不能假设每次运行必经所有 Agent。

## 4. 研究路径与模块职责

研究任务的默认路由为 `Planner → FuzzAgent → VerificationAgent → Reviewer → Report`。其中 FuzzAgent 的发现能力通过公共 `FuzzEngine` 注入：

```text
AutomationDiscoveryEngine
  → TargetIngestor：目标/源码工作区与入口声明
  → HarnessGenerator：Harness、构建材料（模型经 BaseLLM）
  → 实际构建与产物检查
  → EpisodeRunner / ContainerRunner：有界执行与原始观测
  → FuzzResult：Evidence + crash descriptors + replay identity
  → FuzzAgent：统一 VulnerabilityCandidate（CANDIDATE）
  → VerificationAgent
       → ProjectReplayVerifier（项目构建/容器端口）
       → ReplayBackedVerifier / ReplayVerifier（复核规则）
  → AgentResult → 共享上下文、证据仓库与正式报告
```

这条路径不表示所有 `research/` 模块都已自动接入。ProgramMap、假设、反馈等能力要按真实调用逐项确认；不能从目录或 registry 存在推断已生效。Discovery 内的可选实验验证 handoff 也不能代替默认的 VerificationAgent 交接，后续应向该正式边界收敛。

| 目录/组件 | 负责 | 不得承担 |
|---|---|---|
| `contracts/` | 公共 DTO、Enum、Protocol。 | 业务实现、工具依赖。 |
| `core/` | Task 生命周期、上下文与事件、存储端口。 | 具体分析器、厂商 API、第二套研究算法。 |
| `agent_runtime/` | 路由、有限循环、工具约束、公开运行轨迹。 | 持久化业务结果、直接改 TaskStatus、具体漏洞判定。 |
| `agents/` | 决策与协议适配，返回 AgentResult。 | 直接调用其他 Agent、直接操作数据库、构造具体能力实现。 |
| `analyzers/`、`research/` | 程序事实、假设、实验规划与反馈能力。 | 独立 Task 生命周期、正式最终漏洞状态。 |
| `automation/`、`harness/`、`execution/`、`sandbox/`、`fuzz/` | 已注入的准入/构建/受控执行适配。 | 自建应用总调度、独立确认或另算报告。 |
| `verification/` | 独立复核、身份与根因校验、修复对照。 | 复用发现侧结论冒充独立观测。 |
| `evidence/`、`storage/` | 证据与上下文的统一持久化。 | 重新执行分析、根据字段猜测漏洞。 |
| `llm/` | BaseLLM、Provider、配置和调用适配。 | 让模型越过路由、授权或状态权限。 |
| `report/`、`api/`、前端 | 事实报告、资源访问与展示。 | 各维护一套状态/计数，界面自行确认漏洞。 |
| `experiments/` | 配置实验、调用正式能力、保存对照结果。 | 承载只能由该脚本访问的生产业务主链。 |

## 5. Agent 开发规则

Agent 使用 `BaseAgent.run(task, context) → AgentResult`。结果经 Pipeline 合并；禁止直接修改另一个 Agent、绕过 Orchestrator 调度或自行保存正式终态。

增加 Agent 前先判断：是否确有独立职责、上下文/工具权限和决策边界。若只是增加解析器、一个工具或一次格式转换，应扩展现有能力。确需新 Agent 时同步：AgentRoute、registry 装配、Supervisor/Router、预算与回退、消息/产物消费以及组合测试。

正式通信使用 `AgentMessage`，具体字段以 `contracts/agent.py` 为准。payload 中的自然语言只解释决策，不能替代结构化动作、Evidence 引用或运行状态。公开轨迹保存决策摘要、依据、工具结果和成本，不保存模型私有推理。

## 6. 公共结果与内部数据

所有正式结果统一从 `vulnagent.contracts` 导入；不重新定义同名模型，不继续通过旧 `core.models` 开发新集成。

- Target/Task、AgentMessage、VulnerabilityCandidate、Evidence 是跨模块稳定接口。
- ProgramMap/TargetRef/CallSite registry 是程序身份与定位事实；声明、静态可达、动态命中不能混用。
- ExperimentSpec 是执行前规格，Observation 是运行后事实；`ready` 不能写成 `reached`。
- ReplayJob 绑定发现输入、源码/Harness/构建与复核条件；不手填空哈希冒充完整身份。
- metadata 扩展必须写明生产者、消费者、必要字段与缺失处理，优先复用现有键和内部 DTO，避免同义字段不断增加。

## 7. 状态权限

公共漏洞状态为 `CANDIDATE / VERIFYING / CONFIRMED / REJECTED / UNCERTAIN`。发现端只产生候选；Verification 是正式确认与拒绝的唯一判定边界，VerificationAgent 将该结果应用到候选。

Task 的 COMPLETED 只表示流程结束；不能据此推断发现漏洞、修复通过或课程通过。故障重现、根因支持、修复验证和课程判定分别记录。Reviewer、Report、CLI、UI 和模型不得升级漏洞状态。

## 8. Evidence First

正式候选必须引用实际 Evidence 对象，不能只生成 ID。原始输入、日志、栈、Sanitizer、源码/构建身份需可回查；文件哈希、run_id、task_id、target_id、candidate_id 的语义保持一致。

发现与独立验证使用不同运行身份。验证产物通过现有 generated_evidence 交接进入 VerificationAgent、AgentResult 和统一证据库。报告的 `missing_evidence_ids` 必须为空；身份不匹配或同 ID 内容冲突应拒绝合并。

`MODEL_REASONING_SUMMARY` 只能辅助解释。缺日志不等于无故障，缺覆盖不等于覆盖为 0，未知根因不等于独立漏洞；保留 unknown、unavailable、deferred 等真实状态。

## 9. 独立复核与报告

复用 `verification/` 现有规则。不同项目/平台的构建与运行通过注入端口适配，不另建一个较弱的“是否有 ASan”判定器。

复核要校验输入和源码身份、实际退出状态、故障机制与位置，适用时做同输入修复对照。缺固定版、构建/环境失败、异常退出或未知信号不能视为正常修复；预算内无崩溃不能自动反驳漏洞假设。

报告只消费正式上下文。CLI conclusion、HTML/PDF 和界面是同一报告的投影；不能另算最终状态、独立案例数或验收通过率。参考复现、预置样例、人机协同、自主发现按来源标注。

## 10. 工具执行与资源边界

仅对本人或实验室明确授权的目标执行。只读源码准入、动态运行、下载、模型生成分别按请求控制；开源许可不自动表示任意运行授权。

外部进程通过既有执行 Adapter，设置时间/CPU/内存/PID/输出限制、隔离与清理方式。检查真实构建产物、退出码和终态；构建失败不进入正常 Fuzz。完整原始日志保留，展示可截断但不得丢失回查路径。

并行任务使用独立工作目录、run_id、容器与临时目录；不要共享可变语料或覆盖文件。取消、超时和崩溃要回收本任务资源，不删除其他任务工作区。

## 11. 研究范围与当前用户约束

当前范围是授权源码审计、漏洞特征归纳、受控触发、独立重放和补丁验证。不得默认扫描公网、攻击第三方、横向移动、持久化或生成/执行武器化利用链。课件交付要求不自动扩大执行权限。

用户目前要求暂缓课程测试集与 Benchmark；改进内部代码和必要的工程回归可以继续。开始课程测试需用户后续改变该安排，不能由一次“继续开发”自行推定。

## 12. 模型与第三方依赖

业务模块依赖 `BaseLLM`，具体 Provider 由 `llm/` 与 bootstrap 配置；不在新模块复制厂商 HTTP 客户端或自动选第一个本地模型。模型输出按结构校验，失败有明确分类、有限重试和真实降级记录。

增加依赖前说明它解决的实际问题、接入位置、版本/许可证和缺失时行为；优先复用已有能力。引入依赖不等于接入完成，不为一个小能力引入第二套 Agent/配置/存储框架。

## 13. 编码与配置规范

Python >= 3.11，类型标注、Pydantic v2、pathlib、logging；公共接口写 docstring，避免全局可变状态。业务模块不 print；CLI 可输出用户需要的结果。异步接口中的阻塞操作经受控线程/执行端口处理，并保留取消与超时语义。

配置由 Settings 与环境变量统一注入；真实密钥、Token 和密码不得进入代码、仓库、日志或截图。提交 `.env.example`，不提交真实 `.env`。具体依赖和版本以 pyproject/lock 文件为准，不在本文复制易过期的版本表。

## 14. 开发前检查

1. 阅读相关当前文档与现有实现，查看 Git 分支和未提交改动。
2. 沿调用者与消费者确认修改位置，先找已有实现和接口，避免再次建立孤岛。
3. 明确本次范围、公共接口影响、失败路径和验证方式，再做增量修改。
4. 保留用户未提交代码、原始实验产物和兼容调用；不得擅自全仓重写、删除功能或删除测试。

## 15. Git 与迁移

不直接提交 main；使用当前已授权功能分支。需要新分支时遵守团队约定，默认使用 `codex/` 前缀。提交信息使用 `feat/fix/docs/test/refactor/chore(scope): description`。

合并重复实现时先确定权威实现，再迁移调用者、保留必要兼容转发与回归；确认没有生产/脚本/配置调用后再移除旧实现。不得仅凭一次文本搜索就判定动态加载代码无用。无授权不覆盖或回退其他人的改动。

## 16. 增加工具或修改框架的必经规则

### 16.1 增加工具/能力

一次完整接入应包含：**需求与已有能力检查 → Protocol/结构化输入输出 → Adapter → bootstrap 装配 → 真实消费者 → 结果回流 → 失败处理 → 组合验收**。

- 采用稳定逻辑名称；需要 registry 时使用 ToolSpec/ToolRegistry，在适用 profile 显式注册并限制允许的消费者。
- 正式 Agent 当前可以直接调用注入的 Protocol；使用 registry 的路径必须有实际 invoke/tool adapter 调用。注册本身不会让 Supervisor 或模型自动使用工具。
- 不把 CompactFeedback 的展示摘要当完整业务结果；原始结构与产物引用必须可供下游消费。
- 资源预算、权限、超时、不可用和降级要写进接口语义；缺工具不能伪装零发现或成功执行。
- 至少一条从正式任务入口调用到该能力、结果被后续阶段消费的测试。仅有工具单测时标为内部可调用，不能标为正式已接入。

### 16.2 修改 Runtime/框架

允许为实际问题改造或替换框架，但先写清必要性、受影响入口、状态/消息/存储兼容性、预算与回退、迁移及回滚方式。LangGraph 是当前实现细节，公共业务协议不应依赖其对象。

保留 Task 生命周期、AgentResult 聚合、状态权限和 Evidence 关系；不可为迁移新增并行默认 Orchestrator。新旧执行器短期共存必须显式配置、共用契约测试并有退场条件。新增重试、并发、缓存或恢复前，检查重复副作用、身份串线、成本、取消与进程重启行为。

## 17. 公共 Schema/API 变更

Task、AgentMessage、VulnerabilityCandidate、Evidence 等冻结契约变更前，完成影响分析、必要的版本/兼容策略，并同步消费者、文档与契约测试；不能靠关闭验证或大范围改测试绕过问题。内部实验字段优先通过适配层转换，不直接扩散进公共模型。

HTTP/CLI 的既有字段与输出布局变化也要说明迁移方式。修改报告/状态含义时，同步 API、导出和前端；避免后端正确而展示继续使用旧口径。

## 18. 构建与测试

安装：`python -m pip install -e ".[test,binary-analysis,report-export]"`；前端 `npm ci`。服务：`python -m vulnagent.main`；研究 CLI：`python -m vulnagent.automation --help`；前端开发：`npm run dev`。

按改动选择相关单元、契约、架构和组合测试。合并前遵守 CI：

```text
python -m pytest tests/contracts -q
python -m pytest tests/architecture -q
python -m pytest -q
npm run lint
npm run build
```

这些是工程门禁，课程测试仍遵守第 11 节安排。文档改动只需链接、一致性和差异检查，无需启动目标。外部工具/模型不应被普通单测隐式调用；使用替代端口验证接线，真实环境验证另行记录。多个测试进程使用不同 `--basetemp`，仓库默认临时目录不能并发共用。

## 19. 完成标准与交付说明

正式能力完成必须同时满足：实现可调用、已在装配根接入、正式消费者实际调用、产物进入共享上下文、后续消费者使用、失败处理明确、相关测试和文档更新。

交付分别说明“实现了什么、接入哪条路径、做过何种验证、剩余限制”。替代端口通过只证明接线与规则；真实运行记录需绑定代码/工作区、目标、构建、模型、预算与 run_id。不能用历史日志证明新的脏工作区已通过，也不能把工程测试数当课程成绩。

## 20. 开发优先级

正确性 > 安全性 > 可维护性 > 可解释性 > 可扩展性 > 性能 > UI。优先修主链断点、重复状态来源与证据缺失，再增加新能力。创新应能形成“设计 → 实现 → 实验 → 对比 → 解释”的证据链。

## 21. 快速边界检查

- 跨模块通过 contracts/Protocol、依赖注入或结构化事件协作；具体实现集中在装配根或明确 Adapter，遵守 `tests/architecture/`。
- Agent 不横向调用 Agent，发现不直调验证来创建第二条默认流程；最终判定留在 verification，结果经 VerificationAgent 回流。
- RuntimeState 只存编排状态，不复制业务 findings/evidence/report；业务事实在 AnalysisContext 与 Repository。
- 第三方工具不越过 Adapter，前端不越过 API，实验脚本不越过正式服务成为唯一生产入口。
- 新文件不是成果，新注册名不是连通；在正式路径中被调用、产物被消费且证据可回查才算接入。
