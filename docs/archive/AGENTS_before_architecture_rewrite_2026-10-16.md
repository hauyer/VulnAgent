# VulnAgent 仓库协作规则

更新：2026-10-15。本文只保存长期有效的开发约束，不把阶段计划、课程课件全文或一次性任务写进 Agent 常驻上下文。当前课程依据是用户提供的 2026-10-12《课程考核.pptx》，逐页摘录见 [现行要求](docs/current/requirements.md)；当前目标和有日期的现状分别见 [项目目标](docs/current/project_goal.md)、[现状](docs/current/status.md)。整理前的 V0.2 规则全文在[历史归档](docs/archive/pre_2026-10-15/AGENTS.md)。

## 1. 项目简介

VulnAgent 是授权目标上的自研多智能体软件漏洞研究系统。目标闭环为：目标与授权确认 → 入口/程序理解 → 漏洞假设 → 静态或受控动态实验 → 统一候选和原始证据 → 独立复核 → 报告。模块存在不等于自主发现能力已验证。

## 2. 总体开发原则

### 2.1 自研优先

多 Agent 编排、通信、任务状态、候选与证据协议、多来源融合、实验决策、独立复核和报告必须有项目自己的设计。第三方模型、解析器、反汇编工具和 Fuzz 执行器可作为 Adapter；不能直接包装现有扫描器、单次 LLM 判断或多个顺序 Prompt 来冒充完整系统。

## 3. 当前目标与状态口径

包元数据版本当前为 `0.4.0`；V0.1/V0.2 是历史阶段，V0.5/V0.6 标题是专项方案，不自动代表已发布或已验收。优先打通真实入口/调用点、证据驱动假设与 ExperimentSpec、观测反馈、正式主链独立验证和修复对照。状态陈述须标明代码版本、目标、运行身份及原始证据；Mock、计划、预置触发输入、参考答案和旧报告不能算自主发现。

用户已安排把课程要求的测试集与 Benchmark 测试放在后面。当前可以整理文档和改进内部能力；除非用户之后改变安排，不启动课程测试集或据旧记录宣称课程通过。

## 4. 模块边界

- `core/` 管 Task 生命周期与状态；`agent_runtime/` 管有界路由、Supervisor 和运行轨迹。RuntimeState 只存编排状态，跨 Agent 调度经 Orchestrator。
- `agents/` 产出结构化决策；`analyzers/source/`、`analyzers/binary/`、`fuzz/` 发现线索，不确认漏洞。
- `verification/` 独占最终确认和拒绝；`evidence/` 保存证据关系；`llm/` 是统一模型入口；报告只消费已有事实。
- 前端只通过 API 读取后端，不导入后端内部实现。第三方工具与厂商 API 始终在 Adapter 边界后。

## 5. Agent 通信

Agent 使用统一 `BaseAgent` 抽象，不直接依赖其他 Agent 的具体实现。正式通信经 `AgentMessage`，包括 `message_id`、`task_id`、`sender`、`receiver`、`message_type`、`payload`、`evidence_ids`、时间字段。自然语言可放在 payload 内，不能代替结构化消息。

## 6. 候选协议

所有来源统一输出 `vulnagent.contracts.VulnerabilityCandidate`，不得另造互不兼容的结果格式。候选须能追到任务、类型/CWE、目标位置、来源、置信度、证据 ID 和状态；字段细节以当前公共契约代码为准，本文不重定义 Schema。

## 7. 状态权限

统一状态为 `CANDIDATE`、`VERIFYING`、`CONFIRMED`、`REJECTED`、`UNCERTAIN`。发现模块不能直接输出 `CONFIRMED`。Verification 是 `CONFIRMED` 与 `REJECTED` 的唯一写入者。

## 8. Evidence First

正式结论必须关联可回查 Evidence。源码位置、调用/数据流、输入、覆盖、崩溃日志、栈、Sanitizer、运行轨迹、工具结果和复核结果要保留来源与身份。`MODEL_REASONING_SUMMARY` 只能辅助解释，不能单独证明漏洞；原始产物的存在、哈希、目标版本和执行条件需可核验。

## 9. 独立复核

发现 Agent 与 Verification 解耦。复核应区分目标故障、Harness/环境故障和证据不足；适用时由独立路径重复运行并进行同输入修复版对照。Reviewer 可处理冲突或高风险结论。报告不能自己升级候选状态。

## 10. Fuzz 与动态运行安全

只对本人编写、本地课程实验、实验室明确授权或经确认可在隔离环境测试的目标运行；开源许可本身不等于动态执行授权。执行前确认范围、目标身份、资源限制、隔离能力和回收方式。不得默认运行未知程序，不在宿主系统直接执行潜在恶意二进制。

## 11. 漏洞验证边界

当前实施范围是防御性源码审计、漏洞特征归纳、受控触发、独立重放和补丁验证。课程 PPT 的 PoC/EXP、ExploitGym 要求需如实记录为课程交付条件，不自动扩大当前执行权限。不得默认扫描公网、攻击第三方、横向移动、持久化、绕过权限，或生成和执行武器化利用链。

## 12. LLM Adapter

业务代码只依赖 `src/vulnagent/llm/` 中的 `BaseLLM` 等统一接口；具体 DeepSeek、GLM、Kimi 或 Mock Provider 由 Adapter 提供。模型不能直接改 Task 状态、确认漏洞或绕过运行门控。

## 13. 编码规范

Python >= 3.11，使用类型标注、Pydantic v2、`pathlib`、`logging`；避免 `print` 和全局可变状态。公共接口写 docstring，核心 Schema 配契约测试，模块职责保持单一。既有 FastAPI、pytest、httpx、PyYAML 等依赖以 `pyproject.toml` 为准。

## 14. 配置与秘密

API Key、模型 URL、数据库密码、Token、Secret 不写死在代码、日志、截图或文档中。使用环境变量/本地 `.env`，只提交 `.env.example`。记录模型版本、参数和调用方式时隐藏凭据。

## 15. Git 原则

不直接提交 `main`。在功能分支增量开发，按仓库约定使用 `feat/fix/docs/test/refactor/chore(scope): description` 等清晰提交信息；不要为整理文档擅自改动用户未提交的源码或研究产物。

## 16. 修改前检查

修改代码前读本文件、相关当前文档和现有实现，明确修改范围。不得未经允许删除已有功能、擅自全仓重构、重写大量工作代码、改变公共 API/Schema 或删除测试。跨模块改动应保持最小且有兼容说明。

## 17. 公共 Schema 变更

`Task`、`AgentMessage`、`VulnerabilityCandidate`、`Evidence` 属于冻结公共接口，统一从 `vulnagent.contracts` 导入。确需修改时先做影响分析，再同步文档、契约测试和所有消费者，尽量保持向后兼容并说明原因。

## 18. 测试

保留 `tests/unit/`、`tests/integration/`、`tests/system/`。代码改动应跑相关测试，常规门禁为 `python -m pytest`。文档整理可做链接和一致性检查，不因此启动课程测试集、Benchmark、Fuzz 或目标程序。

## 19. Definition of Done

完成意味着实现、类型与异常处理、必要测试、文档、兼容性、秘密检查和可复现证据均对应同一改动。报告“已实现”“已接入”“已验证”“课程通过”时分别给出代码、正式调用路径、原始运行记录和官方判定依据。

## 20. 开发优先级

正确性 > 安全性 > 可维护性 > 可解释性 > 可扩展性 > 性能 > UI。课程创新必须能形成“设计 → 实现 → 实验 → 对比 → 解释”的可检验链。

## 21. 模块所有权与解耦

1. 优先修改本模块；跨模块通过 Protocol、依赖注入、结构化事件或 Adapter 协作。
2. 不重复定义公共 Schema；`PUBLIC CONTRACT` 改动遵守第 17 节。
3. Agent 不直调其他 Agent；跨 Agent 调度只经 Orchestrator。
4. Analyzer 不调用 Verification；发现层不写 `CONFIRMED` 或 `REJECTED`。
5. Evidence 不依赖具体分析工具；Report 只消费 Task、Finding、VerificationResult 和 Evidence。
6. 第三方工具位于 Adapter 边界；能力模块提供可独立测试的接口与 Mock。
7. 前端经 API 访问数据；运行编排层不得直接越权修改数据库或 TaskStatus。
