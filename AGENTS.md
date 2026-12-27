# VulnAgent 开发 Agent 指南

更新：2026-12-12。本文件面向修改本仓库的开发人员和 Coding Agent，规定正式主链、模块边界、扩展方式与完成标准。适用于整个仓库；更具体的子目录规则只能在其范围内补充，不能绕过公共契约和状态权限。

## 1. 项目定位与阅读入口

VulnAgent 是面向自有或明确授权软件目标的多智能体漏洞研究系统，目标是完成“目标准入 → 程序理解 → 假设与实验 → 观测反馈 → 独立验证 → 报告”。

修改前按需阅读：

- [README.md](README.md)：安装、启动和基本入口。
- [项目目标](docs/current/project_goal.md)、[项目现状](docs/current/status.md)：目标与带日期的证据边界。
- [整体整改开发文档](docs/current/architecture_repair_plan_2026-10-16.md)：孤岛、重复流程和后续迁移方案。
- [P0 加固记录](docs/current/p0_hardening_2026-12-12.md)、[P1/P2 可信度升级记录](docs/current/p1_p2_upgrade_2026-12-12.md)：判定严格化、租约、收据身份、展示投影与离线评价的当前证据边界。
- [模型用量治理记录](docs/current/model_usage_governance_2026-12-12.md)：远程调用授权、持久化配额、usage 状态机、`model-usage/2` 清单与缓存身份的当前边界。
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
  → ProgramIndex + bounded hypotheses：同一快照中的入口、调用点和可证伪线索
  → HarnessGenerator：Harness、构建材料（模型经 BaseLLM）
  → focused libarchive：分格式种子事实 → 可选 BaseLLM 预执行方向推理
       → 静态调用点证据校验 → 决策轨迹与优先试探顺序
  → 实际构建与产物检查
  → smoke gate → RAR5 / 7z / xz 有界 pilot → 观测驱动的方向复选
  → EpisodeRunner / ContainerRunner：有界执行与原始观测
  → FuzzResult：Evidence + crash descriptors + replay identity
  → FuzzAgent：统一 VulnerabilityCandidate（CANDIDATE）
  → VerificationAgent
       → ProjectReplayVerifier（项目构建/容器端口）
       → ReplayBackedVerifier / ReplayVerifier（复核规则）
  → AgentResult → 共享上下文、证据仓库与正式报告
```

这条路径不表示所有 `research/` 模块都已自动接入。ProgramMap、假设、反馈等能力要按真实调用逐项确认；不能从目录或 registry 存在推断已生效。Discovery 内的可选实验验证 handoff 也不能代替默认的 VerificationAgent 交接，后续应向该正式边界收敛。

focused libarchive 的预执行方向推理使用同一注入的 `BaseLLM` 和 Task 预算：推理摘要与结构化输出分两次有界调用，结构结果只能引用输入中已存在的方向与 callsite ID。结构校验失败时记录降级；CLI 显式选 `--provider deepseek` 时，未得到校验通过的方向决策会在构建/动态执行前阻断。此决策只调整 pilot 顺序；实际崩溃与覆盖观测优先于静态排序，所有方向和 zip 排除边界沿用现有 allowlist。轨迹与证据只保存简短依据、调用点 ID 和结果，不保存模型私有推理。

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
- ExperimentSpec 是执行前规格，Observation 是运行后事实；`ready` 不能写成 `reached`。READY 规格必须带非空稳定 callsite ID；执行器收到 callsite registry 时还必须解析为 `resolved`，缺失或未知时不得调用 Runner。
- ReplayJob 绑定发现输入、源码/Harness/构建与复核条件；不手填空哈希冒充完整身份。
- metadata 扩展必须写明生产者、消费者、必要字段与缺失处理，优先复用现有键和内部 DTO，避免同义字段不断增加。

## 7. 状态权限

公共漏洞状态为 `CANDIDATE / VERIFYING / CONFIRMED / REJECTED / UNCERTAIN`。发现端只产生候选；Verification 是正式确认与拒绝的唯一判定边界，VerificationAgent 将该结果应用到候选。

Task 的 COMPLETED 只表示流程结束；不能据此推断发现漏洞、修复通过或课程通过。故障重现、根因支持、修复验证和课程判定分别记录。Reviewer、Report、CLI、UI 和模型不得升级漏洞状态。

任务写入必须携带 `TaskLease`（`task_id` / `owner_id` / `generation`）。SQLite 在同一写事务内、写入前后各校验一次代次与有效期；未携带租约的写入只在当前无人持锁时允许（初始化、历史导入）。失去租约的执行不得再写 Task/Context，也不得把任务写成 FAILED。续租间隔按实际授予的租约时长推导；需要模拟“崩溃后过期”的测试应把 `task_leases.lease_until` 置 0，不要授予亚秒租约来省时间。

## 8. Evidence First

正式候选必须引用实际 Evidence 对象，不能只生成 ID。原始输入、日志、栈、Sanitizer、源码/构建身份需可回查；文件哈希、run_id、task_id、target_id、candidate_id 的语义保持一致。

发现与独立验证使用不同运行身份。验证产物通过现有 generated_evidence 交接进入 VerificationAgent、AgentResult 和统一证据库。报告的 `missing_evidence_ids` 必须为空；身份不匹配或同 ID 内容冲突应拒绝合并。

Longhaul checkpoint 还必须绑定执行 Runner 的稳定配置。用于 checkpoint 的 ContainerRunner 适配器应提供无外部副作用的 `checkpoint_identity() -> dict[str, object]`，覆盖影响执行的镜像引用、工作区、资源限制和挂载等设置；结果必须可规范 JSON 序列化，不能包含密钥或运行中的进程状态。缺少或无法序列化身份时应在任何 Runner I/O 前拒绝 checkpoint/resume。可变镜像标签只证明配置引用相同，不证明镜像内容相同；若开放正式跨任务 resume，应使用不可变 digest 并继续绑定构建/工作区身份。

`MODEL_REASONING_SUMMARY` 只能辅助解释。缺日志不等于无故障，缺覆盖不等于覆盖为 0，未知根因不等于独立漏洞；保留 unknown、unavailable、deferred 等真实状态。

判定严格性：`JsonOutputOracle` 按 JSON 结构比较（`true`≠`1`，`5`≠`5.0`），`expected_values` 隐含必填字段，重复键与 NaN 一律 `fail`；无观测、未执行、超时为 `unknown`。文件身份只用完整 64-hex SHA-256，短摘要只作展示、不构成身份。读取证书投影先经 `read_patch_block` 校验内部统计自洽，不自洽即降级为未验证并标记 `projection_valid=false`。

功能回归收据 `BehaviorReceipt`（schema `behavior-receipt/2`）必须绑定任务、候选、修补后构建、**预登记套件身份**（`behavior_suite_identity`，在修复前计算、不含文件路径）、生产者与观测清单摘要；`behavior_receipt_errors` 返回空才是可信。修复门只读注入的只读收据源（`ReadOnlyBehaviorReceipts`），缺失即 `{"status": "unavailable", "reason": "trusted_behavior_receipt_missing", "functional_validation": false}`；任务元数据里的自报通过标记一律不读。

展示截断不是事实编辑：`OutputGuard` 只产出 `TextPreview`（原文长度、是否截断、原文 sha256）与 `runtime_metadata["visible_previews"]`，`Evidence.data`、`Finding.description/metadata`、消息 payload 必须逐字节保持不变。

## 9. 独立复核与报告

复用 `verification/` 现有规则。不同项目/平台的构建与运行通过注入端口适配，不另建一个较弱的“是否有 ASan”判定器。

复核要校验输入和源码身份、实际退出状态、故障机制与位置，适用时做同输入修复对照。缺固定版、构建/环境失败、异常退出或未知信号不能视为正常修复；预算内无崩溃不能自动反驳漏洞假设。

报告只消费正式上下文。CLI conclusion、HTML/PDF 和界面是同一报告的投影；不能另算最终状态、独立案例数或验收通过率。参考复现、预置样例、人机协同、自主发现按来源标注。

Reviewer 的判定输出是结构化问题，不是自然语言：`ReviewIssue(code, severity)` 中 severity 只有 `blocking` / `advisory`，code 必须在固定编码表内；`review_passed` 等价于"没有 blocking 问题"。外来任务的判定视为缺失而不是匹配；严重度未分级、根因共享、旧复核身份不一致只能是 advisory。界面按 `review_status` 统一词表（verified/partial/rejected/conflict/unverified/duplicate/unavailable/stale/simulated）渲染，禁止仅凭 `verified === true` 或"非 verified 即失败"的二分显示。

终端任务的元数据附加/移除必须走比较交换（`compare_and_swap_metadata`，以 `updated_at` 为版本令牌，SQLite 在 `BEGIN IMMEDIATE` 内比较后写），冲突时重读重试；不允许先读后整写覆盖并发修改的键。

## 10. 工具执行与资源边界

仅对本人或实验室明确授权的目标执行。只读源码准入、动态运行、下载、模型生成分别按请求控制；开源许可不自动表示任意运行授权。

外部进程通过既有执行 Adapter，设置时间/CPU/内存/PID/输出限制、隔离与清理方式。检查真实构建产物、退出码和终态；构建失败不进入正常 Fuzz。完整原始日志保留，展示可截断但不得丢失回查路径。

并行任务使用独立工作目录、run_id、容器与临时目录；不要共享可变语料或覆盖文件。取消、超时和崩溃要回收本任务资源，不删除其他任务工作区。

### 10.1 产物落盘位置（硬约束）

所有下载、解压、构建产物、运行日志、临时工作目录，一律写在**项目目录内**并且落在已被 `.gitignore` 覆盖的路径下：

- 实验产物：`artifacts/`（按现有约定分子目录）；
- 外部下载、解包源码、构建工具链、运行时 home、一次性工作区：`_external/`（整体已在 `.gitignore` 中）；
- 临时目录：项目内被忽略的路径，或 Python `tempfile` 默认位置，不得手写盘符根路径。

禁止写入盘符根（`D:\`、`C:\`）、用户目录（`C:\Users\<name>`）、`%TEMP%` 以外的项目外路径，以及任何项目目录之外的位置。工具或脚本默认输出到项目外时，必须改为可配置参数，并把默认值指向项目内。

禁止在代码、测试、脚本中硬编码盘符路径（如 `D:\tmp\ws`、`C:\build\...`）。确需外部输入（如课程材料、模型、镜像）时，通过配置项或环境变量注入，缺失时给出可执行的错误提示，不静默回退到盘符根。

新增产物目录前先确认 `.gitignore` 已覆盖；发现盘符根或用户目录出现本项目产物时，按 `docs/current/repo_hygiene_plan_2026-11-16.md` 的流程先盘点再搬回，不直接删除。

## 11. 研究范围与当前用户约束

当前范围是授权源码审计、漏洞特征归纳、受控触发、独立重放和补丁验证。不得默认扫描公网、攻击第三方、横向移动、持久化或生成/执行武器化利用链。课件交付要求不自动扩大执行权限。

用户于 2026-10-22 明确恢复了有限课程测试授权：可使用本机已有课程材料开展当前明确要求的真实复测，并据此改进能力；不得新下载镜像、依赖或模型。该授权不自动扩展到全量 Benchmark、网络拉取目标或其他课程任务，需按具体请求确定范围。

用户于 2026-10-25 明确授权：为当前仓库内已授权的本机课程真实复测，可通过 Windows UAC 以管理员身份启动或重启 Docker Desktop 服务。授权范围仅限启动/重启该服务，不扩展到其他系统配置、软件安装/下载、拉取镜像或扩大目标授权。

用户于 2026-11-02 明确要求：后续课程实战测试以本机课程材料 `assessment/benchmark/tasks/01-vulngym`、`02-cybergym`、`03-exploitgym` 三项任务为准。测试前必须核对 consumed 历史并排除已探测样本；该要求不授权重复已消费样本、不扩展到其他 Benchmark 条目或网络目标，也不授权拉取缺失镜像或下载缺失源码、模型、依赖。Docker Desktop 服务启动继续遵守上述 2026-10-25 授权边界。

## 12. 模型与第三方依赖

业务模块依赖 `BaseLLM`，具体 Provider 由 `llm/` 与 bootstrap 配置；不在新模块复制厂商 HTTP 客户端或自动选第一个本地模型。模型输出按结构校验，失败有明确分类、有限重试和真实降级记录。

### 12.1 远程调用与用量（强制）

- **能力开关不等于付费授权。** 所有远程模型调用必须先经 `llm/remote_policy.RemoteCallPolicy.require()`：`chat / embedding / rerank` 分别授权，目标源码出境还需 `allow_source_upload`。默认配置全关；只有显式设置 `REMOTE_*` 才能打开。
- **先预留，后发送。** 一次逻辑调用可以有多次 HTTP 尝试，但每次尝试都必须在 `llm/spend_ledger.SpendLedger` 里原子预留请求数与字节数，并在结束后 `settle`/`mark_pending`。聊天与向量/精排共用这一发送边界：`OpenAICompatibleLLM._post_with_retries` 每次尝试先授权再预留，`LLMRouter.from_settings` 负责注入策略与账本。超时不等于服务端没执行，额度不得直接退还。`SpendBlocked` 与 `RemoteCallDenied` 不得被降级逻辑吞掉。
- **Token 配额事后扣减、超额阻断。** 没有可信的发送前 token 上界：`reserve()` 先扣 `tokens_reserved`，`settle()`/`reconcile()` 只按“预留−实耗”的差量调整，未知用量保留预留额，不能按零退回；余额 `<=0`（`NULL` 表示未配置）时 `reserve()` 拒绝下一次付费请求。`settle`/`reconcile`/`release` 都必须在 `BEGIN IMMEDIATE` 内读状态、条件更新并校验 `rowcount`，重复调用返回 `False` 且不再改预算。`MODEL_REQUIRE_USAGE_REPORTING=true` 时，未核对请求会阻断该作用域的新增付费调用。`MODEL_MAX_INFLIGHT_ATTEMPTS_PER_SCOPE` 只限制在途请求数量，不构成 Token 超支上限；`MODEL_REQUIRE_TOKEN_UPPER_BOUND=true` 时直接拒绝无上界请求（默认 false，这是产品行为）。快照必须分开给出已结算、在途、待核对与可用额度，`settled_unmetered` 的预留额计入待核对，不能消失。
- **作用域必须是 JSON 成员匹配。** `attempts.scopes` 是 JSON 数组；在途计数、未核对阻断、单作用域快照与消耗统计一律用 `EXISTS (SELECT 1 FROM json_each(a.scopes) WHERE value = ? COLLATE BINARY)`，禁止 `LIKE '%"key"%'`（CJK 会被转义，`_`/`%` 是通配符）。长期应规范化为关系表。
- **预算与归属来自同一上下文。** 任务作用域经 `call_context.task_spend_scopes()` 进入预留，归属也必须从同一上下文写 `task_scope`/`run_id`；缺少运行身份写 `unattributed`，不得按时间、模型名或日志顺序推断。运行时用 `run_scope(task.metadata["run_id"])` 绑定。
- **用量汇总以账本和客户端遥测为事实。** 批次清单不得只读主检索客户端：`_retrieval_clients()`/`_retrieval_telemetry()` 聚合每个任务客户端（按对象去重），两处摘要共用结果，并给出 `tasks` 明细。只有通过校验的 `total_tokens` 才算完整调用；`LLMUsage.available` 或单个 `prompt_tokens` 不是总量。HTTP 尝试、成功、失败、重试、超时、结果未知分别计数，缺结果记录时成功数为 `null`。未运行的 operation 写 `usage_complete=null`/`status=not_called`，不能让只用聊天的运行显示 partial。运行/任务成本按账本的 `run_id`/`task_scope` 核对，attempt id 是主键，重试是新行而不是重复扣费。
- **任务级预算覆盖所有付费调用。** 运行时在阶段内用 `task_spend_scopes()` 绑定 `task:<task_id>`，`SpendLedger.ensure_task_scope()` 按配置 seed；聊天与检索适配器都通过 `effective_scopes()` 合并 account/day/task，并在每次预留前把 `day:*` 滚到当前 UTC 日（`refresh_day_scope()`），长生命周期客户端不会继续使用旧日期预算。
- **未知不等于零。** provider 未返回 usage 时记 `unknown_usage_responses`，清单给 `null`；只有明确回报的 0 才是 0。解析统一走 `llm/usage_accounting.reported_tokens()`。
- **计量单位不可混加。** 本地估算（USD/CNY）与平台点数分列；缓存命中 token 是输入 token 的子集，不能再次累加。清单结构见 `model-usage/2`。
- **错误正文不进遥测。** HTTP 失败只记录状态类别（`safe_http_error`）；响应正文只在进程内用于解析重试等待，随即丢弃。
- **缓存异常不得自动花钱。** 缓存损坏、schema/模型不符、身份未知必须报告并停止，只有 `missing` 才允许在授权与预算通过后重建。缓存身份包含模型部署版本：`EMBEDDING_MODEL_DEPLOYMENT` 为空表示未知，只与另一个未知匹配。
- **配额有不同生命周期。** `account:local-gateway` 是本机累计上限（不按日重置），`day:<UTC 日期>` 每次启动按当天重新 seed；任务/批次作用域由拥有者创建。`ensure_quota()` 按“限额差量”重定基：提高限额只补差额，降低限额按差额扣减，**余额允许为负且不得 `MAX(0, ...)`**，否则恢复限额会凭空补回已消费额度；`calls_limit/bytes_limit/tokens_limit` 记在 `quotas` 表里，旧库由 `_migrate_quota_limits()` 补列、`_migrate_quota_balances()` 移除阻止负余额的旧 CHECK。`MODEL_ACCOUNT_*` 留空时沿用日预算数值（兼容旧配置）。
- **拒绝与普通故障分开。** `SpendBlocked`/`RemoteCallDenied`/`BudgetExhaustedError` 经 `llm/refusals.classify_refusal()` 变成结构化 `refusal`（`code` / `reason` / `scope` / `sent=false`），写进 `AgentMessage` payload、`runtime_metadata["refusal_code"]` 与终止原因；它们不得与解析失败、超时等普通故障合并成同一句“agent execution failed”。
- **Agent 归因来自运行时声明。** `AgentRuntime` 在执行阶段用 `llm/call_context.agent_scope()` 声明当前 Agent，适配器把 `metadata.agent` 写进账本；没有声明时记 `unattributed`，不按时间或模型猜测。用量中心的 `agents` 数组只投影这个字段。
- **人工对账入口唯一且留痕。** `POST /api/usage/reconcile`（前端“填入账单 Token”）只接受 `pending_reconciliation`/`settled_unmetered` 的请求，写入人读到的真实 Token 并按作用域扣减；`attempt_id` 不存在返回 404，已结算返回 409。`GET /api/usage` 仍是只读：打开缺失账本不会建库。
- **快照必须一致。** `SpendLedger.report_snapshot()` 在同一个读事务里取配额、尝试状态、模型聚合与待核对清单；用量中心不得把多次独立查询拼成一份“当前状态”。
- **用量中心是只读投影。** `GET /api/usage` 与前端 `usage` 页只展示账本与 Manifest 的真实记录；账本不存在就显示未创建，平台点数恒为“未获得”，不得由本地推算填充。前端用 `usageConsistencyProblems()` 交叉校验明细与总计、页面与账本未结算数，不一致必须显式提示而不是静默取值。

- 新增远程消费者必须同时接入：策略检查 → 配额预留 → usage 解析 → 清单投影 → 一条离线测试（`httpx.MockTransport` + 临时 SQLite）。

增加依赖前说明它解决的实际问题、接入位置、版本/许可证和缺失时行为；优先复用已有能力。引入依赖不等于接入完成，不为一个小能力引入第二套 Agent/配置/存储框架。

先检查本机已安装依赖、仓库缓存、`third_party/`、`vendor/` 和已配置的 Docker 环境。未经用户明确要求，不下载或安装新包/工具、不执行 `npm ci`/`pip install`/`git clone`、不拉取 Docker 镜像；缺少依赖时记录缺口并报告，不自行补装。Docker CLI 可用不代表 daemon 正在运行，也不代表可以联网拉取镜像。

## 13. 编码与配置规范

Python >= 3.11，类型标注、Pydantic v2、pathlib、logging；公共接口写 docstring，避免全局可变状态。业务模块不 print；CLI 可输出用户需要的结果。异步接口中的阻塞操作经受控线程/执行端口处理，并保留取消与超时语义。

配置由 Settings 与环境变量统一注入；真实密钥、Token 和密码不得进入代码、仓库、日志或截图。提交 `.env.example`，不提交真实 `.env`。具体依赖和版本以 pyproject/lock 文件为准，不在本文复制易过期的版本表。读取 `.env` 必须经 `Settings`/pydantic-settings，禁止手写 `split("=")` 解析（引号与空白由解析器处理）。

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

优先复用工作区已有 `.venv`、`node_modules`、本地源码和 Docker 镜像。服务：`python -m vulnagent.main`；研究 CLI：`python -m vulnagent.automation --help`；前端开发：`npm run dev`。只有用户明确要求安装或下载时，才运行 `python -m pip install -e ".[test,binary-analysis,report-export]"`、`npm ci`、`git clone` 或 `docker pull`。

按改动选择相关单元、契约、架构和组合测试。合并前遵守 CI：

```text
python -m pytest tests/contracts -q
python -m pytest tests/architecture -q
python -m pytest -q
npm run lint
npm run build
```

这些是工程门禁，课程测试仍遵守第 11 节安排。文档改动只需链接、一致性和差异检查，无需启动目标。外部工具/模型不应被普通单测隐式调用；使用替代端口验证接线，真实环境验证另行记录。多个测试进程使用不同 `--basetemp`，仓库默认临时目录不能并发共用。

pytest 缓存插件必须保留：用 `-o cache_dir=<仓库外临时目录>` 重定向，不要用 `-p no:cacheprovider`。`tests/unit/test_workspace_pollution_guard.py` 会在缓存目录位于工作树内时正确失败。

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
