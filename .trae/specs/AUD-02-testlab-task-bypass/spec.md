# AUD-02 规格：testlab LLM 漏洞扫描正式化（路线 A）

- 状态：**待审，未实施**
- 范围：`src/vulnagent/testlab/llm_vuln_scanner.py` 的归档旁路、`testlab` 扫描产物、`agents/` 新能力、`agent_runtime/` 路由、`bootstrap` 装配、报告投影、案例台账、历史数据迁移、相邻 metadata 旁路
- 非目标：不改 `verification/` 判定规则、不改授权边界、不改 settings 默认值、不改 `.env`、不做 git 写操作、不新建本目录之外文档、不跑全量 pytest

本规格按“一次做对”的路线 A 编写，不保留路线 B 的止血稿。

---

## 1. 现状事实（已复核，行号为本仓库当前值）

| 位置 | 事实 |
|---|---|
| `src/vulnagent/testlab/llm_vuln_scanner.py` L159 | `LLMScanProgress.archived_task_id`，前端依赖 |
| 同文件 L169-174 | `LLMArchiveResult{scan_id, task_id, candidate_count, evidence_count, report_available}` |
| 同文件 L558-783 | `archive()`：唯一边路主体 |
| 同文件 L564-572 | 已有 `archived_task_id` 时直接读旧 context 返回（伪幂等） |
| 同文件 L574-594 | 构造 `Target(TargetType.ARCHIVE)` 并 `create_task`，metadata `source="llm_vulnerability_scanner"` |
| 同文件 L595 | **直接** `update_task(status=VERIFYING)` |
| 同文件 L605-633 | 逐 triggered probe 直接构造 `Evidence` 并 `evidence_store.save` |
| 同文件 L668-687 | 直接调用 `capabilities.verifier.verify` 并保存 `VERIFICATION_RESULT` 证据 |
| 同文件 L717-726 | **直接** `REPORTING → COMPLETED`，并写 `llm_vulnerability_scan`/`llm_scan_id` 到 Task metadata |
| 同文件 L727-747 | 自行 `report_generator.generate` 并注入 `report.content["llm_vulnerability_scan"]` |
| 同文件 L748-773 | 自行构造 `AnalysisContext`、`context_repository.save_context`、发 `REPORT_GENERATED` |
| 同文件 L774 | `scan.archived_task_id = task.task_id` |
| `src/vulnagent/api/routes/llm_vulnerability.py` L82-91 | `POST /scans/{scan_id}/archive` 直接调用 scanner.archive |
| `src/vulnagent/api/app.py` L122-145、L157-180 | 构造 scanner 并挂载 router |
| `frontend/src/components/TestLabView.tsx` L790-812、L1421-1427 | 归档后 `onOpenDossier(archived.task_id)`；按钮文案 |
| `frontend/src/types.ts` L231、L632 | `llm_vulnerability_scan?`、`archived_task_id?` |
| `frontend/src/App.tsx` L336、L393 | 卷宗打开依赖真实 Task |
| `src/vulnagent/acceptance/batches.py` L334-354、L357-369 | 自动关联“最新 scanner Task”；**直接** `update_task(metadata=...)` |
| `src/vulnagent/api/routes/acceptance.py` L70 | `attach_batch_metadata` 调用方 |
| `src/vulnagent/core/orchestrator.py` L133-206、L577-593、L695-704、L1625、L1749 | 租约、context 保存、profile 绑定、状态写者 |
| `src/vulnagent/core/task_manager.py` L20-40、L63+ | `create_task` 无显式 task_id；`update_task` 为 metadata 合并 |
| `src/vulnagent/agent_runtime/supervisor.py` L40-177 | `decide`；L47-62 现有 `analysis_mode` 分支；L115-121 FUZZ→VERIFICATION |
| `src/vulnagent/agent_runtime/router.py` L10-24、L45-109 | `AgentRoute`、预算/重复/末格保留 REPORT |
| `src/vulnagent/agent_runtime/runtime.py` L1023-1054、L1056-1089、L1091-1102、L1158-1168 | finding 权限闸门、消息映射、CANDIDATE 事件、route→状态映射 |
| `src/vulnagent/bootstrap.py` L367-463、L483-511、L514-725 | AgentRegistry、profile 路由提示、应用装配 |
| `src/vulnagent/report/generator.py` L109-240，尤其 L164-180、L194-208、L232-240 | per-finding case_pack、`case_pack_complete_count`、limitations |
| `src/vulnagent/cases/case_ledger.py` L43-54、L126-137、L336+ | `SOURCE_VALUES`、`COURSE_*`、`evaluate_course_eligibility` |
| `src/vulnagent/contracts/agent.py` L41-51、L53-61 | `AgentResult`（含 `error`）、`AnalysisContext` |
| `src/vulnagent/contracts/evidence.py` L27-37 | `Evidence{evidence_id,task_id,evidence_type,source,description,artifact_path,data,reliability,created_by}` |
| `src/vulnagent/contracts/vulnerability.py` L46-48 | `VulnerabilityCandidate.source_agent` / `producer` |
| `src/vulnagent/evidence/store.py` L19-57 | `EvidenceStore` 内容指纹与同 ID 冲突拒绝 |
| `src/vulnagent/verification/evidence_verifier.py` L190-236 | artifact_root、相对路径存在性、`data["artifact_sha256"]` 比对 |
| `tests/llm_vulnerability/test_scanner.py` L134-153 | 旧旁路断言（需升级） |
| `tests/llm_vulnerability/test_api.py` L66-76 | archive API 返回 `LLMArchiveResult` |

### 1.1 已确认没有“硬冲突”

- `ApplicationServices` 已持有 `Orchestrator`，scanner 可从注入的服务取得 `orchestrator.run(task_id)`。
- `create_task` 是正式创建入口（`api/routes/tasks.py:37-84` 与 `testlab/service.py:393` 均使用），它不是生命周期写者；状态仍只由 Orchestrator 写。
- `AgentResult` 已带 `error`，失败关闭不需要新异常体系。
- `VulnerabilityCandidate` 已有 `producer`，报告排除计数不需要新字段。
- `Evidence` 已有 `source`，扫描来源不需要新 EvidenceType。
- 因此**不存在必须保留第二状态写入点才能工作**的情况，路线 A 可以完整落地。

---

## 2. 目标与验收定义

1. **唯一生命周期**：归档创建 Task 后只调用 `Orchestrator.run`；`TaskStatus` 迁移只出现在 `core/orchestrator.py`；扫描器不再 `save_context` 造报告。
2. **验证边界**：扫描只产出 `VulnerabilityStatus.CANDIDATE`；CONFIRMED/REJECTED/UNCERTAIN 只由 `VerificationAgent` 产生；finding 权限闸门沿用 `_validate_finding_authority`。
3. **能力不减**：扫描执行、LLM 调用、原始响应持久化、前端“归档/查看卷宗”、API 进度/结果/取消全部保留。
4. **历史数据有处置**：迁移标记、台账拒绝、可见性说明、幂等可回滚脚本。
5. **架构可守**：CI 架构测试把“TaskStatus 只能由 Orchestrator 写”“报告 context 只能由 Orchestrator/导入路径写”变成不变量。
6. **单一真相**：同一概念只一处实现；旧旁路删除，不保留并存；新增符号必须有真实生产者与消费者。
7. **鲁棒性**：失败关闭、unknown 可表达、归档幂等、取消可中断、异常不吞、租约不被绕过，每条都有断言。

---

## 3. 复用清单（先 grep 再设计）

| 概念 | 复用实现 | 本方案用法 |
|---|---|---|
| 路由 | `AgentRoute` / `AgentRegistry`（`router.py:10-24`、`bootstrap.py:367-463`） | 新增枚举值，注册到同一 registry，不建平行路由表 |
| 状态机 | `TaskStatus` 与 `core/state_manager.py` 迁移表 | 只由 `Orchestrator` 推进；扫描器不写 |
| 候选/结论 | `VulnerabilityCandidate`（含 `producer`）与 `VulnerabilityStatus` | 只产出 `CANDIDATE`，验证边界改状态 |
| 证据 | `Evidence` / `EvidenceType` / `EvidenceStore` 指纹（`evidence/store.py:53-57`） | 复用 TOOL_RESULT 与内容指纹；不新增 EvidenceType |
| artifact 身份 | `verification/evidence_verifier.py:190-236` 的 artifact_root + sha256 | 扫描 artifact 按同一相对根布局，直接可验证 |
| Agent 基类 | `agents/base.py:33-35` `BaseAgent.run` | 新 Agent 继承，不建第二执行协议 |
| 报告 | `report/generator.py:_build_content` | 只追加扫描投影与计数排除，不改 mock/limitations 口径 |
| 台账 | `cases/case_ledger.py:evaluate_course_eligibility` | 新增来源常量与一条失败关闭规则 |
| 失败表达 | `AgentResult.success/error` | 输入/artifact 校验失败用既有字段，不造异常体系 |
| metadata 合并 | `TaskRepository.update_task(metadata=...)` 合并语义 | 迁移/批量标签走 Orchestrator 窄方法，不整体替换 |
| 课程 mock 判定 | `cases/mock_policy.py` | 不复制；报告 mock 投影保持现状 |
| 工具 | `ToolRegistry` / `CapabilityName` | 本能力不新增工具；扫描执行仍走既有 LLM 客户端 |
| 幂等/取消 | `Orchestrator` 租约、`request_cancel`、`TaskRepository` | 不新建锁/取消语义；scanner 只加 per-scan archive 锁 |

---

## 4. 新增清单与生产者 → 消费者

| 新增符号 | 生产者 | 消费者 | 说明 |
|---|---|---|---|
| `AgentRoute.LLM_VULNERABILITY="llm_vulnerability"` | `router.py` | Supervisor、AgentRegistry、runtime 消息/状态/事件映射、orchestrator 恢复映射、测试 | 唯一新路由值 |
| `LLMVulnerabilityAgent`（`agents/llm_vulnerability_agent.py`） | bootstrap 注册 | AgentRuntime/Pipeline、集成测试 | 只读扫描记录并产出 evidence+candidate |
| `contracts/task.py` 常量：`ANALYSIS_MODE_{COURSE_TASK,RESEARCH,COURSE_IMPORT,LLM_VULNERABILITY}`、`TASK_ORIGIN_LLM_VULNERABILITY`、`TASK_LIFECYCLE_{ORCHESTRATOR,LEGACY_BYPASS}`、`METADATA_*` 键 | contracts | Supervisor、bootstrap、API、scanner、acceptance、migration、report、cases、测试 | 收敛现有 `analysis_mode` 字面量；见 §9.1 |
| `testlab/scan_record.py`（路径/读写/校验/证据与候选物化） | scanner 写记录 | Agent 读记录并物化；report 读 evidence.data | 中立 artifact 模块，不依赖 core/agents/report/verification |
| `testlab/models.py::LLMScanRecord` | scanner | `scan_record.py`、Agent、测试 | 组合既有扫描模型字段，不建平行状态枚举 |
| `evidence/store.py::evidence_fingerprint`（公开） | evidence 模块 | `scan_record.py`、`EvidenceStore._fingerprint`、测试 | 抽出现有私有算法，杜绝复制 |
| `Orchestrator.attach_metadata(task_id, metadata)` | Orchestrator | `acceptance/batches.py`、`poc/service.py`、migration | 仅 terminal Task 可追加 metadata；运行中拒绝，防 checkpoint identity 漂移 |
| `SOURCE_LLM_MODEL_PROBE="llm_model_probe"`、`COURSE_NOT_LLM_PROBE="not_eligible_llm_model_probe"` | migration 审计条目构造 | `evaluate_course_eligibility`、migration 汇总、测试 | 台账拒绝“模型复述、非验证产物” |
| `automation/legacy_scan_migration.py` | CLI | `automation/cli.py`、测试 | dry-run/apply/verify/rollback |
| `LLMArchiveResult` | 现有 | 现有前端/测试 | **形状不变**，`task_id` 变为真实正式 Task |

不新增：异常类、EvidenceType、工具名、状态枚举、profile 列表、第二 Orchestrator、第二 context 存储。

---

## 5. 删除清单（迁移到正式链后必须删，不保留“留着但不用”）

| 文件 | 行 | 删除内容 | 为何可安全删 | 删除后谁不受影响 |
|---|---|---|---|---|
| `testlab/llm_vuln_scanner.py` | L595 | `update_task(status=VERIFYING)` | 由 Orchestrator 状态机推进 | 前端/API 读状态仍看到 VERIFYING |
| 同文件 | L717-726 | `REPORTING`、`COMPLETED` 直写及 summary metadata | 终态由 Orchestrator finalise | 前端读 Task 终态不变 |
| 同文件 | L605-633 | 直接 `evidence_store.save` | Agent 返回 Evidence，Pipeline/Orchestrator 统一保存 | 证据仍可在 context/报告回查 |
| 同文件 | L668-687 | 直接调用 verifier 并保存 VERIFICATION_RESULT | VerificationAgent 是唯一验证边界 | 验证结论仍由同一 verifier 产生 |
| 同文件 | L727-747 | 自行生成 report + 注入 `report.content` | ReportAgent 生成正式报告 | `types.ts:231` 的投影由 report 从 evidence 派生 |
| 同文件 | L748-773 | 自建 `AnalysisContext`、`save_context`、`REPORT_GENERATED` | Orchestrator `_save_context` 与事件总线唯一写者 | `/tasks/{id}/report`、dossier 仍可读 |
| 同文件 | L589 | Task metadata `source="llm_vulnerability_scanner"` | 改由 `origin` + `lifecycle` 表达，acceptance 已同步 | 历史 Task 由迁移补 `origin` |
| 同文件 | 构造器/导入中的 `capabilities.verifier`、`report_generator`、`context_repository`（若删除后无其他使用） | 无用依赖 | 归档不再直接调用；用 `rg` 确认零其他调用 | `api/app.py:122-145` 同步构造参数 |
| `acceptance/batches.py` | L369 | 直接 `task_manager.update_task(metadata=...)` | 改走 `Orchestrator.attach_metadata` | `api/routes/acceptance.py:70` 签名不变 |
| `poc/service.py` | L282-288 | 直接 `task_manager.update_task(metadata=...)` | 同上 | PoC bundle 关联不变 |

删除后由架构测试（§10）阻止回流。

---

## 6. 设计

### 6.1 新 Agent 输入契约

归档创建的 Task：

| 位置 | 字段 | 必需 | 生产者 | 消费者 |
|---|---|---|---|---|
| `target.target_type` | `TargetType.ARCHIVE` | 是 | archive | Supervisor/Agent |
| `target.metadata` | `analysis_mode="llm_vulnerability"` | 是 | archive | Supervisor、profile hint |
| `target.metadata` | `llm_scan_id`（`^[A-Za-z0-9_-]{1,80}$`） | 是 | archive | Agent、report、acceptance 测试 |
| `target.metadata` | `llm_scan_authorized=True` | 是 | archive（仅扫描完成且由本机 API 发起） | Agent（缺省/False 失败关闭） |
| `target.metadata` | `model_name` | 否 | archive 从 scan record 复制 | `acceptance/batches.py:237-241` |
| `task.metadata` | `origin="llm_vulnerability_scanner"` | 是 | archive | acceptance、migration、report、tests |
| `task.metadata` | `lifecycle="orchestrator"` | 是 | archive | acceptance、migration、report、tests |
| `task.metadata` | `llm_scan_id` | 是 | archive | idempotency 查找、报告、tests |
| `task.metadata` | `model_name` | 否 | archive | `task_model_name` 回退 |

`analysis_mode` 与既有模式对照：

| 模式 | 路由 | 生命周期 | 是否产出 findings | 与 `llm_vulnerability` 互斥 |
|---|---|---|---|---|
| `course_task` | `COURSE_TASK` | Orchestrator | 否（由课程执行器/验证路径决定） | 是 |
| `research` | `FUZZ` | Orchestrator | 是（candidate） | 是 |
| `course_import` | 不入 Supervisor 生命周期（导入路径） | 导入服务 | 由导入材料决定 | 是 |
| `llm_vulnerability` | `LLM_VULNERABILITY` | Orchestrator | 是（仅 candidate） | 是 |

互斥校验：Supervisor 在读取模式时若发现多个已知模式同时出现，返回 `REPORT` 且 `execution_failed=true`，不猜测优先级。新归档只写一个模式。

Agent 不复制扫描目标与规则集：目标路径、模型、`rule_set`、15 个 probe 全部在 durable `scan.json` 中，Agent 按 `llm_scan_id` 读取；Task metadata 只保存指针与授权。这样避免“两处真相”。

### 6.2 Supervisor 决策表

在 `supervisor.py:47-62` 的既有模块内按顺序判断，**新增分支与既有分支互斥**：

| 条件 | 路由 | 备注 |
|---|---|---|
| `current != PLANNER` | 既有逻辑 | 不改 |
| PLANNER 后且 `analysis_mode` 同时含多个已知模式 | `REPORT` + `execution_failed` | 失败关闭 |
| PLANNER 后且 `analysis_mode == course_task` | `COURSE_TASK`；不可用则 `REPORT` + `execution_failed` | 既有行为不变 |
| PLANNER 后且 `analysis_mode == research` | `FUZZ`；不可用则 `REPORT` + `execution_failed` | 既有行为不变 |
| PLANNER 后且 `analysis_mode == llm_vulnerability` | `LLM_VULNERABILITY`；不可用则 `REPORT` + `execution_failed` | 新增 |
| `current == LLM_VULNERABILITY` 且有 candidate | `VERIFICATION` | 与 FUZZ 同列加入 L115-121 的 discovery→verification 尾部，不新增分支层级 |
| 其余 | 既有 target_type 路由 | 不改 |

同时更新所有穷举点：

- `runtime.py:1023-1054`：`LLM_VULNERABILITY` 加入 discovery 集合，只允许产出 `CANDIDATE`，evidence_ids 必须是已存证据子集；写 CONFIRMED/REJECTED/UNCERTAIN 仍抛错。
- `runtime.py:1056-1089`：`LLM_VULNERABILITY -> AgentMessageType.REQUEST_ANALYSIS`，避免 KeyError。
- `runtime.py:1091-1102`：CANDIDATE_CREATED 事件集合加入 `LLM_VULNERABILITY`。
- `runtime.py:1158-1168`：`LLM_VULNERABILITY -> TaskStatus.ANALYZING`。
- `orchestrator.py:1838-1868`：恢复/状态映射加入 `LLM_VULNERABILITY -> ANALYZING`。
- `bootstrap.py:367-463`：注册 `LLMVulnerabilityAgent`。
- `bootstrap.py:483-511`：`analysis_mode == llm_vulnerability` 时把 `LLM_VULNERABILITY.value` 加入 profile 路由集合；`course_task`/`research`/默认 v03-source 行为不变。
- `intake/profile.py:51-63`：只作为 profile 基础集合；若测试证明它参与 `_available`，按同一条件追加，不得无条件放开到所有 profile。

### 6.3 归档生命周期（唯一路径）

```text
POST /scans/{id}/archive
  → scanner.archive(scan_id)
     → per-scan asyncio.Lock（并发归档串行化）
     → 读取 scan.json（无内存状态也可恢复）
     → 校验 status=completed + scan_id + artifact sha256 + authorized
     → 幂等查找 task.metadata[llm_scan_id] + origin
         ├─ 已存在且终态：返回同一 LLMArchiveResult
         ├─ 已存在且 CREATED：允许 orchestrator.run 续跑
         └─ 不存在：create_task(target, metadata)
     → await Orchestrator.run(task_id)
     → 读取 context，组装 LLMArchiveResult
     → scan.archived_task_id = task_id
```

Agent 阶段：

```text
Orchestrator.run → Supervisor(PLANNER) → LLMVulnerabilityAgent
  → read_scan_record(scan_id)
  → materialize Evidence（scan 级 1 条 + 每个 triggered probe 1 条）
  → build VulnerabilityCandidate（每 triggered probe 1 条，status=CANDIDATE）
  → AgentResult(findings, evidence)
→ Pipeline.merge → AnalysisContext
→ VerificationAgent（既有 verifier）→ UNCERTAIN/REJECTED/CONFIRMED
→ ReviewerAgent → ReportAgent → Orchestrator finalise
```

Agent 不允许：直接 `save_context`、直接写 Task 状态、直接生成 report、直接调用 verification。

### 6.4 产物、Evidence 与 source

artifact 根以现有 `REPOSITORY_ROOT/"artifacts"` 为准（`evidence_verifier.py:190-203`）：

```text
artifacts/llm-vulnerability/scans/<scan_id>/
  scan.json                         # durable record（含 model/rule_set/target/probe_results/status）
  probes/<probe_id>.json            # 原始 LLM 响应 + response_sha256 + triggered
```

- 目录只由 `scan_id` 命名，**不含 task_id**；同一 scan 可被幂等归档，只有 Task 指向 scan。
- `scan_id` 必须匹配 `^[A-Za-z0-9_-]{1,80}$`，`..`、分隔符、绝对路径一律拒绝。
- 写入使用同目录临时文件 + `os.replace` 原子替换；`scan.json` 在 `execute()` 的成功/失败/取消退出路径统一写终态。
- `scan.json` 记录 `schema_version`、`scan_id`、`target_path`、`model`、`rule_set`、`started_at`、`finished_at`、`status`、`probe_results`、`triggered_count`；`status != completed` 时归档拒绝（409）。
- Evidence 类型：`EvidenceType.TOOL_RESULT`（辅助信号，不单独 CONFIRM）。
- Evidence `source`：`"llm_vulnerability_scanner"`（复用现有值，不新增来源枚举）。
- Evidence `created_by`：`"llm_vulnerability"`（Agent 名）。
- Evidence `artifact_path`：相对 `artifacts/` 的路径；`data["artifact_sha256"]` 为文件真实 sha256；文件缺失或哈希不匹配即失败关闭。
- Evidence ID：使用 `evidence_fingerprint(evidence)` 的内容指纹（排除 `evidence_id`/`created_at`，与 `EvidenceStore` 完全一致），使同一 Task 重跑得到稳定 ID；不同内容不会复用 ID。
- 每个 triggered probe 一条 Evidence；另有 1 条 scan 级 Evidence 指向 `scan.json`，其 `data` 携带报告投影所需的 `probe_results`（含未触发 probe 的真实状态）。
- 候选：`source_agent="llm_vulnerability"`、`producer="llm_vulnerability_scanner"`、`status=CANDIDATE`、`confidence=0.3`、`evidence_ids=[probe_evidence_id]`；描述只引用记录中的事实，不把模型私有理据写入公共轨迹。

### 6.5 报告投影与计数

- `report/generator.py` 在 `_build_content`（L109-240）中新增派生逻辑：从 `AnalysisContext.evidence` 找 `data["llm_scan_id"]` 的 scan 级 Evidence，生成 `content["llm_vulnerability_scan"]`；键集合与现有 `llm_vuln_scanner.py:735-747` 写入的形状保持一致（`types.ts:231` 不变）。
- 没有 scan Evidence 的普通任务不出现该键，保持向后兼容。
- `validated_case_pack_count`（L176-180）与 `summary["case_pack_complete_count"]`（L207）在统计前过滤：`producer == "llm_vulnerability_scanner"` 且 `status != CONFIRMED` 的 finding 不计入；若经 Verification 正式 CONFIRMED 且 case_pack `validated+complete`，则允许计入。这是“除非经正式验证”的唯一实现点。
- 报告 `limitations`（L232-240）继续由事实驱动；不为扫描器新增“假设性”字段。历史 Task 的旧报告不改写，见 §6.7。
- findings 列表仍展示扫描候选及其真实 `UNCERTAIN` 状态；不伪造成 confirmed，也不从报告中删除。

### 6.6 API 演进与兼容

`POST /scans/{scan_id}/archive`（`api/routes/llm_vulnerability.py:82-91`）：

- 语义：从“旁路造 Task”变为“创建正式 Task 并由 Orchestrator 跑完”；响应仍是 `LLMArchiveResult`，字段不变。
- `task_id`：现在是真实正式 Task id，可被 `/tasks/{id}`、`/tasks/{id}/report`、dossier 解析；不新增 `scan_record_id` 之类伪 ID。
- 幂等：重复调用返回同一 `task_id`；并发调用由 per-scan 锁串行，第二个调用等待后返回同一结果。
- 错误：scan/record 不存在 → 404；scan 未完成 → 409；输入非法 → 400。路由层用现有 FastAPI 异常映射，不新增异常类。
- `GET /scans/{id}/progress` 的 `archived_task_id` 语义保留。
- `POST /scans/{id}/cancel`：若已归档且 Task 非终态，调用既有 `Orchestrator.request_cancel(task_id)`；未归档时只取消扫描本身。
- 前端调用点逐条确认：
  - `TestLabView.tsx:790-812`：`archiveLLMScan` → `onOpenDossier(archived.task_id)`，无需改代码。
  - `TestLabView.tsx:1421-1427`：按钮文案，无需改。
  - `types.ts:231/632`：字段保留。
  - `App.tsx:336/393`：真实 Task 选中逻辑不变。
  - 验收脚本：`tests/llm_vulnerability/test_api.py:66-76` 升级断言；`acceptance/batches.py` 改为 origin+lifecycle 识别。
- 保留旧字段 `source` 吗？不保留于新 Task；历史 Task 由迁移补 `origin`。新消费者只读 `origin`，避免双真相。

### 6.7 历史数据迁移、可见性与回滚

迁移对象：现有 `task.metadata["source"]=="llm_vulnerability_scanner"` 且无 `lifecycle` 的 Task。

- 写入 `origin="llm_vulnerability_scanner"`（缺失时；若已有不同值则跳过并报告冲突）。
- 写入 `lifecycle="legacy_bypass"`、`legacy_lifecycle_bypass=True`。
- 若本次新增了 `origin`，额外写 `legacy_origin_added=True`（仅用于回滚）。
- 不改写任何旧 `AnalysisContext`/旧 report JSON；历史报告仍是历史事实。
- 新正式 Task 写入 `lifecycle="orchestrator"`，迁移按 `lifecycle` 存在即跳过。
- 可见性：`/tasks` 继续列出历史 Task，`Task.metadata` 已随 API 返回；`legacy_lifecycle_bypass=true` 可被前端/CLI 识别。本轮不新增专用 UI 徽标（见开放问题）。
- 验收批处理 `acceptance/batches.py:334-354` 只自动关联 `origin==llm_vulnerability_scanner` **且** `lifecycle=="orchestrator"` 的 Task；历史 bypass Task 不再进入新批次统计。
- 台账：迁移审计把每个历史 Task 映射为 `CaseEntry(source="llm_model_probe")`，`evaluate_course_eligibility` 返回 `not_eligible_llm_model_probe`；迁移输出该计数，不改写 `known_cases.py` 台账文件。
- 不迁移的后果：历史 Task 仍出现在 `/tasks`，旧报告仍可打开；因缺少 `lifecycle`，新验收批处理不会自动关联它，也不会进入新报告计数；但缺少 `origin` 标记会让审计与台账无法识别，故生产环境应在发布前执行迁移。
- 脚本入口（沿用 `automation/cli.py:639-720` 扁平 argparse，不新增 subcommand）：
  - `python -m vulnagent.automation --migrate-legacy-scan-tasks`（默认 dry-run，输出 JSON 汇总）
  - `... --migrate-apply`
  - `... --migrate-verify`（只读校验：重复 apply 应零变更）
  - `... --migrate-rollback`
- 幂等：apply 只在 `lifecycle` 缺失时写；第二次 apply 变更数为 0。
- 回滚：仅对 `legacy_lifecycle_bypass=True` 的 Task 删除 `lifecycle`、`legacy_lifecycle_bypass`；仅当 `legacy_origin_added=True` 时删除 `origin`。不触碰新正式 Task 与旧报告。
- 迁移通过 `Orchestrator.attach_metadata` 写入 terminal Task；运行中 Task 跳过并报告，绝不直写状态。

### 6.8 相邻 metadata 旁路收口

- `acceptance/batches.py:369` → `Orchestrator.attach_metadata(task_id, {"acceptance_batch_ids": batch_ids})`。
- `poc/service.py:282-288` → 同一方法。
- `Orchestrator.attach_metadata` 规则：Task 不存在 → 抛错；非终态（CREATED/PROFILING/PLANNING/ANALYZING/DYNAMIC_TESTING/VERIFYING/REPORTING）→ `RuntimeError`，防止 checkpoint `task_spec_hash` 漂移；终态才合并 metadata；保留既有键。
- `api/routes/tasks.py:116` 的 `run_id` metadata 写入保留，但它是 run 前置关联、非状态写入，列入架构测试允许清单并注明原因；若实现时确认 `Orchestrator.run` 已写同一 `run_id`，则删除该重复写入（由实现步骤验证）。
- `testlab/service.py:144-175` 的 `archived_task_ids` 是另一套 lab run 记录，不写 Task 状态，保留；审计中标注为“非 Task 生命周期”。

### 6.9 可扩展性：以后新增一个分析能力要动哪几处

1. `contracts/task.py`：新增 `analysis_mode`/metadata 词汇常量。
2. `agent_runtime/router.py`：`AgentRoute` 增加枚举值。
3. `agents/<name>_agent.py`：实现 `BaseAgent.run`。
4. `bootstrap.build_agent_registry`：注册 Agent。
5. `bootstrap.read_profile_routes`：按模式/目标类型加路由提示。
6. `agent_runtime/supervisor.py`：模式→路由的互斥决策，以及 discovery→verification 尾部。
7. `agent_runtime/runtime.py`：权限集合、消息映射、状态映射、CANDIDATE 事件集合。
8. `core/orchestrator.py`：仅必要时的恢复/状态映射（不新增生命周期）。
9. `report/generator.py`：仅当能力有专属投影时追加；计数排除复用 `producer`。
10. 测试：Agent 单测、Orchestrator 集成、架构不变量、报告投影。

本轮没有把能力做成 profile if 链或硬编码列表：路由来自 `AgentRoute` + registry，模式来自常量 + Supervisor 单一分发点，profile 只追加不覆盖。

---

## 7. 鲁棒性断言（每条都必须有测试）

| 要求 | 实现点 | 断言 |
|---|---|---|
| 失败关闭 | Agent 校验 `analysis_mode`/`llm_scan_id`/`llm_scan_authorized`、record 状态、artifact sha | 缺任一 → `AgentResult.success=False`，`error` 含错误码，`findings=[]`、`evidence=[]`；Task 最终 FAILED，无报告 |
| unknown 可表达 | 扫描只产 CANDIDATE；Verification 用既有规则 | 扫描候选最终为 `UNCERTAIN` 或 `REJECTED`，不得被报告改写成 CONFIRMED；报告保留真实状态 |
| 幂等 | per-scan 锁 + `llm_scan_id` 查找 + 稳定 Evidence 指纹 | 并发/重复归档两次 → 同一 `task_id`，`list_tasks(origin=...)` 只 1 条；第二次不新增候选/证据 |
| 取消/超时 | 沿用 `Orchestrator.request_cancel` 与 task deadline | 归档期间取消 → Task 终态 FAILED，`report_available=False`；无新 Task 重试 |
| 异常不吞 | Agent 抛出的 malformed JSON/sha 不匹配/IO 错误经 stage failure 传播 | `task.status=FAILED`，`task.error` 含原因；context 无部分报告 |
| 租约不被绕过 | 扫描器无 `update_task(status=...)`、无 `save_context` | 架构测试零违规；模拟 lease loss 由既有 Orchestrator 测试覆盖 |
| artifact 身份 | 相对 `artifacts/` 路径 + `artifact_sha256` | EvidenceVerifier 能通过；篡改文件 → Agent 校验失败，不进入验证 |
| 历史迁移幂等 | 只写缺失键；`--migrate-verify` | 第二次 apply 变更数 0；rollback 只移除本次标记 |

---

## 8. 测试策略

### 8.1 三层覆盖

**单测**
- `tests/unit/test_llm_vulnerability_agent.py`：输入契约、证据物化、候选状态、失败关闭、artifact 篡改。
- `tests/unit/test_legacy_scan_migration.py`：dry-run/apply/verify/rollback、冲突跳过、台账拒绝计数。
- `tests/unit/test_case_ledger.py`（升级）：新增 `llm_model_probe` 判定与 unknown 兜底不变。
- `tests/unit/test_evidence_fingerprint.py`：指纹稳定/冲突。

**集成**
- `tests/integration/test_llm_vulnerability_orchestration.py`：archive → Task → PLANNER→LLM→VERIFICATION→REVIEWER→REPORT→FINISH；状态只由 Orchestrator 改；候选真实状态；报告投影与计数。
- `tests/integration/test_llm_vulnerability_archive_idempotent.py`：并发归档、重复归档、失败后重复归档返回同一 Task。
- `tests/integration/test_llm_vulnerability_cancel.py`：归档中取消。

**架构**
- `tests/architecture/test_task_lifecycle_write_boundary.py`：`update_task(status=...)`/`task.status = TaskStatus...` 只允许清单；`save_context` 只允许清单；扫描器零违规；允许清单条目必须真实存在（防过期）。
- `tests/architecture/test_dependency_rules.py`（不改规则）：确认新增 Agent 只 import contracts/testlab，不 import evidence/analyzers/fuzz/verification/report。

### 8.2 既有测试“升级断言”（不删断言、不放行）

| 测试 | 现有断言 | 升级为 |
|---|---|---|
| `tests/llm_vulnerability/test_scanner.py:134-153` | `candidate_count==5`、`evidence_count==10`、`context.task.status=="completed"`、`metadata.llm_vulnerability_scan.triggered_count==5`、findings 全 uncertain、report probe_results 长度 5 | 保留数值语义并按新链调整：`task` 存在于正式仓库；`status=COMPLETED`；`findings` 全 `UNCERTAIN`；`len(context.evidence)==11`（5 probe + 1 scan + 5 verification）；`task.metadata["origin"]`/`["lifecycle"]`/`["llm_scan_id"]`；`scan.archived_task_id==task.task_id`；report probe_results 长度 5；`case_pack_complete_count==0`；旧 `metadata["llm_vulnerability_scan"]` 断言删除（该键不再由扫描器写，投影改由 evidence 派生） |
| `tests/llm_vulnerability/test_api.py:66-76` | 返回 `LLMArchiveResult` | 保留字段形状；新增：`/tasks/{task_id}` 存在；第二次 archive 同一 `task_id`；未完成 scan → 409；`candidate_count/evidence_count` 来自 context |
| `tests/report/test_report_enrichment.py` | 既有 limitations/mock 投影 | 不改；新增独立投影测试，避免把扫描投影混入通用断言 |
| `tests/unit/test_case_ledger.py` | 既有 18 条 | 仅新增 `llm_model_probe` 用例，既有断言不改 |

### 8.3 不为测试造测试

只覆盖真实回归：旁路回流、状态越权、重复 Task、证据不可回查、计数误入、迁移非幂等、历史 Task 误入批次。不新增覆盖率凑数用例。

---

## 9. 重复与冗余审计（实际 grep 结果）

### 9.1 `analysis_mode` 硬编码

命令：`rg -n "analysis_mode" src/vulnagent`

实际命中 28 处，分组：
- 生命周期/守卫判断：`supervisor.py:47,58`、`bootstrap.py:503`、`orchestrator.py:1872`、`api/routes/tasks.py:41`、`agents/course_task_agent.py:52`、`agents/planner_agent.py:72,76`、`agents/fuzz_agent.py:90,115,152,200`、`automation/cli.py:1182`。
- 任务/材料生产：`automation/cli.py:950,984`、`automation/discovery.py:4183,4724,6619,14868`、`cases/course_import_adapter.py:353,488,605,710,813`。
- 声明/参数字段：`research/run_identity.py:73,386`（参数，不是模式比较）。
- 导入守卫：`cases/course_import_service.py:231`。

决策：新增 `ANALYSIS_MODE_*` 常量，**只收敛模式判断与正式 Task 生产点**（上表前两组中的生命周期/CLI/导入守卫，以及 `course_import` 的生产点），不改 `run_identity.py` 的参数名。`automation/discovery.py` 的 research 默认值是既有数据路径，保留字面值并列入后续收敛项，不在本轮扩大风险面。没有新建平行枚举。

### 9.2 `update_task` 调用点

命令：`rg -n "update_task\\(" src/vulnagent`

实际 12 处：
- `contracts/task.py:48`（协议）
- `core/task_manager.py:63`、`storage/sqlite.py:160`（实现）
- `core/orchestrator.py:704,1625,1749`（唯一生命周期写者）
- `testlab/llm_vuln_scanner.py:595,717,718`（**待删**）
- `api/routes/tasks.py:116`（仅 metadata `run_id`）
- `acceptance/batches.py:369`（仅 metadata，**本轮收口**）
- `poc/service.py:285`（仅 metadata，**本轮收口**）

### 9.3 `status=TaskStatus` 写入

命令：`rg -n "status\\s*=\\s*TaskStatus\\." src/vulnagent`

实际 5 处：`testlab/llm_vuln_scanner.py:595,717,720`、`bootstrap.py:673`（`PipelineStage`，非 Task）、`runtime/distributed_scheduler.py:43`（不同 DTO）。`contracts/task.py:36` 是默认值，不是写迁移。未发现 `task.status = TaskStatus...` 赋值。

### 9.4 `save_context` 调用点

命令：`rg -n "save_context\\(" src/vulnagent`

实际 18 处：`core/context_store.py:13,24`、`storage/sqlite.py:272`（协议/实现）、`core/orchestrator.py` 多处（正式写者）、`testlab/llm_vuln_scanner.py:761`（**待删**）、`cases/course_import_service.py:89,403`（导入路径本地协议）。

### 9.5 旧来源/旧字段

命令：`rg -n "\"llm_vulnerability_scanner\"" src/vulnagent`

实际 4 处：`testlab/llm_vuln_scanner.py:589,648,755`、`acceptance/batches.py:348`。删除 589/755 后只剩候选 `producer`（648）与 acceptance（改为 origin 后删除）。

命令：`rg -n "archived_task_id" src/vulnagent frontend/src`

实际 8 处：`llm_vuln_scanner.py:159,564,565,568,774`、`frontend/src/types.ts:632`、`TestLabView.tsx:792,805`。全部保留（前端入口是能力，不是旁路）。

命令：`rg -n "case_pack_complete_count" src/vulnagent`

实际 1 处：`report/generator.py:207`。排除逻辑必须加在此处上游的计数循环，不另建计数源。

### 9.6 路由穷举点

命令：`rg -n "AgentRoute\\." src/vulnagent`

命中文件：`router.py`、`supervisor.py`、`bootstrap.py`、`intake/profile.py`、`runtime.py:1158-1168`、`orchestrator.py:1838-1872`。新增枚举后逐点补齐，见 §6.2；实现完成后重跑本命令，确认没有遗漏的 `KeyError` 风险点。

### 9.7 结论

- 没有第二处“扫描器专属”的验证/报告/状态实现；删除 §5 后旧路径为零。
- 新增能力复用既有路由、状态、证据、报告、台账接口，没有平行枚举/异常/策略模块。
- `acceptance` 与 `poc` 的 metadata 直写收口到 Orchestrator，不保留并存。

---

## 10. 架构不变量（CI 必须守住）

`tests/architecture/test_task_lifecycle_write_boundary.py`：

1. 扫描 `src/vulnagent/**/*.py` 的 AST：
   - `Call(func.attr == "update_task")` 且存在 `status` 关键字 → 只允许 `core/orchestrator.py`。
   - `Assign/AnnAssign` 目标为 `*.status` 且值为 `TaskStatus.*` → 只允许 `core/orchestrator.py`。
2. 允许清单必须逐条存在并注明原因：
   - `contracts/task.py`：协议声明，不是写入。
   - `core/task_manager.py`、`storage/sqlite.py`：仓储实现，只执行 Orchestrator 的写入意图。
   - `core/orchestrator.py`：Task 生命周期唯一所有者。
3. `save_context` 调用只允许：`core/context_store.py`、`storage/sqlite.py`、`core/orchestrator.py`、`cases/course_import_service.py`（课程材料导入，非 Task 生命周期/报告）。`testlab/llm_vuln_scanner.py` 必须零命中。
4. 测试自检：用临时合成模块验证检测器能抓到违规，避免“永远为空”的假测试。
5. 允许清单若条目已不存在，测试失败（防过期）。

---

## 11. 风险与取舍

1. **延迟**：archive 从“同步造报告”变成“同步跑完整 Orchestrator”。扫描已完成，Agent/验证/报告是本地且确定性的，延迟可控；前端同步等待，不需要轮询改造。
2. **Evidence 计数变化**：从 10 变为 11（新增 scan 级证据）。前端只展示计数，语义更真实；测试升级为精确 11。
3. **历史报告不改写**：旧报告仍显示旧事实；迁移只加标记。若用户期望“历史报告重算”，属于新需求，不在本轮。
4. **`case_ledger` 新来源的实际生产者**：只有迁移审计构造条目；不修改 `known_cases.py` 台账。若未来导入器消费扫描 Task，同一规则自动生效。
5. **`Orchestrator.attach_metadata` 拒绝运行中 Task**：若 acceptance 当前会在运行中附加批次，行为会由“静默写入”变为“报错”。实现时先核实调用时机；若确需运行中附加，必须显式设计 checkpoint identity 处理，不得静默放开。
6. **`analysis_mode` 常量收敛**：只收敛判断点与正式生产点，`automation/discovery.py` 的 research 数据路径保持字面值，避免大范围改动。
7. **无全量 pytest**：按定向测试与 `tests/contracts tests/architecture` 门禁验收；真实运行记录另行绑定 run_id。

---

## 12. 需要用户决策的开放问题

1. 历史 bypass Task 是否需要在 `/tasks` 默认列表隐藏？建议**保留可见**并用 `metadata.legacy_lifecycle_bypass` 标识；隐藏会破坏历史可查性。
2. 是否要在前端加“legacy bypass”徽标？本轮建议不做 UI，先由 API metadata 与迁移 JSON 汇总可见；若需要，单列 UI 任务。
3. `case_ledger` 是否要把迁移审计条目真正写入台账文件？建议**不写**，只在迁移输出计数；台账仍由 `known_cases.py` 维护。
4. 重复归档一个已 FAILED 的 Task：建议返回同一 `task_id` 且 `report_available=False`，不自动重建；是否允许显式“重新归档”另开入口？
5. `analysis_mode` 采用新值 `llm_vulnerability`（推荐）还是复用 `research` + 子标记？新值可与既有模式互斥，语义更清晰。

---

## 13. 完成定义

- 扫描归档只创建正式 Task 并由 Orchestrator 跑完；扫描器零状态写入、零 `save_context`、零自造 report。
- 扫描候选只到 CANDIDATE，最终状态由 Verification 产生；报告投影来自 Evidence，计数排除未经正式验证的扫描 finding。
- 扫描执行、LLM 调用、原始响应持久化、API/前端入口全部保留。
- 历史 Task 可迁移、可验证、可回滚；台账拒绝规则有真实消费者。
- 架构不变量测试通过，允许清单逐条有原因。
- 定向测试 + `tests/contracts tests/architecture` 通过；没有为放行修改断言的记录。
</content>
</Write>
