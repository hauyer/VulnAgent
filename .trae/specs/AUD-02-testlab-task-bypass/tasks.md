# AUD-02 任务清单（路线 A）

> 配套 `spec.md`。每项按顺序实施；每步先跑定向测试，失败先定位实现，**不许改测试放行**。
> 行号为本规格编写时的当前值；实施时若因前置任务位移，先复核再改。
> 不做 git 写操作；不跑全量 pytest；不新建本目录之外文档。
>
> **实施状态（2026-11-02）：T1–T12 全部完成，定向测试全绿。**

---

## T1：建立 durable scan record 与 artifact 布局

**文件**
- `src/vulnagent/testlab/models.py`（L155 附近，复用既有 `LLMScanProgress`/probe 模型）新增 `LLMScanRecord`，只组合既有字段：`schema_version/scan_id/target_path/model/rule_set/started_at/finished_at/status/probe_results/triggered_count`。
- 新建 `src/vulnagent/testlab/scan_record.py`：`SCAN_ROOT="llm-vulnerability/scans"`、`SCAN_RECORD_FILENAME="scan.json"`、`scan_dir(scan_id)` 路径校验、`write_scan_record`（临时文件 + `os.replace`）、`read_scan_record`、`materialize_scan_evidence`、`build_scan_candidates`。
- `src/vulnagent/testlab/llm_vuln_scanner.py` 的 `execute()`（`archive` L558 之前，实施时以 `async def execute` 定位）：在成功/失败/取消的统一退出路径写 `scan.json` 与 `probes/<probe_id>.json`。

**测试**
- 新建 `tests/llm_vulnerability/test_scan_record.py`。

**验收断言**
- `scan.json` 恰好位于 `artifacts/llm-vulnerability/scans/<scan_id>/scan.json`，路径不含 `task_id`。
- 每个 probe 都有 `probes/<probe_id>.json`，且记录 `response_sha256`。
- `read_scan_record("../x")`、绝对路径、含 `/`/`\` 的 scan_id 抛 `ValueError`。
- 写入后目录无残留临时文件；`json.load` 可 round-trip。
- 未完成扫描的记录 `status != "completed"`，`archive` 据此拒绝。
- `LLMScanRecord` 字段与既有 `LLMScanProgress`/probe 模型无同义重复。

---

## T2：公开内容指纹，杜绝复制

**文件**
- `src/vulnagent/evidence/store.py` L53-57：抽出 `evidence_fingerprint(evidence: Evidence) -> str`（现有 `hashlib.sha256` + `model_dump(exclude={"evidence_id","created_at"})` 逻辑原样），`_fingerprint` 改为委托调用。

**测试**
- 新建 `tests/unit/test_evidence_fingerprint.py`。

**验收断言**
- 同一 `Evidence`（除 `evidence_id/created_at` 外相同）两次调用返回同一 64 位 hex。
- 修改 `data`/`artifact_path`/`reliability` 任一字段后指纹不同。
- `EvidenceStore.save` 对同 `evidence_id` 不同内容仍抛 `ValueError`，错误语义不变。
- `evidence_fingerprint` 被 `scan_record.py` 导入使用（不是只定义不消费）。

---

## T3：归档路径迁到 Orchestrator，删除全部旁路

**文件**
- `src/vulnagent/testlab/llm_vuln_scanner.py` L558-783 重写：
  - 删除 L595、L717-726、L605-633、L668-687、L727-761、L762-773、L589（详见 spec §5）。
  - 保留 L564-572 的幂等入口，改为按 `task.metadata[llm_scan_id] + origin` 查找正式 Task。
  - 新增 per-scan `asyncio.Lock`（`self._archive_locks: dict[str, asyncio.Lock]`，`finally` 清理），并发归档串行。
  - 校验 `scan.json` 存在、`status=="completed"`、`llm_scan_authorized`；不满足抛 `ValueError`/`FileNotFoundError`（不新增异常类）。
  - 创建 Target：`TargetType.ARCHIVE`，`target.metadata` 写 `analysis_mode=llm_vulnerability`、`llm_scan_id`、`llm_scan_authorized=True`、`model_name`。
  - 调用既有 `self.services.task_manager.create_task`，Task metadata 写 `origin=llm_vulnerability_scanner`、`lifecycle=orchestrator`、`llm_scan_id`、`model_name`。
  - `await self.services.orchestrator.run(task_id)`；从 `context_repository` 读 context 生成 `LLMArchiveResult`。
  - `scan.archived_task_id = task_id`。
  - `cancel(scan_id)`：若 `archived_task_id` 存在且 Task 非终态，调用 `orchestrator.request_cancel`。
- `src/vulnagent/api/app.py` L122-145：按新构造器调整 scanner 依赖；删除不再使用的 `capabilities.verifier`/`report_generator`/`context_repository` 注入（先 `rg` 确认零其他调用）。
- 删除后清理不再使用的 import 与字段。

**测试**
- 升级 `tests/llm_vulnerability/test_scanner.py`（见 T11）。
- 新建 `tests/integration/test_llm_vulnerability_archive_idempotent.py`。
- 新建 `tests/integration/test_llm_vulnerability_cancel.py`。

**验收断言**
- 归档后 `task_manager.list_tasks()` 中 `metadata[llm_scan_id]==scan_id` 的 Task 恰好 1 条。
- `context.task.status == TaskStatus.COMPLETED`；`scan.archived_task_id == task.task_id`。
- 第二次 archive 返回同一 `task_id`，Task 数仍为 1，候选/证据数不增长。
- 并发两次 archive（`asyncio.gather`）返回同一 `task_id`，不产生第二条 Task。
- 归档中取消 → `task.status == FAILED`，`report_available is False`；不自动创建新 Task。
- 文件内不再出现 `update_task(status=`、`save_context(`、`report_generator.generate`（可用 AST 断言）。

---

## T4：新增 `LLMVulnerabilityAgent`

**文件**
- 新建 `src/vulnagent/agents/llm_vulnerability_agent.py`：
  - 继承 `BaseAgent`，`name="llm_vulnerability"`。
  - `run(task, context)` 读取 `task.target.metadata`：`analysis_mode`、`llm_scan_id`、`llm_scan_authorized`；任一缺失/不匹配 → `AgentResult(success=False, error="llm_scan_invalid_input: ...", findings=[], evidence=[])`。
  - 调用 `scan_record.read_scan_record` / `materialize_scan_evidence` / `build_scan_candidates`。
  - 返回 `AgentResult(agent_name="llm_vulnerability", findings=[CANDIDATE...], evidence=[TOOL_RESULT...])`。
  - 不调用 `save_context`、不写 Task、不生成 report、不调用 verifier。

**测试**
- 新建 `tests/unit/test_llm_vulnerability_agent.py`。

**验收断言**
- 正常记录（N triggered）→ N 条 findings，全部 `VulnerabilityStatus.CANDIDATE`；`len(evidence)==N+1`（N probe + 1 scan）。
- 所有证据 `evidence_type==EvidenceType.TOOL_RESULT`、`source=="llm_vulnerability_scanner"`、`created_by=="llm_vulnerability"`。
- 每条证据 `artifact_path` 相对 `artifacts/` 可解析，`data["artifact_sha256"]` 与文件实际 sha256 一致。
- 证据 ID 等于 `evidence_fingerprint(evidence)`；同一 Task 重跑 ID 稳定。
- 缺失 `analysis_mode`/`llm_scan_id`/`llm_scan_authorized` → `success is False`，`error` 含 `llm_scan_invalid_input`，finding/evidence 为空。
- 篡改 probe 文件后 → `success is False`，不产出候选。

---

## T5：路由、Supervisor、Runtime、Bootstrap 与 `analysis_mode` 常量

**文件**
- `src/vulnagent/contracts/task.py`：新增常量 `ANALYSIS_MODE_COURSE_TASK/RESEARCH/COURSE_IMPORT/LLM_VULNERABILITY`、`TASK_ORIGIN_LLM_VULNERABILITY`、`TASK_LIFECYCLE_ORCHESTRATOR/LEGACY_BYPASS`、`METADATA_LLM_SCAN_ID/ORIGIN/LIFECYCLE/LEGACY_BYPASS/LEGACY_ORIGIN_ADDED`、`LLM_SCAN_AUTHORIZED_KEY`。
- `src/vulnagent/agent_runtime/router.py` L10-24：新增 `LLM_VULNERABILITY="llm_vulnerability"`。
- `src/vulnagent/agent_runtime/supervisor.py` L47-62：新增互斥模式分支；L115-121 把 `LLM_VULNERABILITY` 加入 discovery→verification 尾部。
- `src/vulnagent/agent_runtime/runtime.py` L1023-1054 discovery 集合、L1056-1089 消息映射、L1091-1102 CANDIDATE 事件、L1158-1168 状态映射。
- `src/vulnagent/bootstrap.py` L367-463 注册 Agent；L483-511 按模式追加路由。
- `src/vulnagent/core/orchestrator.py` L1838-1868 恢复/状态映射新增 `LLM_VULNERABILITY -> ANALYZING`。
- 收敛 `analysis_mode` 判断/生产字面量：`supervisor.py:47,58`、`bootstrap.py:503`、`orchestrator.py:1872`、`api/routes/tasks.py:41`、`agents/course_task_agent.py:52`、`agents/planner_agent.py:72,76`、`agents/fuzz_agent.py:90,115,152,200`、`automation/cli.py:950,984,1182`、`cases/course_import_service.py:231`、`cases/course_import_adapter.py:353,488,605,710,813`。
- `intake/profile.py:51-63`：若测试证明参与 `_available`，按模式条件追加；否则不动。

**测试**
- 新建 `tests/unit/test_supervisor_llm_route.py`。
- 新建 `tests/contracts/test_analysis_mode_vocabulary.py`。
- 新建 `tests/integration/test_llm_vulnerability_orchestration.py`。

**验收断言**
- `analysis_mode==llm_vulnerability`：`PLANNER → LLM_VULNERABILITY → VERIFICATION → REVIEWER → REPORT → FINISH`。
- `course_task`/`research`/默认 `v03-source` 的路由结果与改动前完全一致（回归断言）。
- 同时出现两个已知模式 → `REPORT` 且 `execution_failed=True`。
- Registry 缺 `LLM_VULNERABILITY` → `REPORT` 且 `execution_failed=True`，不抛 KeyError。
- `runtime._validate_finding_authority` 接受该 route 的 `CANDIDATE`，拒绝 `CONFIRMED`。
- `runtime._request_message`/状态映射对 `LLM_VULNERABILITY` 有显式条目。
- 四个 `ANALYSIS_MODE_*` 常量值与既有字符串逐一相等；`rg "analysis_mode"` 不再出现模式判断字面量（`run_identity` 参数除外）。

---

## T6：报告投影与计数排除

**文件**
- `src/vulnagent/report/generator.py` L109-240：
  - 在 `_build_content` 中从 `context.evidence` 找 scan 级证据（`data[llm_scan_id]`），生成 `content["llm_vulnerability_scan"]`，键集合与旧 `llm_vuln_scanner.py:735-747` 保持一致。
  - L176-180 计数循环与 L207 写入前过滤：`producer=="llm_vulnerability_scanner"` 且 `status != CONFIRMED` 的 finding 不计入 `validated_case_pack_count` / `case_pack_complete_count`。
  - 无 scan 证据时不写该键。

**测试**
- 新建 `tests/report/test_report_llm_scan_projection.py`。

**验收断言**
- 含扫描证据的报告：`content["llm_vulnerability_scan"]["probe_results"]` 长度与记录一致；`case_pack_complete_count == 0`。
- 扫描候选若被构造成 `CONFIRMED` 且 case_pack `validated+complete`，计数为 1（证明“经正式验证才计入”）。
- 普通 v03-source 报告无 `llm_vulnerability_scan` 键，既有 `mock`/`limitations` 断言不变。
- `findings` 中扫描候选保留真实 `UNCERTAIN`，不出现伪造 CONFIRMED。

---

## T7：API 语义演进与前端兼容

**文件**
- `src/vulnagent/api/routes/llm_vulnerability.py` L82-91：保留 `LLMArchiveResult` 形状；增加 404/409/400 映射；`cancel` 桥接 `orchestrator.request_cancel`。
- `src/vulnagent/api/app.py` L122-180：与 T3 的构造器保持一致。

**测试**
- 升级 `tests/llm_vulnerability/test_api.py` L66-76。

**验收断言**
- `POST /scans/{id}/archive` 返回 `scan_id/task_id/candidate_count/evidence_count/report_available` 五字段，`task_id` 可在 `/tasks/{id}` 查到。
- 同一 scan 第二次 archive 返回同一 `task_id`；Task 总数不增。
- 未完成 scan → 409；不存在 scan/记录 → 404。
- `GET /scans/{id}/progress` 的 `archived_task_id` 在归档后等于 `task_id`。
- 前端契约字段 `types.ts:231/632` 不变；`TestLabView.tsx:790-812` 的 `onOpenDossier(archived.task_id)` 仍可打开卷宗。

---

## T8：相邻 metadata 旁路收口

**文件**
- `src/vulnagent/core/orchestrator.py` L577-593 附近新增 `attach_metadata(task_id, metadata) -> Task`：
  - Task 不存在 → 抛错；非终态 → `RuntimeError`；终态 → `task_manager.update_task(task_id, metadata=...)`，保留既有键。
- `src/vulnagent/acceptance/batches.py` L334-354：自动关联条件改为 `origin==llm_vulnerability_scanner and lifecycle==orchestrator`；L357-369 删除直接 `update_task`，改调 `orchestrator.attach_metadata`。
- `src/vulnagent/api/routes/acceptance.py` L70：按需注入 orchestrator，调用签名保持。
- `src/vulnagent/poc/service.py` L282-288：改调 `orchestrator.attach_metadata`。
- `src/vulnagent/api/routes/tasks.py` L116：保留（metadata-only，非状态写入）；若确认 `Orchestrator.run` 已写同一 `run_id`，删除重复写入。

**测试**
- 新建 `tests/unit/test_task_metadata_attachment.py`。
- 升级 `tests/acceptance` 相关批次关联测试（若存在；无则新增最小用例）。

**验收断言**
- 运行中 Task 调 `attach_metadata` → `RuntimeError`；终态 Task 可合并，既有 metadata 键全部保留。
- 新正式 scanner Task 被批次自动关联；历史 `legacy_bypass` Task 不被关联。
- `acceptance/batches.py`/`poc/service.py` 不再出现 `update_task(` 调用。
- 其他异常不被捕获吞掉（测试用不存在 task_id 断言抛错）。

---

## T9：历史迁移与台账拒绝

**文件**
- `src/vulnagent/cases/case_ledger.py`：
  - L43-54 增加 `SOURCE_LLM_MODEL_PROBE="llm_model_probe"` 并加入 `SOURCE_VALUES`。
  - L126-137 增加 `COURSE_NOT_LLM_PROBE="not_eligible_llm_model_probe"` 并加入 `COURSE_ELIGIBILITY_VALUES`。
  - L336+ `evaluate_course_eligibility` 在 mock 判定之后、rubric 之前增加：`source == SOURCE_LLM_MODEL_PROBE -> COURSE_NOT_LLM_PROBE`。
- `src/vulnagent/cases/__init__.py` L21-95：导出新常量。
- 新建 `src/vulnagent/automation/legacy_scan_migration.py`：
  - `plan/apply/verify/rollback`；只处理 `source==llm_vulnerability_scanner` 且 `lifecycle` 缺失的 Task。
  - 写入 `origin`（缺失时）、`lifecycle=legacy_bypass`、`legacy_lifecycle_bypass=True`、必要时 `legacy_origin_added=True`；通过 `Orchestrator.attach_metadata`。
  - 用 `CaseEntry(source=SOURCE_LLM_MODEL_PROBE)` 计算拒绝计数，不写台账文件。
- `src/vulnagent/automation/cli.py` L639-720：增加 `--migrate-legacy-scan-tasks`、`--migrate-apply`、`--migrate-verify`、`--migrate-rollback`（默认 dry-run）。

**测试**
- 新建 `tests/unit/test_legacy_scan_migration.py`。
- 升级 `tests/unit/test_case_ledger.py`（仅新增用例）。

**验收断言**
- dry-run 不写任何 Task；输出 `scanned/eligible/applied/skipped_conflict/not_eligible_llm_probe` 计数。
- apply 后 legacy Task 有 `origin`、`lifecycle=="legacy_bypass"`、`legacy_lifecycle_bypass=True`；新正式 Task 不被触碰。
- 第二次 apply 变更数为 0；`--migrate-verify` 成功。
- rollback 仅移除本次标记（`origin` 仅在 `legacy_origin_added=True` 时移除），旧报告 JSON 不变。
- `evaluate_course_eligibility(CaseEntry(source=SOURCE_LLM_MODEL_PROBE,...))` 返回 `COURSE_NOT_LLM_PROBE`；既有 18 条断言不变。

---

## T10：架构不变量测试

**文件**
- 新建 `tests/architecture/test_task_lifecycle_write_boundary.py`。

**验收断言**
- AST 扫描：`update_task(..., status=...)` 只允许 `core/orchestrator.py`；`*.status = TaskStatus.*` 只允许 `core/orchestrator.py`。
- 允许清单逐条存在：`contracts/task.py`（协议）、`core/task_manager.py`/`storage/sqlite.py`（实现）、`core/orchestrator.py`（唯一所有者），每条附原因字符串。
- `save_context` 只允许 `core/context_store.py`、`storage/sqlite.py`、`core/orchestrator.py`、`cases/course_import_service.py`；`testlab/llm_vuln_scanner.py` 零命中。
- 自检用例：临时合成一个含 `update_task(status=...)` 的模块，检测器必须报违规（证明测试不是恒真）。
- 允许清单文件缺失/条目过期时测试失败。

---

## T11：既有测试升级清单（不删断言）

**文件与断言**
- `tests/llm_vulnerability/test_scanner.py` L134-153：
  - 保留 `candidate_count==5`、`status==COMPLETED`、findings 全 `UNCERTAIN`、report `probe_results` 长度 5。
  - `evidence_count` 从 10 改为 11（5 probe + 1 scan + 5 verification）。
  - 删除旧 `task.metadata["llm_vulnerability_scan"]` 断言，改为 `origin/lifecycle/llm_scan_id` 断言。
  - 新增 `scan.archived_task_id == task.task_id`、`case_pack_complete_count==0`。
- `tests/llm_vulnerability/test_api.py` L66-76：保留返回类型与五字段；新增幂等、`/tasks/{id}`、409。
- `tests/unit/test_case_ledger.py`：仅新增 `llm_model_probe` 用例；既有断言不改。
- `tests/report/test_report_enrichment.py`：不改；扫描投影放独立测试文件。
- 断言变更必须逐条对应 spec §8.2；不得把失败断言改成恒真/跳过。

---

## T12：验证命令（最后执行，不跑全量）

每个 pytest 进程使用独立 `--basetemp`（AGENTS §18）：

```powershell
python -m pytest tests/llm_vulnerability -q --basetemp=artifacts/local_scratch/pytest_tmp/aud02_llm
python -m pytest tests/unit/test_llm_vulnerability_agent.py tests/unit/test_legacy_scan_migration.py tests/unit/test_case_ledger.py tests/unit/test_evidence_fingerprint.py tests/unit/test_task_metadata_attachment.py tests/unit/test_supervisor_llm_route.py -q --basetemp=artifacts/local_scratch/pytest_tmp/aud02_unit
python -m pytest tests/integration/test_llm_vulnerability_orchestration.py tests/integration/test_llm_vulnerability_archive_idempotent.py tests/integration/test_llm_vulnerability_cancel.py -q --basetemp=artifacts/local_scratch/pytest_tmp/aud02_integration
python -m pytest tests/report/test_report_llm_scan_projection.py -q --basetemp=artifacts/local_scratch/pytest_tmp/aud02_report
python -m pytest tests/contracts -q --basetemp=artifacts/local_scratch/pytest_tmp/aud02_contracts
python -m pytest tests/architecture -q --basetemp=artifacts/local_scratch/pytest_tmp/aud02_architecture
```

完成条件：
- 上述命令全绿；失败必须先定位实现，不得修改断言放行。
- 重跑 spec §9 的 grep 审计：`update_task(status=...)`/`save_context` 在 `testlab/llm_vuln_scanner.py` 零命中。
- 未执行全量 pytest；未做 git 写操作；未改 `verification/` 判定、授权边界、settings 默认值、`.env`。
</content>
</Write>
