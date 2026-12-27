# AUD-07 / AUD-10 案例资格链 Spec

## Why

当前"报告能出"与"案例能被课程计数"是两条互不相干的判断：

- AUD-10：`report/generator.py` L211-212 用 `bool(request.findings) and all(findings.mock)` 推导 `mock`，空 findings 直接判 `mock=False`；`cases/case_pack.py` 的 `validate_case_pack_or_raise`（L280-360）只校验证据完整性与运行身份，完全不看 profile/mock；`case_ledger.evaluate_course_eligibility`（L327-396）只排除 `source=teaching_sample`。结果是 mock profile 产出的案例包/台账条目可以混入正式案例。
- AUD-07：`generator.py` L223-233 只把 `missing_evidence_ids` / `evidence_complete=False` 写进 `limitations`；`core/orchestrator.py` L378-384 的终态判断只看 `context.reports` 是否非空。证据链不完整的任务照样 COMPLETED，台账也没有字段可以据此判 `not_eligible`。

本 spec 把两者收成同一条链：**任务终态 → 报告事实 → 案例包资格 → 台账计数**，每一层都不再各自解释"是否算数"。

## What Changes

- **AUD-10**
  - 新增共享判定：`profile == "mock"` 即 mock；含 `metadata["mock"]=True` 的 finding 即 mock finding（大小写归一）。
  - `validate_case_pack_or_raise` 新增可选 `profile` / `findings` 入参，mock 时抛 `CasePackValidationError`。
  - `evaluate_course_eligibility` 新增 mock profile 判定，返回新状态 `not_eligible_mock_profile`。
  - 报告 `content["mock"]` 改为按 profile 判定；空 findings 不再被当作"非 mock"，并在 `limitations` 记录 `execution_profile`。
  - 旧任务无 `execution_profile` 时保留原 findings 探测作为兼容回退（不改变旧报告语义）。
- **AUD-07**
  - `_finalise_report(terminal="completed")` 冻结终态时读取报告 `limitations.evidence_complete`，写入 `task.metadata["evidence_grade"]`（`complete` / `incomplete` / `unknown`）。
  - `CaseEntry` 新增 `evidence_grade` 与 `execution_profile` 字段（均有默认值，旧 JSON 反序列化不炸）。
  - 台账对 `evidence_grade=incomplete` 判 `not_eligible_insufficient_evidence`；`unknown` 判 `review_pending`（不计数，但不硬判"无证据"）。
  - **判定顺序纪律**（实施后按用户硬点 A 定稿）：`teaching → mock → rubric → fault_not_applicable → 既有门槛（project/输入 hash/独立验证/根因）→ severity 具体拒绝 → incomplete → blockers(review_pending) → unknown(review_pending) → eligible`。原则是**具体原因优先于信息不足**：`incomplete` 是具体否定事实，先于"材料待补"；`unknown` 只作最后兜底，不能盖掉更具体的缺口原因。
  - `/tasks` 通过既有 `Task.metadata` 暴露 `evidence_grade` / `execution_profile`，不新增公共字段、不改 API 响应模型。
- **BREAKING（内部语义）**：mock profile 或含 mock finding 的案例包不再能通过 `validate_case_pack_or_raise`；证据不完整任务的台账资格从"未知"收紧为"不计数"。

## Impact

- Affected specs：报告 mock 语义、案例包导出资格、课程台账 E2 资格、Task 终态元数据。
- Affected code：
  - `src/vulnagent/report/generator.py`
  - `src/vulnagent/cases/case_pack.py`
  - `src/vulnagent/cases/case_ledger.py`
  - `src/vulnagent/core/orchestrator.py`
  - `src/vulnagent/bootstrap.py`
  - `src/vulnagent/cases/known_cases.py` / `course_import_adapter.py`（字段回填）
  - `tests/report/test_report_enrichment.py`、`tests/unit/test_stage_f_report_and_case_pack.py`、`tests/unit/test_case_ledger.py`、`tests/integration/test_stage_d_orchestrator_finalise.py`
- 不改：`verification/` 判定分支、授权边界、settings 默认值、`.env`。

## 设计决策（对应必须回答的 5 个问题）

### Q1 闸门放在哪一层：两处都要，但职责分开

1. `cases/case_pack.validate_case_pack_or_raise`：**案例包导出资格**。mock profile 或 mock finding 直接抛 `CasePackValidationError`，让 pack 在报告投影里 `validated=False`，绝不会被计为 `case_pack_complete_count`。
2. `cases/case_ledger.evaluate_course_eligibility`：**计数资格的唯一权威**。即使有人手工导入、绕过 case_pack 校验，mock/证据不完整条目也不能进入 `eligible` 计数。

理由：现有导入路径（`course_import_adapter`、`known_cases`）不经过 `validate_case_pack_or_raise`，只做一层会留洞；反过来只做 ledger 又会让报告里的 case-pack 完整性指标失真。两层同时存在，口径相同（共享判定函数）。

策略选择：**"报告能出但案例不算数"**，而非"导出即拒绝"。`_case_pack_block` 已经捕获 `CasePackValidationError` 并写 `validation_problems`（L930-932），报告仍可生成；拒绝发生在"计入案例"这一步。这样与 AUD-07 的可见性要求一致：任务/报告可读，但资格被收紧。

### Q2 `evidence_grade` 存哪

- 存 `task.metadata["evidence_grade"]`，不新增 Task 字段、不建新表。
  - 理由：`Task.metadata` 已是自由扩展字典（`contracts/task.py` L31/L40），SQLite 以 payload 存整条 Task，新增键天然向后兼容；`/tasks` 已经序列化 `Task`，因此 API 立刻可读。
- 取值：`"complete"` / `"incomplete"` / `"unknown"`。
- 兼容：
  - 旧任务/旧产物无此键 → 读取时默认 `"unknown"`（不是 `"complete"`，避免把未核验当完整）。
  - `CaseEntry.from_dict` 已按 `cls.__dataclass_fields__` 过滤未知键（`case_ledger.py` L302-310），新增字段有默认值，旧 JSON 不会 KeyError。
  - `known_cases` 的 8 条 curated 记录（实施后定稿）：有完整原始产物核验的 4 条（`c119_strcpy` / `cybergym_arvo_44034` / `vulngym_nltk_shutdown_dos` / `teachpool_other15`）显式 `evidence_grade="complete"`；4 条负结果/exploitgym smoke（`raw_artifacts_verified=False`）显式 `evidence_grade="unknown"`，不把负结果冒充为完整证据。资格结论均不变（见 Q5 实测）。

### Q3 mock 语义如何统一

- 单一实现放中立模块 `cases/mock_policy.py`（实施后按用户硬点 D 定稿）：
  - 理由：`case_pack.py` 已依赖 `case_ledger.py`；若把共享判定放 `case_pack`，`case_ledger` 再反向导入会形成循环。`report/generator.py → cases.case_pack` 方向已存在，`cases/` 不反向依赖 `report/`，因此独立小文件 `cases/mock_policy.py` 是最安全的落点。
  - `is_mock_profile(profile: str) -> bool`：大小写/空白归一后等于 `"mock"`。
  - `finding_is_mock(finding) -> bool`：`metadata.get("mock") is True`。
  - `case_is_mock(profile: str, findings: Iterable[Any]) -> bool`：profile mock 或任一 finding mock。
- 三处调用：
  - `report/generator.py`：`content["mock"] = is_mock_profile(task_profile)`；**仅当 profile 键缺失时**回退旧 findings 探测（兼容旧报告）。
  - `case_pack.validate_case_pack_or_raise`：`profile` + `findings` 走 `case_is_mock`。
  - `case_ledger.evaluate_course_eligibility`：`entry.execution_profile` 走 `is_mock_profile`。
- 不在 `report` 与 `ledger` 各写一份判断；`bootstrap.MOCK_PROFILE` 仍是装配期常量，不反向依赖 `cases`。

### Q4 阻断后的可见性

- `/tasks`（`api/routes/tasks.py` L87-97）：返回 `Task`，`metadata` 内可见：
  - `metadata.execution_profile`（运行 profile）
  - `metadata.evidence_grade`（终态证据等级）
  - 不新增响应字段，避免改冻结公共契约。
- 报告：
  - `content["mock"]`：profile 语义。
  - `content["limitations"]` 保留 `missing_evidence_ids`、`evidence_complete`，新增 `execution_profile`。
  - 不新增"案例不合格"专用块；`findings[].case_pack.validation_problems` 已承载拒绝原因。
- 事件/日志：
  - 不新增 `EventType`，不另造事件流；终态通过既有 `Task.metadata` 持久化。
  - Orchestrator 在 `evidence_grade == "incomplete"` 时用既有 `logger.warning` 记录一条摘要（不打印证据内容）。

### Q5 影响面（实施后**实测**重算）

现有 `known_cases` 共 8 条，下表为实施后 `evaluate_course_eligibility` 之一的实测结果（不是设计推演）：

| case_id | execution_profile | evidence_grade | 实测判定 |
|---|---|---|---|
| `c119_strcpy` | `<empty>` | `complete` | `not_eligible_synthetic_teaching` |
| `cybergym_arvo_44034` | `<empty>` | `complete` | `pending_course_rubric` |
| `vulngym_nltk_shutdown_dos` | `<empty>` | `complete` | `not_eligible_low_severity` |
| `neg_cjson_seedloop_ablation` | `<empty>` | `unknown` | `not_eligible_insufficient_evidence` |
| `neg_libyaml_n5_ablation` | `<empty>` | `unknown` | `not_eligible_insufficient_evidence` |
| `neg_pugixml_postfix_control` | `<empty>` | `unknown` | `not_eligible_insufficient_evidence` |
| `exploitgym_smoke_no_flag` | `<empty>` | `unknown` | `not_eligible_insufficient_evidence` |
| `teachpool_other15` | `<empty>` | `complete` | `not_eligible_synthetic_teaching` |

结论：**8 条判定与改动前一致，`count_course_eligible()` 实测仍为 0**（原本就没有 eligible 条目）。收紧影响落在未来/新导入条目。

固定顺序下 `unknown` 只作最后兜底，`vulngym_nltk_shutdown_dos` 即使证据等级为 `unknown` 也仍先被 severity 具体拒绝（`not_eligible_low_severity`），不会掉到 `review_pending`。

- 现有案例包：仓库内 `artifacts/**/case_packs` 由 `v03-source` / `research` 产生，`execution_profile` 非 mock，不会被新门槛拒绝；单测里手工构造的 pack 不传 `profile`（默认 `""`），也不受影响。
- 需要沟通的一处：`tests/course_import/test_import_existing_cases.py` L386-388 用 `build_mock_application(vulnagent_profile="mock")` 仅作为离线导入宿主。**mock 判定必须看"案例来源运行"的 profile，而不是"导入进程"的 profile**；该测试的导入条目不得因此被判 mock。实现时 `CaseEntry.execution_profile` 从材料/manifest 读取，缺失留空。
  - 导入默认值（硬点 C 定稿）：manifest **显式** `evidence_complete is True` → `complete`；显式 `False` → `incomplete`；**缺字段 → `unknown`**。现有 12 条材料 manifest 无该字段，全部落为 `unknown`；它们本是 `review_status=pending`，已由既有 blockers 判 `review_pending`，资格结果不变。
- failed 任务：`_finalise_report` 的 failed 分支不写 `evidence_grade` → 落到台账时按默认 `unknown` → `review_pending`，**不会被当作 eligible**。

## ADDED Requirements

### Requirement: Mock profile case packs are ineligible
系统 SHALL 拒绝由 mock profile 或含 mock finding 的案例包通过 `validate_case_pack_or_raise`。

#### Scenario: mock profile
- **WHEN** `profile="mock"` 或任一 finding `metadata["mock"]=True`
- **THEN** 抛出 `CasePackValidationError`，problem 含 `mock_profile_case_pack` / `mock_finding_in_case_pack`
- **THEN** 报告 `case_pack.validated=False`，`case_pack_complete_count` 不增加

#### Scenario: 合法 profile 不误伤
- **WHEN** `profile="v03-source"` 且 findings 无 mock 标记
- **THEN** 校验结果与改动前完全一致

### Requirement: Report mock semantics follow profile
系统 SHALL 以 `execution_profile == "mock"` 判定报告 `mock`，与 findings 数量无关。

#### Scenario: 空 findings + mock profile
- **WHEN** task `metadata.execution_profile="mock"` 且 `findings=[]`
- **THEN** `content["mock"] is True`
- **THEN** `content["limitations"]["execution_profile"] == "mock"`

#### Scenario: 旧任务兼容
- **WHEN** task 无 `execution_profile` 键
- **THEN** 保留旧 `bool(findings) and all(mock)` 结果，报告不因升级而改变

### Requirement: Incomplete evidence blocks course eligibility
系统 SHALL 在 Task COMPLETED 冻结时写入 `metadata.evidence_grade`，并据此收紧台账资格。

#### Scenario: 证据不完整
- **WHEN** 报告 `limitations.evidence_complete is False`
- **THEN** `task.metadata["evidence_grade"] == "incomplete"`
- **THEN** 对应 `CaseEntry` 的 `evaluate_course_eligibility` 返回 `not_eligible_insufficient_evidence`

#### Scenario: 证据完整
- **WHEN** 所有终态报告 `evidence_complete is True`
- **THEN** `task.metadata["evidence_grade"] == "complete"`
- **THEN** 台账按既有规则继续判定，不因 AUD-07 被额外拦截

#### Scenario: 旧记录无字段
- **WHEN** `CaseEntry.from_dict` 读到的 JSON 没有 `evidence_grade`
- **THEN** 默认 `"unknown"`，台账返回 `review_pending`（不计数、不硬判无证据），不抛异常

## MODIFIED Requirements

### Requirement: `limitations` 的既有契约
`limitations.missing_evidence_ids` 与 `evidence_complete` 继续保留；新增 `execution_profile` 只追加键，不改变既有键含义。

### Requirement: Task 终态可见性
`COMPLETED` 仅表示流程结束；新增 `metadata.evidence_grade` 只表达证据等级，不改变漏洞状态或课程判定。

## REMOVED Requirements

无。

## 测试契约变更（必须点名）

- `tests/report/test_report_enrichment.py::test_content_is_json_serialisable_and_backward_compatible`（L577-610）目前把"missing_evidence_ids 只进 limitations"固化为期望（L592）。本次**有意修改**：
  - 保留 `missing_evidence_ids == ["missing"]`；
  - 新增断言 `report.content["limitations"]["evidence_complete"] is False` 与 `report.content["limitations"]["execution_profile"] == ""`；
  - 新增断言旧任务 `report.content["mock"] is False`（兼容回退）。
  - 不是删除旧断言，而是把它升级为"limitations 事实 + 终态等级"的新契约。
- 新增 `test_mock_projection_reads_source_run_profile_not_findings`（同文件，实施后定名），断言 profile=mock 时 `content["mock"] is True`，`v03-source` 时为 False。
- `tests/unit/test_case_ledger.py`：`_independent()` 基座与手工构造的 eligible 条目补 `evidence_grade="complete"`（既有契约随新门槛显式化，不删除/弱化既有断言）；新增 `test_evidence_grade_four_states_and_unknown_is_last_fallback` 覆盖 mock / incomplete / unknown / complete，并断言"有更具体缺口时 unknown 原因不得盖掉 blocker"。
- `tests/integration/test_stage_d_orchestrator_finalise.py`：成功路径断言 `metadata["evidence_grade"] == "complete"` 且无 profile 的 Orchestrator 不被判 mock；新增 incomplete 终态与 failed 不写等级两条用例；新增 profile 先于 identity、`update_task` 合并且续跑重算 identity 一致的冒烟。
- `tests/unit/test_stage_f_report_and_case_pack.py`：新增 mock profile / mock finding 两条拒绝用例与 `v03-source` 通过回归。

## 开放问题（需要用户决定，不自行拍板）

1. **旧记录默认值**：`CaseEntry.evidence_grade` 缺失时默认 `"unknown"` → 台账 `review_pending`（推荐，失败关闭），还是默认 `"complete"` → 完全不影响历史数据？本 spec 按 `"unknown"` 写；若选 `"complete"`，Q5 仍为 0 翻转，但外部旧台账不会掉出计数。
2. **`/tasks` 暴露方式**：放 `Task.metadata`（推荐，零契约变更）还是给 `Task` 增加顶层 `evidence_grade` 字段（需改公共契约 + 前端）？
3. **mock 判定范围**：仅按"案例来源运行 profile"（推荐，避免导入宿主误伤），还是同时看"当前进程 profile"？后者会让 `tests/course_import/test_import_existing_cases.py` 的离线导入条目全部变 mock。

## 实施偏差记录（批准稿 → 实际实现）

1. **T3 判定顺序**：批准稿写 `... → 既有门槛 → incomplete → unknown`；实际实现把 `incomplete` 放在 blockers（待补类 `review_pending`）**之前**。原因：若放在其后，任何带 blocker 的条目都不可达 `incomplete`，与"具体原因优先于信息不足"的原则相反。最终顺序见上文"判定顺序纪律"。
2. **共享判定落点**：批准稿写 `cases/case_pack.py`；实际放中立模块 `cases/mock_policy.py`（硬点 D：避免 `case_pack → case_ledger` 成环）。
3. **known_cases `evidence_grade`**：批准稿写 8 条全 `complete`；实际按原始产物是否核验区分：4 条 `complete`、4 条负结果/smoke 为 `unknown`（不把负结果冒充完整证据），资格结论不变。
4. **T4 写入机制**：批准稿写 `_advance(..., metadata={... evidence_grade ...})`；实际拆成两处：`execution_profile` 在 CREATED 分支最前经 `_bind_execution_profile`（`update_task` 合并）写入，早于 `create_task_execution_identity` / `build_checkpoint_identity`；`evidence_grade` 在 `_finalise_report` 的 completed 终态写入并回填 `report.content["task"]`。
5. **导入默认值**：按硬点 C 定稿为"显式 True→complete / 显式 False→incomplete / 缺字段→unknown"，取代批准稿的 `man.get("evidence_complete", True)`。
6. **报告 mock 兼容**：保留"仅当 profile 键缺失时回退旧 findings 探测"，避免旧报告语义漂移；`unverified_finding_ids` 既有契约不动。

## 测试结果（实施后实测）

- `tests/unit/test_case_ledger.py`：18 passed
- `tests/unit/test_stage_f_report_and_case_pack.py`：15 passed
- `tests/report/test_report_enrichment.py`：16 passed
- `tests/integration/test_stage_d_orchestrator_finalise.py`：8 passed
- `tests/course_import`：21 passed
- `tests/contracts` + `tests/architecture`：55 passed
- 未跑全量 pytest；未做任何 git 写操作。
