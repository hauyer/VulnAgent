# AUD-07 / AUD-10 Tasks

> 顺序执行 T1→T8；每完成一个 T 立刻跑该 T 的定向测试，红了先定位实现，不许改测试放行。

## T1 共享 mock 判定 + CaseEntry 新字段

- 文件/行号：`src/vulnagent/cases/mock_policy.py`（**新建**中立模块；硬点 D：`case_pack → case_ledger` 已有依赖，共享判定不能再放 `case_pack`）；`src/vulnagent/cases/case_ledger.py`（常量 L125-133；`CaseEntry` L225-296；`to_dict/from_dict` L298-310）。
- 改什么：
  - `mock_policy.py` 增加并导出 `is_mock_profile(profile: str) -> bool`、`finding_is_mock(finding) -> bool`、`case_is_mock(profile: str, findings: Iterable[Any]) -> bool`（大小写/空白归一；`profile == "mock"`）。`case_pack.py` 与 `report/generator.py` 从该模块导入。
  - `case_ledger.py` 增加 `COURSE_NOT_MOCK = "not_eligible_mock_profile"` 并加入 `COURSE_ELIGIBILITY_VALUES`。
  - `CaseEntry` 追加 `execution_profile: str = ""`、`evidence_grade: str = "unknown"`（放在 `notes` 后、R0 维度前，均带默认值）。`from_dict` 无需改动（既有字段过滤已兼容）。
- 测试：`tests/unit/test_case_ledger.py`（复用 `_independent()` L171-192）。
- 验收断言：
  - `assert is_mock_profile(" MOCK ") is True`
  - `assert is_mock_profile("v03-source") is False`
  - `assert CaseEntry.from_dict({"case_id":"x"}).evidence_grade == "unknown"`
  - `assert CaseLedger.from_list([{"case_id":"x"}]).to_list()[0]["evidence_grade"] == "unknown"`
- 定向命令：`python -m pytest tests/unit/test_case_ledger.py -q`

## T2 案例包闸门拒绝 mock

- 文件/行号：`src/vulnagent/cases/case_pack.py` L280-360（`validate_case_pack_or_raise`）；`src/vulnagent/report/generator.py` L922-929（调用点）。
- 改什么：
  - 签名增加 `profile: str = ""`、`findings: Iterable[Any] = ()`。
  - 在 `problems` 起始处追加：
    - `is_mock_profile(profile)` → `"mock_profile_case_pack"`
    - 任一 `finding_is_mock(finding)` → `"mock_finding_in_case_pack"`
  - `report/generator.py` 调用处传 `profile=str((task.metadata or {}).get("execution_profile",""))`、`findings=(finding,)`。
- 测试：`tests/unit/test_stage_f_report_and_case_pack.py::TestCasePackValidation`（`_pack()` L189-194）。
- 验收断言：
  - `with pytest.raises(CasePackValidationError) as exc: validate_case_pack_or_raise(pack, profile="mock")`
  - `assert "mock_profile_case_pack" in str(exc.value)`
  - 构造 `VulnerabilityCandidate(..., confidence=0.5, metadata={"mock": True})` 作为 finding：`assert "mock_finding_in_case_pack" in str(exc.value)`
  - 回归：`validate_case_pack_or_raise(pack, profile="v03-source")` 不抛（pack 无 integrity 问题、无 evidence）。
- 定向命令：`python -m pytest tests/unit/test_stage_f_report_and_case_pack.py -q`

## T3 台账资格判定收紧

- 文件/行号：`src/vulnagent/cases/case_ledger.py` L327-396（`evaluate_course_eligibility`）。
- 改什么（**实施后定稿顺序**，硬点 A：具体原因优先于信息不足）：
  1. `source=teaching_sample`（不变）；
  2. 新增 `if is_mock_profile(entry.execution_profile): return EligibilityDecision(COURSE_NOT_MOCK, ...)`；
  3. `rubric_ambiguous`（不变）；
  4. `fault_status == not_applicable`（不变，负结果先拦）；
  5. 收集既有 blockers（project / 输入 sha256 / 独立验证 / 根因），随后 severity 具体拒绝与无依据 `pending_course_rubric`（不变）；
  6. 新增 `if entry.evidence_grade == "incomplete": return EligibilityDecision(COURSE_NOT_EVIDENCE, ...)`——**放在 blockers 之前**，否则带 blocker 的条目永远不可达 incomplete；
  7. `if blockers: return COURSE_REVIEW_PENDING`（不变）；
  8. **最后兜底**：`if entry.evidence_grade != "complete": return COURSE_REVIEW_PENDING(reason=evidence_grade=...)`——unknown 不得盖掉更具体原因；
  9. `return COURSE_ELIGIBLE`。
- 测试：`tests/unit/test_case_ledger.py`。
- 验收断言：
  - `assert evaluate_course_eligibility(_independent(execution_profile="mock")).status == COURSE_NOT_MOCK`
  - `assert evaluate_course_eligibility(_independent(evidence_grade="incomplete")).status == COURSE_NOT_EVIDENCE`
  - `assert evaluate_course_eligibility(_independent()).status == COURSE_REVIEW_PENDING`（默认 unknown）
  - `assert evaluate_course_eligibility(_independent(evidence_grade="complete")).status == COURSE_ELIGIBLE`
  - 回归：`test_unverified_novelty_does_not_block_eligibility` 等既有用例仍通过（需给 `_independent()` 基座与手工 eligible 条目补 `evidence_grade="complete"`，这是显式化契约，不删除/弱化既有断言）。
  - 新增断言：`unknown` + 更具体缺口时，reason 只含 blocker、不含 `evidence_grade`（顺序纪律）。
- 定向命令：`python -m pytest tests/unit/test_case_ledger.py -q`

## T4 终态写入 evidence_grade / execution_profile

- 文件/行号：`src/vulnagent/core/orchestrator.py` L64-94（`__init__`）、L163-240（run 开头）、L378-384、L410-431、L1536-1576（`_advance`）、L1649-1659；`src/vulnagent/bootstrap.py` L677-687、L784-800、三个 `build_*_application`。
- 改什么（**实施后定稿**，硬点 B）：
  - `Orchestrator.__init__` 增加 `execution_profile: str = ""` 并保存。
  - `Orchestrator.run` 的 `if task.status is TaskStatus.CREATED:` 分支**最前面**调用 `_bind_execution_profile(task)`；后者用 `task_manager.update_task(task_id, metadata={"execution_profile": profile})`（已核实 InMemory 与 SQLite 均为 `metadata.update(...)` **合并**，不是整体替换）。空 profile 或已相同则不写，故既有单测默认 `execution_profile=""` 不会被判 mock。
  - 该写入必须早于 `create_task_execution_identity` 与 `build_checkpoint_identity`（后者把整个 `task.metadata` 纳入 `task_spec_hash`，见 `checkpoint.py` L1209），否则续跑会 `identity_mismatch:task_spec_hash`。
  - `_finalise_report(terminal="completed")` 计算：
    - 汇总 `context.reports[*].content["limitations"]["evidence_complete"]`；
    - 全 True → `"complete"`；任一 False → `"incomplete"`；缺失/无报告 → `"unknown"`；
    - `update_task(..., metadata={"evidence_grade": grade})`，并回填 `report.content["task"]`；
    - `grade == "incomplete"` 时 `logger.warning("Task %s completed with an incomplete evidence chain", ...)`。
  - failed 分支不写 `evidence_grade`（保持 absent）。
  - `bootstrap.py`：`build_mock_application` 传 `"mock"`、`build_v03_source_application` 传 `"v03-source"`、`build_research_application` 传 `"research"`（经 `build_application(..., execution_profile=...)` 传入 Orchestrator）。
- 测试：`tests/integration/test_stage_d_orchestrator_finalise.py`（L85-100 成功路径）。
- 验收断言：
  - 成功路径完成后 `assert context.task.metadata["evidence_grade"] == "complete"`（报告 limitations 完整）。
  - 用 fake finalizer 写入 `{"limitations":{"evidence_complete":False}}` 的任务：`assert stored.metadata["evidence_grade"] == "incomplete"`。
  - `assert stored.metadata["execution_profile"] == "mock"`（构造 mock orchestrator），且既有 `course_task` / `fuzz_authorized` 键仍在（合并断言）。
  - 续跑冒烟：同一任务重算 `build_checkpoint_identity`，`task_spec_hash` 一致；移除 profile 键后哈希不同（证明该键确实参与 identity）。
  - failed 任务：`assert "evidence_grade" not in stored.metadata`。
- 定向命令：`python -m pytest tests/integration/test_stage_d_orchestrator_finalise.py -q`

## T5 报告 mock 语义与 limitations

- 文件/行号：`src/vulnagent/report/generator.py` L108-234（`_build_content`）、L211-213、L222-233。
- 改什么：
  - 读取 `profile = str((request.task.metadata or {}).get("execution_profile",""))`。
  - `"mock": is_mock_profile(profile)`；仅当 `execution_profile` 键缺失（旧任务）时回退旧表达式 `bool(findings) and all(mock)`。
  - `limitations` 增加 `"execution_profile": profile`。
  - 不改 `missing_evidence_ids` / `evidence_complete` 的既有含义。
- 测试：`tests/report/test_report_enrichment.py`。
- 验收断言：
  - 改 `test_content_is_json_serialisable_and_backward_compatible`（L577-610）：
    - 保留 `assert report.content["limitations"]["missing_evidence_ids"] == ["missing"]`
    - 新增 `assert report.content["limitations"]["evidence_complete"] is False`
    - 新增 `assert report.content["limitations"]["execution_profile"] == ""`
    - 新增 `assert report.content["mock"] is False`
  - 新增 `test_mock_projection_reads_source_run_profile_not_findings`（实施后定名）：
    - `req = ReportRequest(task=_task(metadata={"execution_profile":"mock"}))`
    - `assert report.content["mock"] is True`
    - `assert report.content["limitations"]["execution_profile"] == "mock"`
- 定向命令：`python -m pytest tests/report/test_report_enrichment.py -q`

## T6 现有台账/导入回填

- 文件/行号：`src/vulnagent/cases/known_cases.py` L56-392（8 个 `CaseEntry`）；`src/vulnagent/cases/course_import_adapter.py` L272、L409、L531、L630、L734。
- 改什么：
  - `known_cases` 按原始产物是否核验显式赋值：`c119_strcpy` / `cybergym_arvo_44034` / `vulngym_nltk_shutdown_dos` / `teachpool_other15` 加 `evidence_grade="complete"`；4 条负结果/exploitgym smoke（`raw_artifacts_verified=False`）加 `evidence_grade="unknown"`，不把负结果冒充完整证据。
  - `course_import_adapter` 每个 `CaseEntry` 增加：
    - `execution_profile=str(man.get("execution_profile") or man.get("profile") or "")`
    - `evidence_grade=("complete" if man.get("evidence_complete") is True else "incomplete" if man.get("evidence_complete") is False else "unknown")`——**缺字段必须落 unknown**，不得用 `man.get("evidence_complete", True)` 自证完整（硬点 C）。
  - 不把"导入进程 profile"写进条目（避免 `build_mock_application` 导入宿主误伤）。
- 测试：`tests/unit/test_case_ledger.py`、`tests/course_import/test_import_existing_cases.py`。
- 验收断言：
  - `assert evaluate_course_eligibility(...arvo...).status == COURSE_PENDING_RUBRIC`（顺序：rubric 先于 evidence_grade）。
  - `python -m pytest tests/course_import/test_import_existing_cases.py -q` 全绿。
- 定向命令：上述两条。

## T7 负样例与误伤回归测试

- 文件/行号：`tests/unit/test_stage_f_report_and_case_pack.py`、`tests/unit/test_case_ledger.py`、`tests/report/test_report_enrichment.py`。
- 改什么/断言：
  - `case_pack`：mock profile / mock finding 两条拒绝用例 + `v03-source` 通过用例。
  - `ledger`：mock、incomplete、unknown、complete 四条状态断言。
  - `report`：空 findings + mock profile；旧任务无键兼容（`test_mock_projection_reads_source_run_profile_not_findings`）。
  - `stage_d`：complete / incomplete / failed-absent 三态 + profile 合并 + 续跑 identity 冒烟。
  - 误伤回归：任意非 mock 且 `evidence_grade="complete"` 的 `_independent()` 仍为 `COURSE_ELIGIBLE`；`validate_case_pack_or_raise(pack)`（不传 profile）行为不变。
- 定向命令：三个测试文件各跑一次。

## T8 验证（最后一步）

```bash
python -m pytest tests/unit/test_case_ledger.py -q
python -m pytest tests/unit/test_stage_f_report_and_case_pack.py -q
python -m pytest tests/report/test_report_enrichment.py -q
python -m pytest tests/integration/test_stage_d_orchestrator_finalise.py -q
python -m pytest tests/course_import/test_import_existing_cases.py -q
python -m pytest tests/contracts tests/architecture -q
```

- 不跑全量 pytest；不跑需要真实目标/模型/容器的测试。
- 验收：
  - 上述命令全部通过；
  - `git status` 仅出现本 spec 允许的源码/测试/spec 文件（只读检查，不提交）。

# Task Dependencies

- T2、T3 依赖 T1（共享判定与字段）。
- T4 依赖 T5（报告 limitations 是终态等级的输入）。
- T5 依赖 T1（`is_mock_profile`）。
- T6 依赖 T3（台账新字段解释）。
- T7 依赖 T1-T6。
- T8 依赖 T1-T7。
</content>
