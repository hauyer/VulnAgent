# AUD-15 检查清单

> 用法：实施完成一个 T 后勾选对应条目；未勾选项不得在交付中写成"已完成"。
> 未验证项统一标记 `[未验证]`，不得以"应当可以"代替。

## A. 现状取证（规格阶段已完成）

- [x] `reachability.py:61-80` 确认只有函数名 BFS，无数据流
- [x] `program_index.py:1810-1930` 确认跨过程仅"入口路径上的单向后向参数链"，且 4 类放弃分支已记录（`1850`、`1864-1866`、`1890-1892`、`1928-1929`）
- [x] `bounded_propagation.py:196-198` 原文确认"越过边界不做数据流声明"
- [x] `sink_catalog.py:37-54` 确认 16 条、无 tier、无 exec/路径/权限族
- [x] `hypothesis_generator.py:54-56` 确认 `DANGEROUS` 仅 7 个名字；`112` 的 `reach_chain` 是名字序列
- [x] `program_index.py:3011-3015` 确认 `source_facts` 在索引末尾被清空
- [x] `program_index.py:3003-3015` 确认 `semantic_contexts` 只预算 16 条
- [x] `native_parser.py:579-700` 确认无 `return` fact、LHS 写目标结构缺失
- [x] `analyzers/source/audit/auditor.py:229-270,375-404` 确认跨过程摘要只服务 Python
- [x] `analyzers/source/taint_tracker.py:21-49` 确认仅名字级占位，唯一消费者是该单测

## B. 零新依赖与环境

- [x] `pyproject.toml:28-31` 已声明 `tree-sitter`、`tree-sitter-c`、`tree-sitter-cpp`（无需新增）
- [x] 本机 `pycparser 2.23` 存在但**不采用**（C 预处理需 fake headers，收益低）
- [x] 实施后确认 `git diff` 未触碰 `pyproject.toml` 依赖段（`git diff --stat -- pyproject.toml` 空）
- [x] 实施后确认无 `import joern/soot/tree_sitter_languages`（仅 `contracts/candidate.py`、`contracts/evidence_v2.py` 注释提及）

## C. 契约与边界

- [x] `TaintSummary` 使用固定词表 `path_found/no_path/unknown/budget_exhausted/unavailable`（`research/taint.py`；`test_taint_summary_core.py`）
- [x] `TaintSummary.scope` 固定为 `bounded_static_cross_procedure`，无自由文本（`TAINT_SCOPE`；T3/T4 断言）
- [x] `Hypothesis` 七个新字段全部带默认值；旧 JSON `from_dict` 可读（`test_hypothesis_taint_fields.py`）
- [x] `Hypothesis.__post_init__` 校验 `path_found ⇒ taint_path 非空`，反向亦然（同文件）
- [x] `contracts/` 目录零改动（`git status -- src/vulnagent/contracts` 空；`tests/contracts` 全绿）
- [x] `VulnerabilityCandidate` 只加 `metadata["taint_context"]`，无顶层字段；T8 另加只读 `metadata["gate_annotations"]`，仍非顶层字段
- [x] **不写 `task.metadata`**，避免续跑身份问题（T7 只写 `stages["taint"]` + `workspace/taint_summary.json`）
- [x] 污点层不产生任何 `VulnerabilityStatus`，确认权仍在 `verification/`（`test_taint_is_annotation_only.py` 审计）

## D. 失败关闭

- [x] 任一 cap 命中 ⇒ `status=budget_exhausted` + `reason=taint_budget_exhausted:<counter>`（`test_taint_budget.py` 七项参数化）
- [x] 受影响 callsite 不写 `no_path`/`unreachable`（同上：全部为 `budget_exhausted`）
- [x] 非 tree-sitter 或无 facts ⇒ `unavailable` + `native_ast_facts_unavailable`（`test_taint_budget.py::TestUnavailableIsNotBudget`）
- [x] 无入口点 ⇒ `unknown` + `no_entry_points`（`test_taint_edge_acceptance.py::TestD4NoEntryPoints::test_no_entry_points_is_unknown_and_never_no_path`：断言 `status=="unknown"`、`reason=="no_entry_points"`、`paths==()`、`paths_by_callsite=={}`，且没有任何 `no_path`）
- [x] 不在 `reachable_function_names` 内 ⇒ `unknown`，不写 `no_path`（`test_taint_edge_acceptance.py::TestD5NotReachableIsUnknown::test_unreachable_callsite_is_unknown_and_cannot_confirm`：整体 `no_path` 但死 callsite 的 `paths_by_callsite` 仍为 `unknown`，假设层 `taint_status=="unknown"` 且无 `confirmed` 字段）
- [x] 只有"完整分析 + 入口可达 + 未截断"三条件才允许 `no_path`（`test_taint_negative_acceptance.py::N1` 的实际路径）
- [x] 预算耗尽不被缓存成"完整"摘要（T5 断言；`test_taint_index_wiring.py`）

## E. 门禁不绕过

- [x] `type_origin=confused` ⇒ `blocked_by_type_origin=true`，结论仍 REJECTED（`harness_validity.py::gate_annotations`；`test_taint_gate_no_override.py` 断言 drop 与未标注完全一致；REJECTED 由未改动的 `verification/` 产出）
- [x] `type_origin=undetermined` ⇒ 置信度上限 `low`，仍阻断 CONFIRMED（`harness_validity.py::cap_taint_confidence` 只做 `min`；`test_taint_confidence_cap.py::test_undetermined_caps_at_low_and_never_raises` 断言所有原值排序不升、`unknown` 仍 `unknown`；`test_candidate_annotation_confidence_is_capped_only` 断言 `taint_context` 仅 `confidence` 变 `low` 且 `taint_status`/`status` 不变；`test_cap_leaves_the_gate_projection_and_blocking_unchanged` 断言 `undetermined` 仍 `blocked=False`/`harness_validated=False`、`confused` 仍 `blocked=True`）
- [x] `harness_validated=false` ⇒ `taint_confidence≤low`（`harness_validity.py::cap_taint_confidence` 的独立 `harness_validated is False` 分支只做 `min`；`test_taint_confidence_cap.py::test_unvalidated_harness_caps_at_low_and_never_raises` 断言排序不升、`unknown` 仍 `unknown`；`test_e2_and_e3_are_independent_caps` 断言两条件各自单独生效、同时缺失才不变；`test_candidate_annotation_confidence_is_capped_by_unvalidated_harness` 断言 `taint_context` 仅 `confidence` 变 `low`、`taint_status` 仍 `path_found`、`gate_annotations` 仍 `blocked=False`/`harness_validated=False`）
- [x] `report/generator.py:1901-1958` 的 `sink_reachability` 逐字段未变（T8 diff `49 0`；8 键字面量断言）
- [x] 新增 `taint_reachability` 投影缺失时为 `unavailable`，不伪造 0（`test_taint_reachability_block.py`）
- [x] 架构守卫：`taint_status` 未参与 `continue/break/filter/discard`（`test_taint_is_annotation_only.py`，豁免表空）
- [x] 假设集数量不因 `no_path` 减少（不拒绝候选）（`test_taint_negative_acceptance.py::N1`）

## F. 验收断言（逐条对应 spec §5）

- [x] A1 3 层 `main→parse→copy→memcpy` 报 1 条 `write` 路径，`path_len=3`（`test_taint_propagation.py`）
- [x] A2 `out[i]=x` 为 `array_index_write`；`y=buf[i]` 落 `read` 且单列（T11：`taint.py` 由 `write_targets`（`kind in {index, field}` 且带 `index`）产出 `write` 层 store 路径；`test_taint_store_and_length.py::test_indexed_store_is_a_write_tier_array_index_write` + `test_indexed_read_lands_in_the_separate_read_tier`）
- [x] A3 函数可达但无数据流 ⇒ `no_path`，无路径证据，且假设仍保留（不删候选）（`test_taint_negative_acceptance.py::N1`）
- [x] A4 `max_total_paths=1` ⇒ `budget_exhausted`，非 `no_path`（`test_taint_budget.py` + N4）
- [x] A5 regex 索引 ⇒ `unavailable`，无 `no_path`（`test_taint_budget.py::TestUnavailableIsNotBudget`）
- [x] A6 全局传播 `via_global=true`、`confidence=low`（`test_taint_propagation.py::TestGlobalFlow`）
- [x] A7 `s->len` 字段写 + 长度污点驱动 `memcpy_dst`（目标 `char buf[16]` 可证大小）（T12：`memcpy` 长度位取自 catalog `arg_index=2`，路径带 `driven_by="length_argument"`/`argument_index=2`/`field="s->len"`；`test_taint_store_and_length.py::test_three_layer_field_driven_copy_reports_one_write_path` + `test_field_length_into_local_array_is_length_driven`，反向 `test_constant_length_is_no_path`/`test_unsourced_field_length_is_no_path`）
- [x] A8 `free` 后写 ⇒ `use_after_free`、`tier=write`（`test_taint_lifecycle.py`：`test_free_then_field_write_is_one_write_tier_uaf_path` 断言恰 1 条 CWE-416/`write` 路径锚定真实 `free` callsite；`test_hypothesis_gets_the_subtype_but_candidacy_is_unchanged` 断言 `taint_status="path_found"` 且候选集合与空注释逐项一致；`test_free_without_a_later_use_emits_no_path` 断言单独 `free` 为 `no_path`；`test_second_uaf_hits_the_counter_and_never_degrades_to_no_path` 断言预算耗尽报 `taint_budget_exhausted:max_paths_per_source` 且 `paths==()`、callsite 非 `no_path`）
- [x] A9 `system(cmd)` ⇒ `tier=exec`、`CWE-78`（`test_sink_catalog_tiers.py` catalog 层断言；taint 未构造 system 样例）
- [x] A10 两次运行 `taint_digest` 与路径顺序一致；改 hash 后变化；缓存命中不重算（`test_taint_summary_core.py` + `test_taint_index_wiring.py`）
- [x] A11 `type_origin=confused` 下路径保留但不改结论（T6 假设保留注释；`test_taint_gate_no_override.py`）
- [x] A12 `taint_status` 不参与筛选（豁免表为空）（`test_taint_negative_acceptance.py::N3` + T10 架构守卫）
- [x] A13 50 函数工程在 5s 内完成且非 `budget_exhausted`（`test_taint_edge_acceptance.py::TestA13FiftyFunctionBudget::test_fifty_functions_complete_within_five_seconds`：`perf_counter` 实测构建+索引；断言 50 函数、`status!="budget_exhausted"`、`reason==""`、`truncated is False`、阈值 1.0s（实测约 0.05s，spec 上限 5s））
- [x] A14 报告 `taint_reachability` 两态正确（`test_taint_reachability_block.py`）

## G. 重复实现审计

- [x] 危险名单唯一来源在 `sink_catalog.py`（`hypothesis_generator` 派生，无第二份 lead 名单）（`test_taint_is_annotation_only.py`：`DANGEROUS_SINKS`/`SINK_BY_NAME` 只在 catalog；`DANGEROUS` 只在 generator 且含 `DANGEROUS_SINKS` 引用；其余 5 处字面表进具名 registry 并写明"非 lead 权威"）
- [x] 跨过程摘要唯一实现只在 `research/taint.py`（Python 侧 `auditor.py` 保持既有实现、不迁移、不复制）
- [x] `analyzers/source/taint_tracker.py` 按 D-3 决议处置（保留 + 标注 legacy，不接入主链；唯一消费者仍是 `tests/unit/test_taint_tracker.py`）
- [x] 未新增"第三套 BFS/摘要/危险清单"（T10 AST 审计；`research/` 仅 catalog 定义 sink 名）
- [x] 未改动 `research-base` 镜像常量等 AUD-12 收敛项（本批 diff 未涉及 `fuzz/`/`sandbox/`/镜像常量）

## H. 决策签核（需用户拍板）

- [x] D-1 exec 族是否进入假设选择面：**A 纳入 + tier 排序**（用户 2026-11-04 冻结 A；T2/T6 落地）
- [x] D-2 `no_path` 对外措辞：**A "已解析范围内未发现数据流"**（用户冻结 A；T8 报告文案）
- [x] D-3 既有 `TaintTracker` 处置：**A 保留 + 标注 legacy**（用户冻结 A；未删除文件/单测）
- [x] D-4 结构事实补齐：**A 改 `native_parser` 纯追加**（用户冻结 A；T1 diff 纯追加）
- [x] D-5 全局变量传播：**A 参与 + low 置信**（用户冻结 A；T4 `via_global` + `confidence=low`）
- [x] D-6 `danger_arg_indices` 为唯一权威（用户 2026-11-04 补裁；`danger_arg_index` 只读派生）
- [x] 若实施时发现运行产物进入 `code_tree_hash`：**停止并上报**（未触发：本批未改哈希口径）

## I. 交付声明模板（实施后填写）

- [x] 实现了什么（对应 T 编号）：T1 解析器事实、T2 sink 分层、T3–T5 摘要在索引期计算、T6 假设契约、T7 stage/Evidence、T8 报告投影 + 门禁只读标注、T9 负向验收、T10 架构守卫、T11 `array_index_write` store 子型、T12 字段写/长度驱动 `memcpy`
- [x] 接入哪条路径（`src/vulnagent/automation/discovery.py`：`ensure_reachability` → `ensure_taint` → `stages["taint"]` → `build_pre_execution_hypothesis_set`；候选 `metadata["taint_context"]` / `metadata["gate_annotations"]`）
- [x] 做过何种验证（定向测试文件 + 通过计数）：T10 新增 6 条架构/门禁断言；T11/T12 新增 `tests/research/test_taint_store_and_length.py` 9 条；`tests/research tests/architecture tests/contracts tests/unit/test_hypothesis_taint_fields.py` = 651 passed
- [x] 剩余限制（F1–F12 中仍为 `unknown` 的场景）：A8/A13 无端到端断言；D4/D5 代码存在但无专门断言；E2/E3 置信度耦合未实现（本轮禁止改行为）
- [x] 无 git 写操作声明（本回合只读 `git diff/status`，未 add/commit/push）
- [x] 未改 `verification/`、未改授权边界、未改 `.env`、未跑 Docker（`agent_runtime/` 等改动属并行会话，未触碰）
