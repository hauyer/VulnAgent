# AUD-17 验收清单（checklist.md）

- 状态：T1–T5 已实施并验证；T6/T7 于 2026-11-05 永久关闭（`spec.md §6.1`）
- 执行方式：每完成一个 T 只跑该 T 的定向测试；不跑全量 pytest
- 不适用项：C2/C3/C4/E4/F4/F5 依赖 T6/T7 接线与报告投影，本次关闭，不得勾选或补写"已通过"
- 默认值（未签核按此执行）：开关缺省关闭；tier 优先、hint 仅同 tier 重排；`max_calls=1`、`timeout_ms=3000`、`max_tokens=256`；任务内缓存、跨 run 不共享；模型为主 `BaseLLM` + `HYPOTHESIS_RANK` profile + `temperature=0`

---

## A. 输入边界（只消费既有事实）

- [ ] **A1** `direction_hint.py` 不 import `vulnagent.research.sink_catalog`，且模块级字面量与 `DANGEROUS_SINKS` 交集 ≥3 的集合为空。
  - 反向：出现第二份危险名单 → `test_hint_module_owns_no_second_dangerous_list` 失败。
- [ ] **A2** 不调用 `build_taint_summary` / `ensure_taint`，不读源码、不读 `ProgramMap` 原始 facts。
  - 反向：AST 出现上述调用或 `read_text/open` → 本项判失败（守卫或 code review 阻断）。
- [ ] **A3** 提示投影只读白名单字段；`harness.validity / harness.input_reach / evidence.grade / evidence.missing / budget.*` 零出现。
  - 反向：提示词含判定类 key → `test_prompt_excludes_judgment_keys` 失败。
- [ ] **A4** 非 `MEASURED` 观测以 `state/reason` 原样保留，不折算 0/False。
  - 反向：未知覆盖被写成 0 → `test_unmeasured_observation_is_not_zero` 失败。
- [ ] **A5** 模型只能产出 `{"order": [...]}`；多字段/判定字段整体拒绝。
  - 反向：接受 `severity/status/confidence` → `test_schema_violation_rejects_extra_judgment_fields` 失败。

## B. 作用域上限（只影响顺序/优先级）

- [ ] **B1** `hint_ready` 必须是候选集的严格排列；hint 不新增、不删除函数。
  - 反向：`set(hint.functions) != set(candidates)` 仍 ready → `test_ready_requires_permutation_and_refs` 失败。
- [ ] **B2** `focus_plan.py` 中 `status/reason/applied/degraded_reason/evidence` 赋值及 `FocusPlan(...)` 关键字值不含 `hint`。
  - 反向：hint 参与 `applied`/`status` 计算 → `test_focus_plan_never_lets_hint_write_status_reason_applied` 失败。
- [ ] **B3** tier 仍为第一排序键；hint 不能把 `leak` 提到 `write` 前，也不能带入 `read/unknown`。
  - 反向：出现跨 tier 重排 → `test_ready_hint_reorders_only_within_tier` 失败。
- [ ] **B4** `verification/`、`report/`、`agent_runtime/`、`agents/` 对 `direction_hint` 零 import；报告仅按字符串键读 metadata。
  - 反向：任一目录 import → `test_hint_importers_are_allowlisted` 失败。
- [ ] **B5** 判定词汇在 `direction_hint.py` / `focus_plan.py` 零出现，豁免表为空。
  - 反向：豁免表非空或出现 `VulnerabilityStatus.CONFIRMED` → `test_hint_module_has_no_judgment_vocabulary` 失败。
- [ ] **B6** 守卫本身有效：合成 `plan.severity = "high"` 必须被命中，合成 `sorted(..., key=hint_rank)` 必须不被命中。
  - 反向：正控未命中（扫描空树也通过）→ `test_detector_flags_judgment_write_and_allows_permutation` 失败。

## C. 默认关闭且零耦合

- [ ] **C1** `focus_functions_from_taint(..., hint=None)` 与不带 hint 的基线 `FocusPlan` 全等（含 `status/reason/functions/applied/evidence`）。
  - 反向：任一字段不同 → `test_hint_none_is_byte_identical_to_baseline` 失败。
- [ ] **C2（不适用，T6 关闭）** 关闭时 `_focus_receipt` 的 canonical JSON 字符串与基线逐字符相同。
  - 反向：多/少一个 key 或值变化 → `test_switch_off_keeps_focus_receipt_and_checkpoint_identity` 失败。
- [ ] **C3（不适用，T6 关闭）** 关闭时 `FuzzResult.metadata` 不出现 `direction_hint` 键；任何记录/证据都不新增该字段。
  - 反向：出现该键 → `test_switch_off_keeps_result_metadata_keys_identical` 失败。
- [ ] **C4（不适用，T6 关闭）** 关闭时 `native_identity.checkpoint_identity()` 键集合与值不变。
  - 反向：新增 `hint_key/prompt_digest` 等字段 → C2 同测试失败。
- [ ] **C5** 关闭时不构造提示词、不调用模型（`call_count=0`、`reason=hint_switch_off`）。
  - 反向：关闭仍打模型 → `test_disabled_never_builds_prompt_or_calls` 失败。
- [ ] **C6** `focus_flags()` 元组与基线相同（argv 片段来源唯一）。
  - 反向：关闭时出现任何 `-focus_function=` → C1/C2 失败。

## D. 失败关闭（四种情形都不变成"没有目标"）

- [ ] **D1** 模型不可用 → `hint_degraded / hint_llm_unavailable`，`functions == input_order`。
  - 反向：返回空列表或让 focus 变空 → `test_model_unavailable_returns_input_order` 失败。
- [ ] **D2** 非法标识符 → `hint_degraded / hint_invalid_identifier`，`rejected_names` 精确含该名字，顺序回基础。
  - 反向：非法名被接受或导致候选删除 → `test_invalid_identifier_returns_input_order` 失败。
- [ ] **D3** 函数不在 `TaintSummary`/候选集 → `hint_degraded / hint_unknown_function`，不新增候选。
  - 反向：未知函数进入 focus → `test_unknown_function_returns_input_order` 失败。
- [ ] **D4** 超时 → `hint_degraded / hint_timeout`，恰好 1 次调用，顺序回基础。
  - 反向：无 `wait_for` 约束或重试 → `test_timeout_returns_input_order_with_one_call` 失败。
- [ ] **D5** 任一降级下 `focus_functions_from_taint(summary, hint=degraded) == focus_functions_from_taint(summary)`。
  - 反向：不相等 → `test_degraded_hint_equals_no_hint_plan` 失败。
- [ ] **D6** 降级不得写"无风险/无漏洞/已覆盖"等结论；`degraded` 只表达"本轮无语义排序"。
  - 反向：报告把 `hint_disabled` 渲染成"安全" → T7 `test_block_has_no_judgment_fields` + 报告文案评审失败。

## E. 预算与可复现

- [ ] **E1** `max_calls` 默认 1，解析失败/超时不重试（调用次数可断言）。
  - 反向：调用 >1 → `test_no_retry_on_parse_failure` 失败。
- [ ] **E2** 同 `hint_key` 第二次请求命中缓存，`call_count=0`、`reason=hint_reused`。
  - 反向：二次仍打模型 → `test_cache_hit_makes_zero_calls` 失败。
- [ ] **E3** 同 key 出现不同排列时保留首次并记录 `hint_conflict`，不混合顺序。
  - 反向：输出第二种顺序或平均值 → `test_conflicting_cache_keeps_first_order` 失败。
- [ ] **E4（不适用，T6 关闭）** resume/replay 路径不调用模型；缓存缺失 → `hint_resume_unavailable` + 基础顺序 + `hint_effective_digest=""`。
  - 反向：resume 打模型或伪造 digest 与原始 run 相等 → `test_resume_never_calls_llm` / `test_resume_without_cache_degrades_to_base_order` 失败。
- [ ] **E5** 提示词 digest 与 ledger 观测顺序无关；不含时间戳/绝对路径/随机数。
  - 反向：反转 ledger 顺序 digest 改变 → `test_prompt_digest_stable_when_ledger_order_reversed` 失败。
- [ ] **E6** 剩余任务预算 `<100ms` 时不调用模型（`hint_budget_insufficient`）。
  - 反向：预算不足仍发请求 → 本项判失败。

## F. 可解释与可追溯

- [ ] **F1** `hint_ready` 时每个函数至少一条 `taint:<path_id>`；候选非空时 `evidence_refs` 非空。
  - 反向：ready 但 refs 为空 → `test_ready_hint_has_taint_ref_per_function` 失败。
- [ ] **F2** `evidence_refs` 不带 `evidence-` 前缀、不等于任何真实 `evidence_id`。
  - 反向：与 Evidence 命名空间混淆 → `test_evidence_refs_never_look_like_evidence_ids` 失败。
- [ ] **F3** 回执含 `input_order / functions / rejected_names / hint_key / prompt_digest / model_identity / call_count / timeout_ms / evidence_refs`，但不含模型原始文本。
  - 反向：缺字段或写入 raw text → `test_public_dict_roundtrip_from_resume` 失败。
- [ ] **F4（不适用，T7 关闭）** 报告区块可见最终顺序与 `taint:`/`obs:` 引用；开关关闭时区块不出现。
  - 反向：HTML/PDF 不可见，或关闭时仍渲染 → `test_block_lists_order_and_fact_refs` / `test_absent_when_switch_off` 失败。
- [ ] **F5（不适用，T7 关闭）** 报告既有字段逐字段不变（纯追加）。
  - 反向：出现删除行或既有键值变化 → `test_existing_report_fields_unchanged` 失败。

## G. 红线（任何一条不满足即整体不通过）

- [ ] **G1** 未证明不得折算成没问题：`hint_disabled / hint_degraded / hint_no_candidates` 不得被报告或下游解释为"目标安全/无漏洞/覆盖充分"。
- [ ] **G2** 不许为凑案例放宽 severity：hint 无 severity 字段、不改变任何 severity 来源；模型返回判定字段即降级并留痕。
- [ ] **G3** 开关关闭即回现状：argv、focus 回执、checkpoint 字段、结果 metadata 键集合逐字符/逐字段相同（不允许"行为类似"）。
- [ ] **G4** 判定权限不变：`CANDIDATE / VERIFYING / CONFIRMED / REJECTED / UNCERTAIN` 的唯一写入边界仍是 `verification/`。

---

## 交付时必须一并说明

1. 实现了什么、接入哪条路径、做过何种验证、剩余限制（T6/T7 永久关闭必须原样写）。
2. 每个 T 的定向测试命令与结果；不得用全量 pytest 数字代替。
3. 开关关闭基线对比的三项读数：`focus_flags`、`_focus_receipt` canonical JSON、`checkpoint_identity()`（T4 覆盖前两项的纯函数层；第三项因 T6 关闭不适用）。
4. 提交为显式路径提交，不含 `git add -A`，不含 amend。
