# AUD-17 实施任务（tasks.md）

- 状态：T1–T5 已实施并验证；T6/T7 于 2026-11-05 永久关闭（`spec.md §6.1`，实测 `unavailable`）
- 前置约束：实施阶段**不跑全量 pytest**，每完成一个 T 只跑该 T 的定向测试；不格式化无关文件
- 公共回滚开关：`direction_hint_enabled` 缺省即关闭；`focus_functions_from_taint(..., hint=None)` 为默认
- 依赖阻塞：T6/T7 不再实施；`focus_plan` / `direction_hint` 保留为能力但不接线

---

## T1 DirectionHint DTO 与确定性指纹

- **目标**：定义 `DirectionHint`（frozen, slots）、固定状态/原因词汇、`to_public_dict()`、`from_public_dict()`（用于 resume 只读恢复），以及 `hint_key` / `hint_effective_digest` 的 canonical JSON 规则。
- **新增文件**：`src/vulnagent/fuzz/direction_hint.py`
- **关键约束**：
  - `status` 只能是 `hint_disabled / hint_ready / hint_degraded`；`reason` 使用固定码（`hint_switch_off`、`hint_no_candidates`、`hint_llm_unavailable`、`hint_invalid_identifier`、`hint_unknown_function`、`hint_timeout`、`hint_schema_violation`、`hint_not_permutation`、`hint_call_budget_zero`、`hint_budget_insufficient`、`hint_resume_unavailable`、`hint_evidence_refs_missing`、`hint_reused`、`hint_conflict`）。
  - `hint_ready` 的构造校验：`functions` 必须是 `input_order` 的严格排列；`evidence_refs` 非空（`input_order` 非空时）。
  - 禁止 `uuid4`、`datetime.now()`、`random`、裸 `set` 迭代；`to_public_dict()` 必须 JSON 安全。
  - `evidence_refs` 只允许 `taint:` / `obs:` 前缀，禁止 `evidence-` 前缀。
- **新增测试**：`tests/unit/fuzz/test_direction_hint.py`
  - `test_hint_key_and_effective_digest_are_stable`
  - `test_ready_requires_permutation_and_refs`
  - `test_public_dict_roundtrip_from_resume`
  - `test_evidence_refs_never_look_like_evidence_ids`
- **验证命令**：`python -m pytest tests/unit/fuzz/test_direction_hint.py -q`
- **失败判据**：排列校验缺失；空 `evidence_refs` 仍可 `hint_ready`；`from_public_dict` 改变 `hint_key`；出现非确定字段。

---

## T2 提示投影（纯函数、只读事实）

- **目标**：实现 `build_hint_prompt(summary, ledger, candidates) -> tuple[str, str]`（返回 `prompt_text, prompt_digest`）与 `hint_observation_keys()` 白名单。
- **改动文件**：`src/vulnagent/fuzz/direction_hint.py`（延续 T1）
- **关键约束**：
  - 只读 `TaintSummary.status/paths/taint_digest/index_digest`；只读 `ObservationLedger.digest/round_index/extraction_errors` 与 `coverage.reachable_not_observed`、`coverage.delta`、`coverage.target_coverage_rate` 三个 key。
  - 每个候选函数只投影 `function / tier / subtype / cwe / driven_by / field / source.kind / path_id`，**不投影源码、文件内容、绝对路径**。
  - 非 `MEASURED` 观测按 `state=<state> reason=<reason>` 原样保留，禁止写 0/False。
  - 提示词最后一行固定 schema：`Return exactly {"order": ["<name>", ...]} as a permutation of the candidate list; no other keys.`
  - 上限：候选 ≤ `max_focus`（8）、观测 ≤ 3、提示词 ≤ 1200 字符；超限按稳定规则截断并记录。
- **新增测试**（同文件）：
  - `test_prompt_has_no_source_or_absolute_path`
  - `test_unmeasured_observation_is_not_zero`
  - `test_prompt_digest_stable_when_ledger_order_reversed`
  - `test_prompt_caps_candidates_and_observations`
  - `test_prompt_excludes_judgment_keys`
- **验证命令**：`python -m pytest tests/unit/fuzz/test_direction_hint.py -q`
- **失败判据**：提示词出现 `harness.validity / harness.input_reach / evidence.grade / budget.`；非 MEASURED 被折算；ledger 观测顺序变化导致 digest 变化。

---

## T3 提示执行与失败关闭（含预算/缓存）

- **目标**：实现 `async def plan_direction_hint(*, enabled, llm, summary, ledger, candidates, cache=None, max_calls=1, timeout_ms=3000) -> DirectionHint`。
- **改动文件**：`src/vulnagent/fuzz/direction_hint.py`（延续 T1/T2）
- **关键约束**：
  - `enabled` 非严格 `True` → `hint_disabled / hint_switch_off`，`call_count=0`，不构造提示词。
  - `summary is None` 或 `status != "path_found"` 或 `candidates == ()` → `hint_no_candidates`，`call_count=0`。
  - `llm is None`/不可用 → `hint_degraded / hint_llm_unavailable`。
  - 每种降级 `functions == input_order`（候选非空时长度不变）。
  - 严格解析：只接受单个顶层键 `order`；解析失败/多字段/非 JSON → `hint_schema_violation`；非法标识符 → `hint_invalid_identifier`；不在 `{p.sink.function}` ∪ `candidates` → `hint_unknown_function`；非排列 → `hint_not_permutation`。
  - `asyncio.wait_for` + `min(timeout_ms, remaining_task_ms)`；`max_calls=0` → `hint_call_budget_zero`；剩余 `<100ms` → `hint_budget_insufficient`；**不重试**。
  - 缓存：`cache.lookup(hint_key)` 命中 → `hint_reused`，`call_count=0`；同 key 不一致 → 保留首次并记录 `hint_conflict`。
  - 模型参数固定 `temperature=0`、`max_tokens=256`；不保存模型原始文本。
- **新增测试**（同文件）：
  - `test_disabled_never_builds_prompt_or_calls`
  - `test_model_unavailable_returns_input_order`
  - `test_invalid_identifier_returns_input_order`
  - `test_unknown_function_returns_input_order`
  - `test_timeout_returns_input_order_with_one_call`
  - `test_schema_violation_rejects_extra_judgment_fields`
  - `test_not_permutation_degrades`
  - `test_cache_hit_makes_zero_calls`
  - `test_conflicting_cache_keeps_first_order`
  - `test_no_retry_on_parse_failure`
  - `test_ready_hint_has_taint_ref_per_function`
- **验证命令**：`python -m pytest tests/unit/fuzz/test_direction_hint.py -q`
- **失败判据**：任一降级导致 `functions` 为空/长度变化；发生第二次模型调用；超时未被 `wait_for` 约束；多字段 JSON 被接受。

---

## T4 focus_plan 可选 hint（仅排序键）

- **目标**：让 `focus_functions_from_taint` 接受 `hint: DirectionHint | None = None`，仅在 `hint_ready` 且排列校验通过时把 `hint_rank` 插入排序键；其余路径与现状完全一致。
- **改动文件**：`src/vulnagent/fuzz/focus_plan.py`
- **关键约束**：
  - 不新增/删除候选；`candidates`（排序前、去重前的元组）先算好，再按 `(rank, hint_rank, function, path_id)` 排序，再走既有 `seen/max_focus` 循环。
  - `hint is None`、`hint_disabled`、`hint_degraded`、非排列 → 使用原键 `(rank, function, path_id)`，不做"近似键"。
  - 不给 `FocusPlan` 增字段；不改 `reason` 文案/`status`/`applied` 推导。
  - `focus_plan_from_loader(loader, *, max_focus=8, hint_provider=None)`：`hint_provider(summary) -> DirectionHint | None`，默认 `None`；loader 异常路径不变。
- **改动测试**：`tests/unit/fuzz/test_focus_plan.py`
  - `test_hint_none_is_byte_identical_to_baseline`
  - `test_ready_hint_reorders_only_within_tier`
  - `test_hint_cannot_add_or_drop_candidate_functions`
  - `test_degraded_hint_equals_no_hint_plan`
  - `test_malformed_hint_is_ignored`
- 新增 `tests/unit/fuzz/test_focus_plan_hint.py`（若上述文件已过长）
  - 同一组 `TaintSummary` 分别跑 `hint=None` 与 `hint=ready`：`set(candidates)` 不变、`plan.functions ⊆ candidates_ordered`、`applied` 变化只来自同 tier 顺序。
- **验证命令**：`python -m pytest tests/unit/fuzz/test_focus_plan.py tests/unit/fuzz/test_focus_plan_hint.py -q`
- **失败判据**：关闭/降级时 `FocusPlan` 任一字段与基线不同；hint 改变 tier 顺序或新增名字；`FocusPlan` 结构变化。

---

## T5 架构守卫（只影响顺序、不影响判定）

- **目标**：新增 `tests/architecture/test_direction_hint_is_order_only.py`，实现 `spec.md §2.3.1` 的 R1–R4 与正控。
- **新增文件**：`tests/architecture/test_direction_hint_is_order_only.py`
- **关键约束**：
  - AST 扫描，不 import 被扫描模块；豁免表 `_JUDGMENT_EXEMPT = {}` 且断言为空。
  - R2 与 `vulnagent.research.sink_catalog.DANGEROUS_SINKS` 比对；期望命中集合为 `set()`。
  - R3 消费方白名单 = `{fuzz/focus_plan.py, fuzz/engines/native_campaign.py, bootstrap.py, automation/discovery.py}`；`verification/report/agent_runtime/agents` 零引用。
  - R4 扫描 `focus_plan.py` 中 `status/reason/applied/degraded_reason/evidence` 的赋值与 `FocusPlan(...)` 关键字值不得含 `hint`。
- **测试**：
  - `test_hint_module_has_no_judgment_vocabulary`
  - `test_hint_module_owns_no_second_dangerous_list`
  - `test_hint_importers_are_allowlisted`
  - `test_focus_plan_never_lets_hint_write_status_reason_applied`
  - `test_detector_flags_judgment_write_and_allows_permutation`
- **验证命令**：`python -m pytest tests/architecture/test_direction_hint_is_order_only.py tests/architecture/test_dependency_rules.py -q`
- **失败判据**：守卫在空树上也能通过（正控未命中）；豁免表非空；`agents/` 出现 `vulnagent.fuzz` import。

---

## T6（已关闭，不实施）接线与回执：开关、缓存、resume 零调用

- **状态：2026-11-05 永久关闭**。依据 `spec.md §6.1`：A/B 判 `unavailable`，T6/T7 不再实施，`focus_plan` / `direction_hint` 保留为能力但不接线。
- **原因**：`-focus_function` B 臂无法取得可追溯到 `TaintSummary` path/sink 的函数名；实测无 path、无 sink。
- 以下原始任务描述仅作历史记录，不得据此写代码。
- **目标**：在 focus plan 生产点用**同一份** `TaintSummary` 与已存在的 `ObservationLedger` 生成 hint；开关开启时才把 `direction_hint` 回执写入 `FuzzResult.metadata`；resume 只读持久化 hint、不调用模型。
- **改动文件**：`src/vulnagent/agents/fuzz_agent.py`（只加注入 provider 的调用与 metadata 透传，不 import `vulnagent.fuzz`）、`src/vulnagent/bootstrap.py`（新增注入点，默认 `None`）、必要时 focus plan 生产点所属文件。
- **关键约束**：
  - `agents/` 内不得出现 `vulnagent.fuzz` import；provider 通过构造函数注入，返回 JSON-safe dict。
  - `checkpoint_identity()` 不新增任何键；`hint_effective_digest` 只进结果 metadata 与 replay 身份，不进 checkpoint。
  - 关闭时 `FuzzResult.metadata` 无 `direction_hint` 键；开启时回执含 `to_public_dict()` 全字段。
  - resume 路径：`cache` 命中 → `call_count=0`；缺失 → `hint_resume_unavailable` + 基础顺序，不调用模型。
- **新增测试**：`tests/unit/fuzz/test_direction_hint_wiring.py`
  - `test_switch_off_keeps_result_metadata_keys_identical`
  - `test_switch_off_keeps_focus_receipt_and_checkpoint_identity`
  - `test_switch_on_receipt_has_order_and_refs`
  - `test_resume_never_calls_llm`
  - `test_resume_without_cache_degrades_to_base_order`
- **验证命令**：`python -m pytest tests/unit/fuzz/test_direction_hint_wiring.py -q`
- **失败判据**：关闭时 metadata 多键；resume 触发模型调用；checkpoint 身份变化；`agents/` 出现 fuzz import。

---

## T7（已关闭，不实施）报告纯追加投影

- **状态：2026-11-05 永久关闭**（依赖 T6，T6 已关闭）。依据 `spec.md §6.1`。
- 以下原始任务描述仅作历史记录，不得据此写代码。

- **目标**：在 `report/generator.py` 的 content 中追加 `direction_hint` 区块（读 evidence metadata），HTML/PDF 可见顺序与 `taint:`/`obs:` 引用、降级原因。
- **改动文件**：`src/vulnagent/report/generator.py`（只加一个 `_build_direction_hint_block` 与一个 content 项）、`src/vulnagent/report/html.py`、`src/vulnagent/report/pdf.py`（纯追加渲染行）
- **关键约束**：
  - 既有 content 键与值不变；无开关记录时不出现该区块（或显式 `status="absent"` 且不污染其他字段）。
  - 区块只能出现 `status/reason/functions/input_order/evidence_refs/degraded/call_count`；不得出现 severity/finding/status 判定。
  - `evidence_refs` 原文渲染，保证可回查；不得解析成 Evidence 对象或新建 Evidence。
- **新增测试**：`tests/report/test_direction_hint_projection.py`
  - `test_absent_when_switch_off`
  - `test_block_lists_order_and_fact_refs`
  - `test_block_has_no_judgment_fields`
  - `test_existing_report_fields_unchanged`
- **验证命令**：`python -m pytest tests/report/test_direction_hint_projection.py -q`
- **失败判据**：出现删除行/既有键被改；区块缺引用；HTML/PDF 不可见；出现判定字段。

---

## 依赖顺序

```text
T1 → T2 → T3 → T4 → T5
              └────→ T6（已关闭）/ T7（已关闭）
```

- T3 依赖 T1/T2；T4 依赖 T1（类型）与 T3（降级行为）；T5 依赖 T1–T4 落地后才有扫描对象。
- **T6/T7 已永久关闭**（2026-11-05，`spec.md §6.1`）；不得先写代码再补规格。
