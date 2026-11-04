# AUD-15 任务拆分（T1–T10）

> 实施前提：本文件是规格的一部分，**当前未实施**。实施时每个 T 完成后只跑该 T 的定向测试，不跑全量 pytest；不做 git 写操作；不跑 Docker；不新增依赖。
> 失败判据统一包含：新增断言必须失败关闭（不得以 `skip`、`xfail`、放宽既有断言换取绿灯）；若某 T 需要改既有断言的"数量/顺序"，只允许改为"存在性 + tier"断言，不允许删除既有断言。

## T1 解析器事实补齐（return / LHS 写目标）

- 改动文件
  - `src/vulnagent/analyzers/source/parser/native_parser.py:579-700`：新增 fact kind `return`（字段 `expression`、`expression_identifiers`，行号取 `return_statement` 的行）；在 `_assignment`（`702-722`）追加 `write_targets: tuple[dict]`，元素形如 `{"base": "buf", "field_path": ["f"], "index": "i"}`，覆盖 `buf[i]=x`、`s->f=x`、`s.f=x`、`*p=x`。
  - `src/vulnagent/research/program_model.py:636-747`：CFG 转换侧不新增节点，仅在 `call_facts`/facts 元组中透传新字段（若转换层做白名单过滤，需同步放行）。
- 新增测试
  - `tests/research/test_native_parser_return_and_write_targets.py`：断言 `return` fact 存在、`write_targets` 对四类形状逐项正确、既有 `targets`/`index_expressions` 字段值不变。
- 验证命令
  - `python -m pytest tests/research/test_native_parser_return_and_write_targets.py -q`
  - `python -m pytest tests/unit/test_bounded_propagation.py tests/research/test_program_index.py -q`
- 失败判据
  - 任一既有 fact 字段值发生变化（非纯追加）⇒ T1 失败，回退到只追加字段。
  - `write_targets` 无法区分 `buf[i]` 与 `s->f` ⇒ T1 失败。

## T2 Sink 分层与危险面扩展

- 改动文件
  - `src/vulnagent/research/sink_catalog.py:25-54`：`Sink`（`25-33`）增加 `tier: str = "write"`、`subtype: str = ""`、`danger_arg_index: int | None = None`、`pattern: str = "call"`；既有 16 条**位置与顺序不变**，在尾部追加 §2.3 的 exec/权限/路径/泄露条目。`arg_index` 语义保持不变（长度/缓冲区实参），危险实参一律走 `danger_arg_index`（`memcpy` 目标=0、源=1，`str_write` 目标=0，`exec*` 全实参）。
  - `src/vulnagent/research/hypothesis_generator.py:54-56`：`DANGEROUS` 改为 `原 7 名 ∪ {sink_catalog 中 tier ∈ {write, exec} 的名字}`（只增不减，`printf/fprintf` 不进入）；`_cwe_for`（`152-158`）改为优先取 `Sink.cwe`，名字表仅兜底。
- 新增测试
  - `tests/unit/test_sink_catalog_tiers.py`：断言四档 tier 齐全、`write > exec > leak > read` 排序常量、既有 16 条 `name/kind/arg_index/cwe` 逐条不变、`printf/fprintf` 的 tier 为 `leak`、派生后的 `DANGEROUS` 包含原 7 名且不含 `printf/fprintf`，并精确断言派生新增集合等于 `{vsprintf, gets, scanf, sscanf, bcopy, calloc, realloc}` 加上 exec/权限/路径族。
  - 升级 `tests/unit/test_hypothesis_generator.py` 中若有按数量/顺序的断言：改为断言 `system`/`popen`/`exec*` 的 callsite 能生成假设，且 `sink_tier=="exec"`。
- 验证命令
  - `python -m pytest tests/unit/test_sink_catalog.py tests/unit/test_sink_catalog_tiers.py tests/unit/test_hypothesis_generator.py -q`
- 失败判据
  - `localized_candidates.py` 既有打分因追加条目发生变化（既有 16 条分值必须逐条相同）⇒ T2 失败。
  - 出现第二份危险名单（除 `sink_catalog` 外的硬编码）⇒ T2 失败。

## T3 摘要核心模块（source/sink/FunctionSummary/TaintSummary）

- 改动文件
  - `src/vulnagent/research/taint.py`：§3.1 的 DTO、§2.2 source 表、§2.5 摘要结构、`taint_digest` 计算、`build_taint_summary` 的 SCC 自底向上骨架（先只支持"形参→直接 sink"，不含跨函数代入）。数据来源必须是 `ProgramIndex.source_facts`（= `program_map.call_facts`，`program_index.py:2955`，含全量 native facts 与 `parameter` facts），不另建解析器。
- 新增测试
  - `tests/research/test_taint_summary_core.py`：单函数 `const uint8_t *parse(uint8_t *out,size_t n,const uint8_t *in,size_t off){ memcpy(out,in,n); return in+off; }` ⇒ `param_to_sinks[(0, callsite)]`（目标实参是形参 0）、`param_to_return[(2,"value")]`（返回值来自形参 2）；`tier` 与 `cwe` 正确；`taint_digest` 对相同输入稳定。
- 验证命令
  - `python -m pytest tests/research/test_taint_summary_core.py -q`
- 失败判据
  - `taint_digest` 对相同快照两次计算不同 ⇒ T3 失败。
  - 摘要缺 `file_hash` 却报 `completeness="complete"` ⇒ T3 失败。

## T4 前向传播 + 剪枝 + 预算失败关闭

- 改动文件
  - `src/vulnagent/research/taint.py`：§2.4 全部传播规则、§2.6 剪枝、§2.7 caps 与失败关闭；`max_*` 全部可注入。
- 新增测试
  - `tests/research/test_taint_propagation.py`：A1（3 层）、A2（写/读分桶）、A6（全局）、A7（字段）、A8（UAF）、A9（exec）、A13（50 函数规模）。
  - `tests/research/test_taint_budget.py`：A4（`max_total_paths=1` ⇒ `budget_exhausted` 且受影响 callsite 不是 `no_path`）、A5（regex 索引 ⇒ `unavailable`）。
- 验证命令
  - `python -m pytest tests/research/test_taint_propagation.py tests/research/test_taint_budget.py -q`
- 失败判据
  - 任一 cap 命中后 `paths` 为空且 `status` 非 `budget_exhausted` ⇒ T4 失败。
  - 不在 `reachable_function_names` 集合内的函数被判 `no_path` ⇒ T4 失败。
  - `read` 档因预算先算而挤掉 `write`/`exec` 档 ⇒ T4 失败（tier 优先顺序必须可观察）。

## T5 索引期计算与增量缓存接线

- 改动文件
  - `src/vulnagent/research/program_index.py:1191-1237`：`ProgramIndex` 增加 `taint: TaintSummary | None` 字段（冻结 dataclass，默认 `None`，保持既有构造兼容）。
  - `src/vulnagent/research/program_index.py:2862-3015`：在 `source_facts` 清空（`3011-3015`）**之前**调用 `build_taint_summary`，结果写入索引。
  - `src/vulnagent/research/program_index.py:2828-2859` 之后新增 `ensure_taint(index, *, program_map=None, ...)`，与 `ensure_reachability` 同构：`taint_digest` 命中直接返回；无 `program_map` 且 digest 不匹配 ⇒ `unavailable`。
- 新增测试
  - `tests/research/test_taint_index_cache.py`：A10（两次 digest/路径一致；改 hash 后 digest 变化；缓存命中不重算——用计数 stub）；断言 `index.source_facts == ()` 时 `ensure_taint(index)` 仍能返回已冻结摘要，而传入新 `program_map` 才重算。
- 验证命令
  - `python -m pytest tests/research/test_taint_index_cache.py tests/research/test_reachability_wiring.py -q`
- 失败判据
  - `index_from_ingest_and_map` 后 `index.taint is None` ⇒ T5 失败（说明清空顺序错误）。
  - `ensure_taint` 在 digest 不匹配且无 map 时抛异常或返回空 `paths` 且 `status` 非 `unavailable` ⇒ T5 失败。

## T6 假设层契约扩展

- 改动文件
  - `src/vulnagent/research/hypothesis.py:24-68`：§3.2 七个字段（默认值）+ `__post_init__` 固定词表校验；`from_dict`（`73-91`）兼容旧记录。
  - `src/vulnagent/research/hypothesis_generator.py:535-691`：`build_pre_execution_hypothesis_set` 接收 `taint`，把 `taint_status/path/source_kind/sink_tier/confidence/reason` 写入假设与 `evidence_refs["taint"]`（`644-663`）；排序（`575-584`）升级为 tier 优先，但**不得**过滤任何假设。
- 新增测试
  - `tests/unit/test_hypothesis_taint_fields.py`：固定词表校验、`path_found` 必须带路径、旧 JSON `from_dict` 默认 `unknown`。
  - 升级 `tests/research/test_reachability_wiring.py` 相关断言（仅新增，不改既有）。
- 验证命令
  - `python -m pytest tests/unit/test_hypothesis_taint_fields.py tests/unit/test_hypothesis_generator.py tests/research/test_reachability_wiring.py -q`
- 失败判据
  - 旧记录 `from_dict` 抛校验异常 ⇒ T6 失败。
  - 假设数量因 `no_path` 减少 ⇒ T6 失败（违反不拒绝原则）。

## T7 主链 stage 与 Evidence

- 改动文件
  - `src/vulnagent/automation/discovery.py:5032-5087`：`ensure_reachability` 之后调 `ensure_taint`；新增 `_record_taint_stage(summary, *, workspace, record)`（与 `1268-1305` 同构），写 `workspace/taint_summary.json` 并 `record("taint", data, path)`；在 `build_pre_execution_hypothesis_set` 之前完成。
  - `src/vulnagent/automation/discovery.py:15850-15857` 附近：为既有候选补 `metadata["taint_context"]`（仅当能按 callsite 关联到路径）。
- 新增测试
  - `tests/research/test_taint_stage_wiring.py`：stage 键集合固定、`artifact_sha256` 由文件字节重算、`index_digest`/`taint_digest` 双向回连、`EvidenceType.TOOL_RESULT`、`source="research.discovery"`；候选 `taint_context` 只在有关联路径时出现。
- 验证命令
  - `python -m pytest tests/research/test_taint_stage_wiring.py tests/research/test_reachability_wiring.py -q`
- 失败判据
  - `workspace/taint_summary.json` 未生成或 `artifact_sha256` 未按文件字节计算 ⇒ T7 失败。
  - 写入了 `task.metadata` 新键 ⇒ T7 失败（避免续跑身份问题）。

## T8 报告投影与门禁消费（不改判定）

- 改动文件
  - `src/vulnagent/report/generator.py:299`：新增独立 `content["taint_reachability"]`；新增 `_build_taint_reachability_block`（与 `1901-1958` 同构，只消费 `stage="taint"`，缺失即 `unavailable`）；`_build_sink_reachability_block` 一行不改。
  - `src/vulnagent/automation/harness_validity.py` / `discovery.py:8057-8071`：仅在候选元数据/假设字段加 `blocked_by_type_origin`、`harness_validated` 注释；`normalize_harness_validity`（`139-150`）与 `799` 判定不改。
- 新增测试
  - `tests/report/test_taint_reachability_block.py`：A14（有/无 stage 两态、tier 计数、`sink_reachability` 前后逐字段一致）。
  - `tests/research/test_taint_gate_no_override.py`：A11（`type_origin=confused` 时 `blocked_by_type_origin=true`，且既有 REJECTED 结论不变）。
- 验证命令
  - `python -m pytest tests/report/test_taint_reachability_block.py tests/report/test_sink_reachability_projection.py tests/report/test_structured_report.py -q`
- 失败判据
  - `sink_reachability` 输出发生任何字段变化 ⇒ T8 失败。
  - 污点结果能改变 `verification` 结论或 `status_authority` ⇒ T8 失败。

## T9 负向验收（必须独立成关）

- 改动文件
  - 只新增测试：`tests/research/test_taint_negative_acceptance.py`。样例工程写在测试内 `tmp_path`（3–5 个 `.c` + 极简头文件），不引入 fixture 依赖。
- 覆盖
  - **N1（A3）**：`main`→`parse`→`helper`→`memcpy(buf,"fixed",4)`，无污点实参 ⇒ `TaintSummary.paths` 中无该 callsite、该 callsite `taint_status="no_path"`，但**假设集仍保留该条**（relevance 与 verdict 分离），且 `reachability` 仍为 `reachable`（`classify_reachable`，`reachability.py:136-175`）。
  - **N2**：与 N1 同工程，仅把 `"fixed"` 改为从形参传入的 `src` ⇒ 同一 callsite 变 `path_found`。用于证明 N1 是"数据不可达"而非"分析没跑"。
  - **N3（A12）**：AST 扫描 `src/vulnagent/research/taint.py`，断言 `taint_status` 未参与任何 `continue/break/filter/discard`；具名豁免表必须为空（空表本身也要断言）。
  - **N4**：`max_total_paths=1` 强制截断时，同一 callsite 必须是 `budget_exhausted` 而非 `no_path`。
- 验证命令
  - `python -m pytest tests/research/test_taint_negative_acceptance.py -q`
- 失败判据
  - N1 报出 `path_found`（误报）⇒ T9 失败。
  - N1 报 `unknown` 而不是 `no_path`（分析实际已完成但不敢下结论）⇒ T9 失败。
  - N2 仍为 `no_path`（说明路径不是由数据流驱动）⇒ T9 失败。

## T10 收口审计与定向回归

- 改动文件
  - 无源码改动；新增 `tests/architecture/test_taint_is_annotation_only.py`（与 `tests/architecture/test_no_reachability_candidate_rejection.py:28-36` 同构）。
  - 更新 `.trae/specs/AUD-15-cross-procedure-taint/checklist.md` 的勾选与签核。
- 审计内容
  - 重复实现审计：`analyzers/source/taint_tracker.py:21-49`（名字级）、`analyzers/source/audit/auditor.py:229-270,375-404`（Python 专用）、`research/taint.py`（C/C++ 跨过程）三者职责边界写入 checklist，确认无第三份名字级实现。
  - 列表：`sink_catalog` 危险名单唯一来源；`research-base` 镜像常量（既有 AUD-12 约定）未被触碰。
- 验证命令
  - `python -m pytest tests/architecture -q`
  - `python -m pytest tests/research tests/unit/test_hypothesis_generator.py tests/unit/test_sink_catalog.py tests/report/test_taint_reachability_block.py -q`
  - `python -m pytest tests/contracts -q`
- 失败判据
  - 架构测试出现 `taint_status` 参与筛选 ⇒ T10 失败。
  - `tests/contracts` 失败 ⇒ T10 失败（说明误改公共契约）。
  - 出现两份及以上危险名单/摘要实现 ⇒ T10 失败。

---

## 依赖顺序与并行性

```text
T1 ─> T3 ─> T4 ─┬─> T5 ─> T7 ─> T8 ─> T10
T2 ─────────────┘
                └─> T6 ─> T9 ─────────> T10
```

理由：T1 决定"返回/字段/下标"能否建模，T3 的 DTO 决定 T2 的 tier 能否被消费；T4 的预算语义必须早于 T5 的缓存固化，否则截断状态会被缓存成"完整"。T2 与 T1 可并行，但必须在 T3 之前完成 tier 定义。T9 依赖 T4（预算）与 T6（假设保留），可与 T8 并行。
