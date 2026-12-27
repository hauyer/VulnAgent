# P0 证据可信度与一致性整改记录（2026-12-12）

本文件记录本轮对 `remediation_plan_2026-12-12.md` 中 P0-01～P0-07 的实现结果。
只列真实改动、可复现的判定规则与仍然存在的限制；未完成的 P1/P2 明确标注为待办。

## 1. 范围

本轮只处理 7 项 P0。目标是让「功能验收、证据身份、证书统计、跨实例写入、读取快照」
四个环节在有错误的输入下不再输出“通过”。

未改动：Agent 路由、LangGraph 图、ApplicationServices 装配、Orchestrator 生命周期语义、
任何真实目标的执行能力。没有新增网络、镜像或依赖。

## 2. 逐项改动

### P0-01 JSON 功能验收不再误通过

`verification/behavior_oracle.py::JsonOutputOracle`

- `expected_values` 中的字段自动成为必填字段，缺失即 `fail`（原来 `k in data` 条件会让
  缺字段逃过检查）。
- 值按 JSON 结构比较：`true` 与 `1`、`5` 与 `5.0`、`"5"` 与 `5` 均不相等。
- 重复键、`NaN`/`Infinity`、根节点不是对象、无法解析 → `fail`。
- 分配给同一断言的全部观测都必须满足；单个好样本无法掩盖坏样本。
- 未执行 / 超时 / 无 stdout / 无观测 → `unknown`（永不默认通过）。
- `build_oracle` 不再做 `list()` / `dict()` 强制转换，非法声明进入 `unknown`。

判定边界：严格类型比较是显式选择。需要容差的业务断言应新增独立的数值比较规则，
不能放宽全局默认。

### P0-02 功能回归样本身份唯一

`utils/patch_review.py::_valid_sample_indices` + `behavior_supported`

- 所有样本（含选测）的 `index` 必须唯一，`bool` 不被当成整数索引。
- `required` 必须是真布尔，`status` 只能取 `pass/fail/unknown`。
- 实际必测索引集合必须与 `required_indices` 完全一致（多、少、重复都拒绝）。

### P0-03 文件摘要必须是完整身份

`behavior_oracle.py::OutputFileOracle`

- 只有 64 位十六进制 SHA-256 才能证明“内容相同”。
- 任一侧是短摘要 → `unknown`（证据不足），不再是前缀匹配通过。
- 声明了摘要但文件不存在 → `fail`；只声明存在性 → 只证明存在性。

迁移规则：完整一致=通过；完整不一致=失败；任一侧仅短摘要=证据不足。
历史短摘要记录未做任何改写。

### P0-04 证书投影统计必须自洽

`report/patch_certificates.py`

- 新增 `_consistent_counts`：逐行核对 `record_id` 唯一、`verified`/`fix_validated`
  与 `review_status` 一致、`recorded_verified` 语义、以及 `count`/`verified_count`/
  `fix_validated_count`/`verified_candidate_count`/`partial_count`/
  `historical_verified_count` 六个统计值。
- `read_patch_block` 仅在投影自洽时深拷贝返回；否则把记录标为
  `inconsistent_or_unbound_projection` 重新投影，输出 `projection_valid=false`、
  `original_record_count`、`original_source`。空列表 + `verified_count=6` 这类组合
  现在返回 `verified_count=0`。
- 重新投影保留原始 `recorded_verified` 声明，不把历史“曾通过”改写成“未通过”。
- 消费端：报告 API、验证 API、HTML、CLI 已走 `read_patch_block`；PDF 补上同一入口。

限制：`_consistent_counts` 只证明投影内部自洽，不证明来源真实。真实身份仍需由
正式 Context/Evidence 重新生成投影（`generator._build_patch_certificates`）。

### P0-05 租约代次与写事务内的所有权检查

`contracts/task_lease.py`（`TaskLease`）、`contracts/errors.py`（`TaskLeaseLostError`）、
`storage/sqlite.py`、`core/orchestrator.py`

- `task_leases` 新增 `generation`；旧库在 `BEGIN IMMEDIATE` 内 `ALTER TABLE` 迁移，
  并发迁移不会重复加列。
- `acquire_task_lease` 返回 `TaskLease|None`（保持真值语义）；接管时 `generation+1`。
- `release_task_lease` 保留行并把 `owner_id` 置空，代次不回退。
- `refresh` / `release` 支持并校验 `generation`。
- `save_context_with_evidence` / `update_task_with_context` 接受 `lease`，在同一写事务内
  于写入前后各校验一次（task_id / owner_id / generation / 未过期）。
- 未携带租约的写入：只有当该任务当前没有活跃租约时才允许（初始化、历史导入）；
  另一实例持锁时一律 `TaskLeaseLostError`。
- Orchestrator 每次运行保存本次凭证，所有 checkpoint / 证据 / 阶段状态 / 终态写入
  都携带它；`TaskLeaseLostError` 单独处理：标记租约丢失并直接终止，不执行
  `_close_after_exception`，避免旧实例把新实例的任务写成 FAILED。
- `update_task_with_context` 新增 `expected_status`：持久化状态与读取时不一致即拒绝。
- `TaskLease` 增加 `expires_at`（仅用于续租节奏，不参与身份判断）；续租间隔按实际
  授予时长推导（`min(20s, 剩余/3)`），短租约不会再在两次续租之间过期。

限制：`update_task`（仅元数据，如 `execution_profile`、人工附加）仍未纳入租约校验，
因为它同时被非执行路径使用；后续应拆分出受保护的元数据写入口。

### P0-06 公开读取不再返回过期缓存

`core/orchestrator.py::get_context`

- 公开读一律从仓库读取最新已提交快照，并返回深拷贝；调用方修改返回值不影响存储。
- 运行中的局部 `_contexts` 保留，但不再作为公开读取的权威来源。

### P0-07 Task 与 Context 同版本读取

`storage/sqlite.py::read_task_snapshot` + `api/routes/reports.py`

- 单条 SQL 的 `LEFT JOIN` 一次读出 Task 与 Context；身份不一致（task_id/target）
  抛出明确错误。
- 报告路由优先使用该快照；不一致返回 409 而不是拼出一份混合版本。
- 不具备该能力的仓库退回“同一实例两次读取”。

### 附：写权限检查暴露出的候选身份缺陷

`agent_runtime/runtime.py::_validate_finding_authority` 要求候选的 `target_id` 等于
任务的 `target.target_id`。启用该检查后，`benchmark/runner.py` 用
`Path(spec.target_path).name`（文件名）充当 `target_id` 的写法立即失败：
文件名不是目标身份。

处理：`AgentTargetSpec` 增加 `task_id` / `target_id` 两个可选字段，
`BlindDiscoveryAgent` 从 Task 填真实身份，runner 优先使用它们并保留文件名兜底。
候选与证据的 `task_id` 也改为 `spec.task_id or spec.opaque_case_id`。

## 3. 回归

真实执行记录（本机 `.venv`，`-B -p no:cacheprovider`）：

| 分组 | 命令范围 | 结果 |
|---|---|---|
| 功能验收 | `tests/verification`、`test_paired_review`、`test_patch_regression`、`test_output_guard`、`test_agent_runtime`、`test_agent_model_observability`、`test_runtime_trace` | 275 passed |
| 报告/契约/架构 | `tests/report`、`tests/contracts`、`tests/architecture`、`test_course_delivery_api`、`test_case_ledger`、`test_course_matrix_r0` | 227 passed |
| 契约/架構门禁（复跑） | `tests/contracts`、`tests/architecture` | 112 passed |
| 生命周期 | `test_sqlite_repository`、`test_task_metadata_attachment`、`test_atomic_stage_and_terminal`、`test_core_lifecycle`、`test_task_cancellation_api`、`test_agent_runtime`、`test_pipeline`、`test_container_patch_loop` | 227 passed |
| 集成全量 | `tests/integration` | 185 passed, 8 skipped |
| 单元全量 | `tests/unit` | 3256 passed, 1 failed（见下） |

单元全量唯一的失败是 `test_workspace_pollution_guard.py::test_pytest_cache_dir_is_outside_the_worktree`：
`-p no:cacheprovider` 关闭缓存插件后缓存目录落回仓库内，去掉该参数即 7 passed，不是代码回归。

### 3.1 写权限检查带来的两处真实回归（已修）

1. 候选身份：见 2 节末段。`test_blind_runtime_discovery` 现在显式断言
   `candidate.task_id == candidate.target_id == 任务 target_id`，不再接受文件名。
2. 到期即拒写会与长阶段冲突：Orchestrator 的续租原来是固定 20 秒的异步任务，
   而 fuzz/验证阶段会长时间占用事件循环，续租任务无法醒来；短租约场景下第一次
   checkpoint 就会因「租约过期」被拒。现在续租间隔按实际授予时长推导
   （`min(20s, 剩余/3)`），并在 `TaskLease` 上暴露 `expires_at` 供其使用。

`tests/integration/test_process_recovery.py` 的夹具因此改写：不再用 0.75 秒租约
加 `sleep` 等它自然过期（那会让运行中的实例自己失去租约），改为按生产时长授予，
需要“崩溃后过期”时用 `_expire_task_lease` 把 `lease_until` 置 0。该文件耗时从
22 分钟降到 4 分钟，且不再依赖真实等待。

原始日志：`artifacts/experiments/p0-20261212/`（`pytest-recovery4.log`、
`pytest-integration2.log`、`pytest-unit2.log`、`pytest-lease-regression.log`）。


## 4. 仍然存在的限制

> P1/P2 已在后续轮次落地，见 [p1_p2_upgrade_2026-12-12.md](p1_p2_upgrade_2026-12-12.md)。
> 本节保留当时的证据边界，其中 1～4 项已由该文档对应章节解决或明确降级口径。

1. P1/P2 未开始：预登记验收规格摘要、可信回归结果提供方、Reviewer 结构化问题、
   协作采纳因果、OutputGuard 展示与业务事实分离、人工附加并发、九宫格转换等。
2. `BehaviorReceipt` 尚未绑定 `suite_sha256` / `producer_id` / 观测清单摘要，
   “谁声明了必测集合”仍未被独立证明。
3. 默认装配没有可信的功能回归结果来源，完整修复验收仍会停在 `unavailable`。
4. 前端尚未展示 `projection_valid` / 冲突 / 待核对等新状态字段，类型定义待同步。
5. 未做真实课程目标复测；本轮全部为离线单元/集成验证。
