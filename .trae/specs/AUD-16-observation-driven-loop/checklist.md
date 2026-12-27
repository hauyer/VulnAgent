# AUD-16 评审清单（checklist.md）

- 状态：待评审（spec-only）
- 使用方式：逐组勾选；末尾“决策签核”必须由用户逐项拍板后才能进入实施

---

## A. 现状取证

- [ ] 已逐行核实 `Supervisor.decide` 的全部读取：只有 `context.findings`、`verification_result`、`plan` 的 `fuzz.execute`、`runtime_metadata.analysis_retries`（`src/vulnagent/agent_runtime/supervisor.py:50-226`）
- [ ] 已核实 FUZZ → VERIFICATION 是无条件转移（`supervisor.py:155-159`）
- [ ] 已核实 native `VERIFICATION → REPORT` 冻结（`supervisor.py:165-171`）
- [ ] 已核实 Router 只看 route/history（`src/vulnagent/agent_runtime/router.py:46-110`）
- [ ] 已核实 `RuntimeState` 无观测字段（`src/vulnagent/agent_runtime/state.py:8-19`）
- [ ] 已核实 research/native 装配不注入 gap planner（`src/vulnagent/bootstrap.py:548`、`:783`、`:809-813`、`:984-993`）
- [ ] 已核实 research 顶层 `coverage` 恒为 `None`，真实覆盖在 `stages.coverage_layers`（`src/vulnagent/automation/discovery.py:4772-4788`、`:14684-14685`）
- [ ] 已核实 `native_gate` 的 `no_crash` 语义（`src/vulnagent/fuzz/native_gate.py:125-134`、`:151-154`）
- [ ] 已核实 `input_reach` 三态（`src/vulnagent/automation/harness_validity.py:115-122`、`:291-301`）
- [ ] 已核实 `evidence_audit` 三态与 `undetermined` 不算 complete（`src/vulnagent/cases/evidence_audit.py:74-76`、`:1072-1084`、`:177-202`）
- [ ] 已核实终态 `evidence_grade` 晚于 Runtime 返回（`src/vulnagent/core/orchestrator.py:1800-1804`）
- [ ] 已核实“内部已有观测消费”的反例（`src/vulnagent/research/turn_policy.py`、`turn_loop.py`、`episode_runner.py` 内部循环）
- [ ] 已核实 seed_scheduler 的自述“未驱动 live loop”（`discovery.py:9825-9860`）
- [ ] 所有引用的文件:行号与当前工作区一致（2026-11-04）

## B. 观测契约

- [ ] `Observation` 含 `kind/key/state/value/source_kind/source_ref/field_path/evidence_refs/observed_at/timestamp_source/confidence/reason`
- [ ] 四态 `measured/missing/malformed/unsupported` 有明确语义
- [ ] `observation_id` 与 `evidence_id` 命名空间隔离，测试可断言
- [ ] 置信度是固定映射，不含模型打分
- [ ] 时间戳只复制来源，不合成；无来源时 `None`
- [ ] 排序键与 canonical JSON 规则写死，反转输入顺序不影响 digest
- [ ] 只使用标准库，无新增依赖

## C. 缺口与目标

- [ ] P0–P9 优先级表完整，且“门禁 > 证据 > 覆盖测量 > 覆盖停滞 > 崩溃缺失 > 预算 > 放行”
- [ ] `no_crash` 永不产出 `no_gap`
- [ ] `undetermined` 永不产出 `no_gap`/`evidence_complete`
- [ ] `coverage=None` / `status=unavailable` 永不当作 0
- [ ] 零增量必须携带非空 `strategy_delta` 且 `previous_config_signature != next_config_signature`
- [ ] 证据缺口目标携带具体 `items`（真实 key 或真实 evidence id）
- [ ] 目标只含 action/参数/expected，不含 status/结论
- [ ] 复用 `EvidenceGapKind`/`PlannedAction` 并只做追加，不新建平行枚举

## D. 回流与有界

- [ ] 回流点只在 `current == FUZZ` 之后一处（`supervisor.py:155-159`）
- [ ] `Supervisor(observation_planner=None)` 默认行为与现状一致
- [ ] 不改 native Q2=A、不改 Verification 重试分支
- [ ] 额外轮数上限：`MAX_EXTRA_ROUNDS = 1`
- [ ] 追加前检查 `max_route_repeats`（默认 2）
- [ ] 追加前检查步数余量（追加后仍需 3 步给 VERIFICATION/REVIEWER/REPORT）
- [ ] 追加前检查 `_available(FUZZ)`（否则 Runtime 会改写成 REPORT 并可能跳过 VERIFICATION）
- [ ] 追加前检查授权口径：`research`/`native_fuzz` 模式或已有 `fuzz.execute` 计划
- [ ] 预算耗尽不追加、预算缺失不追加
- [ ] `stalled/regressed/blocked/degraded` 不追加
- [ ] 终止码 `observation_no_progress` / `observation_target_not_applied` / `observation_unavailable` / `observation_budget_exhausted` 可断言
- [ ] 最坏情形 FUZZ 执行 ≤ 2 次、总步数 ≤ `max_agent_steps`

## E. 幂等与重放

- [ ] 同一输入两次 → 同一 `ledger_digest`
- [ ] 同一输入两次 → 同一 `target_id` 序列
- [ ] 反转消息顺序 → 仍同一 `ledger_digest`
- [ ] 不生成 `run_id`、不生成时间戳、不依赖 dict/set 迭代顺序
- [ ] checkpoint 恢复时重算并比较 digest；不一致时 `observation_ledger_mismatch` 失败关闭
- [ ] 不新增持久化存储，`context.metadata["observation_loop"]` 仅作缓存

## F. 失败关闭

- [ ] 必需观测缺失 → `observation_unavailable` → 不追加 FUZZ
- [ ] `stages` 类型错 → `malformed` + `extraction_errors`
- [ ] schema 版本不符 → `unsupported`
- [ ] `task_budget` 缺失 → 不追加（预算未知不等于可用）
- [ ] 任一非 MEASURED 必需观测都不得进入 `no_gap`
- [ ] 降级原因写入 `runtime_metadata` 与 plan

## G. 契约与边界

- [ ] `contracts/` 零改动
- [ ] 不写 `TaskStatus`、不改候选状态
- [ ] 不生成/伪造 `evidence_id`
- [ ] `type_origin=confused` → 只 `stop_blocked`
- [ ] `harness_validity` 与 `native_gate` 门禁不被绕过
- [ ] VERIFICATION 请求不带 `observation_target`
- [ ] `task.target.metadata` 运行期零写入
- [ ] Orchestrator 生命周期独占不变

## H. 验收

- [ ] A1 零新增覆盖 → `coverage_plateau` + `strategy_delta`
- [ ] A2 审计 `incomplete` → 具体 `items`；`unknown`/`undetermined` → 非 ok
- [ ] A3 不可解析 → 显式降级 + 原因
- [ ] A4 持续无进展 → 2 次 FUZZ 内终止 + 可断言终止码
- [ ] A5 幂等/反转顺序 → digest 与 target 序列一致
- [ ] A6 反向验收：缺观测/`unavailable` → 非 `no_gap`、非 `improved`
- [ ] A7 门禁/判定权：confused 不产候选、状态不变
- [ ] A8 架构守卫：禁用符号/import 为零

## I. 交付与运维

- [ ] 每个 T 完成即跑该 T 定向测试，并把结果追加到本规格目录的进度记录
- [ ] 不跑全量 pytest、不跑 Docker、不做 git 写操作
- [ ] 未签核项（Q1–Q4）不得自行决定
- [ ] 交付说明分别写清“实现了什么 / 接入哪条路径 / 验证了什么 / 剩余限制”

---

## 决策签核（必须逐项拍板）

### Q1：是否允许为“换策略”目标改 `automation/discovery.py` 的最小注入点？

- **选项 A：允许**
  - 做法：`fuzz_agent.py:292-300` 透传 `observation_target`；`discovery.py:5939` / `:6462-6464` 在无模型决策时使用 `preferred_direction_exclude`。
  - 收益：第二轮能真正改变输入方向，闭环从“重排”升级为“改策略”。
  - 代价：触及 12k 行的共享文件与 focused 方向排序逻辑；需要额外回归 `tests/unit/test_automation_discovery_verifier.py`；与另一会话的 `research/` 改动存在间接耦合风险。
- **选项 B：不允许（默认）**
  - 做法：只做编排层重排；第二轮若同配置，则以 `observation_target_not_applied` 终止。
  - 收益：零风险、改动面最小、与现有会话完全隔离。
  - 代价：闭环收益下降；第二轮的“策略变化”只能靠事后特征比对拒绝，而不能保证发生。

### Q2：证据审计观测的数据来源

- **选项 A：只读运行时可见来源（默认）**
  - 做法：`report.limitations.missing_evidence_ids` + `findings.evidence_ids` 真实性校验 + 可选 `context.metadata["evidence_audit"]`。
  - 收益：不动 `cases/`；无需跨层导入；符合“只读”约束。
  - 代价：`run_identity`/`input_sha256` 等审计项在运行中不可见，只能显式 `missing`；无法自动补齐。
- **选项 B：允许在 `cases/evidence_audit.py` 增加 `attach_to_context()` 输出**
  - 做法：审计命令把 `missing/mismatch/undetermined` 写入 `context.metadata["evidence_audit"]`。
  - 收益：证据缺口明细完整，`incomplete` 可直接驱动补齐目标。
  - 代价：修改另一会话正在编辑的 `cases/`；引入审计命令与运行态的耦合；需要新增权限/生命周期校验。

### Q3：额外轮次上限的表达方式

- **选项 A：模块常量 `MAX_EXTRA_ROUNDS = 1`（默认）**
  - 收益：不改 settings 默认值；零配置漂移；易测。
  - 代价：无法按任务调参；对长任务收益固定为 1 轮。
- **选项 B：新增 settings `max_observation_rounds`**
  - 收益：可按任务/环境调参。
  - 代价：修改 Settings 与文档、引入默认值变更（与“不改 settings 默认值”约束冲突，需显式授权）；需要新配置测试。

### Q4：当“覆盖停滞”与“证据 incomplete”同时出现时的优先顺序

- **选项 A：覆盖优先（默认，P6 高于 P4）**
  - 收益：优先追求新的可观测进展，符合漏洞研究目标。
  - 代价：证据缺口可能被推迟；若第二轮仍无进展，证据问题仍未解。
- **选项 B：证据优先（P4 高于 P6）**
  - 收益：优先保证交付证据可核验。
  - 代价：可能过早停止发现侧探索，降低发现收益；与“先发现再补齐”的既有流程不一致。

### Q5（补充）：可选观测缺失时是否阻断

- **选项 A：阻断（`stop_uncertain`）**
  - 收益：最严格的失败关闭；绝不把“未知”当“已满足”。
  - 代价：`evidence_audit` 未注入时会频繁阻断，可能影响可用性。
- **选项 B：不阻断但显式降级（默认）**
  - 做法：可选观测缺失 → `degraded=True` + `degraded_reason`，仍转 VERIFICATION；但 `no_gap` 不得出现。
  - 收益：保留交付路径，同时不冒充达标。
  - 代价：需要在报告/界面显式展示降级原因，否则读者可能误读为完整。

---

## 签核记录

| 项 | 选择 | 签核人 | 日期 | 备注 |
|---|---|---|---|---|
| Q1 | 待定 | | | 建议 A（若允许触碰 `automation/discovery.py`） |
| Q2 | 待定 | | | 建议 A（零改动优先） |
| Q3 | 待定 | | | 建议 A（不改 settings） |
| Q4 | 待定 | | | 建议 A（覆盖优先） |
| Q5 | 待定 | | | 建议 B（降级但不阻断） |
