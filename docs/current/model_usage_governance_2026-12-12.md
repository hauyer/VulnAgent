# 模型用量治理专项整改（2026-12-12）

对应本轮只读审核（P0-01～P0-07、COST-01～COST-20）的落地记录。只记录**已进入仓库并跑过测试**的改动；审核建议中未实施的部分在第 5 节单列，不补写成已完成。

本轮没有调用任何远程模型、没有消耗平台额度、没有改动或删除 `_external/semantic_cache` 与历史 manifest。所有新增测试使用 `httpx.MockTransport`、临时 SQLite 和普通文本。

## 1. 授权层：能力开关不等于数据出境授权

新增 `src/vulnagent/llm/remote_policy.py`：

- `RemoteCallPolicy` 按 `chat / embedding / rerank` 三个操作分别授权，`allow_source_upload` 单独控制“目标源码出境”。
- `RemoteCallDenied` 带 `code="REMOTE_CALL_DENIED"`，不允许被降级逻辑吞掉。
- `from_settings()` 从 `Settings` 读取，默认全部关闭；`permissive()` 只用于显式构造（离线测试注入 transport）。

`settings.py` 新增并写入 `.env.example`：

```
REMOTE_MODEL_CALLS_ENABLED / REMOTE_EMBEDDING_ENABLED / REMOTE_RERANK_ENABLED
REMOTE_CODE_UPLOAD_ENABLED / MODEL_BUDGET_ENFORCED / MODEL_REQUIRE_USAGE_REPORTING
MODEL_DAILY_REQUEST_BUDGET / MODEL_DAILY_UPLOAD_BYTES / MODEL_DAILY_TOKEN_BUDGET
MODEL_TASK_REQUEST_BUDGET / MODEL_TASK_TOKEN_BUDGET / MODEL_BATCH_REQUEST_BUDGET
MODEL_SPEND_LEDGER_PATH / EMBEDDING_MAX_TOTAL_HTTP_ATTEMPTS
```

`NeuralRetrievalClient` 在**每次 HTTP 尝试发出之前**再检查一次策略；`embed_texts(..., contains_source=...)` 由构造请求的一方决定数据种类：索引构建为 `True`，公开公告查询向量为 `False`，默认 `True`（保守）。

批量侧解耦（COST-01）：`_semantic_index_for()` 只在 `semantic_search` 为真时建索引，`_neural_reranker_for()` 只在 `neural_rerank` 为真时构造精排器；`--semantic-search` 不再隐式触发 `/rerank`，反之亦然。

## 2. 预算：先预留、后结算，跨进程持久化

新增 `src/vulnagent/llm/spend_ledger.py`：

- SQLite `quotas(scope, calls_left, bytes_left, tokens_left)` + `attempts(id, nbytes, tokens_reserved, tokens_reported, state, ...)`。
- `reserve(attempt_id, scopes, body_bytes)` 在一个 `BEGIN IMMEDIATE` 事务里扣减所有层级（account / day / batch / task），任一层不足则整体回滚；重复 `attempt_id` 不重复扣减。
- `settle()` 幂等；`mark_pending()` 用于超时（服务端可能已执行，额度不退还）；`release()` 只用于确实没有发出的请求。
- 配额表同时记录 `calls_limit/bytes_limit/tokens_limit`。`ensure_quota()` 按“配置限额与已存限额的差量”调整余额，因此提高限额只补差额、降低限额按差额扣减，重新 seed 不会把已花额度补回；旧库由 `_migrate_quota_limits()` 补列，旧行首次学到限额时保留原余额。
- 生命周期不同：`account:local-gateway` 是本机累计上限（不按日重置），`day:<UTC 日期>` 每次启动重新 seed；`MODEL_ACCOUNT_*` 留空时沿用日预算数值以兼容旧配置。
- Token 配额没有可信的发送前上界：`reserve()` 先扣 `tokens_reserved`，`settle()`/`reconcile()` 只按“预留−实耗”的差量回补或追加，因此一次调用不会被扣两次；未知用量保留预留额。余额 `<=0` 时 `reserve()` 直接拒绝（`NULL` 表示未配置该维度）。`reconcile()` 在 `BEGIN IMMEDIATE` 内读状态、条件更新并校验 `rowcount`，跨进程只允许一次成功。
- 无上界时并发仍可能共同越过余额：`MODEL_MAX_INFLIGHT_ATTEMPTS_PER_SCOPE`（默认 2）限制同一作用域同时处于 `reserved` 的请求数。**这是对“在途请求数量”的上限，不是 Token 超支上限**：没有可信的单笔 Token 上界时，实际超支量取决于每笔请求的真实消耗（余额 5、两笔各消耗 7，最终 −9）。`MODEL_REQUIRE_TOKEN_UPPER_BOUND=true` 时，配置了 Token 上限的作用域会直接拒绝没有真实上界的请求（这是明确的产品行为：宁可拒绝，也不发一笔无法计量的付费请求）。快照把余额拆成 `tokens_settled` / `tokens_inflight` / `tokens_pending_reconciliation` / `tokens_available`。
- 聊天与检索在同一个发送边界上受控：`OpenAICompatibleLLM._post_with_retries` 每次尝试先 `policy.require("chat")`、再 `reserve()`，响应后按 `usage` 结算；`LLMRouter.from_settings` 把策略与账本注入每个远端 Provider。

`NeuralRetrievalClient.from_settings()` 在 `model_budget_enforced=true` 时打开账本，作用域为 `account:local-gateway`、`day:YYYY-MM-DD`、`batch:<run_id>`；`course_vulngym_batch` 传入 `batch_scope=self.run_id`，并为每个 entry 追加 `task:<run>:<entry>` 客户端。重启不会遗忘已花额度；只有配置限额变化时余额才按差量调整。

## 3. 计量：缺失用量不再等于零

新增 `src/vulnagent/llm/usage_accounting.py`：

- `reported_tokens()` 返回 `(total, status)`，状态为 `reported / derived / partial / missing / invalid / inconsistent`；`0` 只有在 provider 明确回报时才成立。
- `UsageTotals` 按币种分桶累计成本，禁止把 USD、CNY、平台点数相加。
- `openai_compatible._parse_usage()` 复用同一解析：字段冲突或非法时不再给出“看起来更小”的总量。

`RetrievalTelemetry` 新增 `http_attempts / http_successes / http_4xx / http_5xx / timeout_attempts / transport_failures / retry_attempts / embed_http_attempts / rerank_http_attempts / known_total_tokens / metered_responses / unknown_usage_responses / invalid_usage_responses`，并给出：

- `usage_complete()`：只有每次尝试都有可核对总量时才为真；
- `reported_tokens`：不完整时为 `null`（`total_tokens` 旧字段保留为“已知下限”，兼容旧 trace）。

## 4. 请求次数、错误正文与清单

- `max_total_http_attempts` 统一限制一次逻辑调用的全部 HTTP 尝试（含 429 等待）。生产默认 2（`EMBEDDING_MAX_TOTAL_HTTP_ATTEMPTS`）；直接构造客户端时保持旧的 `1+max_retries+max_rate_limit_waits` 行为，避免离线测试语义变化。
- 429/5xx 各自记录真实次数；重试只有在**真正发出下一次尝试**时才计数，被上限拦下的“未发生重试”不再虚增。
- 错误正文不再进入遥测：`safe_http_error(status)` 只产出 `invalid_request / permission_denied / rate_limited / bad_gateway ...` 等类别；异常 `detail` 对 HTTP 错误为空。429 的 `retry-after`/`resets at` 只在进程内解析后丢弃。
- Manifest 的 `model_usage` 升级为 `model-usage/2`（保留旧键）：

```yaml
schema: model-usage/2
scope: entire_run
calls / usage_calls / unknown_usage_calls / http_attempts / attempt_counted_calls
operations:
  chat:    {logical_calls, http_attempts|null, http_successes|null, reported_tokens|null,
            known_total_tokens, unknown_usage_calls, usage_complete}
  embedding / rerank: {http_attempts, http_successes, reported_tokens: null, ...}
  retrieval: {http_attempts, known_total_tokens, reported_tokens|null, usage_complete}
billing: {estimated_cost, estimated_currency, actual_charged_points: null, reconciled: false}
```

chat 的 `http_attempts` 只在每一步都记录了 `provider_attempts` 时给出数字，否则为 `null`；`attempts_complete` 明确说明覆盖范围。检索的 token 不按接口拆分（gateway 只回总量），因此 `embedding/rerank.reported_tokens` 恒为 `null`，已知总量放在 `retrieval.known_total_tokens`。

## 5. Skeptic 与缓存

- `SkepticVerifier` 优先使用 `generate_with_usage()`，把 `LLMUsage` 记入 `SkepticReview.usage_records`；`interactive_adapter` 将其并入 `llm_usage_records`，因此 Skeptic 的调用与 token 进入运行级汇总，而不是只留下 `model_calls` 计数。
- `semantic_code_index` 缓存 schema 升为 `semantic-code-index/4`，缓存文件写入 `input_digest`（chunk 全量摘要）、`vectors_sha256`、`vector_dim`、`vector_dtype`、`model_deployment`、`created_at`；加载时逐项核对。
- `repo_fingerprint()` 改为**内容指纹**（带 `[size, mtime_ns, sha256]` 磁盘缓存，暖跑只哈希变化文件），同尺寸修改不再复用旧向量。
- `_load_cache()` 返回 `CacheStatus`：`valid / missing / corrupt / schema_mismatch / model_mismatch / identity_unknown / access_denied`。只有 `missing` 才允许构建；损坏、schema/模型不符、身份未知一律 `unavailable + requires_rebuild=true`，**不自动产生远程消耗**。
- 两个缓存文件以“向量先落盘、清单最后 `os.replace`”的顺序发布；清单存在而向量缺失被判为 `corrupt` 而非 `missing`。
- `semantic_retrieval` 清单块新增 `cache_statuses`、`cache_identity`、`requires_rebuild`、`query_requests`、`client_telemetry`、`policy`、`spend`，并显式标注 `cache_hit_does_not_imply_zero_spend`。
- 一个运行只使用一份配置快照（`settings=` 注入 runner），检索客户端与索引不再各自 `get_settings()`（COST-16）。
- 部署身份（COST-10）：`EMBEDDING_MODEL_DEPLOYMENT` 经 `NeuralRetrievalClient.deployment_identity` 写入索引，加载时要求与缓存记录**完全一致**；`unknown` 只匹配 `unknown`，同名不同部署判 `model_mismatch`。
- 索引构建移出事件循环（COST-15）：`_semantic_index_for_async` 用 `asyncio.to_thread` + 进程内 `asyncio.Lock` 调用同步客户端，心跳、取消与状态更新不再排在分钟级构建之后。

## 6. 前端

新增 `frontend/src/usage.ts`：`UsageState`、`ModelUsageSummary`、`formatTokenUsage()`、`formatCenterTotal()`、`formatBilling()`。

- `total_tokens === 0` 且 `usage_state === "complete"` 显示为 `0`；
- `null` 或部分计量显示“至少 N”或“未获得计量数据”；
- 冲突显示“计量冲突”；
- 费用行把“本地估算”和“平台扣点”分列，并标出“未对账”。

### 6.1 模型用量中心页面

- 路由：`GET /api/usage?manifest_limit=N`（同时挂 `/api` 与无前缀）。
- 页面：`frontend/src/components/course/UsageCenter.tsx`，侧栏入口“模型用量中心”（`usage` tab）。
- 数据源两路并列、不合并：SQLite 账本（每次 HTTP 尝试）与最近 N 份 `manifest.json`（每批次自报用量）。
- 指标：总量（已知/确定）、HTTP 尝试、待核对请求、未计量调用；按 模型×操作 的表格；预算余量（account/day/batch/task）；授权开关状态；Manifest 列表（含 `legacy` 标记）。
- 账本不存在时显示“账本尚未创建”，不显示 0；平台点数恒“未获得”。

## 7. 测试

新增：

- `tests/unit/test_remote_model_policy.py`（默认拒绝、操作独立、源码出境独立授权）
- `tests/unit/test_model_usage_accounting.py`（9 类 usage 状态 + 币种分桶）
- `tests/unit/test_spend_reservations.py`（多层回滚、重复 ID、幂等结算、超时挂账、重启保留、并发不超支）
- `tests/unit/test_retrieval_cost_guard.py`（未授权 0 请求、预算不足 0 请求、缺失/零/部分用量、429+502 尝试上限、错误正文脱敏、逐次预留结算、**格式错误仍保留已知用量 T16、取消不重试不退款 T20**）
- `tests/unit/test_model_usage_manifest.py`（`model-usage/2` 投影：部分计量不给确定总量、attempts 覆盖范围、费用单位分离）
- `tests/unit/test_usage_report.py`（用量中心投影：**legacy manifest 保持未知 T22**、下界、pending 不退、released 不计请求、`/api/usage` 不造点数、**5,001 条全量统计不被展示上限截断 P0-05**、**reserved 计入待核对 P0-06**）
- `tests/unit/test_chat_remote_guard.py`（**P0-01/02/03**：总开关关闭 0 请求、源码出境独立授权、Token 超支阻断、缺失用量阻断并可 reconcile、超时挂 pending、生产路由带关闭策略且关闭时不建库）
- `tests/integration/test_model_budget_persistence.py`（日/批配额跨重启、默认关闭客户端、账本不可预留即拒绝、**单任务作用域随受控调用附加**）
- `tests/frontend/model-usage.test.cjs`（未知不等于 0、下界展示、冲突、费用分列、**总量横幅**）
- `tests/research/test_skeptic_verifier.py` 追加两条：Skeptic usage 回流、未计量 provider 记 0 计量而非 0 token。
- `tests/research/test_semantic_code_index.py` 更新：损坏缓存**不再重建**、schema/身份字段断言、假客户端接受 `contains_source`、**缓存命中后查询仍计费 T25**、**同模型不同部署版本判 mismatch（COST-10）**、**schema-3 旧文件名优先判 `schema_mismatch` 而非 missing（P0-04）**。

### 7.1 审核 25 项回归矩阵对照

| 编号 | 覆盖测试 | 状态 |
| --- | --- | --- |
| T01 全关时零请求 | `test_default_settings_deny_every_remote_operation`、`test_from_settings_client_is_closed_by_default` | 已覆盖 |
| T02 未授权源码出境 | `test_source_upload_needs_its_own_authorization`、`test_source_upload_denied_but_public_query_allowed` | 已覆盖 |
| T03 未授权向量调用 | `test_operations_are_independent`、`test_denied_operation_sends_nothing` | 已覆盖 |
| T04 未授权精排调用 | 同上（`rerank` 独立开关） | 已覆盖 |
| T05 Task 预算不足 | `test_exhausted_ledger_blocks_before_http` | 已覆盖（发送前拒绝，`http_attempts==0`） |
| T06 当日预算不足 | `test_daily_quota_survives_a_restart` | 已覆盖 |
| T07 批次预算不足全回滚 | `test_insufficient_scope_rolls_back_every_scope`、`test_batch_scope_caps_one_run` | 已覆盖 |
| T08 并发争最后额度 | `test_concurrent_reservations_cannot_overspend` | 已覆盖 |
| T09 重启保留已用 | `test_restart_keeps_spend`、`test_daily_quota_survives_a_restart` | 已覆盖 |
| T10 429 记录真实尝试 | `test_rate_limit_and_server_error_share_one_attempt_ceiling` | 已覆盖 |
| T11 502 记录失败与重试 | 同上 | 已覆盖 |
| T12 超时保留待核对 | `test_timeout_is_parked_not_refunded`、`test_timeout_keeps_the_reservation_pending` | 已覆盖 |
| T13 无 usage 显示未知 | `test_missing_usage_is_unknown_not_zero`、`test_partial_metering_never_reports_a_definite_total` | 已覆盖 |
| T14 计量字段非法 | `test_reported_tokens`（`invalid` / `inconsistent` 样例） | 已覆盖 |
| T15 明确零 Token | `test_explicit_zero_usage_is_reported_zero`、`test_zero_is_a_verified_zero_not_an_unknown` | 已覆盖 |
| T16 响应格式错误仍保留已知用量 | `test_malformed_payload_still_keeps_reported_usage` | 已覆盖 |
| T17 重复结算不重复扣减 | `test_settlement_is_idempotent`、`test_duplicate_attempt_id_does_not_deduct_twice` | 已覆盖 |
| T18 错误正文不进遥测 | `test_error_body_never_reaches_telemetry` | 已覆盖 |
| T19 缓存损坏 + 无预算 | `test_index_corrupt_cache_is_reported_not_rebuilt`+ `test_exhausted_ledger_blocks_before_http` | 已覆盖（两段分别断言） |
| T20 取消后不重试 | `test_cancellation_is_not_retried_and_not_refunded` | 已覆盖（1 次尝试、0 重试、挂 pending） |
| T21 不同币种不累加 | `test_usage_totals_never_mix_currencies` | 已覆盖 |
| T22 历史报告无用量不显示 0 | `test_legacy_manifest_usage_stays_unknown_not_zero` | 已覆盖（legacy manifest 不补写） |
| T23 配额库不可用即拒绝 | `test_enabled_but_unmetered_ledger_blocks_the_send` | 已覆盖 |
| T24 模拟 Profile 零外部请求 | `test_client_uses_mock_transport_only_when_explicitly_given` | 已覆盖 |
| T25 缓存命中后仍分别统计 | `test_search_on_a_cache_hit_still_spends_remote_requests` | 已覆盖（命中后查询仍 1 embed + 1 rerank） |

**剩余差距**：T22 只覆盖“读取时不显示 0”，不包含把历史 manifest 迁移成 `model-usage/2`；那需要重跑历史批次，本轮明确不做。

## 8. 本轮的已知边界

1. **平台点数对账未实现**：`billing.actual_charged_points` 恒为 `null`，`reconciled=false`；没有平台账单接口，也没有对真实扣点做任何假设。
2. **模型部署版本默认仍为未知**：新增 `EMBEDDING_MODEL_DEPLOYMENT`；为空时缓存记录 `unknown`，只与另一个 `unknown` 匹配。填入真实镜像摘要后，不同部署会被判 `model_mismatch`，但系统无法自行发现平台侧换权重。
3. **token 配额按回报值事后扣减**：检索与聊天都没有可信的发送前 token 上界，`reserve()` 只预留请求数与字节数；`settle()` 用服务端回报的 Token 扣减日/任务/账户余额，余额转负后下一次 `reserve()` 直接拒绝。因此 token 配额是“超额即阻断下一次”的硬上限，而不是发送前精确控制；无法确认用量时（`settled_unmetered`/`pending_reconciliation`）在 `MODEL_REQUIRE_USAGE_REPORTING=true` 下同样阻断，直到 `reconcile()` 核对。用量中心 `enforcement.tokens = "enforced_post_hoc"` 明确标注这一点。
4. **历史 76 套 v3 缓存不会被自动重建**：schema 升级改变了缓存键，`_probe_legacy_cache()` 用 schema-3 指纹探测旧文件名，命中即报 `schema_mismatch` 并置 `requires_rebuild=true`，不会进入 `MISSING` 构建分支；原件保留，重建需显式授权远程调用与预算。
5. **索引构建已移出事件循环**：`_semantic_index_for_async` 通过 `asyncio.to_thread` + 进程内锁调用同步客户端；但 `to_thread` 的取消不会终止已开始的底层请求，仍依赖客户端超时与尝试上限。
6. **跨进程限流只覆盖请求数**：`RequestPacer` 是进程内共享；跨进程的账户级并发由账本的请求配额兜底，不是精确的滑动窗口。
7. **账本位置固定在项目内**：`MODEL_SPEND_LEDGER_PATH` 默认为 `_external/model_spend.sqlite3`，相对路径按仓库根解析（`spend_ledger.py` 硬约束，不落到盘符根或用户目录）。
8. **`embedding_max_total_http_attempts` 默认 2 是保护值**：真实重建 4000 块索引需要显式上调该值，否则第二次失败即停；这是刻意的“先止损”取舍。
9. **Agent 归因只覆盖运行时路径**：`AgentRuntime` 在 `execute_stage` 外层用 `llm/call_context.agent_scope()` 声明当前 Agent，适配器写入 `metadata.agent`；批量脚本里直接构造的检索客户端没有 Agent 身份，记 `unattributed`，不按时间或模型猜测。历史账本记录不会补写 Agent。
10. **拒绝分类已进入运行时，但 Agent 内部控制流仍可自行兜底**：`classify_refusal()` 把 `SpendBlocked`/`RemoteCallDenied`/`BudgetExhaustedError` 变成结构化 `refusal`，写进错误消息、`runtime_metadata["refusal_code"]` 与终止原因；若某个 Agent 在内部先 `except Exception` 并返回普通失败结果，运行时看不到异常对象，只能按该 Agent 自己的结构化结果处理。这不是降级到另一条付费路径（发送边界仍在 HTTP 之前），但分类精度取决于各 Agent 是否让异常冒泡。
11. **人工对账需要人读平台账单**：`POST /api/usage/reconcile` 只记录人填写的数值，系统无法验证该数值是否等于平台真实扣点；伪造数值会直接改变后续阻断判断，因此该入口只在本机界面使用。

## 8.1 第二轮审核 8 项 P0 的关闭证据

| 编号 | 问题 | 落点 | 证据 |
| --- | --- | --- | --- |
| P0-01 | 聊天模型绕过总开关 | `OpenAICompatibleLLM._post_with_retries` 内逐次尝试 `policy.require("chat")`；`LLMRouter.from_settings` 将 `RemoteCallPolicy` 与共享账本注入 DeepSeek/GLM/Kimi | `tests/unit/test_chat_remote_guard.py`（总开关关闭 0 请求、源码出境单独授权、生产装配带关闭策略） |
| P0-02 | Token 配额不生效 | `SpendLedger.settle()` 用回报 Token 扣减所有作用域，余额转负后 `reserve()` 拒绝 | `test_reported_tokens_drive_the_token_quota`（配额 5、回报 101、余额 -96、第二次不发请求） |
| P0-03 | 强制用量报告未消费 | `reserve(block_on_unresolved=True)` 遇到 `settled_unmetered`/`pending_reconciliation` 抛 `SpendBlocked("usage_unresolved")`；检索客户端与聊天均接 `MODEL_REQUIRE_USAGE_REPORTING`；新增 `reconcile()` | `test_missing_usage_pauses_the_scope_when_metering_is_required`、`test_missing_usage_stops_further_spend_when_metering_is_required` |
| P0-04 | v3 缓存误判 missing | `legacy_repo_fingerprints()` + `_probe_legacy_cache()`，只按指纹匹配，避免同 model_tag 的其他语料误判 | `test_legacy_schema_corpus_is_reported_not_rebuilt`（0 次 embed、`schema_mismatch`） |
| P0-05 | 用量中心 5000 条截断 | `SpendLedger.usage_aggregate()` 在 SQLite 内按 `json_extract(metadata,'$.model')` 聚合；`build_usage_center` 不再用明细列表求和，明细只取 200 条展示 | `test_usage_center_totals_ignore_the_detail_page_limit`（5,001 条 → 5,001 次 / 10,002 Token / `complete`） |
| P0-06 | 未结算误标 complete | `summarize_attempts`/`summarize_aggregate` 把 `reserved`、`pending_reconciliation`、`settled_unmetered` 计入未知或待核对 | `test_reserved_attempt_keeps_the_total_partial` |
| P0-07 | SQLite 旧写入口缺租约保护 | `save_context`、`update_task`、`replace_metadata` 改为 `BEGIN IMMEDIATE` + 写前后 `_guard_task_write`；编排器所有单行写入携带 `_lease_write_kwargs` | `test_legacy_single_row_writes_are_fenced_too`（无租约写全部拒绝，持有人可写） |
| P0-08 | 单任务预算未接入 | 批量构造 `_retrieval(task_scope=...)`，每个 entry 独立任务作用域客户端；索引/精排按 `(root, task_scope)` 缓存 | `test_task_scope_is_attached_per_controlled_call`；`scopes` 现含 `task:<run>:<entry>` |

注意：一次冷启动的 4000 块索引构建本身就消耗远超 50,000 Token，若把索引构建计入 entry 的任务预算，`MODEL_TASK_TOKEN_BUDGET` 必须按真实重建成本上调，否则该 entry 会在预算转负后停止后续检索。这是配置取舍，不是遗漏。

验收口径对应：总开关关闭时所有 Provider 远程请求为 0；超额或无法确认额度时禁止继续付费；用量中心统计量与数据库全量一致且未结算记录参与完整性判断。

## 8.2 P1 项目的关闭证据

| 项目 | 落点 | 证据 |
| --- | --- | --- |
| 账户/日预算生命周期 | `quotas` 新增 `calls_limit/bytes_limit/tokens_limit`；`ensure_quota()` 按限额差量重定基；`from_settings` 区分累计 `account:*` 与按日 `day:*`，新增 `MODEL_ACCOUNT_*` 覆盖（留空沿用日预算）；`_migrate_quota_limits()` 给旧库补列 | `test_ensure_quota_rebases_by_the_limit_delta`（10→15 只补差额、降额按差额扣减、Token 可为负且不回满） |
| 配置变更后的余额 | 同上：重新 seed 不改写已花额度；`settle()` 扣减目标行而非重置 | 同上 |
| 拒绝与普通故障分离 | `llm/refusals.py` 的 `classify_refusal()`；运行时把 `refusal` 写入 `AgentMessage.payload`、`refusal_code`、`last_agent_error`，终止原因改为 `remote call refused (<code>)` | `test_budget_refusal_is_not_collapsed_into_a_generic_failure` |
| Agent 归因 | `llm/call_context.py` 的 `agent_scope/current_agent`；`AgentRuntime` 在执行阶段声明；聊天与检索适配器写 `metadata.agent`（缺省 `unattributed`）；`summarize_agents()` 投影 | `test_chat_spend_is_attributed_to_the_running_agent`、`test_usage_center_attributes_spend_and_lists_unresolved` |
| 人工对账入口 | `POST /api/usage/reconcile`（仅 `pending_reconciliation`/`settled_unmetered`，404/409 区分）；前端“填入账单 Token”按钮；`SpendLedger.get_attempt()` | `test_reconcile_endpoint_only_accepts_unresolved_attempts` |
| 用量中心只读性 | `SpendLedger.open_existing()` + 不再调用 `snapshot()`；读取路径不会建库 | `test_usage_center_does_not_create_the_ledger` |
| 跨进程一致快照 | `SpendLedger.report_snapshot()` 在单个读事务里取配额、状态、聚合与待核对清单；`build_usage_center` 只消费这一份快照 | `test_usage_center_attributes_spend_and_lists_unresolved`（同一快照内聚合与待核对一致） |
| 前端与账本一致性 | `frontend/src/usage.ts` 的 `usageConsistencyProblems()` 交叉校验明细合计、待核对数与账本状态；页面不一致时显式告警 | `tests/frontend/model-usage.test.cjs` 新增 4 条（一致/明细漂移/complete 但有待核对/账本待核对不符） |

**仍未关闭**：功能回归收据（`BehaviorReceipt`）沿用上一轮实现，本轮未扩展；平台点数仍无法对账；P2 的其余项（费用趋势、历史只读审计、任务级费用统计、协作评价、版本间对照）未开始。P2 的“配置文档一致性”已由 `tests/unit/test_env_example_consistency.py` 覆盖（`.env.example` 里的 `MODEL_*` 键必须在 `Settings` 中存在，账户累计上限三个键必须被记录）。

## 8.3 第三轮实测缺陷的关闭证据

用户以临时 SQLite 和模拟 HTTP 复现了三个账本缺陷；修复前新增的系统测试全部失败，修复后通过。

| 编号 | 复现现象 | 根因 | 落点 | 证据 |
| --- | --- | --- | --- | --- |
| B-01 | 预留 10、实耗 7，余额从 100 变 83 | `reserve()` 已扣 `tokens_reserved`，`settle()` 又按实耗扣一次 | `settle()` / `reconcile()` / `release()` 统一为“预留−实耗”的差量调整：`_apply_token_delta(scopes, reserved - actual)`；未知用量记 `actual = reserved`，不退款 | `test_e03_settlement_charges_only_the_reported_usage`（100→90→93） |
| B-02 | Token 预算 5、用满 5、余额 0 后仍能发请求 | SQL 条件 `tokens_left >= ?` 在 `?=0` 时对 0 成立 | `reserve()` 增加 `tokens_left > 0` 的显式条件：`NULL` 表示未配置上限、`<=0` 禁止新增付费请求 | `test_e02_a_zero_token_balance_blocks_the_next_paid_request` |
| B-03 | 两个连接同时对账同一条请求，两次都返回成功，余额 86 | 事务外先读状态，`BEGIN` 后无条件更新，无 `rowcount` 校验 | `reconcile()` 改为 `BEGIN IMMEDIATE` → 读状态 → 条件更新 → `rowcount != 1` 回滚返回 `False` → 调整预算 → 提交；`release()` 与 `settle()` 同规则 | `test_e04_two_instances_cannot_reconcile_the_same_attempt`（一次 True、一次 False、余额 93）、`test_e05b_two_instances_settle_one_attempt_once` |
| B-03b | API 在账本拒绝后仍回应对账成功 | 路由忽略 `reconcile()` 返回值 | `POST /api/usage/reconcile` 在返回 `False` 时给 409 | `test_e04b_the_reconcile_api_reports_a_conflict_instead_of_success` |
| B-04 | 聊天只绑定 account/day，缺少任务级预算 | `LLMRouter` 不知道 Task；适配器只使用构造时的 scopes | `llm/call_context.task_spend_scopes()` + `SpendLedger.ensure_task_scope()`；运行时在阶段内绑定 `task:<task_id>`，聊天与检索适配器统一合并 `effective_scopes()` | `test_e02b_chat_is_blocked_by_an_exhausted_task_scope`、`test_runtime_binds_the_task_budget_scope_for_the_stage` |
| B-05 | 长时间运行的客户端跨日后仍用旧日期预算 | day scope 在构造时固化 | `SpendLedger.refresh_day_scope()` 在每次预留前把 `day:*` 换成当前 UTC 日并 seed 新一天；当天只写一次 | `test_e17_a_long_lived_client_refreshes_the_day_scope` |

**回归口径**：`tests/system/test_budget_end_to_end.py` 修复前 6 项全部失败，修复后 8 项通过（含 API 冲突与并发结算）；`tests/system tests/integration` 合计 215 项通过、8 项跳过。Token 配额仍是“无可信发送前上界”的事后硬上限：最后一笔请求仍可能使余额转负，之后所有请求被拒绝，这一点没有改变。

## 8.4 第四轮审核（ROI 复核）计量缺陷的关闭证据

复核文档：`artifacts/experiments/roi-review-20261212/REVIEW.md`。反例全部使用模拟客户端、临时 SQLite，未调用真实模型。

| 编号 | 复现现象 | 根因 | 落点 | 证据 |
| --- | --- | --- | --- | --- |
| C01 | 两个任务分别 2 次/11、3 次/19，批次 `operations.retrieval` 为 0/0，另一摘要为 2/11 | `_model_usage_operations()` 与 `_semantic_usage_summary()` 只读 `self._retrieval_client`；per-task 客户端在 `_retrieval_by_task` | 新增 `_retrieval_clients()`（按对象身份去重）与 `_retrieval_telemetry()`；两处摘要共用同一聚合，retrieval 块带 `clients` 与 `tasks` 明细 | `test_task_retrieval_clients_are_aggregated_once`（两处均 5 次/30）、`test_one_client_object_is_counted_once`、`test_manifest_projection_agrees_with_task_aggregation` |
| C02 | 只收到 `prompt_tokens=8` 时被记成完整的 0；再合入 4 个已知 Token，投影显示完整 4 | `LLMUsage.available` 只表示“至少一个字段到达”，被当作完整总量 | `_record_usage()` 只在 `total_tokens` 通过类型/非负校验时计入 `usage_calls`；部分用量保留 `known_total_tokens`，`reported_tokens=null`、`unknown_usage_calls>0`、`usage_complete=false` | `test_partial_usage_is_not_zero`（已知输入保留、总数未知、状态 partial） |
| C03 | 余额 5、三笔未预留 Token 的在途请求各实耗 7，最终 −16 | 无发送前 Token 上界时 `reserve(tokens=None)` 不扣余额，并发均通过 | `SpendLedger(max_inflight_attempts=...)` 限制同作用域 `state='reserved'` 数量（默认 2，0 关闭）；`require_token_upper_bound=true` 时对配置了 Token 上限的作用域直接拒绝无上界请求 | `test_unbounded_reservations_are_capped_while_in_flight`（第三笔 `inflight_limit`，结算后 −9 且有界）、`test_token_upper_bound_can_be_required` |
| C04 | 1 次逻辑调用、2 次 HTTP 尝试被写成 2 次成功；缺记录时也无从区分 | 直接 `http_successes = http_attempts` | 新增 `_record_provider_attempts()`：按 `status`/`status_code`/`error_category` 分别累计成功、失败、重试、超时、结果未知；没有结果记录时 `http_successes=null` | `test_http_attempts_and_successes_are_distinct`、`test_timeout_attempts_are_not_counted_as_successes`、`test_missing_attempt_records_leave_successes_unknown` |
| C05 | 只能看到全局数字，无法按运行/任务核对 | 账本按 attempt 存 `run_id`/`task_scope`，但快照只按模型/操作聚合 | `report_snapshot()` 新增 `runs` 与 `tasks` 聚合（attempt/结算/待核对/在途/Token）；attempt id 仍是主键，重试是新行 | `test_report_attributes_spend_to_run_and_task` |
| C06 | 聊天完整但未启用检索模块时，投影仍显示 partial | `manifest_usage()` 把每个存在的 operation 都当作必须完整 | 批次对未运行的 operation 写 `usage_complete=null` + `status=not_called`；投影跳过不适用项，只有实际运行且缺数据才判 partial | `test_unrun_operations_do_not_make_a_complete_run_partial`、`test_disabled_retrieval_reports_zero_attempts` |

**账本可用额度口径**：`spend_ledger.snapshot()` / `report_snapshot()` 的每条配额现在同时给出 `tokens_settled`、`tokens_inflight`、`tokens_pending_reconciliation`、`tokens_available`（即 `tokens_left`），并附 `unmetered_attempts`。`tokens_available` 已扣除已结算实耗与未结算预留；超时请求和 `settled_unmetered` 请求都保留在 pending，不计退款。

**C07 历史数据边界**：本轮没有重算任何历史 Manifest。旧批次若只保存了单个客户端快照，缺失的 per-task 明细不能被事后补齐；它们继续以当时的 `scope` 为准显示为未知/部分，不能反推“那次一定少记了 30”或“平台多收了钱”。新批次才会写入 `tasks` 明细。

**仍未关闭**：在途数量上限不能替代发送前 Token 上界，没有可信上界时仍不能承诺绝对不超额度（只能保证超支量不再随并发数无界增长）；平台点数仍无接口对账。

## 8.5 第五轮审核（作用域、限额与归属）的关闭证据

用户以临时 SQLite、模拟 HTTP 复现；修复前 7 条新测试全部失败，修复后定向 44 项全部通过。

| 编号 | 复现现象 | 根因 | 落点 | 证据 |
| --- | --- | --- | --- | --- |
| P0-01 | 中文任务作用域查不到；`task:a_b` 与 `task:axb` 互相阻断 | 作用域以 JSON 数组保存，查询却用 `scopes LIKE '%"<key>"%'`；CJK 被转义为 `\uXXXX`，`_` 是 LIKE 通配符 | 在途计数、未核对阻断、单作用域快照状态/Token 查询全部改为 `EXISTS (SELECT 1 FROM json_each(a.scopes) WHERE value = ? COLLATE BINARY)` | `test_cjk_scope_is_matched_exactly`、`test_like_wildcards_in_scope_names_do_not_cross_block`、`test_cjk_unresolved_blocks_only_the_exact_scope` |
| P0-02 | 上限 10、用 8、降到 2、恢复到 10，剩余从 2 变 8，最终成功 16 次 | `ensure_quota()` 对 `calls_left`/`bytes_left` 用 `MAX(0, ...)`，丢失超额消费事实；`CHECK(calls_left >= 0)` 也不允许负余额 | 去掉 `MAX`，限额变化只加/减“限额差量”；`_migrate_quota_balances()` 重建旧 `quotas` 表以移除 CHECK；负余额保留，展示层仍可只显示不可用 | `test_lowering_and_restoring_a_limit_keeps_spend`、`test_ensure_quota_rebases_by_the_limit_delta`（降额 −2，恢复后 2） |
| P1-01 | 任务预算扣 4、Agent 正确，但 `run_id`/`task_scope` 为 null | 任务作用域经上下文进入预留，归属却读 `json_extract(metadata, '$.task_scope')`，聊天适配器 metadata 未带身份 | `call_context.run_scope()` + 运行时按 `task.metadata["run_id"]` 绑定；`_reserve_chat_attempt()` 从同一上下文写 `run_id`/`task_scope`（未知写 `unattributed`，不按模型/时间猜） | `test_chat_records_task_and_run_identity_in_the_same_metadata` |
| P1-02 | 预算 100、预留 10、成功但无用量，快照四项合计只有 90 | `settled_unmetered` 的预留额既未记 settled，也未记 pending；run/task 的 pending 只统计 `pending_reconciliation` | 配额投影把 `settled_unmetered`（以及 `settled` 且无回报值）计入 `tokens_pending_reconciliation`，并新增 `unmetered_attempts`；run/task/aggregate 的 pending 使用同一口径 | `test_unmetered_settlement_is_visible_as_pending`（90 + 0 + 10 = 100） |
| P1-03 | 负数 Token 进入已知总量，布尔 `True` 被累加成 1 | `_record_usage()` 只判断 `is not None` | `_valid_token_count()` 只接受 `type is int and >= 0`；`cost` 只接受有限非负 `int/float`；公开 `_usage_record()` 同样清洗 | `test_invalid_token_fields_never_enter_a_known_total` |
| P1-04 | 同一对象兼任主客户端/任务客户端时，任务身份丢失 | `_retrieval_clients()` 先以 `None` 标记主客户端，再按对象去重跳过任务项 | 先去重对象到任务作用域，主客户端若同时是任务客户端则保留该任务标签 | `test_one_client_object_is_counted_once`（`task_scope == "t1"`） |
| P2-01 | `not_called` 模块继承其他模块的未知次数 | `_retrieval_operation()` 无条件读全局 `unknown_usage_responses` | `attempts == 0` 时 `unknown_usage_calls = 0` | `test_not_called_operations_do_not_inherit_unknown_counts` |

**账本投影性能**：`_quota_projections()` 每次快照只解析每条 attempt 的 `scopes` 一次，再按配额汇总，不再“每个配额遍历全部 attempt”。这是线性化，不是基准测试；规模压测仍待补。

**产品行为确认**：`MODEL_REQUIRE_TOKEN_UPPER_BOUND` 默认 `false`；设为 `true` 时，正式聊天客户端因不提供可信单笔上界会被直接拒绝。这是有意的“拒绝优先于不可计量付费调用”，不是缺陷。若要启用严格模式，必须先让适配器提供可验证的上界。

## 9. 本轮验证

命令（Python 3.11 `.venv`，第五轮起保留 pytest 缓存插件并用 `-o cache_dir=<系统临时目录>` 重定向。缓存目录必须在仓库之外，否则 `test_workspace_pollution_guard` 会正确判失败；不再使用 `-p no:cacheprovider`）：

```text
pytest -q tests/unit/test_remote_model_policy.py \
          tests/unit/test_model_usage_accounting.py \
          tests/unit/test_spend_reservations.py \
          tests/unit/test_retrieval_cost_guard.py \
          tests/unit/test_model_usage_manifest.py \
          tests/unit/test_usage_report.py \
          tests/unit/test_neural_retrieval.py \
          tests/research/test_semantic_code_index.py \
          tests/research/test_skeptic_verifier.py \
          tests/integration/test_model_budget_persistence.py
pytest -q tests/benchmark_course
pytest -q tests/unit
pytest -q tests/verification tests/report tests/experiments
pytest -q tests/contracts tests/architecture
npm run test:frontend
npm run lint
npm run build
```

具体通过数与日志路径见本文末尾的“运行记录”表（由本轮实际执行结果填写，未执行的项目留空）。

| 检查 | 结果 | 日志 |
| --- | --- | --- |
| 成本治理定向测试（10 个文件） | 118 passed | `artifacts/experiments/cost-20261212/pytest-cost-targeted2.log` |
| `tests/benchmark_course` | 340 passed, 1 skipped | 终端输出 |
| `tests/unit` | 3328 passed, 1 failed（已知 flag 项） | `pytest-unit3.log` |
| `tests/verification tests/report tests/experiments` | 483 passed | `pytest-vre2.log` |
| `tests/contracts tests/architecture` | 112 passed | 终端输出 |
| 前端 `test:frontend` | 14 passed | 终端输出 |
| `npm run lint` / `npm run build` | 通过（tsc 无输出；vite `built in 5.07s`） | 终端输出 |

第二轮 P0 整改后的复跑（2026-12-12 晚）：

| 检查 | 结果 | 日志 |
| --- | --- | --- |
| `test_chat_remote_guard.py`（新） | 7 passed | 终端输出 |
| `test_retrieval_cost_guard.py`（+2 token/挂起用例） | 14 passed | 终端输出 |
| `test_usage_report.py`（+2 全量/未结算用例） | 8 passed | 终端输出 |
| `test_sqlite_repository.py`（+1 旧入口围栏） | 64 passed | 终端输出 |
| `test_semantic_code_index.py`（+1 legacy 探测） | 24 passed | 终端输出 |
| `tests/integration/test_model_budget_persistence.py`（+1 task scope） | 6 passed | 终端输出 |
| `tests/unit` 全量 | 3339 passed, 1 failed（同一 flag 项） | `pytest-unit4.log` |
| `tests/benchmark_course` 复跑 | 340 passed, 1 skipped | `pytest-benchmark2.log` |
| `tests/contracts tests/architecture` 复跑 | 112 passed | 终端输出 |
| 前端 `test:frontend` / `lint` / `build` | 14 passed；tsc 无输出；vite `built in 9.03s` | 终端输出 |

`tests/unit` 的唯一失败是 `test_workspace_pollution_guard.py::test_pytest_cache_dir_is_outside_the_worktree`：它检查 `.pytest_cache` 位置，而当时为不污染工作树统一加了 `-p no:cacheprovider`。去掉该参数单跑该文件 7 passed，因此不是业务回归。**第五轮已改为保留缓存插件、用 `-o cache_dir=<临时/实验目录>` 重定向，该用例不再失败。**`pytest-unit1.log` 是在 84% 时被工具超时中断的残缺日志，不作为结论。

P1 整改后的复跑（2026-12-12 夜）：

| 检查 | 结果 | 日志 |
| --- | --- | --- |
| `test_usage_report.py`（+5：配额差量、生命周期、归因+待核对、只读性、对账入口） | 13 passed | 终端输出 |
| `test_chat_remote_guard.py`（+2：Agent 归因、scope 恢复） | 9 passed | 终端输出 |
| `test_agent_runtime.py`（+1：拒绝分类） | 45 passed（该文件全套） | `pytest-p1-targeted.log` |
| P1 定向 7 个文件 | 170 passed | `pytest-p1-targeted.log` |
| `tests/unit` 全量 | 3351 passed, 1 failed（同一 flag 项） | `pytest-unit7.log` |
| `tests/benchmark_course` 复跑 | 340 passed, 1 skipped | `pytest-benchmark3.log` |
| `tests/contracts tests/architecture` 复跑 | 112 passed | 终端输出 |
| `tests/system tests/integration` 复跑 | 215 passed, 8 skipped | 终端输出 |
| `tests/verification tests/report tests/experiments` 复跑 | 483 passed | `pytest-vre3.log` / `pytest-vre4.log` |
| 前端 `test:frontend` | 19 passed（+4 一致性） | 终端输出 |
| `npm run lint` / `npm run build` | tsc 无输出；vite `built in 7.13s` | 终端输出 |
| 污染守卫单跑（去掉 `-p no:cacheprovider`） | 7 passed | 终端输出 |

所有测试只用 `httpx.MockTransport`、普通业务文本与临时 SQLite，**本轮没有发出任何外部模型请求、没有消耗测试额度**。以上通过数只能证明接线与规则，不证明真实平台计费口径。

第四轮（ROI 复核）计量缺陷整改后的复跑（2026-12-12）：

| 检查 | 结果 | 日志 |
| --- | --- | --- |
| `test_spend_reservations.py`（+4：在途上限、严格上界、额度拆分、运行/任务归属） | 15 passed | 终端输出 |
| `test_model_usage_manifest.py`（+7：多任务聚合、单对象去重、部分用量、HTTP 结果、缺记录、投影一致） | 13 passed | 终端输出 |
| `test_usage_report.py`（+1：未运行模块不污染完整性） | 14 passed | 终端输出 |
| 相关守卫/预算测试（retrieval、chat、persistence、system） | 37 passed | 终端输出 |
| `tests/unit` 全量 | 3363 passed, 1 failed（同一 flag 项） | `pytest-unit8.log` |
| `tests/benchmark_course tests/system` | 365 passed, 1 skipped | 终端输出 |
| `tests/integration` 复跑 | 191 passed, 8 skipped | `pytest-integration-p2.log` |
| 前端 `test:frontend` / `lint` / `build` | 19 passed；tsc 无输出；vite `built in 14.93s` | 终端输出 |

第四轮没有重算历史 Manifest；旧清单缺少的 per-task 明细保持当时的范围与未知状态。

第五轮（作用域、限额、归属）整改后的复跑（2026-12-12）：

| 检查 | 结果 | 日志 |
| --- | --- | --- |
| 修复前 3 个定向文件 | 7 failed, 37 passed（失败即 P0-01/P0-02/P1-01/P1-02 新用例） | 终端输出 |
| 修复后 4 个定向文件 | 61 passed（含规模/迁移用例） | 终端输出 |
| `test_model_usage_manifest.py`（+2：非法 Token、未调用模块） | 15 passed | 终端输出 |
| `tests/unit` 全量（缓存目录在仓库外） | 3374 passed | `pytest-unit11.log` |
| `tests/benchmark_course tests/system` | 365 passed, 1 skipped | `pytest-benchmark-system5.log` |
| `tests/contracts tests/architecture tests/integration` | 303 passed, 8 skipped | `pytest-contracts-arch-integration5.log` |

第五轮仍只用临时 SQLite 与 `httpx.MockTransport`，没有发出外部模型请求。定向 60 项只证明这些规则与接线，不等同于全量回归。第一次全量运行把 `cache_dir` 放在仓库内 `artifacts/`，`test_workspace_pollution_guard` 因此正确失败（3373 passed / 1 failed）；改用仓库外临时目录后 3374 项全过，说明失败原因是缓存位置而不是业务回归。


