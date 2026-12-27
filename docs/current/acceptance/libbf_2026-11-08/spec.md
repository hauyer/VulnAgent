# libbf 自主验收：决策留痕补强（Spec）

- 日期：2026-11-08
- 目标：`third_party/libbf-2020-01-19`
- 运行身份：`run_id=a49e2ea7175c438eb749`，`task-009cc3cd-ba7e-4f51-9217-83bda9102fce`

## 1. 已确认的当前事实

第一次无人干预运行（17:18:07–17:23:26 +08，预算 900s）以失败终止：

- 终态：`failed`，`termination_reason=fuzz execution failed: build_failed: harness build did not pass gate`。
- 路由：`planner → fuzz → report`，3 个 Agent 步骤；无候选、无动态执行、无验证。
- 模型调用 4 次（均 `deepseek-chat`，均 HTTP 200）：
  1. `planner_advisory`（4.286s，577 tokens）——聚焦/计划建议；
  2. `harness_generation`（4.050s，818 tokens）——生成的 harness 被自检拒绝；
  3. `seed_generation`（2.931s，147 tokens）——种子；
  4. `harness_repair`（3.283s，2248 tokens）——修复尝试 1 被同一原因拒绝。
- 拒绝原因（原文）：`model harness failed self-check: no data-passing call to a parse/ingest entry: fuzz input never reaches a known entry function`；随后降级为模板 harness（`generator=template`, `degraded=true`）。
- 模板构建失败的真实报错：`make -C src` 用 sanitizer 编译目标却按原 Makefile 链接，产生大量 `undefined reference to __asan_* / __ubsan_* / __sanitizer_cov_*`；随后尝试 `debug/static/lib` 三个目标均不存在（`No rule to make target`）；最终 `ERROR: no lib*.a built`。
- 现有留痕缺口：`artifacts/research/workspaces/a49e2ea7175c438eb749/model_calls/*.json` 与 `artifacts/agent_model_calls/.../model_calls/*.json` 只有结构化元数据（purpose、input/output sha256、chars、usage、fallback、validation），`prompt_text_persisted=false`，模型实际输入与输出正文未落盘。这不满足用户第 1 条验收要求。

已排除的原因（构建失败）：

- 不是模型/API 问题：4 次调用均返回 200，planner 正常产出。
- 不是 Docker/目标准入问题：准入、ProgramIndex、准备阶段均完成，构建在容器内实际执行。
- 不是单一“模型 harness 格式错误”：降级后的模板 harness 同样构建失败，说明失败点在模板构建策略与目标 Makefile 的适配，而不是仅模型输出。
- 不是网络/拉取问题：未下载任何依赖或镜像。

## 2. 本次变更目标

1. **决策留痕**：把每个模型决策点的实际输入（prompt，含 system prompt）与输出正文落盘，并显式标注该决策来自 `model` 还是 `deterministic_fallback`，以及 `route_fallback_status` / `validation_status` / `fallback_action`。
2. **不改公共契约**：不改 `Task`/`AgentMessage`/`VulnerabilityCandidate`/`Evidence`；不把 prompt/response 塞进 `ModelCallRecorder`（该模块显式禁止这些字段，属于既有安全不变量）。
3. **可复跑**：用同一命令、同一目标、全新输出目录重跑一次，验证留痕完整；失败仍按真实阶段与报错报告。

## 3. 设计

### 3.1 新模块 `src/vulnagent/llm/model_io_audit.py`

纯本地、追加式审计写入器，不参与业务判定：

```text
write_model_io(workspace: Path, record: dict[str, Any]) -> dict[str, str]
write_model_decision(workspace: Path, record: dict[str, Any]) -> None   # 仅用于无模型调用的确定性决策（可选，见 3.4）
```

单条记录文件：`<workspace>/model_io/<call_id>.json`，索引：`<workspace>/model_io_index.jsonl`。

记录字段（schema `model_io_audit/1`）：

| 字段 | 来源 | 说明 |
|---|---|---|
| `call_id` `task_id` `run_id` | 调用点 | 与现有 call record 对齐 |
| `purpose` `downstream_consumer` | 调用点 | 决策点名称与消费者 |
| `provider` `model` `route_role` `route_fallback_status` `route_degradation` | 路由结果 | 模型实际参与方式 |
| `status` `validation_status` `fallback_action` | 调用点 | 兜底是否发生 |
| `decision_source` | 推导 | `model` = 模型输出直接进入后续；`deterministic_fallback` = 解析/路由/预算失败后兜底 |
| `prompt.text` `prompt.chars` `prompt.sha256` `prompt.truncated` | 调用点 | 实际请求正文（含 system prompt 时合并标注） |
| `system_prompt.*` | Agent 观察器 | 仅 Agent 路径 |
| `response.text` `response.chars` `response.sha256` `response.truncated` | 模型返回 | 非 final 或未返回时为 `null` |
| `started_at` `ended_at` `duration_ms` | 调用点 | 与现有记录一致 |
| `record_sha256` | 计算 | 对除本字段外的规范化 JSON 求 sha256，用于回查 |

约束：

- 单段文本上限 64 KiB；超限截断并置 `truncated=true`，同时保留完整文本的 `sha256`。
- 原子写：临时文件 + `os.replace`；失败只 `logger.warning`，绝不改变模型调用结果或主链状态。
- 不写密钥、Authorization、模型私有推理；只写调用方实际发送的 prompt 与收到的 response。
- 目录随运行工作区走：discovery 写入 `artifacts/research/workspaces/<run_id>/model_io/`；Agent 观察器写入 `artifacts/agent_model_calls/<task_hash>/<run_id>/model_io/`。

### 3.2 配置

`src/vulnagent/settings.py` 增加：

```python
model_io_audit_enabled: bool = True   # 环境变量 MODEL_IO_AUDIT_ENABLED
```

默认开启以满足本次验收；可通过环境变量关闭。读取一律经 `Settings`/`get_settings()`，不手写 `.env` 解析。

### 3.3 接线点（仅两处，覆盖本次全部 4 次模型调用）

1. `src/vulnagent/automation/discovery.py`：`_generate_observed_model_output`（约 5572–5845 行）。
   - 在 `finally` 内、`record_call` 成功之后，用已计算好的 `prompt`、`output`、`route`、`status`、`call_record` 写一条 `model_io` 记录。
   - `decision_source = "model"` 当且仅当 `output is not None and status == "response_returned"`，否则 `"deterministic_fallback"`。
   - 覆盖 `harness_generation`、`seed_generation`、`harness_repair`、`direction_selection` 等全部 discovery 决策点。

2. `src/vulnagent/llm/agent_observability.py`：`AgentModelCallObserver.call_and_consume`（第 73 行起）。
   - 在 `call_record` 组装完成（约 469 行）后写记录，包含 `prompt`、`system_prompt`、`response.text`、`consumer_status`、`result_source`。
   - `decision_source = "model" if result_source == "model" else "deterministic_fallback"`。

消费者拒绝（如 harness 自检失败）不需要在审计模块里二次判定：该事实已由现有阶段数据记录（`fuzz_result.stages.harness.degraded/reason/generator`），审计记录中的 `validation_status` 与 `fallback_action` 与之对应；报告阶段同时引用两者。

### 3.4 无模型参与的确定性决策

不新增第三套状态。模板降级、构建门禁失败等已由现有 `stages.*`、`Evidence`、`termination_reason` 记录；本次不重复写入，避免同一事实两个来源。审计记录只回答“这一决策点的输入/输出是什么、是模型还是兜底”。

## 4. 验证

1. 新增 `tests/llm/test_model_io_audit.py`：
   - 正常写入 schema/字段/索引；
   - 64 KiB 截断与 `truncated`；
   - `model_io_audit_enabled=false` 时不落盘；
   - 写入失败不影响调用方（monkeypatch 抛错只告警）；
   - `decision_source` 两种取值。
2. 跑相关测试：`tests/llm`、`tests/automation` 中涉及 discovery/observability 的子集；再跑 `python -m pytest tests/contracts -q` 与 `tests/architecture -q`。
3. 真实复跑（无人干预，不询问）：

```text
.venv\Scripts\python.exe -m vulnagent.automation \
  --target third_party/libbf-2020-01-19 \
  --provider deepseek --model deepseek-chat \
  --out artifacts/autonomous/libbf_2026-11-08-r2 \
  --execute --time-budget 900
```

保留第一次运行的产物不动，作为对照。

4. 验收判据：
   - 链路无人干预到达终态并产出导出包；
   - 每个实际发生的模型调用都有 `model_io/<call_id>.json`，含正文与 `decision_source`；
   - 若仍在 Harness/构建阶段失败：报告精确阶段、原始报错、已排除原因；
   - 若产生候选：必须 3/3 复现才可称“挖到”；harness-only 崩溃不计为可达漏洞；不得包装已知问题。

## 5. 风险与边界

- prompt 含目标源码片段：仅落本地 `artifacts/`，不上传；可用环境变量关闭；单段 64 KiB 上限。
- 不修改 `ModelCallRecorder` 的禁止字段规则，避免削弱既有安全不变量。
- 不修 libbf 的构建适配：本次不针对单一目标手改模板；若复跑仍失败，按“自主能力边界”记录，不伪装通过。
- 不改课程 Benchmark 口径、不读 `benchmark/answers/`、不新增依赖。

## 6. 待批准

批准后按 `tasks.md` 执行：实现 → 测试 → 真实复跑 → 汇报（结论、各阶段耗时、模型参与点、失败精确原因）。
