# Battle 4 离线接线：L4 强推理、独立预算与 1.5 轮仲裁（2026-12-13）

本文件只记录离线接线与测试结果。没有注入 `REMOTE_*` 凭据，没有发出任何付费模型请求；“接线通过”不等于“真实强推理已产生效果”。

## 1. 强推理 provider 与独立预算作用域

`src/vulnagent/settings.py` 新增：

- `ESCALATION_API_KEY`
- `ESCALATION_BASE_URL`
- `ESCALATION_MODEL`
- `ESCALATION_TIMEOUT_SECONDS`
- `ESCALATION_MAX_OUTPUT_TOKENS`
- `ESCALATION_TOKEN_BUDGET`
- `ESCALATION_REQUEST_BUDGET`

`src/vulnagent/llm/router.py` 在 `from_settings` 中：

- 当 key/model/base_url 三者齐备时注册通用 `OpenAICompatibleLLM` 为 `"escalation"`；
- 使用独立 `SpendQuota(scope="escalation:strong-reasoner", calls=escalation_request_budget, tokens=escalation_token_budget)`；
- 把该作用域加入 `spend_scopes=[*scopes, escalation_scope]`；
- `remote_possible` 包含 `escalation_api_key`，但真正发送仍受 `RemoteCallPolicy` 的 `remote_model_calls_enabled` 控制。

测试：`tests/llm/test_router_tiers.py` **16 passed**，新增两条覆盖“注册成功且作用域独立”和“缺 model/base_url 不注册”。

## 2. 主链注入

- `bootstrap.build_agent_registry` 与 `build_application` 新增可选 `escalation_llm`；
- `build_application` 在 `llm is None` 时构建 `LLMRouter` 并尝试 `router.get("escalation")`，缺失时静默 `None`；
- `build_research_application` 无论是否显式注入主 `llm`，都会从同一 `LLMRouter` 解析 `"escalation"` 并继续传给 `build_application`；这是研究主链实际使用的入口，避免“只在直接调用 `build_application` 时接线”；
- `CodeAuditAgent` 新增 `escalation_llm` 参数，并传给 `run_multi_perspective_exploration(..., escalation_llm=...)`；
- 默认 `None`，不会自动产生远程费用；
- 新增 `test_research_bootstrap_injects_escalation_llm_into_code_audit`，断言研究入口构造出的 `code_audit` 确实持有注入的强推理客户端。

## 3. Skeptic 1.5 轮工具仲裁

`src/vulnagent/research/skeptic_verifier.py`：

- `SkepticReview` 新增 `arbitration_calls`、`arbitration_corrected`，telemetry 同步；
- `SkepticVerifier` 新增 `debate_enabled=True`、`arbitration_max_tokens=1024`；
- `_one` 在初级 verdict 为 `refuted` 且确定性引文检查失败时，最多发一次 `_arbitrate`；
- 仲裁只接受“同一机制 + 仍为 refuted”的修正；新增机制或空/不可解析回答一律返回 `None`，保留初级 `uncertain + downgraded=True + deterministic_check_failed:*` 的原因，不允许擦除降级痕迹；
- 仲裁的额外半轮计入 `model_calls`，并受批次剩余时间与单候选超时约束；超时只增加 `timed_out`，不把初级结论改写成成功修正；
- 仲裁后重新走 `_decide`，仍受 `max_tool_calls` 约束。

测试：`tests/research/test_skeptic_verifier.py` **22 passed**，新增两条：

- 坏引文经一次仲裁修正为可验证的同一机制 -> `refuted`，`arbitration_calls=1`、`arbitration_corrected=1`、`model_calls=2`；
- 仲裁改换机制 -> 拒绝，保持 `uncertain`、`downgraded=True`、`reason=deterministic_check_failed:*`，`arbitration_corrected=0`。

## 4. 研究孤岛盘点

`scripts/audit_research_islands.py` 已升级为 **静态可达性审计**（`research-islands/2`），不再把“被其他 research 模块导入”误报成孤岛：

- 129 个 research 模块中，**35 个没有非 research 直接 importer**；
- 其中 **17 个** 仍从非 research 生产入口经 research 内部依赖可达，分类 `research_internal`，保留；
- **18 个** 只被测试引用，分类 `test_only`，标记 `candidate_review`，例如 `candidate_intake`、`coverage_gap_analyzer`、`crash_evidence_chain`、`harness_synth`、`research_pipeline`、`roles`；
- **0 个** 既不可达也无测试引用；
- 审计 JSON 在 `artifacts/experiments/research_islands_20261213.json`。

本轮没有批量删除或归档：18 个 `test_only` 模块虽然不在生产主链，但每个都有测试引用，部分还是课程/实验兼容原型。直接删除会破坏公开测试，并把“静态未引用”误当成“确定无用”。下一步必须逐项确认“替代实现 + 调用者迁移 + 兼容转发”后再迁移；本轮不把这 18 个模块写成“已清理”。脚本注释也明确：动态 import 和按工具名字符串查找不计入静态可达性，`candidate_archive` 仍需人工复核。

## 5. 回归修复：checkpoint 身份不能是闭包

给 `code.prove_micro_poc` 注入真实 `MicroSandboxRuntime` 时，`bootstrap._default_code_browser_factory()` 曾返回一个闭包。`CodeAuditAgent.code_browser_factory` 持有该闭包后，`core.checkpoint._material()` 按“带 `__closure__` 的 callable 身份不完整”处理，导致长任务 resume 被拒绝：

```text
Task checkpoint identity validation failed; recovery refused:
agent_identity_incomplete:code_audit
```

修复：改为模块级无闭包函数 `_micro_poc_code_browser(source_root)`，在函数内构造 `WorkspaceCodeBrowser` 并挂载 `MicroSandboxRuntime`；`_default_code_browser_factory()` 只返回该函数。`component_fingerprint` 现为 `complete=true`。

回归证据：

- `tests/unit/test_checkpoint_inventory.py` 新增 `test_default_code_browser_factory_is_checkpoint_complete`，**14 passed**；
- `tests/integration/test_discovery_campaign_process_recovery.py::test_formal_discovery_campaign_resumes_after_os_process_exit` **1 passed**（真实子进程崩溃后 resume，112 秒）；
- `tests/unit/test_m4_multi_perspective_explorer.py` **6 passed**，并新增断言：Turn-0 `repo_atlas` 确实进入 A/B 两个分支的 prompt，telemetry 的 `repo_atlas_packages/chars` 非零且 `repo_atlas_error` 为空；
- 全仓最终回归：**6007 passed / 12 skipped / 0 failed**（1997.97 秒，`artifacts/experiments/pytest_full_20261213_final3.log`）。

`repo_atlas` 调用已加防御：浏览器没有 `repo_map` 或 atlas 构建异常时只记 `repo_atlas_error`，不让可选导航能力阻断探索主链。

## 6. 未完成

- 没有真实 `REMOTE_*` 凭据，`"escalation"` provider 只完成构造与预算注册，未发出一次真实强推理请求。
- Battle 1/2/3 真配对未执行；因此没有模型轨迹、召回率、Top-5 精确率或成本表。
- 18 个 `test_only` research 模块未删除/归档；只完成可达性审计，仍需逐项迁移决策。
