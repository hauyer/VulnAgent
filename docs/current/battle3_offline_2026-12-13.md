# Battle 3 离线底座：微复现、调用图、Repo Atlas 与零重叠留出集（2026-12-13）

本文件只记录真实执行过的部分。Battle 3 的真配对（旧基线 vs 新 L3+L4）没有执行，因为没有注入远程模型凭据和预算；不能把接线测试写成配对成绩。

## 1. 真实微复现沙箱

`src/vulnagent/research/micro_sandbox_runtime.py`：

- Python 子进程 `python -I -S -c`，Node 子进程 `node -e`，5 秒硬超时，临时工作目录，不写目标文件；
- 子进程只导入 JSON/path/URL 解析辅助，不导入 socket/http 等网络客户端；这不等于 OS 级断网，文档不宣称断网；
- 5 类守卫真样本：`path_traversal`、`command_injection`、`ssrf`、`template_injection`、`insecure_deserialization`；
- 无解释器/非零退出/非 JSON 输出统一抛 `RuntimeError`，返回 `unavailable`，不猜测为 blocked 或 allowed。

测试：`tests/research/test_micro_sandbox_runtime.py` 7 条，真实启动 Python/Node 子进程；`tests/research/test_micro_sandbox_runtime.py tests/research/test_call_graph.py tests/research/test_frontier_delta_verifier.py tests/verification/test_patch_stress_tester.py` 合计 **24 passed**。

生产接线：`bootstrap._micro_poc_code_browser` 在默认装配路径创建 `WorkspaceCodeBrowser` 后注入 `MicroSandboxRuntime()`，`code.prove_micro_poc` 不再恒返 `unavailable`。该工厂保持无闭包，避免 `code_audit` 的 checkpoint 身份不完整。

## 2. 调用图强化

`src/vulnagent/research/call_graph.py`：

- 解析 TS/JS `import { a as b }`、默认导入、namespace 导入，调用边使用别名对应的真实导入名；
- 新增两阶段状态桥：`state/store/session/db/cache.write|set|put|save('key', ...)` 与 `read|get|load('key')` 之间生成 `CallEdge(kind="state_bridge")`；
- `CallEdge` 增加 `kind: str = "call"`；`trace_call_chain` 的 `files` 增加 `kind`。

边界：状态桥是文本级导航提示，不是语义证明；只有同一 key 的跨文件写读才生成边。

测试：`tests/research/test_call_graph.py` **6 passed**，新增 `test_import_alias_and_state_bridge_are_real_edges`。

## 3. Repo Atlas Turn-0 注入

`src/vulnagent/research/multi_perspective_explorer.py`：

- `MultiPerspectiveConfig` 新增 `enable_repo_atlas=True`、`repo_atlas_max_chars=3000`；
- `run_multi_perspective_exploration` 在 threat surface 后调用 `code_browser.repo_map(query=request.objective_summary, max_packages=8)`，把 `atlas_text` 传入 `_build_branch_brief`，所有分支初始上下文加入 `Turn-0 Repository Atlas (deterministic, no model cost)`；
- telemetry 增加 `repo_atlas_enabled`、`repo_atlas_packages`、`repo_atlas_chars`、`repo_atlas_error`；浏览器没有 `repo_map` 或 atlas 构建失败时只记错误名，不阻断探索；
- `maybe_run_tiered_escalation` 现在只在显式传入 `escalation_llm` 时调用模型；未配置时仍做 0 token 的 trigger 审计，但静默降级。

回归：`tests/unit/test_m4_multi_perspective_explorer.py` **6 passed**，并新增断言：Turn-0 atlas 文本确实出现在 A/B 两个分支的 prompt，且 `repo_atlas_error` 为空。`tests/unit/test_p3_big_verify_and_tiered_escalation.py`、`tests/research/test_skeptic_verifier.py` 也通过（含新增仲裁测试后，skeptic 单独 22 passed）。

## 4. 零重叠留出集：8 个仓库，不是 20 个

`experiments/reranker/build_zero_overlap_holdout.py` 按规范化 `repo_url` 计算仓库身份，读取三个 conquest batch 与 P6 的 `case_selection.json`，默认同时排除训练仓库和 P6 仓库。

真实数据：`D:\课程设计小学期\20261013课程材料\assessment\vendor\VulnGym\data\reports.jsonl`，184 行、23 个规范化仓库、38 个项目标签。

冻结结果：

| 口径 | 仓库数 | 报告数 | `project_overlap` | 文件 |
|---|---:|---:|---:|---|
| 排除训练 + P6 | 8 | 8 | `[]` | `artifacts/experiments/zero_overlap_holdout_20261213/manifest8/manifest.json` |
| 允许 P6 | 13 | 17 | `[]` | `artifacts/experiments/zero_overlap_holdout_20261213/manifest13_p6/manifest.json` |

`selected_rows_sha256`：`manifest8` 为 `6121b03ccfcd9593...`，`manifest13_p6` 为 `d8463e4588bc4bff...`（完整值在 manifest 内）。

**结论：本机 184 份 VulnGym 报告在仓库级零重叠只有 8 个，允许 P6 也只有 13 个，无法满足“≥20 个独立未见项目”。** 不把 `Flowise`/`FlowiseAI/Flowise`/`flowise` 等别名当独立项目凑数；`insufficiency.json` 保留了原始不足证据。

## 5. 未完成

- 没有执行 Battle 3 真配对，因此没有召回率、Top-5 精确率、耗时和 `model-usage/2` 成本表。
- 8 个仓库留出集可以冻结，但不能冒充 20 项目结论；若要 20，需要新增本地数据源或放宽“独立仓库”口径，二者都未获授权。
- `micro_sandbox_runtime` 不是 OS 级断网沙箱；它只证明子进程不导入网络客户端且受 5 秒超时约束。
