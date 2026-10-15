# 落地记录：正式服务自动 ReplayJob 闭环（高分指南 §4-A）

日期：2026-10-15
分支：feature/0day-harness
范围：严格只做高分指南第 4 节 A（正式服务自动 ReplayJob）。未做 B（CallSite registry/TargetRef）、C（spec_ready 当 reached）、D（四项状态拆分）、E（结构变异）。

## 1. 背景与取代关系

本提交取代了同日早些时候用户自提交的 c2e113b（`feat(verification): auto-generate immutable ReplayJob from ExperimentSpec and discovery artifacts`）。该草案采用 registry + Validator 设计（在 VerificationAgent 里查表注入 replay_context、input_modified→REJECTED），与本节验收口径不符：

- 身份校验必须发生在 `ReplayVerifier` **真正编译之前**，而不是 Agent 侧的独立 Validator；
- 输入被改必须 fail-closed 返回 `UNCERTAIN`（`failure_classification=input_identity_mismatch`），不能判 REJECTED；
- replay_context 必须在发现侧由 builder 自动挂上（`candidate.metadata["replay_context"]` 既有钩子），不能靠运行时查表；
- builder 必须自己读文件算 SHA256，消灭 closed_loop_verify.py 里手写 dict 的做法。

c2e113b 的旧测试（registry/Validator 六类状态）随之重写为新设计测试；冻结公共 Schema（contracts/ 下 Task/AgentMessage/VulnerabilityCandidate/Evidence/VerificationContext/VerificationResult）字段未动。

## 2. 实现内容

### 2.1 不可变模型 `src/vulnagent/verification/replay_job.py`
- `ReplayJob`：`dataclass(frozen=True, slots=True)`，字段：`replay_job_id / discovery_run_id / task_id / vulnerability_id / target_id / vuln_sources / vuln_sources_sha256 / fixed_sources / fixed_commit / input_path / input_sha256 / build_flags / expected_signature / expected_location / discovery_log_path`。
- `to_replay_context_dict()`：产出 ReplayVerifier 既有键（vuln_sources/fixed_sources/input_path/expected_signature/fixed_commit）+ 身份字段（replay_job_id/discovery_run_id/input_sha256/vuln_sources_sha256/build_flags）。
- 辅助：`new_replay_job_id()`、`sha256_hex_prefix()`（流式 SHA-256，16 hex 前缀，与仓库既有 `_sha256_16` 约定一致）。

### 2.2 自动 builder `src/vulnagent/verification/replay_job_builder.py`
- `build_replay_job(*, experiment_spec=None, discovery_run_id, task_id, vulnerability_id, target_id, vuln_sources, fixed_sources=(), fixed_commit="", input_path, expected_signature, expected_location=None, discovery_log_path="", build_flags=DEFAULT_REPLAY_BUILD_FLAGS) -> ReplayJob`。
- builder **自己**用 `sha256_hex_prefix` 读磁盘算 input 与每个 vuln source 的哈希；调用方不许手填。
- fail-closed：input/source 文件不存在 → `FileNotFoundError`；vuln_sources/expected_signature 为空 → `ValueError`。
- ExperimentSpec 只读其既有属性（hypothesis_id/target_callsite_id），不改 research 契约。

### 2.3 发现侧自动挂接
- `src/vulnagent/verification/candidate_adapter.py`：`result_to_candidate` 新增可选 replay 参数（discovery_run_id/vuln_sources/fixed_sources/fixed_commit/input_path/expected_signature/expected_location/discovery_log_path/build_flags/experiment_spec）。发现侧一旦给出 vuln_sources+input_path，就**当场**建 ReplayJob 写入 `candidate.metadata["replay_context"]`；未给时 metadata 与原先完全一致。
- `experiments/research/closed_loop_verify.py`：删除第 168-174 行手写 dict，改为 `build_replay_job(...)` 调用；原有真实编译+SandboxManager 运行+独立复跑流程原样保留。

### 2.4 编译前 fail-closed 身份绑定（`src/vulnagent/verification/replay_verifier.py`）
- `ReplayVerifier.verify` 在既有 incomplete 检查之后、**建 workdir/编译之前**执行 `_check_identity_binding`：
  - `input_sha256` 存在且与磁盘 input_path 重算哈希不符 → `UNCERTAIN`，rationale 为 `input_tampered: recorded sha256 != on-disk sha256 ...`，`metadata.failure_classification="input_identity_mismatch"`，**不发生任何编译**；
  - `vuln_sources_sha256` 存在且某 source 磁盘哈希不符 → `UNCERTAIN`，`failure_classification="source_identity_mismatch"`。
- 每次独立重跑使用自己新建的 uuid workdir tag（`verify-<12hex>`）；verdict metadata 记录 `independent_run_id`（顶层 + replay 嵌套内都有）；raw replay.log 外置落盘在独立 workdir。
- `ReplayBackedVerifier`：
  - CONFIRMED 合并分支与 `_annotate` 现在把 `replay.metadata["replay"]`（含 replayed_crash/replay_output_path/fix_confirmed）与 `independent_run_id` 提升到 verdict 顶层；
  - replay UNCERTAIN 分支保留 replay 自带的 `failure_classification`（input_identity_mismatch/source_identity_mismatch），不被统一折叠成 harness_env_fault。
  - 未改既有 CONFIRMED/fix_confirmed 判定语义（那是 D 的范围）。

### 2.5 独立证据可回查（`src/vulnagent/agents/verification_agent.py`）
- 移除 c2e113b 的 registry/Validator 接线（发现侧已挂好 replay_context，Agent 无需查表）。
- 每条 VERIFICATION_RESULT Evidence 的 `data` 新增 `independent_run_id` 与 `replay_output_path`，报告可从 verdict 走回独立运行原始日志。

## 3. e2e 覆盖的失败模式与 happy path

集成测试 `tests/integration/test_replay_job_formal_e2e.py`：授权教学目标 c119（自有、本地、已授权；真实 clang 编译 + 真实 SandboxManager 运行；不用 `_gated_replay.py` 的 ConfirmingReplayVerifier 桩）。happy path 断言：verdict=CONFIRMED、`metadata.replay.replayed_crash is True`、`replay_output_path` 指向真实落盘文件、`independent_run_id` 存在、VERIFICATION_RESULT Evidence.data 带独立 run id 与 replay 日志路径。

单测 `tests/unit/test_replay_job.py` 覆盖：

| 失败模式 | 期望 | 覆盖位置 |
| --- | --- | --- |
| 缺失输入（input_path 不存在，无记录哈希） | UNCERTAIN incomplete | `test_missing_input_without_recorded_hash_is_incomplete`（既有 incomplete 门禁） |
| 输入被改（记录 input_sha256 ≠ 磁盘） | UNCERTAIN `input_identity_mismatch`，rationale 含 `input_tampered: recorded sha256 != on-disk sha256` | `TestIdentityBinding::test_input_tampered_is_uncertain_input_mismatch` |
| 源码换版（source 磁盘 sha ≠ 记录） | UNCERTAIN `source_identity_mismatch`，且不发生编译 | `test_source_swapped_is_uncertain_source_mismatch` / `test_identity_mismatch_never_rebuilds` |
| 环境失败（compile_fn compiled=False / run_fn executed=False） | UNCERTAIN harness/env | 既有 `tests/unit/test_replay_verifier.py` 用例保留 |
| 正常不复现（run_fn rc=0 无 ASan 签名） | REJECTED，不得 CONFIRMED | 既有 `tests/unit/test_replay_verifier.py::test_crash_not_reproduced_is_rejected` 保留 |
| builder 形状/不可变/缺文件 fail-closed | — | `TestReplayJobBuilder` |

## 4. 测试结果

- 任务指定命令：`.\.venv\Scripts\python.exe -m pytest tests/unit/test_replay_verifier.py tests/unit/test_replay_backed_verifier.py tests/integration/ -q` → **72 passed, 1 skipped**（70.26s；skip 为无 clang 环境保护，本机有 clang，实际全跑）。
- 全量回归：`.\.venv\Scripts\python.exe -m pytest -q` → **1963 passed, 3 skipped, 0 failed**（304.97s）。首次全量跑有 2 个用例（test_longhaul_identity 恢复身份、test_blind_eval_closed_loop 端到端）失败，单独重跑与二次全量均通过，判定为测试间状态依赖的既有 flaky，与本次改动无关；基线 1910 passed，净增全部来自本提交新测试。

## 5. 产物与证据路径

- e2e 真实运行产物：`artifacts/replay_job_e2e_2026-10-15/run-*/`（discovery_build、discovery.log、independent_verify/verify-<id>/vuln|fixed/replay.log、e2e_result.json）。
- 关键文件：
  - `src/vulnagent/verification/replay_job.py`（新建）
  - `src/vulnagent/verification/replay_job_builder.py`（新建）
  - `src/vulnagent/verification/replay_verifier.py`（身份绑定 + independent_run_id）
  - `src/vulnagent/verification/replay_backed_verifier.py`（保留身份 classification + 提升 replay/independent_run_id 到 verdict 顶层）
  - `src/vulnagent/verification/candidate_adapter.py`（result_to_candidate 自动挂接）
  - `src/vulnagent/agents/verification_agent.py`（证据 data 带独立 run id/日志路径）
  - `experiments/research/closed_loop_verify.py`（手写 dict → builder 调用）
  - `tests/unit/test_replay_job.py`（重写）
  - `tests/integration/test_replay_job_formal_e2e.py`（新建）

## 6. 边界声明

- 未改任何冻结公共 Schema 字段；发现层不写 CONFIRMED/REJECTED；未引入新框架；未启动课程测试集/Benchmark/公网目标；仅对 c119 自有授权教学目标做真实编译运行。
- 负结果照实记录：本提交未运行课程测试集与 Benchmark；本环境无 OSS 真实样本，A 的 e2e 只证明在授权教学目标上的闭环。
