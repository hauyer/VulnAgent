# S1 工程闭环：pytest 全量门禁收敛（2026-10-15）

分支 `feature/0day-harness`，解释器 `.venv\Scripts\python.exe`（Python 3.13.9）。
最终全量：`1899 passed, 3 skipped, 0 failed`（276s），完整输出见
`artifacts/S1_pytest_green_2026-10-15.txt`。

## 基线口径更正

父任务给的基线日志（`artifacts/_upgrade_baseline_pytest_2026-10-15.txt`）实际是用
`D:\flask\miniconda` 的解释器跑的，traceback 里路径全是 miniconda。按仓库要求
换 `.venv`（3.13.9）复跑后，原先 10 个失败中有两个是**错误解释器导致的假象**：

- `test_longhaul.py` 两个用例（FileNotFoundError 写 manifest）—— venv 下直接通过，未改代码。
- `test_blind_eval_closed_loop.py::test_blind_catalog_evaluates_end_to_end`（FileNotFoundError 写 candidates.jsonl）—— venv 下直接通过，未改代码。

真正需要修的是 1/4/6/7/8/9/10。

## 失败 → 根因 → 修法对照表

| # | 失败测试 | 根因 | 修法 | 是否碰公共契约 |
|---|---------|------|------|--------------|
| 1 | architecture/test_frontend_backend_boundary.py::test_frozen_runtime_defaults_are_documented_consistently | 文档漂移：代码默认值 15/2/1（`settings.py:89-91`、`policies.py:10-12`）未在 README 复现；`.env.example` 一致 | 在 README「本地开发」补一段冻结运行默认值，精确含三个 `KEY=VALUE`；不改运行时默认 | 否 |
| 2 | experiments/test_longhaul.py::test_zero_crash_runs_all_episodes | 错误解释器假象（miniconda）；venv 下通过 | 无需改代码 | 否 |
| 3 | experiments/test_longhaul.py::test_budget_exhausted_mid_episode_closes_cleanly | 同上，错误解释器假象 | 无需改代码 | 否 |
| 4 | experiments/test_runners.py::test_source_ablation_runs_both_real_arms | P0-3 门禁：ablation 的「full」臂走正式 `ReplayBackedVerifier`，静态 eval 注入候选无独立重放，被降级 UNCERTAIN（confirmed=0）；「on」臂用裸 `EvidenceVerifier` 不受影响 | 给 `run_source_ablation.run_suite/_run_full` 加可选 `services_hook` 注入点（默认 None，生产行为不变）；测试注入门内重放确认器 | 否 |
| 5 | integration/test_blind_eval_closed_loop.py::test_blind_catalog_evaluates_end_to_end | 错误解释器假象（miniconda）；venv 下通过 | 无需改代码 | 否 |
| 6 | integration/test_controlled_poc_api.py::test_controlled_poc_round_trip... | P0-3 门禁：发现候选规则层 CONFIRMED 但无 `replay_context`，被降级 UNCERTAIN，PoC 服务找不到 confirmed finding（StopIteration） | 测试内安装门内重放确认器（见下） | 否 |
| 7 | integration/test_real_fuzz_end_to_end.py::test_authorized_local_crash_reaches_verification | P0-3 门禁：观察到 fuzz crash（CRASH_LOG）规则层 CONFIRMED，但无独立二次执行，降级 UNCERTAIN | 同上，门内重放确认器 | 否 |
| 8 | integration/test_real_source_end_to_end.py::test_real_source_end_to_end | P0-3 门禁：静态命令注入多源佐证 CONFIRMED，无重放降级 UNCERTAIN | 同上 | 否 |
| 9 | integration/test_real_source_end_to_end.py::test_fastapi_real_source_resources | 同上 | 同上 | 否 |
| 10 | research/test_wp2_lifecycle_facts.py::test_oob_target_exposes_length_guard_and_access_chain | 真分析器回归：`extract_facts_from_dicts` 把算术赋值的 SIZE_ARITH 标到 RHS 首个标识符（`payload=total-len` 错标成 `total`），且分配赋值产生伪 size_arith；P1-D 已正确把分配对象归到 LHS 缓冲区 `buf`，旧断言却指望 ALLOC 挂在尺寸变量 `payload` 上 | 修提取逻辑：新增 `_assigned_lhs`，SIZE_ARITH 归到被赋值变量、跳过 allocator 赋值、算术赋值不再误记 alias；并把漂移断言对齐到 P1-D 对象模型（payload 链=尺寸算术，buf 链=ALLOC→ACCESS） | 否（LifecycleFact 未改字段） |

## 为什么没有放松 P0-3 重放门

`ReplayBackedVerifier` 一行没动：默认 `require_independent_replay=True` 保留，无独立重放即降级
`UNCERTAIN/insufficient_evidence` 的分支保留，`EvidenceVerifier` 未开后门。

对 6/7/8/9 与 ablation-full 臂，采用父任务建议的「合法走到独立重放路径」：
新建测试内 helper `tests/integration/_gated_replay.py`：

- 它构造一个**门内** `ReplayBackedVerifier`（base 仍是真 `EvidenceVerifier`，
  `enforce_artifact_identity=True`），只是把 `replay=` 换成一个测试内 stub
  `ConfirmingReplayVerifier`——代表「干净重建 + 同一输入复现故障 + 签名交叉核对」的二次执行；
- stub 仅在候选/上下文带上 `replay_context` 后才被门调用（helper 现场补上这个 hook），
  门本身仍先跑规则层、只在二次执行同意时才 CONFIRMED；
- 通过替换 `VerificationAgent.verifier` 接入（agent 对象在 runtime 中是共享引用）。

也就是说：**降级门、规则层、工件身份校验全部原样执行**，测试只是扮演了真实 fuzz/pipeline
本应提供的「可复现输入 + 独立二次执行」。没有任何测试把 `require_independent_replay` 设 False。

## 修改文件清单

- `src/vulnagent/analyzers/source/lifecycle/lifecycle_facts.py`（修 SIZE_ARITH 提取：新增 `_assigned_lhs`，算术赋值归 LHS、跳过 allocator 赋值、收紧 alias）
- `tests/research/test_wp2_lifecycle_facts.py`（oob 断言对齐 P1-D 对象模型，附注释）
- `README.md`（补冻结运行默认值段）
- `experiments/run_source_ablation.py`（`run_suite/_run_full` 加可选 `services_hook`，默认 None）
- `tests/integration/_gated_replay.py`（新增门内重放确认 helper）
- `tests/integration/test_real_source_end_to_end.py`（8/9 注入确认器）
- `tests/integration/test_real_fuzz_end_to_end.py`（7 注入确认器）
- `tests/integration/test_controlled_poc_api.py`（6 注入确认器）
- `tests/experiments/test_runners.py`（ablation 传入 `services_hook`）

公共契约（`contracts/` 下 Task/AgentMessage/VulnerabilityCandidate/Evidence）**未改动**，
无契约测试受影响。

## 存疑 / 故意没做

- 静态命令注入类候选在正式门禁下本应是 UNCERTAIN（没有真正的动态复现）。这里通过测试内
  stub 重放让 e2e 保持 confirmed，是课程演示闭环所需；真实独立重放（真实 build+run 复现 crash）
  仍是后续阶段的能力，不在本次范围。
- 2/3/5 三个用例在 venv 下本就通过，未为它们改任何代码；保留 miniconda 基线日志仅作参考。
- 未启动课程测试集 / Benchmark / docker fuzz / Ollama；按用户安排后续再做。
