# NATIVE-01 验收清单

> 用法：实现阶段逐项勾选；每项必须附测试文件/命令或产物路径。未验证项标 `未验证`，不得默认通过。

## A. 接口对齐（G1）

- [ ] 新增实现只为 `FuzzEngine`（`async run(FuzzRequest) -> FuzzResult`），未新增 Protocol/DTO。
- [ ] `NativeCampaignEngine` 构造参数与既有 Agent 注入方式一致（`bootstrap` 装配，`FuzzAgent(engine)` 注入）。
- [ ] 未修改 `harness/backend.py` 的 `KernelBackend`、未给 `KernelBackend` 增加 fuzz 方法。
- [ ] 未伪造 `ContainerRunner` 能力；未新增 `ExecResult` 或第二套 shell 结果结构。
- [ ] `FuzzResult.metadata["run_id"]` 等于 `FuzzRequest.metadata["task_run_id"]`。
- [ ] `FuzzAgent` 能接受全部描述符（无 `no_linked_evidence` / `descriptor_not_object` 拒绝）。
- [ ] 证据来源统一 `source="native.fuzz"`，与 `research.discovery` 可区分。

## B. fail-closed（G2）

- [ ] 无 clang → 启动期非零拒绝，提示含安装/配置动作；未启动任何编译或目标进程。
- [ ] clang 非 msvc（含 PATH 上的 MinGW）→ `clang_target_not_msvc`，不退化为 GNU 工具链。
- [ ] 无 SDK / 无 MSVC toolset → 对应 code 拒绝。
- [ ] 无 ASan DLL → `asan_runtime_missing`；不落 `lib/clang/23/...` 硬编码回退。
- [ ] ASan 探针无 `heap-buffer-overflow` → `asan_not_effective`，即使退出码为 0。
- [ ] 探针/产物 `0xC0000135` → `asan_runtime_load_failed`，未被当作“无崩溃”。
- [ ] 构建 `0xC0000409` → `native_build_path_unsupported`。
- [ ] 每类失败都有 ≥1 条失败 Evidence + `metadata.failed=True` + 稳定 `reason_code`。
- [ ] 无 `except Exception: pass` 包住预检/DLL 暂存/ASan 探针（AST 扫描证据）。
- [ ] 无“跑起来了但没开 ASan”路径：未通过探针不得进入 campaign。

## C. 证据一致性（G3）

- [ ] 每次崩溃调用 `static_harness_validity` / `classify_smoke` / `attribute_crash`（代码引用）。
- [ ] `type_origin=confused` → 0 候选；只记录 `validity=invalid` + reasons。
- [ ] `type_origin=undetermined` → 候选存在但 `validity=unknown`；未被写成 valid。
- [ ] `clean` + `target_fault` → `validity=valid` 仅在 `preconditions_ok` 且 `input_reached_entry` 为真。
- [ ] 候选 metadata 含 `harness_validity`、`type_origin`、`replay_context`、`input_sha256`。
- [ ] 每条 Evidence `data.run_identity` 含 `run_id`、`checkpoint_identity`、`config_fingerprint`。
- [ ] `evidence_ids` 全部指向本次 `FuzzResult.evidence`；无悬空引用。
- [ ] `evidence_fingerprint` 只有一处实现；native 侧只调用（grep 证据）。
- [ ] 同 `evidence_id` 不同内容被 store 拒绝。
- [ ] `replay_context` 由 `build_replay_job` 构造，且**不含** `project_replay`。
- [ ] `ReplayJob` 哈希字段来自真实文件（input/harness/build），无手填空哈希。

## D. 身份与可复现（G4）

- [ ] `native_run_identity.json` 含 clang 完整版本、target triple、clang sha256、SDK 版本、MSVC toolset。
- [ ] 含 ASan DLL 路径与 sha256、runtime dir、探针结果。
- [ ] 含 source snapshot id、source commit（缺失为 `null` + limitation）、文件数/manifest sha256。
- [ ] 含 forced flags、extra flags、defines、binary/lib/log/commands sha256。
- [ ] 含 `exec/s`、`cov`、`ft`、`initial_ft`、`stats_complete`；缺失为 `null` 不写 0。
- [ ] 每个 crash 输入含 path/sha256/size。
- [ ] 同配置两次 run：`config_fingerprint` 相等。
- [ ] 改 flags/seed/clang/DLL → `config_fingerprint` 不等。
- [ ] 改 execs/cov/crash 数 → `config_fingerprint` 不变（运行结果不进入 checkpoint 身份）。
- [ ] 无密钥/凭据进入 identity 或日志（含 `sk-` 形态扫描）。

## E. 隔离（G5）

- [ ] run root 固定 `artifacts/native_fuzz/<run_id>`；`run_id` 非 20 hex 被拒绝。
- [ ] 源码先快照再编译；target 树无写入。
- [ ] 仓库根 `build_content_manifest` 的 `tree_hash` 运行前后相等。
- [ ] target 路径 manifest 运行前后相等。
- [ ] 运行后新增未跟踪文件全部位于 `artifacts/native_fuzz/`。
- [ ] `artifacts`、`build` 忽略规则未被修改（`content_manifest.py:49-66`）。
- [ ] 并发任务使用独立 run root，无共享语料/覆盖。

## F. 与 Docker 关系（G6）

- [ ] native 与 docker 由显式 profile/配置选择；默认保持既有 docker 行为（或按 Q3 决策并写明迁移）。
- [ ] 代码中无“native 失败 → 自动切 docker”或反向回退。
- [ ] 选择 native 但预检失败 → 启动期拒绝；不创建 Task。
- [ ] Evidence/报告中 `execution_backend="native-host/1"` 可读。
- [ ] `DEFAULT_RESEARCH_IMAGE` / `require_image_available` 不参与 native 执行条件。

## G. 测试与门禁

- [ ] `tests/unit/sandbox/test_native_toolchain.py` 全绿。
- [ ] `tests/unit/sandbox/test_native_build.py` 全绿。
- [ ] `tests/unit/fuzz/test_native_spec.py`、`test_native_campaign.py`、`test_native_validity_gate.py`、`test_native_campaign_exec.py`、`test_native_identity.py`、`test_native_evidence.py`、`test_native_fail_closed.py` 全绿。
- [ ] `tests/integration/test_native_workspace_isolation.py` 全绿。
- [ ] `tests/architecture/test_native_backend_wiring.py` 全绿。
- [ ] `python -m pytest tests/contracts -q` 全绿（无公共契约破坏）。
- [ ] `python -m pytest tests/architecture -q` 全绿。
- [ ] 真实工具链 fixture（`native_toolchain` 标记）在具备 F2/F4 环境时通过；缺失时 skip 原因明确。
- [ ] 未跑全量 pytest；未依赖 docker。
- [ ] 未执行任何 git 写操作。

## H. 决策签核（进入实现前）

- [ ] Q1 挂载层级：____（A / B / C）
- [ ] Q2 选择机制：____（A / B / C）
- [ ] Q3 默认值：____（A / B）
- [ ] Q4 配置头策略：____（A / B / C）
- [ ] Q5 源码快照：____（A / B）
- [ ] Q6 可复现承诺：____（A / B）
- [ ] Q7 fixed 侧：____（A / B）
- [ ] Q8 中文路径：____（A / B）
- [ ] Q9 预编译 binary：____（A / B）

## I. 交付说明（实现完成后）

- [ ] 每个 G1–G6 写明“实现了什么 / 接入哪条路径 / 做过何种验证 / 剩余限制”。
- [ ] 列出删除项（若有）及删除后对应测试仍通过。
- [ ] 列出未验证项：容器层、longhaul、Discovery 能力、真实 libarchive 全量。
- [ ] `git diff --stat` 仅作为改动清单，不作为提交动作。
