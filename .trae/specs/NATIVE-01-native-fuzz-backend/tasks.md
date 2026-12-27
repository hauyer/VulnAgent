# NATIVE-01 任务拆分

- 状态：待审阅；本轮不实施
- 基线：spec 第 4 节方案 B（`FuzzEngine` 级新增）。若 Q1 改选 A，本文件 T3/T4/T5/T10 需整体重写。
- 每个任务完成后只跑该任务列出的定向测试 + `python -m pytest tests/contracts -q` + `python -m pytest tests/architecture -q`；不跑全量 pytest，不依赖 docker。

## T0 决策冻结（无代码）

**目标**：确认 Q1–Q9，冻结本规格版本。

- 改动文件：仅在本 spec 顶部追加"决策记录"表（`spec.md`），不新增其他文档。
- 前置：用户审阅。
- 验收：
  - Q1/Q2/Q4/Q5/Q6/Q7 六项每项有明确选择与代价确认；
  - 未决项不得进入 T3 之后的任务；
  - `git status` 无 `src/` 改动（只读阶段）。

## T1 工具链预检与启动拒绝

**目标**：任何缺失/错工具链/ASan 不真实都在创建 Task 前拒绝。

- 新增：`src/vulnagent/sandbox/native_toolchain.py`
  - `NativeToolchainStatus`（dataclass）：clang 路径/版本/triple/sha256、SDK 版本、MSVC toolset、ASan runtime 路径+sha256、libFuzzer 支持、`fingerprint`。
  - `NativeToolchainUnavailable(RuntimeError)`：携带 `code`、`detail`、`repair_hint`。
  - `probe_native_toolchain(settings, command_runner=None) -> NativeToolchainStatus`。
  - 预检顺序与代码见 spec 4.4；ASan 真实性用自写越界探针，要求 `AddressSanitizer: heap-buffer-overflow`。
- 修改：`src/vulnagent/settings.py`
  - 新增 `native_clang_path`、`native_sdk_root`、`native_run_root`、`native_max_seconds`、`native_max_execs`；默认值保持现有行为（`native_clang_path=""` 表示走白名单）。
- 新增测试：`tests/unit/sandbox/test_native_toolchain.py`
  - `test_missing_clang_rejected_with_hint`：注入不存在路径 → `clang_missing`，消息含修复动作。
  - `test_path_minGW_rejected`：注入 `target=windows-gnu` 的假 clang → `clang_target_not_msvc`；断言不会退化为该工具链。
  - `test_missing_sdk_and_toolset`：`sdk_missing` / `msvc_toolset_missing`。
  - `test_missing_asan_dll`：`asan_runtime_missing`。
  - `test_asan_probe_not_effective`：探针输出无 sanitizer 标记 → `asan_not_effective`，即使返回码 0。
  - `test_probe_0xC0000135_is_error_not_no_crash`：→ `asan_runtime_load_failed`。
  - `test_fingerprint_changes_when_clang_or_dll_bytes_change`：缓存失效。
- 验收断言：上述每条失败分支均抛异常且**未调用**后续 build/campaign runner（用 fake runner 计数为 0）。
- 不做：不改 `sandbox/compiler.py`（留给 T2）；不调用 docker。

## T2 ASan 运行时暂存改为 fail-closed

**目标**：消除现有静默降级。

- 修改：`src/vulnagent/sandbox/compiler.py`
  - `_stage_asan_runtime(build_dir, clang)`：用 `clang -print-runtime-dir` 解析；找不到 DLL 必须抛 `NativeToolchainUnavailable("asan_runtime_missing")`，删除硬编码 `lib/clang/23/...` 回退（`:266-278`）。
  - 复制后校验目标文件 sha256；失败 → `asan_runtime_stage_failed`。
  - `compile_fuzz_target` / `compile_libfuzzer_target` 在返回成功前必须要求 DLL 已暂存；否则返回 `compiled=False` + 显式 reason（保持 `CompileResult` 既有契约）。
  - 统一默认优化级别为 `-O0`（`compile_fuzz_target:171` 的 `-O1` 改为可配置且默认 `-O0`），并记录实际 flags。
- 修改测试：`tests/unit/sandbox/test_compiler.py`（既有文件；仅新增断言）
  - `test_stage_asan_missing_raises`：runtime dir 无 DLL → 抛错，不返回 compiled=True。
  - `test_stage_asan_uses_runtime_dir`：假 runtime dir 中的 DLL 被复制到输出目录。
  - `test_compile_returns_failure_when_runtime_not_staged`：DLL 缺失 → `compiled=False`，reason 含 `asan_runtime`。
  - `test_default_flags_include_O0`：默认命令含 `-O0` 与 `-fsanitize=fuzzer,address`。
- 验收：不存在 `if dll.is_file(): copy` 后无 else 的静默路径；grep 无 `"23"` 硬编码 runtime 目录。
- 不做：不改变 `CompileResult` 字段；不改验证侧 `DEFAULT_REPLAY_BUILD_FLAGS`（除非 Q7 决定）。

## T3 `native_campaign` 规格加载与源码快照

**目标**：输入合法、路径不越界、target 树不被写。

- 新增：`src/vulnagent/fuzz/native_spec.py`
  - `NativeCampaignSpec`（dataclass）+ `load_native_campaign_spec(request) -> NativeCampaignSpec`。
  - 校验 spec 4.3 全部必填/路径/枚举；错误抛 `NativeSpecError(code, field)`。
  - `snapshot_sources(spec, run_root) -> SourceSnapshot`：复制 `source_files`、`include_dirs`、`harness.files`；生成 `source_snapshot_id = sha256(排序后的 (relpath, sha256) 清单)`。
- 新增测试：`tests/unit/fuzz/test_native_spec.py`
  - 缺字段逐项 → `native_spec_invalid:<field>`。
  - `..`/绝对路径越界/symlink 出界 → `native_spec_path_escape`。
  - `workers != 1`、`mode` 与预算字段不匹配 → 拒绝。
  - 快照：源文件内容相同、顺序不同 → 同一 `source_snapshot_id`；内容变化 → 不同。
  - 快照后 target 目录 manifest 不变（小 fixture）。
- 验收：所有失败路径都不产生 run root 下的 `build/` 或 `crashes/`。
- 前置：Q5。

## T4 原生构建驱动

**目标**：不用 CMake，逐 TU 编译 + 静态库 + 链接，失败显式分类。

- 新增：`src/vulnagent/sandbox/native_build.py`
  - `NativeBuildPlan`：编译命令列表、强制 flags、defines、include 路径、产物路径。
  - `build_native_target(plan, status, runner) -> NativeBuildResult`：逐 TU `-c -o`，静态库用 `llvm-lib` 或 `llvm-ar`（由预检结果选择），链接 harness；写 `commands.json`、`build.log`。
  - 分类：`native_build_failed`、`native_build_path_unsupported`（`0xC0000409`）、`asan_runtime_load_failed`（`0xC0000135`）、`native_build_no_binary`、`native_build_not_instrumented`（二进制无 `__asan_`）。
  - 强制 flags 不可被 `compiler_flags` 覆盖（spec 4.5）。
- 修改：`src/vulnagent/fuzz/native_spec.py`（增加 `build_plan_fingerprint` 计算）。
- 新增测试：`tests/unit/sandbox/test_native_build.py`
  - fake compiler runner 记录 argv：每个 `.c` 各自一条 `-c`，静态库命令与链接命令分开，最后一条链接含 `-fsanitize=fuzzer,address`、`-O0`、`-g`。
  - 134 文件规模用 5 文件 fixture 验证"无一次性超长 argv"。
  - 某 TU 非零 → 立即停止，不链接，reason `native_build_failed`。
  - `0xC0000409` / `0xC0000135` 映射到对应 code，且不被当作成功。
  - 产物缺失/无 `__asan_` → 对应 code。
  - 输出二进制/日志/命令清单 sha256 被记录。
- 验收：build 失败时 campaign runner 调用次数为 0。
- 前置：T1、T2、Q4。

## T5 `NativeCampaignEngine` 骨架与生命周期

**目标**：实现 `FuzzEngine`，不新增协议；取消与 checkpoint 行为明确。

- 新增：`src/vulnagent/fuzz/native_campaign.py`
  - `class NativeCampaignEngine`：`async run(FuzzRequest) -> FuzzResult`。
  - `cancel_task(task_id) -> bool`：只终止本 task 的进程树（按 run root/PID manifest，不按全局名称）。
  - `checkpoint_identity() -> dict`：返回配置部分（不含运行结果），可 `json.dumps(sort_keys=True)`。
  - `__checkpoint_transient_fields__`：声明 Popen/锁/线程池字段。
  - **不实现** recovery/longhaul 方法，不声明 `no-external-resources/1`。
- 新增测试：`tests/unit/fuzz/test_native_campaign.py`
  - `test_implements_fuzz_engine_protocol`：`isinstance(engine, FuzzEngine)`（runtime_checkable 或方法存在性断言）。
  - `test_failed_result_shape`：预检失败 → `executed=False`、`failed=True`、`reason_code` 非空、≥1 失败 Evidence、`metadata.run_id` 正确。
  - `test_cancel_kills_only_own_tree`：两个 fake task，取消一个不影响另一个。
  - `test_checkpoint_identity_is_config_only`：改变 crash 数/cov 不改变 identity；改变 flags/seed 改变。
  - `test_transient_fields_declared`：Popen/锁字段在 `__checkpoint_transient_fields__` 中。
  - `test_no_fake_recovery_capability`：`FuzzAgent.recover_interrupted_task_resources` 返回 `unavailable`。
- 验收：无 `recover_interrupted_task_resources` 属性；无 `resource_recovery_contract="no-external-resources/1"`。
- 前置：T3。

## T6 type_origin / smoke / crash 归因门禁

**目标**：不绕过既有 `harness_validity`。

- 修改：`src/vulnagent/fuzz/native_campaign.py`
  - 调用 `static_harness_validity(harness_text, known_entries, non_void_entries, entry_signatures)`；`known_entries` 来自 spec `entry_functions` 的 name 集合。
  - 调用 `classify_smoke` 与 `attribute_crash`；按 spec 4.7 决定是否创建描述符。
  - `harness_validity` 序列化进崩溃 Evidence/描述符 metadata。
- 新增测试：`tests/unit/fuzz/test_native_validity_gate.py`
  - `confused` harness（fuzz 字节 cast 成结构体指针）→ 0 候选，Evidence `validity=invalid`，`reasons` 含 `type_confusion`。
  - `undetermined` → 描述符存在，`validity=unknown`，且 `normalize_harness_validity` 返回 unknown（用既有函数断言）。
  - `clean` + target fault → `validity=valid`，`type_origin=clean`。
  - `smoke_crash_on_seed` → `precondition_unknown`，候选允许但 validity unknown。
  - 缺 `entry_functions` → 不产生候选（input_never_reaches_public_entry）。
- 验收：任何候选都带 `harness_validity.type_origin`；`confused` 永不产生候选；不存在手写 valid 覆盖。
- 前置：T5。

## T7 campaign 执行与统计（复用既有解析）

**目标**：有界执行、统计真实、崩溃输入落盘。

- 修改：`src/vulnagent/fuzz/native_campaign.py`
  - 组装 libFuzzer 参数（`-artifact_prefix`、`-seed`、`-runs` 或 `-max_total_time`、`-max_len`、`-timeout=5`、`-ignore_crashes=1`）。
  - 预算取 `min(spec, request.time_budget_seconds)`；≤0 → `native_budget_exhausted`。
  - 通过既有 sandbox 端口执行（时间/内存/PID/输出限制）；`ASAN_OPTIONS` 显式写入身份。
  - 复用 `parse_libfuzzer_output`，不复制解析器；统计缺失 → `stats_complete=False`、`coverage=None`；`cov=0` 与缺失分开。
  - 崩溃输入复制到 `run_root/crashes/` 并计算 sha256；每个唯一 artifact 独立 replay 一次，未复现 → `native_crash_not_reproduced` 且不建描述符；`(sanitizer_kind, stack_hash)` 去重。
- 修改：`src/vulnagent/fuzz/libfuzzer.py`
  - 在既有 `LibFuzzerRunStats`/`parse_libfuzzer_output` 中新增 `execs_per_sec`、`ft`、`initial_ft`、`stats_complete` 解析（如最终统计行格式未确认，写 `待确认` 并以真实输出样例补测）；不新增第二个解析函数。
- 新增测试：`tests/unit/fuzz/test_native_campaign_exec.py`
  - 预算 0 → 不启动进程。
  - fake runner 返回 stats：`executed=True`、`coverage` 等于给定 cov、`execs_per_sec` 来自 stats。
  - stats 缺 cov → `coverage is None`、`metrics_complete=False`，绝不写 0；`cov: 0` → `coverage=0.0`、`stats_complete=True`。
  - 非零退出且无 sanitizer 标记 → `target_launch_failed`。
  - 两个相同 `stack_signature` 的 crash → `crashes=1`；不同输入保留各自 sha256。
  - 多 artifact：一个 replay 成功、一个 replay 失败 → 只有前者建描述符，后者 `native_crash_not_reproduced`。
- 新增测试：`tests/unit/fuzz/test_libfuzzer_stats.py`（扩展既有解析器）
  - 真实 7z/rar5 最终统计样例（脱敏后）→ `execs_per_sec`、`ft`、`initial_ft` 解析正确；缺字段 → `None` 且 `stats_complete=False`。
- 验收：`result.metadata["run_id"]` 与 request 一致；`result.metadata["failed"]` 语义正确。
- 前置：T4。

## T8 身份记录与可复现

**目标**：L1/L2 承诺可测；字段不缺失、不编造。

- 新增：`src/vulnagent/fuzz/native_identity.py`
  - `NativeRunIdentity` + `config_fingerprint` / `result_fingerprint`；canonical JSON（`sort_keys=True, separators=(",",":")`, `ensure_ascii=True`）。
  - 写 `run_root/native_run_identity.json`；`source_commit` 缺失写 `null` 并进 `limitations`。
  - 禁止写入任何 API key/环境变量全集/凭据；只保留白名单字段。
- 修改：`src/vulnagent/fuzz/native_campaign.py`（接入 identity；`checkpoint_identity` 复用 config 部分）。
- 新增测试：`tests/unit/fuzz/test_native_identity.py`
  - 同输入两次 → `config_fingerprint` 相等；改 clang version/flags/seed/DLL sha → 不等。
  - 改 execs/cov/crash 数 → `config_fingerprint` 不变、`result_fingerprint` 变。
  - 缺 commit → `source_commit is None`、`limitations` 含 `source_commit_missing`。
  - 序列化只含白名单键；含 `sk-` 形态字符串的假 env 不进入输出。
- 验收：`checkpoint_identity()` 与 `native_run_identity.json` 的 config 部分逐字段一致。
- 前置：T1、T4、T7。

## T9 Evidence 与 replay_context

**目标**：候选可被 `FuzzAgent` 接受、可被 `VerificationAgent` 复核。

- 修改：`src/vulnagent/fuzz/native_campaign.py`
  - 生成 stage/build/smoke/input/crash/coverage Evidence（类型与 source 见 spec 4.8）。
  - 每条 Evidence `data["run_identity"]` 完整；`source="native.fuzz"`。
  - 用 `build_replay_job` 构造 `replay_context`，填入真实哈希；**不含** `project_replay`。
  - 描述符 `evidence_ids` 只引用本次 `FuzzResult.evidence`。
- 新增测试：`tests/unit/fuzz/test_native_evidence.py`
  - `FuzzAgent` 适配：描述符全部被接受，candidate 数 = 去重 crash 数。
  - 缺 input 文件 / sha 不匹配 → 无候选并产生失败 Evidence，不得生成 replay_context。
  - 所有 `evidence_ids` 存在；`evidence_fingerprint` 在重复构造相同内容时相等。
  - `ReplayJob` 必填字段完整；`project_replay` 键不存在。
  - 同一 `evidence_id` 不同内容由 store 拒绝（复用既有测试模式，不新增实现）。
- 验收：`missing_evidence_ids` 为空；`harness_validity` 可在 candidate metadata 中回读。
- 前置：T6、T8。

## T10 bootstrap/profile/CLI/API 接线（并列选择、无自动回退）

**目标**：显式选择 native 或 docker；选择失败在启动期拒绝。

- 修改：`src/vulnagent/bootstrap.py`
  - `SUPPORTED_PROFILES` 增加 `native`（`bootstrap.py:120-121`），`build_profile_application`（`:803`）构造 `NativeCampaignEngine`；`build_research_application` 保持 docker。
  - 启动时若选 native 且预检失败 → 抛 `NativeToolchainUnavailable`，不构造 Runtime。
- 修改：`src/vulnagent/contracts/task.py`（若 Q2=A）
  - 增加 `ANALYSIS_MODE_NATIVE_FUZZ = "native_fuzz"`；不改既有常量。
- 修改：`src/vulnagent/agent_runtime/supervisor.py`
  - `native_fuzz` 路由集合只含 `fuzz`、`verification`、`report`；不进入 research 分支。
- 修改：`src/vulnagent/automation/cli.py`
  - `--profile native` 可用；新增 `native-preflight` 子命令输出 JSON 预检结果与修复提示；异常映射 exit 2。
- 修改：`src/vulnagent/api/app.py`
  - profile=native 预检失败 → 结构化 400/503，不创建 Task。
- 新增测试：`tests/architecture/test_native_backend_wiring.py`
  - 断言 `bootstrap` 中 native 分支只实例化 `NativeCampaignEngine`，无 `except` 后切 docker 的路径（AST/字符串扫描）。
  - profile 表包含 native；既有 3 个 profile 装配快照不变。
  - native 预检失败 → `create_app`/CLI 不创建 Task。
  - `supervisor` 对 `native_fuzz` 不返回 research 工具集。
- 前置：T1、T5、Q2、Q3。

## T11 隔离与树哈希守卫

**目标**：产物只落 `artifacts/`，target 与仓库树不变。

- 修改：`src/vulnagent/fuzz/native_campaign.py`
  - run root 强制 `artifacts/native_fuzz/<run_id>`；`run_id` 非 20 hex → 拒绝。
  - 所有中间产物/语料/崩溃/日志限制在 run root；结束后可选清理工作语料，但保留证据。
- 新增测试：`tests/integration/test_native_workspace_isolation.py`
  - fake campaign 运行前后：仓库根 `build_content_manifest` 的 `tree_hash` 相等。
  - target 目录 manifest 前后相等。
  - 新增未跟踪文件集合全部以 `artifacts/native_fuzz/` 开头。
  - run root 内出现 `build/`、`crashes/`、`logs/`、`native_run_identity.json`。
  - 两个 task 并发使用不同 run root，互不覆盖语料。
- 验收：不修改 `research/content_manifest.py` 的忽略口径；不新增第三套目录体系。
- 前置：T5、T7、T8。

## T12 失败关闭矩阵补全与负向测试

**目标**：spec 第 5 节每一条都有对应测试。

- 修改：`src/vulnagent/fuzz/native_campaign.py`
  - 集中 `NativeFailureCode` 常量与映射；每条失败写 Evidence + `metadata.failed=True` + `reason_code`。
- 新增测试：`tests/unit/fuzz/test_native_fail_closed.py`
  - 表驱动覆盖：未授权、缺 clang、非 msvc、缺 SDK、缺 ASan、ASan 不生效、0xC0000135、构建失败、0xC0000409、产物缺失、无 `__asan_`、smoke unknown、stats 缺失、目标启动失败、预算 0、取消。
  - 每条断言：无进程被执行（fake runner 计数）、`executed=False`、`failed=True`、`reason_code` 正确、Evidence 数量 ≥1。
  - `test_no_silent_exception_swallow`：AST 扫描 `native_campaign.py` / `native_toolchain.py`，禁止 `except Exception: pass` 包住预检/暂存/探针。
- 验收：矩阵无遗漏；无“失败但 executed=True”的组合。
- 前置：T1–T9。

## T13 端到端 fixture（真实工具链，opt-in）

**目标**：证明真实 ASan/libFuzzer/证据/复核闭环，不跑 libarchive 全量。

- 新增：`tests/integration/test_native_fuzz_fixture.py`
  - fixture：一个 20 行 C 目标，读取长度字段后故意越界；harness 声明入口签名。
  - 标记 `@pytest.mark.native_toolchain`；无 F2/F4 环境时 skip（不是 pass）。
  - 断言：构建成功、ASan 探针通过、smoke ok、campaign 产生 ≥1 crash、输入 sha256 与 Evidence 一致、`ReplayVerifier` 本地复跑复现同一 `expected_signature`。
  - 断言 `executed=True`、`crashes>=1`、`metadata.run_id` 正确。
- 可选（不进默认门禁）：`tests/integration/test_native_libarchive_smoke.py`
  - 仅在用户显式提供已授权 libarchive 路径与预算时运行；验证 7z/rar5 覆盖计数与 exec/s 记录。
- 验收：真实工具链下无静默失败；跳过原因明确写在测试报告。
- 前置：T1–T12。

## T14 配置样例与迁移说明

**目标**：新 profile/配置可被使用者发现，不泄露密钥。

- 修改：`.env.example`
  - 新增 `VULNAGENT_NATIVE_CLANG`、`VULNAGENT_NATIVE_SDK_ROOT`、`VULNAGENT_NATIVE_RUN_ROOT` 等占位；不含真实路径以外的秘密。
- 修改：`README.md` 的 profile 表（若 Q2=A）
  - 增加 `native` 一行：用途、信任根、与 `research` 的差异、预检命令。
- 验收：文档只描述已实现行为；不把计划写成已完成；不新增其他 md。
- 前置：T10。

## T15 收尾审计（实现完成后）

**目标**：无重复实现、无死代码、无自动回退。

- 检查：
  - 全仓仅一处 `evidence_fingerprint` 实现；native 侧只调用。
  - 无第二个 `_parse_libfuzzer_units`；统计解析只调用既有实现。
  - 无 `research-base:` 字面量新增；native 不引用 `DEFAULT_RESEARCH_IMAGE` 作为执行条件。
  - 无 docker 自动回退分支；无 `except` 吞掉预检错误。
  - 无新增公共 Protocol/DTO；`contracts/` 只允许新增 `ANALYSIS_MODE_NATIVE_FUZZ` 常量。
- 测试：`python -m pytest tests/contracts -q`、`tests/architecture -q`、上述定向测试目录。
- 交付：
  - `git diff --stat`（仅列改动，不 commit）；
  - 每个 G1–G6 对应的测试文件与断言摘要；
  - 删除清单（如有）及删除后测试仍通过的证据；
  - 遗留风险：Q 未决项、未跑的容器验证、未做的 longhaul/Discovery 能力。
