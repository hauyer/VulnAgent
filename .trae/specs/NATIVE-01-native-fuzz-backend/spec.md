# NATIVE-01 原生 Fuzz 后端规格

- 规格编号：NATIVE-01
- 状态：待审阅（仅规格，未实施；未改 `src/`、未跑测试、未 commit）
- 日期：2026-11-03
- 适用范围：Windows 宿主、本机已授权的 libarchive 课程材料；不扩展到公网目标或新 Benchmark 条目
- 上位约束：仓库根 `AGENTS.md` 全部条款，尤其是第 3、6、8、9、10、12、16 节

## 0. 结论摘要

1. 现有 fuzz 执行面不是一个 `KernelBackend`，而是 `FuzzEngine`（公共注入端口）+ `ContainerRunner`（Discovery 内部 docker 命令边界）。新后端只实现既有 `FuzzEngine` 协议，不新增 Protocol。
2. 本轮基线是“原生 campaign 引擎”：显式声明 harness/源码/入口 → 工具链 fail-closed 预检 → 原生 clang 构建（不用 CMake）→ type_origin/smoke 门禁 → 有界 libFuzzer → 统一 Evidence + replay identity。不静默降级、不自动回退 Docker。
3. 最大风险：`libarchive` 是 git checkout，缺 `build/version` 与 `build/cmake/*.cmake`；原生构建必须自带配置头/版本头策略，否则“编译成功”可能只是编译了默认宏，产物能力与真实发布版不一致。
4. 需要拍板的集中在第 13 节 Q1（挂载层级）、Q2（选择机制）、Q4（配置头策略）、Q5（源码快照策略）、Q6（可复现承诺边界）、Q7（fixed 侧验证）。

## 1. 已确认事实（可直接引用）

| 编号 | 事实 | 来源 |
|---|---|---|
| F1 | 更正（2026-11-05 实测）：本机不存在进程层 `docker` 拦截；`docker run` 的 exit 2 来自镜像 ENTRYPOINT `/opt/vatools/kernel_supervisor.py` 只接受 `[-h] [--check]`，命令被当作位置参数即报 `unrecognized arguments`，容器实际已启动并运行。证据 `artifacts/docker_channel_reaudit_2026-11-05/` | 本机复测 2026-11-05 |
| F2 | 宿主 clang 23.1.2、`Target: x86_64-pc-windows-msvc`，位于 `C:\Program Files\LLVM\bin\clang.exe` | 本机探测 2026-11-03 |
| F3 | PATH 上的 `clang` 是 LLVM-MinGW 22.1.8、`Target: x86_64-w64-windows-gnu`；与 F2 不是同一工具链 | 本机探测 2026-11-03 |
| F4 | MSVC 14.44（VS2022 Community）+ Windows SDK `D:\Windows Kits\10`（最高 10.0.26100.0）可用 | 用户实测 + 本机探测 |
| F5 | 宿主缺 `sh`、`sha256sum`、`nmake`；`bash` 仅为 WindowsApps 的 WSL 占位；`cmake`、`llvm-ar` 存在 | 本机探测 2026-11-03 |
| F6 | libarchive 3.9.0dev 全量 134 个 `.c` 直编静态库成功；7z/RAR5 目标各 18/25 个 `__asan` 引用 | 用户实测 |
| F7 | 原生 libFuzzer 已实跑：7z ≈1700 exec/s、cov 739；rar5 cov 476 | 用户实测 |
| F8 | 故意越界程序可触发真实 `heap-buffer-overflow` | 用户实测 |
| F9 | 源码是 git checkout，缺 `build/version` 与 `build/cmake/*.cmake`；CMake 在中文路径会 `0xC0000409` 崩溃 | 用户实测 |
| F10 | ASan DLL 不随 exe 时静默 `0xC0000135`（STATUS_DLL_NOT_FOUND） | 用户实测 + 代码核对 `sandbox/compiler.py:253-278` |

## 2. 现状代码边界（决定性事实）

### 2.1 四个既有边界

| 边界 | 定义 | 方法 / 返回 | 真实用途 | 是否本轮实现面 |
|---|---|---|---|---|
| `KernelBackend` | `harness/backend.py:29-42` | `async start(task_id, workspace_root, image) -> str`；`async exec_python(code, timeout) -> KernelObservation`；`async exec_shell(command, timeout, cwd) -> KernelObservation`；`async close(reason) -> KernelObservation` | ResearchKernel 的持久 shell/Python 运输；docker 实现见 `harness/backends/wsl_docker.py:61-262` | **否** |
| `ContainerRunner` | `automation/episode_runner.py:858-865` | `run_shell(inner_cmd, timeout_s) -> ExecResult`；`list_crash_files(timeout_s) -> list[str]`；`read_file(path, timeout_s) -> str`；可选导出协议 `868-888` | `AutomationDiscoveryEngine` 与 `ProjectReplayVerifier` 的 docker 命令边界 | **否（本轮）** |
| `FuzzEngine` | `contracts/fuzz.py:31-32` | `async run(FuzzRequest) -> FuzzResult` | `FuzzAgent` 的唯一公共注入端口；`agents/fuzz_agent.py:47-48` | **是** |
| `RealLibFuzzerEngine` | `fuzz/libfuzzer.py` | 同为 `FuzzEngine` | 已能在宿主跑 libFuzzer，但只接受“已编译好的 binary” | 复用，不重写 |

`FuzzRequest` 字段：`task_id / target_id / target_path / authorized / time_budget_seconds / metadata`（`contracts/fuzz.py:14-20`）。
`FuzzResult` 字段：`task_id / target_id / executed / crashes / coverage / evidence / metadata`（`contracts/fuzz.py:22-29`）。

### 2.2 边界结论

- **B1** 不在 `KernelBackend` 上增加 fuzz 方法。它没有 build、campaign、coverage、crash 语义；`exec_shell` 依赖 POSIX `sh -c`（`wsl_docker.py:247-250`），而宿主 `sh` 缺失（F5）。
- **B2** 不把本轮工作做成 `NativeHostRunner(ContainerRunner)`。Discovery 的执行面是 docker+POSIX 命令方言：`/workspace`、`sh`、`sha256sum`、`test -x`、`find`、`awk`、`xargs`、`llvm-profdata`、`llvm-cov` 等（见 `episode_runner.py:186-300`、`2740-2990` 的 smoke/pilot/coverage 段）。在 F5 环境里要等价复现，需要一套宿主 POSIX userland；本轮不得下载安装，因此不可落地。
- **B3** 新后端只新增一个 `FuzzEngine` 实现 `NativeCampaignEngine`，返回既有 `FuzzResult` 与 `Evidence`，不新增 DTO、不新增 Protocol、不改 `contracts/`。
- **B4** 复用 `RealLibFuzzerEngine` 的进程执行与统计解析；缺口在编译前/编译后：工具链预检、原生构建、ASan 运行时断言、type_origin 门禁、身份与 Evidence 绑定。
- **B5** 验证侧不需要容器：`VerificationAgent` 在 candidate 无 `project_replay` 时回退 `ReplayBackedVerifier → ReplayVerifier`（`verification/project_replay.py:558,595-601`），`ReplayVerifier` 用宿主 `clang` + `sandbox` 本地编译复跑（`verification/replay_verifier.py:56,741`）。因此原生候选可进入既有 verification，但必须携带 `replay_context`。

### 2.3 与 `harness/images.py` 的关系

`DEFAULT_RESEARCH_IMAGE` / `require_image_available` 是 docker 通道专用（`harness/images.py:35,77-141`）。原生后端：
- 不调用 `require_image_available`，不读取 `target.metadata["image"]` 作为执行条件；
- 若 Task 显式给了 `image`，在 `native_run_identity.json` 中记为 `image: "not_applicable"` 并写入 `limitations`，不得静默忽略而不记录。

## 3. 目标与非目标

### 3.1 必须达成

| 编号 | 要求 | 对应用户条目 |
|---|---|---|
| G1 | 接口对齐：只实现既有 `FuzzEngine`，返回既有 `FuzzResult`/`Evidence`；不新增第二套 backend 协议 | 1 |
| G2 | fail-closed：无 clang / 无 msvc target / 无 SDK / 无 ASan runtime / ASan 不生效 → 启动阶段明确拒绝，给出可执行修复提示 | 2 |
| G3 | 证据一致性：崩溃输出过 `harness_validity` 的 `type_origin` 门禁；`run_id / checkpoint_identity / evidence_id` 链完整；可被 `verification/` 消费 | 3 |
| G4 | 身份可复现：记录编译器版本、libarchive commit、flags、ASan runtime 版本/哈希、exec/s、覆盖计数、输入 sha256；同配置重跑身份逐字段一致 | 4 |
| G5 | 隔离：所有产物只落 `artifacts/`（`DEFAULT_IGNORE_DIRS` 内），不写 `code_tree_hash` 覆盖范围、不改 target 树 | 5 |
| G6 | 与 Docker 并列、显式选择、绝不自动回退；报告记录执行后端 | 6 |

### 3.2 非目标（本轮明确不做）

- 不做 Discovery 的完全平替：不实现假设生成、ProgramIndex 全覆盖排序、focused-format 预执行推理、longhaul 分块续跑。
- 不做 harness 自动生成：harness 源码、入口签名、源码清单由调用方显式声明（可由既有 `harness_gen`/ProgramIndex 生产，但不在本规格内实现）。
- 不做 CMake 构建；不依赖 `build/cmake/*.cmake`。
- 不做容器、`ContainerRunner`、`ProjectReplayVerifier` 改造。
- 不做自动回退、不做“工具链缺失时用 PATH 上的 MinGW clang 凑合跑”。
- 不改 `verification/` 判定逻辑、不改授权边界、不改 `.env`、不做 git 写操作。

## 4. 架构

### 4.1 组件与数据流

```text
FuzzAgent (既有)
  └─ NativeCampaignEngine(FuzzEngine)          # 新增，唯一新增协议实现
       ├─ NativeToolchainProbe                  # 新增：clang/SDK/ASan/libFuzzer 真实性预检
       ├─ NativeCampaignSpecLoader              # 新增：读取/校验 FuzzRequest.metadata["native_campaign"]
       ├─ NativeSourceSnapshot                  # 新增：源码快照 + source_snapshot_id
       ├─ NativeBuildDriver                     # 新增：逐 TU 编译 → 静态库 → 链接 harness
       ├─ static_harness_validity / classify_smoke / attribute_crash   # 既有，必须调用
       ├─ RealLibFuzzerEngine / 既有统计解析     # 复用
       └─ Evidence + replay_context             # 复用既有 store / replay_job_builder
  └─ VerificationAgent (既有)
       └─ ProjectReplayVerifier → 无 project_replay → ReplayVerifier（宿主本地）
```

### 4.2 `NativeCampaignEngine` 契约

实现 `FuzzEngine` 的 `async run(FuzzRequest) -> FuzzResult`。除此之外提供（均为既有 adapter 约定，不新增公共 DTO）：

| 能力 | 签名/属性 | 语义 |
|---|---|---|
| 取消 | `cancel_task(task_id: str) -> bool` | 只终止本引擎为该 task 启动的进程树；返回是否找到活动进程 |
| 恢复 | **不实现** `recover_interrupted_task_resources`，也**不声明** `resource_recovery_contract="no-external-resources/1"` | `FuzzAgent` 默认返回 `unavailable`（`agents/fuzz_agent.py:78-82`）；不伪装“无外部资源” |
| 长跑 | **不实现** `can_safely_resume_completed_longhaul_campaign` | 相关路由 fail-closed 拒绝（`fuzz_agent.py:108-139`） |
| checkpoint | `checkpoint_identity() -> dict[str, object]` | 只含执行配置（工具链指纹、构建计划指纹、flags、seed、预算、run root 语义），不含 exec/s、cov、crash 等运行结果；可规范 JSON 序列化、无密钥 |
| 瞬态字段 | `__checkpoint_transient_fields__` 声明 `Popen` 句柄、锁、线程池等 | 遵守 `core/checkpoint.py:243-258` 的 `_material` 规则，避免 `component_fingerprint.complete=False` |

`run` 必须始终返回 `FuzzResult`（不因预检失败抛异常给 Agent）；同时启动阶段（profile/CLI/API）另行抛 `NativeToolchainUnavailable` 提前拒绝。两层都 fail-closed。

返回值语义：

| 字段 | 成功 | 失败/拒绝 |
|---|---|---|
| `executed` | `True`，且至少 1 个 seed 真正进入目标 | `False`；不得把“程序启动失败”记为 `True` |
| `crashes` | 去重后的 crash 数（按 `stack_signature`） | `0`，且 `metadata.reason_code` 非空 |
| `coverage` | libFuzzer `cov`；缺失写 `null` 并在 `metadata.metrics_complete=False` | `null`，不得写 0 冒充 |
| `evidence` | 至少含 stage/build/smoke/crash 证据 | 至少含 1 条失败 stage 证据 |
| `metadata.run_id` | `request.metadata["task_run_id"]`（20 hex） | 同左；缺失即 `native_run_id_missing` |
| `metadata.failed` | `False` 或缺省 | `True` |
| `metadata.reason` / `reason_code` | 无 | 人类可读原因 + 稳定代码（见第 5 节） |
| `metadata.crash_candidates` | 描述符列表（见 6.3） | 空列表或缺省 |

### 4.3 输入 `native_campaign` 契约

`FuzzRequest.metadata["native_campaign"]`，schema 字符串 `native-campaign-spec/1`。生产者：任务准入/构建准备阶段或课程复测脚本；消费者：`NativeCampaignEngine`。缺失或非法 → `native_spec_invalid:<field>`，不执行任何编译/运行。

| 键 | 必填 | 语义 | 缺失处理 |
|---|---|---|---|
| `source_root` | 是 | 目标源码根；必须是绝对路径，且等于 `FuzzRequest.target_path` 或位于其下 | 失败关闭 |
| `source_files` | 是 | 参与编译的 `.c` 相对路径列表；不得含 `..` | 失败关闭 |
| `include_dirs` | 否 | 相对 `source_root` 的 include 目录 | 空 |
| `defines` | 否 | 宏字典 | 空 |
| `compiler_flags` | 否 | 追加 flags；不得覆盖强制 flags（见 4.5） | 空 |
| `harness.dir` / `harness.files` / `harness.entry` | 是 | harness 目录、文件列表、入口 `.c`（含 `LLVMFuzzerTestOneInput`） | 失败关闭 |
| `entry_functions` | 是 | `[{"name": "...", "signature": "...", "returns_void": false}]`；喂给 `static_harness_validity` | 失败关闭（否则 type_origin 必为 invalid/unknown） |
| `binary_name` | 是 | 产物名（`.exe`） | 失败关闭 |
| `mode` | 是 | `fixed_runs` 或 `time_bounded` | 失败关闭 |
| `runs` / `max_total_time_s` | 条件 | `fixed_runs` 必填 `runs`；`time_bounded` 必填 `max_total_time_s` | 失败关闭 |
| `seed` | 是 | 整数，写入 libFuzzer `-seed=` | 失败关闭 |
| `max_len` | 否 | 写入 `-max_len=` | 空 |
| `workers` | 否 | 固定 `1`；其他值拒绝 | 失败关闭 |
| `seed_corpus` | 否 | 绝对路径列表，必须只读；拷入 run root 后使用 | 空 |
| `format` | 否 | `7z` / `rar5` / `generic`，仅用于报告与种子选择 | `generic` |
| `fixed_sources` / `fixed_commit` | 否 | 交给 verification 的修复侧；缺失不阻止发现，只限制 CONFIRMED | 记录 null + limitation |
| `source_commit` | 否 | libarchive commit；缺省必须写 `null` + limitation，不得编造 | 记录 null |

路径安全规则：所有声明路径必须在 `source_root` 内或 `artifacts/` 内；拒绝 `..`、盘符越界、symlink 指向外部（解析后比较）。违反 → `native_spec_path_escape`。

`FuzzRequest.target_path` 在本后端语义为**源码根目录**（`FuzzAgent` 传 `task.target.path`，`agents/fuzz_agent.py:391`），不是已编译 binary；`source_root` 必须与它相等。`prebuilt_binary` 模式（Q9）另行声明 `binary_path`，不得复用 `target_path` 冒充。

`source_commit` 解析顺序：spec 显式值 → `git -C <source_root> rev-parse HEAD`（只读）→ `null`。不得联网查询。

### 4.4 工具链预检（fail-closed 的核心）

预检对象与顺序：

1. **显式定位 clang**：优先 `Settings.native_clang_path`，其次 `C:\Program Files\LLVM\bin\clang.exe` 等白名单；**不得**直接取 PATH 第一项（F3 会拿到 MinGW）。
2. **版本与目标**：解析 `clang --version` 与 `clang -print-target-triple`；必须为 `x86_64-pc-windows-msvc`。`windows-gnu` → `clang_target_not_msvc`，不得继续。
3. **SDK/MSVC**：确认 `WindowsSdkDir` 或 `D:\Windows Kits\10` 有效版本目录、MSVC toolset 目录存在；缺失 → `sdk_missing` / `msvc_toolset_missing`。
4. **ASan 运行时**：用 `clang -print-runtime-dir` 解析目录，必须找到 `clang_rt.asan_dynamic-x86_64.dll`；不采用硬编码 `lib/clang/23/...`（现有 `compiler.py:266-278` 的做法）。缺失 → `asan_runtime_missing`。
5. **ASan 真实性探针**：在 run root 内编译并运行一个自写的故意越界小程序（内部探针，不是目标执行）；stderr 必须出现 `AddressSanitizer: heap-buffer-overflow`。没有该标记 → `asan_not_effective`，即使退出码为 0 也拒绝。
6. **libFuzzer 可用性**：探针带 `-fsanitize=fuzzer,address` 能链接并运行 `-runs=0`；失败 → `libfuzzer_unavailable`。
7. **DLL 加载验证**：若探针退出码为 `0xC0000135` 或输出为空且无 sanitizer 标记 → `asan_runtime_load_failed`，不得解释为“无崩溃”。

缓存：预检结果按 `sha256(clang.exe) + sha256(asan dll) + target triple + sdk version` 写入 `artifacts/native_fuzz/_toolchain/<fingerprint>.json`。缓存命中前重新核对上述文件哈希；任一变化则重跑。禁止只用时间 TTL 判定有效。

### 4.5 原生构建（不用 CMake）

- 逐 TU 编译：`clang -c <flags> <file.c> -o <run_root>/build/obj/<n>.o`；避免 134 个绝对路径一次性塞进命令行触发 Windows argv 长度限制；所有命令写入 `build/commands.json`。
- 静态库：按目标格式二选一并由预检确认——msvc 目标用 `llvm-lib /out:<run_root>/build/<target>.lib`，或 GNU archive 用 `llvm-ar rcs <run_root>/build/<target>.a`；不得假设 `.a` 一定被 msvc 链接器接受。
- 链接：`clang -fsanitize=fuzzer,address <强制 flags> <lib> <harness.c> -o <run_root>/build/<binary_name>`。
- 强制 flags（不可被 `compiler_flags` 覆盖）：`-fsanitize=fuzzer,address`、`-g`、`-O0`、`-fno-omit-frame-pointer`。理由：现有 `compile_fuzz_target` 默认 `-O1`（`sandbox/compiler.py:171`），而 `compile_libfuzzer_target` 文档已注明 `-O1` 可能把越界检查优化掉（同文件 `84-96`）；ASan 有效性必须由 4.4 探针与构建后检查共同证明。
- 构建后检查：产物存在；`strings`/二进制中存在 `__asan_` 引用；`clang_rt.asan_dynamic-x86_64.dll` 已复制到 exe 同目录；记录 exe sha256、lib sha256、编译日志 sha256。
- 失败分类：编译非零 → `native_build_failed`；`0xC0000409` / 中文路径相关崩溃 → `native_build_path_unsupported`；`0xC0000135` → `asan_runtime_load_failed`；产物缺失 → `native_build_no_binary`。
- 配置头/版本头：**待 Q4 决策**；在决策前不得把“未定义 `HAVE_CONFIG_H` 的默认编译”当成真实发布构建。若选择生成最小 `config.h`，必须把生成内容与来源写进 `build_manifest` 并纳入身份指纹。

### 4.6 Campaign 执行

- 复用 `fuzz/libfuzzer.py:71-121` 的 `parse_libfuzzer_output` 解析 sanitizer kind/signature/artifact/cov/runs；`execs_per_sec`、`ft`、`initial_ft` 在同一模块扩展解析（禁止复制第二份解析器）。
- **不直接复用** `RealLibFuzzerEngine.run` 的证据与描述符生成：其 `source="real_libfuzzer_engine"`、`crashes=1`（只取最新 artifact，`libfuzzer.py:244-307`）且无 `type_origin`/`replay_context`，与本契约不一致。执行仍走同一个 `SandboxManager.execute` 端口。
- 参数：`-artifact_prefix=<run_root>/crashes/`、`-seed=<seed>`、`-max_len=<max_len>`、`-timeout=5`；`fixed_runs` 用 `-runs=`，`time_bounded` 用 `-max_total_time=`，且必须 `min(声明预算, request.time_budget_seconds)`。
- 多崩溃：使用 `-ignore_crashes=1` 收集多个 artifact，按 `(sanitizer_kind, stack_hash)` 去重；每个唯一 artifact 必须在同一 binary 上独立 replay 一次，replay 不复现 → 不创建描述符，记 `native_crash_not_reproduced`。
- 并发：固定单进程（`-workers=1` 语义），不传 `-jobs`，不并行跑多个 campaign。
- 环境：`ASAN_OPTIONS` 必须显式包含 `halt_on_error=1`、`abort_on_error=1`（或既有项目使用的等价安全值），并写入身份；`UBSAN_OPTIONS` 沿用项目既有值。
- 资源限制：通过既有 `sandbox` 端口设置时间/内存/PID/输出上限；不得裸 `subprocess.run` 无上限。
- 终态判定：有 sanitizer crash → 逐 crash 走 4.7；无 crash 但统计缺失 → `coverage=None` + `stats_complete=False`，不得写 0；`cov=0` 是真实值，必须与“缺失”区分；进程非零且无 sanitizer 标记 → `target_launch_failed` 或 `sanitizer_runtime_failed`，不得当作“未发现漏洞”。

### 4.7 崩溃归因与有效性门禁（不得绕过）

每次崩溃依次调用既有函数（`automation/harness_validity.py`）：

1. `static_harness_validity(harness_text, known_entries=..., non_void_entries=..., entry_signatures=...)`（`:657-721`）
2. `classify_smoke(smoke_log, executed_units=..., exit_code=...)`（`:745-773`）
3. `attribute_crash(crash_log=..., validity=..., smoke=...)`（`:776-814`）

映射（与仓库既有三态一致）：

| `type_origin` / 归因 | 候选处理 | Evidence 的 `harness_validity` |
|---|---|---|
| `confused` → `harness_invalid` | **不创建候选**；只记录拒绝原因 | `validity=invalid`，`validity_source=static_gate` |
| `undetermined` → `precondition_unknown` | 允许描述符，但只作为待复核候选 | `validity=unknown`，`reasons` 原样保留 |
| `clean` + `target_fault` | 允许描述符 | `validity=valid` 仅在 `preconditions_ok` 且 `input_reached_entry` 为真时 |
| `clean` + `smoke_crash_on_seed` → `precondition_unknown` | 允许描述符，不判无效 | `validity=unknown` |
| 无法计算（缺 harness 文本/入口） | 不创建候选 | 显式 `unknown` + 原因，禁止默认 valid |

禁止：
- 跳过 `static_harness_validity` 直接凭 ASan 栈创建候选；
- 把 `undetermined` 写成 `valid`；
- 把 `harness_invalid` 崩溃写成目标漏洞；
- 用模型/报告升级状态（状态权限仍在 `VerificationAgent`）。

### 4.8 Evidence 与 verification 交接

证据类型（复用 `contracts/evidence.py:8-25`）：

| 阶段 | `EvidenceType` | `source` | 关键 `data` |
|---|---|---|---|
| 工具链预检 | `TOOL_RESULT` | `native.fuzz` | `run_identity`、`toolchain`、`probe_log_sha256`、`pass/fail` |
| 构建 | `TOOL_RESULT` | `native.fuzz` | `build_manifest`、`commands_sha256`、`binary_sha256`、`stderr_sha256` |
| smoke | `RUNTIME_TRACE` | `native.fuzz` | `smoke`、`executed_units`、`exit_code` |
| 输入 | `FUZZ_INPUT` | `native.fuzz` | `sha256`、`size`、`path`、`run_identity` |
| 崩溃 | `CRASH_LOG` / `SANITIZER_OUTPUT` | `native.fuzz` | `signature`、`stack`、`harness_validity`、`type_origin`、`replay_context` |
| 覆盖率/吞吐 | `COVERAGE` | `native.fuzz` | `cov`、`ft`、`execs_per_sec`、`stats_complete` |

`Evidence` 没有 `run_id` 字段（`contracts/evidence.py:27-37`），因此身份一律写入 `data["run_identity"]`，不得改公共契约。

`Evidence.created_by="native_campaign"`；`Evidence.reliability` 沿用 Discovery 既有分档（crash/input 0.8、stage 0.7，`discovery.py:3658,4492,15965`）。`harness_invalid` 崩溃的 Evidence 仍可保存用于审计，但不得携带高 reliability 或进入候选。

`replay_context`：
- 用既有 `verification/replay_job_builder.build_replay_job`（`replay_job_builder.py:103-137`）构造，传入真实 `vuln_sources`、`harness_dir`、`harness_files`（builder 自行计算 sha）、`build_id`、`build_binary_sha256`、`build_harness_sha256`、`build_log_sha256`、`build_command`、`source_snapshot_id`、`discovery_run_id=run_id`、`input_path`、`expected_signature`、`expected_location`。`input_sha256` 由 builder 从磁盘计算，不手工传入。
- `harness_version` 默认 `-1` 会走 legacy promoted-view 绑定；native 无 promoted view，应传显式快照版本或确认 `ReplayVerifier` 的等价路径（待确认，见 Q7）。
- **不得**写入 `project_replay` 键（那会触发容器 ProjectReplayVerifier）；保持回退到本地 `ReplayVerifier`（B5）。
- 缺 `fixed_sources` 时，`replay_context` 仍可建立；verification 只能得到“故障已复现、修复未验证”的结论，不得 CONFIRMED。这是真实语义，不是缺陷。

### 4.9 身份记录

每次 run 写 `<run_root>/native_run_identity.json`，schema `native-run-identity/1`：

```text
run_id, task_id, target_id
backend: "native-host/1"
toolchain: {clang_path, clang_version, target_triple, clang_sha256, sdk_root, sdk_version, msvc_toolset}
asan: {runtime_dir, dll_path, dll_sha256, staged_path, probe_passed, probe_log_sha256}
libfuzzer: {support, driver_flag_present}
source: {source_root, source_snapshot_id, source_commit|null, source_file_count, source_manifest_sha256}
build: {plan_fingerprint, forced_flags, extra_flags, defs, binary_sha256, lib_sha256, log_sha256, commands_sha256}
campaign: {mode, runs|max_total_time_s, seed, max_len, workers, seed_corpus_sha256, asan_options}
result: {execs, execs_per_sec, cov, ft, initial_ft, stats_complete, crash_count}
inputs: [{path, sha256, size}]   # 每个 crash 输入
limitations: [...]               # 例如 source_commit_missing / image_not_applicable / metrics_incomplete
config_fingerprint               # 只覆盖 toolchain+build+campaign
result_fingerprint               # 覆盖 result+inputs
```

`checkpoint_identity()` 返回 `config` 部分与 `config_fingerprint`；运行结果字段不进入 checkpoint 身份，避免“发现更多 crash 导致续跑被拒”。

### 4.10 隔离与产物布局

```text
artifacts/native_fuzz/
  _toolchain/<fingerprint>.json
  <run_id>/
    native_run_identity.json
    src/                 # 源码快照（不写回 target）
    harness/             # harness 快照
    build/               # obj/、lib、exe、asan dll、commands.json、build.log
    corpus/              # seed 副本 + 工作语料
    crashes/             # libFuzzer 原始 crash 输入
    logs/                # campaign stdio、final stats
    evidence/            # 只读证据副本（可选）
```

- `artifacts`、`build` 已在 `research/content_manifest.py:49-66` 的 `DEFAULT_IGNORE_DIRS` 中；`code_tree_hash` 取 `build_content_manifest(仓库根)`（`core/checkpoint.py:1276-1284`）。
- 禁止写入 target 树（`target_tree_hash` 来源，`checkpoint.py:1300`）；source snapshot 先拷后编（Q5）。
- 验证方式：运行前后对仓库根调用 `build_content_manifest`，断言 `tree_hash` 不变；对 `target.path` 单独做 manifest 前后比对；列出运行后新增未跟踪文件，必须全部位于 `artifacts/native_fuzz/`。

### 4.11 与 Docker 后端并列、绝不自动回退

| 执行后端 | 引擎 | 证据信任根 | 选择方式 |
|---|---|---|---|
| `docker` | `AutomationDiscoveryEngine` + `SubprocessDockerRunner` | 镜像引用/摘要 + 容器隔离 | 既有 `research` profile |
| `native_host` | `NativeCampaignEngine` + 宿主 clang | 工具链指纹 + 编译 flags + 源码快照 | 新 profile 或显式配置（Q2） |

不回退理由：
1. 两条通道的取证可信度不同：镜像摘要与宿主工具链指纹不可互替；
2. 自动回退会把“docker 不可用”静默改写成“宿主发现”，报告口径被污染；
3. 资源限制语义不同（容器 cgroups vs 宿主 Job Object），预算不可平移；
4. 报告与 Evidence 必须写明 `execution_backend`，审阅者才能判断可信度。

显式选择失败时：启动阶段抛 `NativeToolchainUnavailable` / `DockerBackendUnavailable`；CLI 非零退出并打印修复步骤；API 返回结构化错误；不创建 Task。禁止在 `run()` 内 catch 后切换另一后端。

执行后端不新增 Task metadata 键：复用 `execution_profile`（`core/orchestrator.py:75,92,173,739`；已列入 `_VOLATILE_TASK_METADATA_FIELDS`，`checkpoint.py:79-82`）。native profile 写入 `execution_profile="native"`，报告与 Ledger 按该值判定来源；不得在 checkpoint 身份生成后再补写 metadata。

## 5. Fail-closed 矩阵

| 条件 | 检测 | `reason_code` | 行为 | 修复提示（必须可执行） |
|---|---|---|---|---|
| 未授权 | `request.authorized is not True` | `native_authorization_missing` | 不启动任何进程 | 在 target metadata 设 `fuzz_authorized=true` 并确认授权 |
| 无 clang | 显式路径与白名单均无 | `clang_missing` | 启动拒绝 | 安装 LLVM 或设 `native_clang_path`/`VULNAGENT_NATIVE_CLANG` |
| clang 非 msvc | `-print-target-triple` ≠ msvc | `clang_target_not_msvc` | 启动拒绝 | 指定 F2 路径；不要使用 PATH 上的 MinGW |
| 无 SDK | SDK 版本目录缺失 | `sdk_missing` | 启动拒绝 | 安装 Windows SDK 或设 `native_sdk_root` |
| 无 MSVC toolset | toolset 目录缺失 | `msvc_toolset_missing` | 启动拒绝 | 安装 VS Build Tools |
| SDK 版本不匹配 | clang 要求的版本不存在 | `sdk_version_mismatch` | 启动拒绝 | 安装对应 SDK 版本 |
| 无 ASan DLL | runtime dir 无 `clang_rt.asan_dynamic-x86_64.dll` | `asan_runtime_missing` | 启动拒绝 | 重装 LLVM 或指定含 ASan 的工具链 |
| DLL 未加载 | 探针/产物 `0xC0000135` | `asan_runtime_load_failed` | 拒绝；不得当作无崩溃 | 确认 DLL 复制到 exe 同目录并在 PATH |
| ASan 不生效 | 探针无 `heap-buffer-overflow` | `asan_not_effective` | 拒绝；不得“跑起来了但没开 ASan” | 用 `-O0`、GNU driver、重新预检 |
| libFuzzer 缺失 | 探针链接/运行失败 | `libfuzzer_unavailable` | 启动拒绝 | 换含 fuzzer runtime 的 LLVM |
| 预检缓存失效 | clang/DLL/SDK 哈希变化 | `toolchain_changed` | 重跑预检，不平移旧结果 | 无 |
| 规格非法 | schema/必填/路径检查 | `native_spec_invalid:<field>` / `native_spec_path_escape` | 不编译不运行 | 修正 `native_campaign` |
| 源码快照失败 | 复制/哈希失败 | `source_snapshot_failed` | 停止 | 检查磁盘/权限 |
| 构建失败 | 编译器非零 | `native_build_failed` | 停止，不跑 smoke | 看 `build/build.log` |
| 路径不受支持 | `0xC0000409` 或已知中文路径崩溃 | `native_build_path_unsupported` | 停止 | 将 run root 迁到 ASCII 路径（Q8） |
| 产物缺失 | exe 不存在 | `native_build_no_binary` | 停止 | 看构建日志 |
| ASan 符号缺失 | 二进制无 `__asan_` | `native_build_not_instrumented` | 停止 | 检查 flags 与运行时 |
| smoke 未知 | `classify_smoke` 返回 `unknown` | `native_smoke_unknown` | 不产生目标候选，允许继续 campaign 但 evidence 记 unknown | 检查 seed/exit code |
| 覆盖率缺失 | stats 无 cov/ft | `native_metrics_incomplete` | `coverage=None` + `stats_complete=False` | 检查最终统计输出 |
| 崩溃不可复现 | 同 binary 独立 replay 未复现 | `native_crash_not_reproduced` | 不创建描述符，保留 artifact + 失败 Evidence | 检查 seed/ASAN_OPTIONS/输入完整性 |
| 目标启动失败 | 非零且无 sanitizer 标记 | `target_launch_failed` | 停止 campaign | 检查 ASan DLL/入口/harness |
| 预算耗尽 | 剩余 `time_budget_seconds<=0` | `native_budget_exhausted` | 不启动 | 调大 Task 预算 |
| 取消 | `cancel_task` | `native_cancelled` | 终止进程树；返回已封存证据 | 无 |

补充红线：
- 任何失败都必须有 ≥1 条失败 Evidence 和显式 `reason_code`；
- 不得用 `except Exception: pass` 包住预检、DLL 暂存、ASan 探针；
- 不得把 `0xC0000135`、`0xC0000409`、`0xC0000005` 归类为“无崩溃/零发现”；
- 不得在失败后自动切换 Docker 或 MinGW clang。

## 6. 证据一致性契约

### 6.1 指纹链

- `run_id`：来自 `request.metadata["task_run_id"]`（20 hex），同时写入 `result.metadata["run_id"]`（`FuzzAgent` 恢复校验读取该键，`agents/fuzz_agent.py:266,692`）。
- `checkpoint_identity`：`NativeCampaignEngine.checkpoint_identity()` 的 canonical JSON → sha256；写入每条 stage/crash Evidence 的 `data.run_identity.checkpoint_identity`。
- `evidence_id`：沿用 `utils.ids.new_evidence_id()`；不得手工拼接。
- 去重：只调用既有 `evidence.store.evidence_fingerprint`（`evidence/store.py:12-22`）；不得复制第二份实现。同 ID 不同内容必须由 store 拒绝（`:48-53`）。
- Evidence 不可变：重跑同配置产生相同内容指纹时，store 可返回旧 Evidence；不得覆盖。

### 6.2 `data.run_identity`（每一条 Evidence 必带）

```text
schema: "native-run-identity/1"
run_id, checkpoint_identity, config_fingerprint
backend: "native-host/1"
toolchain_fingerprint
source_snapshot_id
build_plan_fingerprint
seed / mode / runs|max_total_time_s
```

### 6.3 崩溃描述符（`crash_candidates` 元素）

必须满足 `FuzzAgent` 的适配要求（`agents/fuzz_agent.py:458-521`）：

| 键 | 要求 |
|---|---|
| `evidence_ids` | 非空；全部指向本次 `FuzzResult.evidence` 中真实存在的 ID |
| `location` | 可被 `VulnerabilityLocation.model_validate` 接受 |
| `metadata` | JSON 可序列化；含 `replay_context`、`harness_validity`、`type_origin`、`signature`、`input_sha256`、`execs_per_sec`、`cov`、`stats_complete` |
| `vulnerability_id` | 可缺省（Agent 会生成）；若提供必须唯一 |
| `title` / `cwe_id` | 可选；不得由模型升级状态 |

`metadata.harness_validity` 必须是 `normalize_harness_validity` 可识别的 dict；直接用 `HarnessValidity` 的 stage 字段（`validity`、`validity_source`、`reasons`、`type_origin`、`preconditions_ok`、`input_reached_entry`、`build_valid`）。

## 7. 身份与可复现

### 7.1 承诺分层

| 层级 | 承诺 | 证明方式 |
|---|---|---|
| L1 身份可复现 | 同源码快照 + 同 flags + 同 clang + 同 ASan runtime + 同 seed/mode → `config_fingerprint` 逐字节相等 | 两次 `NativeCampaignEngine.checkpoint_identity()` 比较 |
| L2 崩溃可复现 | 同一 crash 输入在同一身份下重放必须复现同一 sanitizer 类别 | `ReplayVerifier` 本地复跑；比对 `expected_signature` |
| L3 发现序列可复现 | **仅** `fixed_runs` + `workers=1` + 固定 seed 承诺；`time_bounded` **不承诺**逐输入一致 | 固定 `-runs` 重跑；比较去重后的 `stack_signature` 集合 |
| L4 二进制字节一致 | **不承诺**（PE 时间戳/链接顺序可致 sha 不同） | 只比较 `config_fingerprint` 与行为，不比较 exe sha |

### 7.2 同名任务重跑

“同名任务”指同一 `Target` + 同一 `native_campaign` + 同一执行配置。重跑必须：
- `config_fingerprint` 相等；
- 若工具链/构建计划/flags/seed 任一变化，必须产生新的 identity，且既有 checkpoint 续跑必须被 `identity_mismatch` 拒绝（沿用 `core/checkpoint.py` 既有机制）；
- 结果统计（exec/s、cov、crash 数）允许波动，但必须真实记录，不得复用旧值。

### 7.3 必须记录的字段

编译器版本（完整 banner）、target triple、clang sha256、SDK 版本、MSVC toolset、ASan DLL 路径与 sha256、libFuzzer 支持证据、强制/附加 flags、defines、源码 commit（缺失写 `null`）、源码快照 id、`exec/s`、`cov`、`ft`、`initial_ft`、`stats_complete`、每个 crash 输入的 sha256/size、`ASAN_OPTIONS`。

## 8. 隔离与验证方式

1. run root 固定为 `artifacts/native_fuzz/<run_id>`；`run_id` 缺失或非 20 hex → `native_run_id_missing`（不落到临时目录）。
2. 源码先快照再编译（Q5）；编译输出、语料、崩溃、日志全部在 run root。
3. 禁止 `clang -o` 指向 target 树；禁止在 target 树内生成 `build/`。
4. 验证脚本/测试必须断言：
   - `build_content_manifest(仓库根)` 的 `tree_hash` 运行前后相等；
   - `build_content_manifest(target.path)` 运行前后相等；
   - 运行后新增未跟踪文件全部位于 `artifacts/native_fuzz/`；
   - `DEFAULT_IGNORE_DIRS` 覆盖 run root（无需改哈希口径）。
5. 取消/超时：终止本 engine 启动的进程树；不删除其他任务 run root；不共享语料目录。

## 9. 测试策略（实现阶段执行，本轮不跑）

| 层 | 范围 | 证明 |
|---|---|---|
| 单元（fake ports） | 工具链预检、spec 校验、构建 argv、失败分类、身份、证据构造 | 每个 fail-closed 分支都有断言；不依赖真实 clang |
| 契约 | `FuzzResult`/`Evidence`/`ReplayJob` 序列化与字段完整性 | 不新增字段、不改公共契约 |
| 架构 | 新 engine 只在 bootstrap 装配；无第二套 Protocol；无自动回退分支 | `tests/architecture/` AST/导入检查 |
| 组合（opt-in 真实工具链） | 小 fixture 目标（故意越界）→ ASan crash → descriptor → `ReplayVerifier` 复现 | 证明端到端，不跑 libarchive 全量 |
| 隔离 | 树哈希、未跟踪文件、target 不变 | 见第 8 节 |

门禁：实现阶段仍只跑定向测试 + `tests/contracts` + `tests/architecture`，不跑全量 pytest，不依赖 docker。

## 10. 风险与缓解

| 风险 | 影响 | 缓解 |
|---|---|---|
| libarchive 配置头缺失 | 编译成功但宏集合与发布版不同，能力/覆盖率失真 | Q4 必须显式决策；`build_manifest` 记录生成方式 |
| 中文路径 | clang 直编可用但工具链子进程可能 `0xC0000409` | 预检在实际 run root 编译探针；Q8 决策 ASCII 根 |
| ASan DLL 静默缺失 | 假“零发现” | 4.4 探针 + 构建后 DLL/符号断言；禁止静默 |
| `-O1` 优化掉检查 | 假阴性 | 强制 `-O0` + 探针 + 构建后符号 |
| 134 TU 命令行过长 | 构建失败 | 逐 TU 编译 + 静态库 + 命令清单 |
| campaign 非确定性 | 无法逐输入复现 | L1/L2 强承诺；L3 仅固定 runs |
| 无 fixed 侧 | 不能 CONFIRMED | 真实返回 UNCERTAIN；报告写 `fix_unvalidated` |
| 进程残留 | 资源泄漏 | `cancel_task` 杀进程树；不声明“无外部资源” |
| 与 Discovery 能力差距 | 报告解释力下降 | 明确非目标；报告标注 `backend=native_host` 与 limitation |
| PATH 上的 MinGW clang | 用错工具链，ASan 行为不同 | 白名单 + triple 校验 + 拒绝 PATH-first |

## 11. 待确认（需要拍板，不替用户选择）

### Q1 挂载层级
- **A：`ContainerRunner` 级替换**。复用 Discovery 全链路（假设、harness、smoke、pilot、覆盖、证据阶段）。
  - 代价：需宿主 POSIX userland（`sh`/`sha256sum`/`find`/`awk`/`xargs`/`llvm-profdata`/`llvm-cov`）；本机 F5 缺项且不得下载，需用户提供现成环境；还需实现 `ExecResult`、导出协议、事务性输出清单、checkpoint、取消。工作量与回归面最大。
- **B：`FuzzEngine` 级新增**（本规格基线）。只替换 fuzz 执行引擎，复用既有 `FuzzResult`/Evidence/Verification。
  - 代价：不获得 Discovery 的假设/覆盖/长跑能力；harness 与入口需显式声明；报告解释力较弱。
- **C：`KernelBackend` 级新增**。不符合 fuzz 语义（无 campaign/crash/coverage），且 `exec_shell` 仍依赖 `sh`。建议排除。

### Q2 选择机制
- **A：新 profile `native`**（`bootstrap.py:118-121` 增加 `SUPPORTED_PROFILES` 与 `build_profile_application` 分支），任务用 `analysis_mode="native_fuzz"` + Supervisor 显式路由 `Fuzz → Verification → Report`。隔离最清晰；代价是要改 Supervisor 路由与 profile 测试。
- **B：`research` profile 内加配置 `fuzz_backend`**。改动少；代价是 research 的 Planner/ExperimentSpec 语义与 native 不匹配，且 recovery 语义会混乱。
- **C：Task metadata 级开关**。最灵活；代价是同一 profile 出现两种信任根，报告与 checkpoint 易混，且用户明确要求 profile/配置显式选择。

### Q3 默认值
- **A：默认保持 `docker`**，native 必须显式开启（不改既有行为）。代价：本机需每次显式指定。
- **B：Windows 宿主默认 `native`**。代价：改变既有默认执行通道与报告口径，需迁移说明。

### Q4 libarchive 配置头策略
- **A：不定义 `HAVE_CONFIG_H`，使用源码默认宏**。代价最小；可能与真实发布构建能力不同，覆盖率解释受限。
- **B：生成最小 `config.h`（显式宏清单）**。可复现、可审计；需要维护宏清单，可能漏特性。
- **C：固化用户已手工验证的 `config.h` 到 artifacts 并纳入身份**。最快复现；但来源需可追溯，换版本需重做。

### Q5 源码快照
- **A：先复制到 run root 再编译**（本规格基线）。保证 target 树不变、快照 id 稳定；代价是磁盘与复制时间。
- **B：原位编译、输出到 run root**。省磁盘；代价是编译器可能在源码目录产生中间文件，污染 `target_tree_hash`，且并发不安全。

### Q6 可复现承诺
- **A：只承诺 L1/L2，L3 仅固定 runs**（本规格基线）。诚实；代价是不能承诺时间预算模式的逐输入一致。
- **B：承诺 L3（时间预算模式也逐输入一致）**。需要单线程、固定时钟/调度；在当前 Windows 环境不可严格保证，风险高。

### Q7 fixed 侧与 CONFIRMED
- **A：本轮只做发现侧；无 fixed 证据时 verification 返回 UNCERTAIN**（本规格基线）。诚实；代价是课程案例可能无法给出 CONFIRMED。同时需确认 native 的 `harness_version` 取值（`-1` legacy promoted-view vs 显式快照版本）与 `ReplayVerifier` 的兼容路径。
- **B：同时实现 native 修复对照构建**。能产出 CONFIRMED；代价是新增 fixed 构建/对照逻辑，超出“fuzz 后端”范围，且需解决 `harness_version` 语义。

### Q8 中文路径
- **A：run root 仍在 `artifacts/`（仓库中文路径下），用预检探针检测并 fail-closed**。满足隔离要求；代价是若 clang 子进程对中文路径不稳定，native 在本机不可用。
- **B：允许配置一个 ASCII 的外部 run root**。稳定；代价是偏离“产物只落 `artifacts/`”，需要显式例外与哈希忽略说明。

### Q9 预编译 binary 快速路径
- **A：支持 `prebuilt_binary` 模式，仅用于复测/重放，身份记录 binary sha256，产物不得作为完整发现证据**。实用；代价是多一条输入路径与证据分级。
- **B：只允许从源码构建**。口径最纯；代价是每次复测都要全量编译。

## 12. 验收口径（实现完成后）

1. 六个 G1-G6 均有对应测试或可复现命令证据。
2. 在缺失 clang / 非 msvc / 无 ASan DLL / ASan 不生效四种注入条件下，启动阶段均非零拒绝，且提示包含修复动作；无任何进程被启动。
3. 故意越界 fixture 能产出 `CRASH_LOG` + `FUZZ_INPUT` + `replay_context`，且 `harness_validity.type_origin` 与静态门禁一致；`confused` 不产生候选。
4. 两次同配置 run 的 `config_fingerprint` 相等；改变 flags/seed/runtime 后不相等。
5. 运行前后仓库根与 target 的 `tree_hash` 不变；新增文件全部位于 `artifacts/native_fuzz/`。
6. 报告/Evidence 中 `execution_backend="native-host/1"` 可见；不存在自动回退 Docker 的代码路径。
7. `tests/contracts`、`tests/architecture`、相关定向单元测试全绿；未跑全量 pytest、未依赖 docker。

## 13. 决策记录（2026-11-03 冻结，不得自行更改）

| 决策 | 最终裁定 |
|---|---|
| Q1 | **B**：只新增 `FuzzEngine` 实现 `NativeCampaignEngine`；不动 `KernelBackend`；不复用/替换 `ContainerRunner` |
| Q2 | **A**：独立 profile + 显式路由（`analysis_mode="native_fuzz"`）；**禁止任何自动回退**，native 不可用时不得悄悄走 docker |
| Q3 | **A**：默认仍是 `docker`，native 必须显式开启；既有行为零变化 |
| Q4 | **C**：固化已验证的 `config.h`（附来源说明与生成依据）；缺失或校验不过即拒绝启动，不退回源码默认宏静默编过 |
| Q5 | **A**：先复制源码快照到 run root 再编译，绝不原位编译 |
| Q6 | **A**：只承诺"身份可复现 + 崩溃可重放"；时间预算模式不承诺逐输入一致，必须写进产物元数据 |
| Q7 | **A**：本轮只做发现侧；无 fixed 证据一律 `UNCERTAIN`，不得暗示"已修复" |
| Q8 | **A**：run root 仍在 `artifacts/`；用预检探针真实检测中文路径；已验证 clang 可在中文路径编译，不得凭 CMake 历史故障默认失败 |
| Q9 | **A**：支持 `prebuilt_binary`，仅限复测/重放，必须记录 binary sha256 |

实现期硬约束（逐条执行）：
1. 工具链钉死绝对路径 `C:\Program Files\LLVM` 的 clang 23.1.2（msvc target），不依赖 PATH（PATH 是 LLVM-MinGW 22.1.8 gnu）；版本、target、SDK 路径全部写进身份记录。
2. ASan 静默失效是最高优先级必拒项：预检必须实跑故意越界探针并看到 `heap-buffer-overflow`；看不到即 fail-closed，绝不只看链接成功或 DLL 存在。
3. `type_origin=confused` 永不产生候选，只记 `validity=invalid`；门禁不得放宽。
4. native 候选不写 `project_replay`，走既有本地 `ReplayVerifier`。
5. 产物只落 `artifacts/`；完成后实测 run root 增删文件前后 `code_tree_hash` 不变，并汇报前后值。
6. 不改 `.env`、不 pull、不下载依赖、不做 git 写操作。

节奏：T1→T12 顺序推进，每个 T 完成即跑定向测试，失败修实现不放宽断言；T13 可跳过；T14 要做；T15 自跑收尾审计。若某步会连带改变既有 docker 路径行为，先停下上报，不得顺手改。
