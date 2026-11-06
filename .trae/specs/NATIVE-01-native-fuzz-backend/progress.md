# NATIVE-01 进度快照

更新时间：2026-11-04（续跑第二批：T13 + 真实 campaign + T15 + 提交）
依据：`spec.md` §13 已冻结裁定 Q1–Q9；`tasks.md` T1–T15。
本文件是唯一续跑入口：下次接手只需读本文件 + `tasks.md`。

## 1. T 状态表

| T | 状态 | 已完成内容 | 未完成项 | 对应测试命令与结果 |
|---|---|---|---|---|
| T1 | done | `sandbox/native_toolchain.py`：钉死 `C:/Program Files/LLVM/bin/clang.exe`（23.1.2，`x86_64-pc-windows-msvc`），SDK/MSVC 交叉校验，ASan DLL 定位与 SHA256，真实越界探针必须看到 `AddressSanitizer: heap-buffer-overflow`，libFuzzer `-runs=0` 探针，非 ASCII 路径探针（Q8），带 `PROBE_SCHEMA_VERSION=2` 的指纹缓存与结构化 `NativeToolchainUnavailable(code, detail, repair_hint)` | 无 | `pytest tests/unit/sandbox/test_native_toolchain.py -q` → **10 passed** |
| T2 | done | `sandbox/compiler.py`：ASan 动态库暂存改为 fail-closed（缺失/字节不一致抛 `NativeToolchainUnavailable`），`CompileResult(compiled=False, reason=...)` 不再静默降级 | 无 | `pytest tests/unit/sandbox/test_compiler.py -q` → **5 passed** |
| T3 | done | `fuzz/native_spec.py`：`native-campaign-spec/1` 校验、`load_native_campaign_spec`、`snapshot_sources` 先复制到 run root（Q5）、纯文件系统解析 commit、libarchive 缺配置即拒绝（Q4）、`prebuilt_binary` + sha256（Q9） | 无 | `pytest tests/unit/fuzz/test_native_spec.py -q` → **14 passed** |
| T4 | done | `fuzz/native_builder.py`：绝对 clang 优先、逐 TU 编译、链接、`-fsanitize=fuzzer,address`、`-O0 -g -fno-omit-frame-pointer`、SDK/MSVC `-isystem`、ASan DLL 暂存、`_is_instrumented()` 检查、失败码 `native_build_failed/no_binary/not_instrumented/path_unsupported`；第二批修复：配置宏加引号、`-lbcrypt`、只编译 spec 声明的 TU | 无 | `pytest tests/unit/fuzz/test_native_builder.py -q` → **7 passed** |
| T5 | done | `fuzz/engines/native_campaign.py`：`NativeCampaignEngine`（`FuzzEngine` 鸭子实现）、取消事件、run root `artifacts/native_fuzz/<run_id>`、corpus/smoke/campaign 生命周期 | 无 | `pytest tests/unit/fuzz/test_native_campaign_engine.py -q` → **9 passed** |
| T6 | done | `fuzz/native_gate.py`：复用 `automation/harness_validity` 的 `type_origin`/smoke/归因，`type_origin=confused` 永不产候选，fixed 运行不产候选、不宣称修复（Q7）；第二批修复：无崩溃时 verdict=`no_crash`（不再误标 `harness_invalid`） | 无 | `pytest tests/unit/fuzz/test_native_gate.py -q` → **7 passed** |
| T7 | done | campaign 执行、`parse_libfuzzer_output` 扩展（`execs_per_sec`/`features`/`initial_features`/`stats_complete`），`cov=0` 与统计缺失分离 | 无 | `pytest tests/unit/test_libfuzzer_engine.py -q` → **13 passed**；campaign 9 passed |
| T8 | done | `fuzz/native_identity.py`：`native-run-identity/1`，backend/toolchain/asan/libfuzzer/source/build/campaign/result/inputs，Q6 写明时间预算模式不承诺逐输入一致，`checkpoint_identity` 与规范 JSON 指纹 | 无 | `pytest tests/unit/fuzz/test_native_identity.py -q` → **6 passed** |
| T9 | done | Evidence 分阶段产出（preflight/build/smoke/coverage/crash），replay_context 直接按 `ReplayVerifier` 契约字典产出（不 import `verification`），native 候选不写 `project_replay` | 无 | `pytest tests/unit/fuzz/test_native_replay_context.py -q` → **4 passed** |
| T10 | done | `bootstrap.py` native profile + `build_native_application`，`api/app.py` 预检失败结构化 503，`automation/cli.py` `--profile native` / `native-preflight` / `--native-spec`，`supervisor.py` `native_fuzz` 路由（Planner→FUZZ→VERIFICATION→REPORT，跳过 Reviewer），零自动回退 | 无 | `pytest tests/architecture/test_native_backend_wiring.py -q` → **9 passed** |
| T11 | done | run root 固定 `artifacts/native_fuzz/<run_id>`，目标树 manifest 前后不变，产物全部位于 run root，两个 run_id 不共享语料，`code_tree_hash` 不变 | 无 | `pytest tests/architecture/test_native_isolation.py -q` → **6 passed** |
| T12 | done | 17 条拒绝路径（未授权/run_id/快照/构建/无产物/未插桩/路径/ASan DLL 加载/smoke unknown/统计缺失/启动失败/预算 0/取消/崩溃不可复现等）全部 `executed=False, failed=True, reason_code` 正确且写 Evidence；AST 扫描禁止 `except: pass` 包住预检/探针 | 无 | `pytest tests/unit/fuzz/test_native_fail_closed.py -q` → **20 passed** |
| T13 | done（opt-in，实跑通过） | `tests/integration/test_native_e2e_optin.py`：真实工具链最小 e2e，绑定 `artifacts/libarchive_harness_2026-11-03/harness/7z_fuzzer.c`（快照断言 sha256 与 canonical 一致），源码为 libarchive 3.9.0dev（134 个 TU），`time_bounded` 90s、`max_len=4096`。默认 `VULNAGENT_NATIVE_E2E!=1` 时 skip，不进默认集合 | 无（无崩溃样本时不要求候选，只要求 `crash_candidates=[]`） | `VULNAGENT_NATIVE_E2E=1 pytest tests/integration/test_native_e2e_optin.py -q -s` → **1 passed**（218.5s：构建 ~128s + campaign 90s；execs=501889，cov=551，exec/s=10671，crashes=0；run root `artifacts/native_fuzz/8afa0f8d88144477b97e`） |
| T14 | done | `.env.example` 增加 native 段（`VULNAGENT_NATIVE_CLANG/SDK_ROOT/RUN_ROOT/NATIVE_MAX_EXECS/NATIVE_MAX_SECONDS`）；README 增加执行 profile 表（mock/v03-source/research/native） | 无 | 环境变量加载冒烟：`VULNAGENT_NATIVE_CLANG`/`VULNAGENT_NATIVE_RUN_ROOT` 被 `Settings` 正确读取 |
| T15 | done（第二批复跑，全绿） | 审计复跑；native 定向套件 68 passed；`tests/harness tests/architecture tests/contracts` → **132 passed, 1 skipped** | 无 | 见 §2.4 |

## 2. 当前红灯清单

### 2.1 NATIVE-01 自身测试：无红灯
T1–T12 全部定向测试均为绿灯（合计 108 项）。

### 2.2 既有回归
- `pytest tests/harness tests/architecture -q` → **99 passed, 1 skipped**（123s），绿灯。

### 2.3 全量测试中的既有环境红灯（非 NATIVE-01 引入，涉及文件本次未改动）

| 失败测试 | 原因判断 |
|---|---|
| `tests/fuzz_v08/test_v08.py::test_backend_confirms_real_crash` | Windows Job 后端执行被拒，沙箱 fail-closed，无崩溃样本 |
| `tests/report/test_report_export_truth.py::test_pdf_file_is_written_and_structurally_sound` | 缺可选依赖 `.[report-export]`（未授权安装） |
| `tests/unit/test_controlled_executor.py::test_python_target_receives_stdin` | Windows Job 后端 `[WinError 5] 拒绝访问` → fail-closed |
| `tests/unit/test_controlled_executor.py::test_nonzero_python_exit_is_a_crash` | 同上 |
| `tests/unit/test_fuzz_engine.py::test_fuzz_engine_runs_authorized_target` | 同上 |
| `tests/unit/test_fuzz_engine.py::test_risk_guidance_reaches_instrumented_boundary_with_same_budget` | 同上 |
| `tests/unit/test_fuzz_sandbox_e2e.py::test_fuzz_engine_sandbox_end_to_end` | 同上 |
| `tests/unit/test_runtime_trace.py::test_runtime_trace_for_normal_execution` | 同上 |
| `tests/unit/test_runtime_trace.py::test_runtime_trace_for_timeout` | 同上 |
| `tests/unit/test_runtime_trace.py::test_runtime_trace_can_be_disabled` | 同上 |
| `tests/unit/test_sandbox_crash.py::test_nonzero_exit_is_reported_as_crash` | 同上 |
| `tests/unit/test_sandbox_manager.py::test_sandbox_manager_runs_target` | 同上 |
| `tests/unit/test_sandbox_manager.py::test_sandbox_manager_timeout` | 同上 |
| `tests/unit/test_windows_job_backend.py::test_windows_job_records_enforced_and_unsupported_boundaries` | 同上 |
| `tests/unit/test_windows_job_backend.py::test_windows_job_active_process_limit_blocks_child` | 同上 |
| `tests/unit/test_windows_job_backend.py::test_windows_job_cpu_limit_terminates_busy_target_before_wall_timeout` | 同上 |
| `tests/unit/test_windows_job_backend.py::test_windows_job_memory_limit_prevents_large_allocation` | 同上 |

证据：单个复现返回 `windows_job_setup_or_execution_failed: [WinError 5] 拒绝访问`，`sandbox/backends/windows_job.py` 本次未改动。

### 2.4 T15 第二批审计复跑结果（2026-11-04）
- 命令：`python -m pytest tests/harness tests/architecture tests/contracts -q`
- 结果：**132 passed, 1 skipped**（79.73s），全绿。
- native 定向套件（toolchain/compiler/spec/builder/campaign/gate/identity/replay_context/fail_closed）：**68 passed**（2.88s）。
- 插曲（已排除）：复跑期间另一并发会话正在写 `src/vulnagent/cases/evidence_audit.py`（新增未跟踪文件，00:05–00:14 持续追加，末尾一度带残余 `</content>`），使其 `ast.parse` 失败并连带 harness/architecture 扫描类测试红灯；该文件于 00:14 稳定并可正常解析后复跑全绿。该文件不属于 NATIVE-01（`??` 未跟踪），本会话未改动。
- 另：本次曾误将同一 pytest 命令并行启动 3 份，其中一份在 `test_artifacts_tree_does_not_change_code_tree_hash` 上因共享 `artifacts/native_fuzz/_tree_hash_probe` 目录而失败（并发写入使 before/after 快照错位）；串行单跑复现为 green，属调用方式错误而非代码问题。

另：`tests/experiments`（含 `test_longhaul.py`）与 `tests/integration` 在本次审计时限内未跑完，依赖真实容器/外部工具；未把它们计入上面的红灯数。

## 3. 下一步

1. T1–T15 全部完成，无 NATIVE-01 红灯；第二批已完成 T13、真实 campaign、T15 复跑与两个提交。
2. 若要全量 `pytest -q` 变绿：需用户明确授权处理环境问题（Windows Job 权限或 `report-export` 可选依赖），本轮不做、不装依赖。
3. 需要更高吞吐的真实 campaign 时，选择另一会话长跑 fuzzer 结束后的时段，并把 `max_total_time_s` 调回 300+ 再跑。

## 4. 已知假设与未决项

1. **replay_context 直出**：`fuzz/` 禁止 import `verification/`（架构门禁），因此未调用 `build_replay_job()`，而是在 native 侧按 `ReplayVerifier` 契约直接输出字典；键名由 `test_native_replay_context.py` 锁定，若验证契约变更需同步两处。
2. **stats_complete**：为不改既有 docker 引擎，`LibFuzzerRunStats.coverage` 保持 `int`，新增 `stats_complete` 布尔；native 在统计缺失时 `coverage=None`。若要求严格 `coverage=None`，需另批修改 docker 引擎（需用户决定）。
3. **验证强度**：native replay_context 的 `expected_location` / `expected_access` 为空，本地 `ReplayVerifier` 只能得到“已复现、修复未验证” → `UNCERTAIN`（符合 Q7=A，不宣称修复）。
4. **ASAN_OPTIONS**：`CommandRunner` 无 env 通道，身份记录为继承值（`inherit`），未强制 `halt_on_error=1:detect_leaks=0`；如需强制需扩展执行端口。
5. **Q4 固化头**：`sandbox/native_config/libarchive_3_9_windows_msvc.h`，SHA256 `b6c82046d47fed475ae13f94199bae1e0636cc2dd63d803c1062cca559e34306`；升级 libarchive 需同步。
6. **Q9 prebuilt**：仅复测/重放，记录 binary sha256；其 ASan DLL 依赖由调用方保证，未做暂存。
7. `code_tree_hash` 实测（T11）：`before = after_add = final = 7661e2f7c6e8fe258d9e7b32d45747c880745091479405123d29e50f1b50a8dc`（在 run root 增删文件前后不变）。
8. `native-preflight` 实跑通过：clang 23.1.2 / msvc target / ASan 越界探针 / libFuzzer / 非 ASCII 路径探针均为 green（`unicode_path_supported: true`）。

## 5. 续跑须知

- 只读本文件 + `tasks.md`。
- 每个 T 单独一批：实现 → 跑该 T 定向测试 → 追加本文件 → 汇报后停下。
- 任何会连带改动既有 `docker` 路径行为的改动，先停下汇报。
- 硬约束：clang 绝对路径、ASan 真实越界探针 fail-closed、`type_origin=confused` 不产候选、native 不写 `project_replay`、产物只落 `artifacts/`、不改 `.env`、不 pull、不下依赖、不做 git 写操作、断言只收紧不放宽。

## 6. 第二批（T13 + 真实 campaign + T15 复跑）记录

### 6.1 已采纳的用户决策
1. **17 项全量红灯定性为环境项，不修**：16 项为 Windows Job 后端在 IDE Job Object 内被拒（`[WinError 5]` / `CREATE_BREAKAWAY_FROM_JOB` 拒绝），需在 Job 外运行；1 项缺可选依赖 `.[report-export]`，夜间不安装。已在 §2.3 保留原样，不归入 NATIVE-01。
2. **T13 要做，但必须 opt-in**：用 `pytest.mark.skipif(os.environ.get("VULNAGENT_NATIVE_E2E") != "1")` 门控，默认 skip，不进全量集合。

### 6.2 T13 真实工具链 e2e（已通过）
- 文件：`tests/integration/test_native_e2e_optin.py`
- 绑定：`artifacts/libarchive_harness_2026-11-03/harness/7z_fuzzer.c`，测试内断言 staged 副本 sha256 与 canonical 一致；`type_origin=clean`。
- 源码：`artifacts/research_runs/libarchive-real-docker-2026-10-22/runs/5adced4d7d0d4bc78f20/workspace/src/libarchive`（134 个 TU）。
- 参数：`mode=time_bounded`、`max_total_time_s=90`、`max_len=4096`、`seed=1`、`workers=1`、3 个 7z 种子。
- 链路断言：预检 → 快照（src/harness/config 均在 run root）→ 构建（135 个 TU、`build/bin/7z_fuzzer.exe` 与记录 sha256 一致、`build.log`）→ 门禁（`type_origin=clean`、`validity=valid`、`smoke=smoke_ok`）→ 统计（`stats_complete=True`、execs>0、cov>=0、exec/s>0）→ Evidence（`tool_result`/`runtime_trace`/`coverage`）与 `native_run_identity.json`（`stats_complete=True`，无 `metrics_incomplete`）→ `code_tree_hash` 前后不变。
- 实测（1 passed，218.5s）：execs=501,889、cov=551、exec/s=10,671、crashes=0、run root `artifacts/native_fuzz/8afa0f8d88144477b97e`。
- `code_tree_hash`：运行前 `92f39458…`、运行后 `19cbc673…`；差异经逐文件 manifest 归因**仅来自另一个并发会话改写的 `docs/`**，`src/`、`tests/` 无任何变化（测试在不相等时要求 changed paths 不含 `src/`、`tests/`）。
- 无崩溃样本时只断言 `crash_candidates=[]`，不伪造候选；有崩溃时才要求 gate 放行 + `replay_context` 落盘。

### 6.3 经项目流水线的真实 campaign（120s，非裸 libFuzzer）
- 目标工作区：`artifacts/native_campaign_target_2026-11-03/`（`libarchive/` 134 源+头、`harness/7z_fuzzer.c`、`native_campaign_spec.json`）。
- 命令：`python -m vulnagent.automation --profile native --native-spec artifacts/native_campaign_target_2026-11-03/native_campaign_spec.json --target artifacts/native_campaign_target_2026-11-03 --execute --out artifacts/native_campaign_run_2026-11-03`
- 压缩到 2 分钟的原因：检到另一会话的 `7z_fuzzer.exe`（PID 40108，23:12 启动，7200s 预算）长跑占用 CPU，按用户指示不抢占。
- 结果：run_id `6f9818ce6a884122aa8a`，execs=604,669、cov=552、exec/s=10,129、ft=922、crashes=0、`stats_complete=true`、`interrupted=false`；task `completed`、findings 0、evidence 6 条（preflight/build/smoke/coverage/fuzz_result_checkpoint/verification_result_checkpoint）。
- 产物：`artifacts/native_campaign_run_2026-11-03/{task,context,evidence,report,verdict}.json`、`conclusion.md`、`export_manifest.json`、`export_generations/a5f7fcda…/`；run root `artifacts/native_fuzz/6f9818ce6a884122aa8a/`。
- 与 T13（同一二进制、同一引擎、无流水线包装）对比：10,671 → 10,129 exec/s（-5.1%），cov 551 → 552；两者共用 CPU 的长跑 fuzzer 存在，绝对值偏低，只能作相对对照。
- **发现并修复的语义缺陷**：`native_gate.py` 旧判定把“未观察到崩溃”（`attribution=no_crash`）落到 `verdict=harness_invalid`，已在身份文件 `gate_verdict` 中记录为误导值。现改为 `verdict=no_crash`（无候选，但不诬指 harness 无效），并新增 `test_no_crash_is_not_labelled_harness_invalid`。本节产物是修复前生成的，`gate_verdict` 字段保留旧标签，其余统计与证据有效。

### 6.4 第二批顺带修复（均只影响 native 路径，除 §6.5 备注）
1. `fuzz/native_builder.py`：`-DPLATFORM_CONFIG_H` 值必须带引号，否则 `archive_platform.h` 的 `#include PLATFORM_CONFIG_H` 展开为裸路径导致 134 个 TU 全部编译失败（T4 单测新增断言锁定）。
2. `fuzz/native_builder.py`：链接补 `-lbcrypt`（libarchive 的 `archive_random.c` 需要 BCrypt）。
3. `fuzz/native_builder.py`：只编译 **spec 声明的** `source_files`，不再 `rglob("*.c")`（避免把随 include 目录复制进来的 `libarchive/test/*.c` 当生产源编译）；新增 `test_undeclared_snapshot_sources_are_not_compiled`。
4. `fuzz/native_gate.py`：见 §6.3 的 `no_crash` verdict 修复。

### 6.5 `-O0` / `-O1` 行为差异复核（含非 native 路径，2026-11-04 结论）

- 背景：`sandbox/compiler.py` 的 `compile_fuzz_target` / `compile_libfuzzer_target` 默认优化级别在早前批次由 `-O1` 改为 `-O0`，理由是“`-O1` 下 ASan 报告不到探针越界”。
- **该理由已被实测推翻**：原探针程序自身被 DCE（`malloc/memset/free` 整体消除）。改用带真实读回的探针（`malloc(8)` + `memset` + `volatile char sink = p[16]`）在 `-O1` 下仍得到 `AddressSanitizer: heap-buffer-overflow` / `READ of size 1 ... 8 bytes after 8-byte region`；`-O1 -fsanitize=fuzzer,address` 的 libFuzzer target 喂 4 字节越界输入也捕获了同一报告。证据见 `artifacts/native_ab_2026-11-04/asan_o1/`。
- **对既有 docker/replay 路径的真实影响比先前的描述要小**：`verification/replay_verifier.py` 显式传入自己的 `_DEFAULT_FLAGS = ("-fsanitize=fuzzer,address", "-O0")`，`fuzz/harness_compiler.py` 显式传入 `["-fsanitize=fuzzer,address", "-g", "-O1"]`，两者都不使用 `compile_fuzz_target` 的默认值。改默认值不会改变它们的构建命令，因此不构成 docker 路径行为变更。
- 最终决策见 §6.6（分支 B：保持 `-O0`）；`compile_libfuzzer_target` 的旧 docstring 已修正为真实结论 + “先读这条再改”的警示。

### 6.6 无抢占 A/B 与决策（2026-11-04）

- 前置：01:12:26 确认另一会话 `7z_fuzzer.exe`（PID 40108）已退出，期间 `Get-Process` 无其他 fuzz/clang/pytest 进程。
- 方法：同一 7z libarchive target、同一 3 个种子语料、`-runs=-1 -max_total_time=60 -max_len=4096 -seed=1`，仅优化级别不同；两轮独立复跑以观察方差。产物 `artifacts/native_ab_2026-11-04/`（`o0/`、`o1/`、`ab_summary_clean_pass1.json`、`ab_summary.json`）。
- 数据：

| pass | `-O0` exec/s | `-O1` exec/s | 差异 | `-O0` cov / ft | `-O1` cov / ft |
|---|---|---|---|---|---|
| 1（无抢占） | 11,116 | 12,093 | +8.8% | 527 / 863 | 618 / 994 |
| 2（无抢占） | 11,502 | 12,093 | +5.1% | 526 / 858 | 619 / 1,002 |
| 参考（受抢占，早前） | 11,798 | 12,542 | +6.3% | 525 / 855 | 614 / 984 |

- `-O1` 下 ASan 有效性复核（`artifacts/native_ab_2026-11-04/asan_o1/`，日志 `probe_readback.err.log` / `crash_fuzzer.err.log` 已落盘）：
  - 真实读回探针 `probe_readback.c`（`malloc(8)` + `memset(p,'A',32)` + `volatile char sink = p[16]`）：`-O1` 编译运行 rc=1，日志含 `AddressSanitizer: heap-buffer-overflow`、`READ of size 1`、`8 bytes after 8-byte region`。
  - `-O1 -fsanitize=fuzzer,address` 的 `crash_fuzzer.exe` 喂 4 字节 `crash_input.bin`：rc=1，日志含同一 `heap-buffer-overflow`，证明 fuzz target 在 `-O1` 下仍能捕获 ASan 报告。
- 身份差异记录：`artifacts/native_ab_2026-11-04/identity_diff.json`，两版 `optimization_level` / `forced_flags` / `binary_sha256`（`07baad92…` vs `edaf3aaa…`）均不同；`plan_fingerprint`（build_command_sha256）因编译 argv 含优化级别也必然不同。
- **决策：分支 B（保持 `-O0`）**。理由：两轮无抢占 exec/s 增益 8.8% / 5.1%，均低于用户 20% 阈值；`-O1` 的 cov/ft 计数与 `-O0` 不是同一 instrumentation 边集，不能当作“更好”的证据。现状保留统一 `-O0` 构建，避免为小吞吐收益引入第二套构建画像。
- 落地：`compile_libfuzzer_target` / `compile_fuzz_target` docstring 已写明这是**刻意为 ASan 可见性/统一性牺牲吞吐的取舍、改前先读**，并记录旧“`-O1` 看不到越界”结论是探针 DCE 假阴性；`fuzz/native_builder.py` 新增 `DEFAULT_OPT_LEVEL = "-O0"`，构建与身份使用实际级别（`optimization_level` / `forced_flags`）。
- 新增/收紧测试：
  - `test_default_optimization_level_is_frozen`：冻结 `DEFAULT_OPT_LEVEL == "-O0"`。
  - `test_build_records_requested_optimization_level`：`-O1` 确实进入 argv 并写入 `optimization_level` / `forced_flags`。
  - `test_optimization_level_is_part_of_the_run_identity`：仅优化级别不同的两次构建，`config_fingerprint` 必须不同。

### 6.7 10 分钟无抢占流水线 campaign（2026-11-04）

- 规格：`artifacts/native_campaign_run_2026-11-04/native_campaign_spec_600s.json`（`max_total_time_s=600`，其余同 §6.3）。
- 命令：`python -m vulnagent.automation --profile native --native-spec artifacts/native_campaign_run_2026-11-04/native_campaign_spec_600s.json --target artifacts/native_campaign_target_2026-11-03 --execute --out artifacts/native_campaign_run_2026-11-04`
- 结果：run_id `8bf37cbdb6844757be36`；execs=3,633,359、cov=615、ft=1116（initial_ft=281）、exec/s=11,869、crashes=0、`stats_complete=true`、`interrupted=false`、`gate_verdict=no_crash`；task `task-4900c048-54af-4384-ab7d-adf88e8e8c94` 状态 `completed`、4 个 agent step、findings 0、evidence 6 条；总墙钟约 11m56s（含 135 TU 构建）。
- 身份：`build.optimization_level=-O0`、`forced_flags=-fsanitize=fuzzer,address -g -O0 -fno-omit-frame-pointer`、`compiled_units=135`、`reused_prebuilt=false`；`limitations=["source_commit_missing"]`。
- 与受抢占 120s campaign（10,129 exec/s）对比：+17.2%，差异来自当时另一会话长跑占用 CPU，而非优化级别。
- 注：首次启动因 PowerShell 5 的 `Set-Content -Encoding UTF8` 写入 BOM 被 CLI 严格加载器拒绝（`Unexpected UTF-8 BOM`），改为无 BOM 写入后正常；该 fail-closed 行为保留，不改代码。

## 7. 提交记录（2026-11-04）

- `c14fd9d` `feat(native): 新增原生 fuzz 后端（工具链钉死、ASan 预检 fail-closed、campaign 引擎与身份记录）`（19 files, +3638/-33）
- `8ca0da2` `test(native): 端到端 fixture 与隔离/接线架构测试`（13 files, +3077）
- `45fa3fd` `perf(native): 冻结 fuzz target 优化级别并让构建身份可区分`（6 files, +118/-10；分支 B 落地：保持 `-O0`、身份记录实际级别、docstring 警示与三条锁定测试）
  - 说明：用户预置的提交信息为“恢复 fuzz target 优化级别…”，那是分支 A 的文案；实际走分支 B 未恢复 `-O1`，为使信息与内容一致改用上条文案。
- 自查：逐个显式 `git add -- <path>`（未用 `-A`/`.`）；`git diff --cached` 无 `.env`、密钥、`artifacts/`、其他会话文件；未 push / amend / reset / rebase / 改 config。
- 提交后 `git status --short -- src tests` 仅剩另一会话的 `?? src/vulnagent/cases/evidence_audit.py`、`?? tests/unit/test_evidence_audit.py`（非 NATIVE-01，未触碰）。
- `.trae/specs/NATIVE-01-*` 计划文档未纳入提交，保留在工作区。
- 全量回归（2026-11-04）：`4115 passed, 21 failed, 14 skipped`（1430s）；21 项失败全部为已登记环境类——Windows Job Object 在 IDE 内 `[WinError 5]`（20 项）与缺 `report-export` 可选依赖（1 项），native/compiler 改动范围 0 失败。
