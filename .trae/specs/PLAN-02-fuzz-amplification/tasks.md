# PLAN-02 任务清单（tasks.md）

> 规格依据：`spec.md`。每一 T 必须按"锚点 → 测试 → 命令 → 正/反向判据 → 落盘"的顺序执行；反向验收不通过即停。
> 共 **23 个 T**，按 §2 的依赖顺序执行。标 `⛔核` 的 T 需要独占 CPU 窗口；标 `⛔外部` 的需要容器/网络（本 Spec 内没有，仅 F06.3 的官方 judge 侧）。

## 1. 任务表

| T | 动作（一句话） | 落点（文件:函数:行） | 定向测试 | 验证命令 | 失败判据 → 反向验收 | 依赖 | 需核 |
|---|---|---|---|---|---|---|---|
| **F01.1** | `-fork` 接入 native argv，默认 1 | `src/vulnagent/fuzz/engines/native_campaign.py:_campaign_argv:641-664`；`src/vulnagent/fuzz/native_spec.py:140-145` | `tests/unit/fuzz/test_native_parallel_plan.py::test_workers_default_one_keeps_current_argv`、`::test_fork_flag_only_when_enabled` | `pytest tests/unit/fuzz/test_native_parallel_plan.py -q` | 默认 argv 变化 / `workers<=0` 未拒 / 无 `-fork` → 反向：`workers=0` 必抛 `ValueError` 且不产 argv | — | — |
| **F01.2** | `crashes/worker-XX/` + sha 去重 manifest | `native_campaign.py:241-242`；`longhaul.py:list_crash_files:473-478` | `tests/unit/fuzz/test_crash_manifest.py::test_same_sha_across_workers_collapses_to_one_entry`、`::test_distinct_sha_from_two_workers_are_both_kept` | `pytest tests/unit/fuzz/test_crash_manifest.py -q` | 同 sha 两条 / 计数丢失 / 缺 `first_seen_worker` → 反向：同名不同内容必须留 2 条并按内容 sha 重命名 | F01.1 | — |
| **F01.3** | 三指标测"是否真吃满 16 核" | 仅 artifacts：`artifacts/native_parallel_probe_2026-11-04/measure_cores.ps1`、`measure_cores.sh` | 脚本自检（无 pytest） | Windows：`powershell -File artifacts\native_parallel_probe_2026-11-04\measure_cores.ps1 -Workers 8`；WSL：`wsl -e bash .../measure_cores.sh 8` | 任一项不达标仍写"已并行" → 反向：ratio<1.3（W=2）必须 `parallel_verified=false` + `throughput_ratio_below_floor` | F01.1、F01.2 | ⛔核 |
| **F01.4** | merge + stall 判定 | `longhaul.py:build_merge_cmd:334-354`；`native_campaign.py` run 循环（按实际 `_run_root` 处 198-203 附近） | `tests/unit/fuzz/test_merge_plan.py::test_merge_never_increases_corpus_size`、`::test_stall_stops_after_threshold` | `pytest tests/unit/fuzz/test_merge_plan.py -q` | merge 后增长 / 停滞未停 / `stop_reason=completed` 冒充 → 反向：注入"合并 +1"，必报 `merge_invariant_violated` | F01.2 | — |
| **F02.1** | `TaintSummary → focus` 纯函数 | 新增 `src/vulnagent/fuzz/focus_plan.py:focus_functions_from_taint`；只读 `research/program_index.py:1240-1244`、`:2869` | `tests/unit/fuzz/test_focus_plan.py::test_mapping_is_deterministic`、`::test_read_tier_never_focused`、`::test_identifier_rejection_records_reason`、`::test_no_path_yields_focus_unavailable` | `pytest tests/unit/fuzz/test_focus_plan.py tests/architecture/test_taint_is_annotation_only.py -q` | 结果不确定 / read 入 focus / 非法名未拒 / no_path 仍给列表 → 反向：`status=no_path` 必 `functions==()` | — | — |
| **F02.2** | `-focus_function` 多次传递，默认空 | `native_campaign.py:_campaign_argv:641-664` | `test_native_parallel_plan.py::test_focus_flags_only_when_provided`、`::test_default_argv_unchanged` | `pytest tests/unit/fuzz/test_native_parallel_plan.py -q` | 默认 argv 变 / 逗号串 / 未去重 → 反向：空列表时 argv SHA-256 == golden | F02.1 | — |
| **F02.3** | `native.focus` 落盘 | `native_campaign.py` 结果 metadata（`_campaign_result` 附近，以实际函数为准） | `test_focus_plan.py::test_focus_unavailable_is_persisted`、`::test_degraded_flag_set_when_focus_unavailable` | `pytest tests/unit/fuzz/test_focus_plan.py -q` | 只写日志 / `applied>0` 且 unavailable → 反向：no_path 时 `applied==0` 且无 `-focus_function` | F02.2 | — |
| **F02.4** | 污点不可用显式降级 | `focus_plan.py` + 报告投影（只读，不改语义） | `test_focus_plan.py::test_unavailable_taint_marks_degraded` | 同 F02.1 命令 | `degraded` 未写 / reason 空 / 报告称"定向成功" → 反向：删 `index.taint` 后必 `focus_unavailable`+`degraded=true` | F02.3 | — |
| **F03.1** | 字典只从真实样本提取 + 出处 | 新增 `src/vulnagent/fuzz/dict_extract.py`；输入必须是 F04 manifest | `tests/unit/fuzz/test_dict_extract.py::test_every_token_has_provenance`、`::test_token_without_offset_is_dropped`、`::test_dict_file_parses_as_libfuzzer_format` | `pytest tests/unit/fuzz/test_dict_extract.py -q` | 无出处 token / 越界 offset / 格式非法 → 反向：注入无出处 `"ZZZZ"` 必被丢且 `dropped_unprovenanced==1` | F04.1 | — |
| **F03.2** | `-dict` 接线，默认 None | `native_campaign.py:_campaign_argv:641-664` | `test_native_parallel_plan.py::test_dict_flag_only_when_path_present` | `pytest tests/unit/fuzz/test_native_parallel_plan.py -q` | None 仍出现 / 路径不存在未拒 → 反向：坏路径必 `native_dict_missing` | F03.1 | — |
| **F03.3** | value-profile 条件 + 复现门 | `native_campaign.py:_replay_argv:667-670`；`longhaul.py:298-299` | `tests/unit/fuzz/test_value_profile_gate.py::test_only_value_profile_crash_is_quarantined`、`::test_crash_replays_without_flag_is_accepted` | `pytest tests/unit/fuzz/test_value_profile_gate.py -q` | 仅 VP 崩被当正式 crash / 缺 `value_profile_only_repro` → 反向：fake runner 必 `quarantined=1, accepted=0` | F03.2、F04.4 | — |
| **F03.4** | A/B 实测（同机同二进制同 60s） | `artifacts/native_dict_ab_2026-11-04/run_ab.sh`（只写 artifacts） | `test_value_profile_gate.py::test_ab_report_requires_same_platform_and_binary` | `wsl -e bash .../native_dict_ab_2026-11-04/run_ab.sh` | build sha 不同仍下结论 / 跨平台比 / regressed 仍写增益 → 反向：B 更低必 `verdict=regressed` 且 `keep=false` | F03.3 | ⛔核 |
| **F04.1** | `.uu` 解码 + manifest 出处 | `artifacts/native_corpus_2026-11-04/build_corpus.py`；源 `artifacts/native_asan_probe_2026-11-03/src/libarchive/test/*.uu` | `tests/unit/fuzz/test_corpus_manifest.py::test_every_entry_has_origin_and_sha`、`::test_fixture_name_exists_in_source_tree` | `pytest tests/unit/fuzz/test_corpus_manifest.py -q`；脚本 `--verify` | 缺 origin / sha 不符 / fixture 不存在 → 反向：篡改一条 sha，`--verify` 必非 0 并指名 | — | — |
| **F04.2** | 去重 + 体积上限 + 确定性裁剪 | `src/vulnagent/fuzz/corpus.py:add/add_many:51-63` | `test_corpus_manifest.py::test_duplicate_sha_kept_once`、`::test_over_limit_truncation_is_deterministic` | 同 F04.1 | 超限全量 / 同 sha 两单元 / 裁剪不稳定 → 反向：600 不同 sha 必 `kept<=512` 且有 `truncated` | F04.1 | — |
| **F04.3** | 合成语料不得作主语料 | `native_spec.py:146-148`（`seed_corpus`）；`native_campaign.py:_populate_corpus:626-630` | `test_corpus_manifest.py::test_real_primary_rejects_empty_real_pool`、`::test_synthetic_only_is_marked_degraded` | 同 F04.1 | 空真实池仍 real_primary / synthetic 未 degraded → 反向：`real_units=0` 必须拒绝启动 | F04.2 | — |
| **F04.4** | 语料重放基线（复用统计） | `artifacts/native_corpus_2026-11-04/replay_baseline.sh`；`longhaul.py:parse_final_stats:400-470` | `test_corpus_manifest.py::test_replay_baseline_records_platform_and_binary_sha` | `wsl -e bash .../replay_baseline.sh` | 缺 sha / 用 Windows 数字 / 把重放写成覆盖提升 → 反向：平台字段改 windows 必 `cross_platform_comparison_forbidden` | F04.3 | ⛔核 |
| **F05.1** | 候选矿记录式选择 | `tests/unit/fuzz/test_target_selection.py`；依据 fixture 计数与解析器行数 | `test_target_selection.py::test_candidate_without_fixture_is_rejected`、`::test_upstream_traffic_is_unverified_not_asserted` | `pytest tests/unit/fuzz/test_target_selection.py -q` | 无 fixture 入选 / 人流被断言 → 反向：`fixtures=0` 必 `rejected_no_fixture` | F04.1 | — |
| **F05.2** | 第二矿构建与 smoke | `src/vulnagent/fuzz/native_builder.py:build_native_campaign:72-204`；`build.ps1` | `tests/unit/fuzz/test_second_target_build.py::test_build_reuses_native_builder`、`::test_smoke_requires_binary_and_shim` | `powershell -File artifacts\native_asan_probe_2026-11-03\build.ps1 -Format <target>` + `-runs=1` | 构建失败沿用旧二进制 / 无 smoke / 无 sha → 反向：删产物必 `native_build_failed`，不得写"0 崩溃" | F05.1、F01.1 | ⛔核 |
| **F05.3** | llvm-cov 覆盖取证 | `artifacts/native_coverage_2026-11-04/run_cov.sh`；clang-14 自带 llvm-cov | `tests/unit/fuzz/test_coverage_gap.py::test_toolchain_version_mismatch_yields_unavailable` | `wsl -e bash .../run_cov.sh` | 版本不匹配仍出百分比 / `cov:` 当行覆盖 → 反向：空 profdata 必 `coverage_unavailable` 而非 `0%` | F05.2 | ⛔核 |
| **F05.4** | 20% 缺口取证 | `artifacts/native_coverage_2026-11-04/coverage_gap.json`；`research/sink_catalog.py:36-67` | `test_coverage_gap.py::test_uncovered_sinks_come_from_sink_catalog`、`::test_unknown_function_is_flagged_not_matched` | `pytest tests/unit/fuzz/test_coverage_gap.py -q` | 出现 catalog 外 sink / unknown 被硬匹配 / 缺口空仍写"摸完" → 反向：注入不存在函数名必进 `unknown_functions` | F05.3 | — |
| **F06.1** | 本地复现 manifest schema | `artifacts/replay_runner/replay_runner.py`；`artifacts/replay_runner/configs/` | `tests/unit/cases/test_replay_manifest.py::test_schema_rejects_official_authority`、`::test_missing_exit_code_is_rejected` | `pytest tests/unit/cases/test_replay_manifest.py -q` | `official` 被接受 / 缺 sha/exit → 反向：authority=official 必抛错 | — | — |
| **F06.2** | 本地补丁差分 → 台账 | `src/vulnagent/cases/case_ledger.py:63-75`；`artifacts/case_import/case_ledger.json` | `tests/unit/cases/test_replay_manifest.py::test_ledger_never_uses_fixed_compared_for_local_patch`；`tests/unit/test_case_ledger.py:604-651` | `pytest tests/unit/test_case_ledger.py tests/unit/cases/test_replay_manifest.py -q` | 写 `fixed_compared` / `confirmed` / notes 缺三项 / `count` 变化 → 反向：改回 `fixed_compared` 必失败 | F06.1 | — |
| **F06.3** | 容器不可用时如实标注 | `artifacts/replay_runner/*/manifest.json`；`report/generator.py:303` | `test_replay_manifest.py::test_no_official_claim_when_container_blocked`；报告侧现有 `tests/report` 落点 | `pytest tests/unit/cases/test_replay_manifest.py -q` | `official=true` / "官方 judge 通过" / `course_judge_status=passed` → 反向：注入 `official_run.status=official` 必被拒 | F06.2 | ⛔外部（仅官方侧） |

## 2. 依赖与执行顺序

```
F01.1 → F01.2 → F01.4
        └→ F01.3(⛔核)
F04.1 → F04.2 → F04.3 → F04.4(⛔核)
F03.1 → F03.2 → F03.3 → F03.4(⛔核, 依赖 F04.4)
F02.1 → F02.2 → F02.3 → F02.4        (无核，可穿插在任意批次)
F05.1 → F05.2(⛔核) → F05.3(⛔核) → F05.4
F06.1 → F06.2 → F06.3                (无核，可任意时刻并行)
```

**硬前置**：F03.1 需要 F04.1 的 manifest；F03.4 需要 F04.4 的基线；F05.2 需要 F01.1 的 argv 稳定。
**同批限制**：任何 `⛔核` T 不得与正在跑的 60 分钟 campaign 同时执行；执行前先跑 §4 的环境检查。

## 3. 每 T 完成清单（5 项，缺一即未完成）

1. 落点已按表内 `file:function:line` 修改，未越界改其它模块。
2. 定向测试名与表内完全一致，且 **PASS**。
3. 反向验收入口已实际执行，结果落 JSON（`artifacts/<probe>/...`），不是口头声明。
4. 默认关闭状态下，argv/行为与改动前完全一致（golden/sha 断言）。
5. `tests/architecture` 全绿；受影响模块 `py_compile` 通过。

## 4. 环境检查（每次开跑前）

```powershell
# 1) 是否有 campaign 在跑（有则停，不抢核）
Get-Process | Where-Object { $_.ProcessName -match 'fuzz|7z|rar5|archive' } | Select-Object Id,ProcessName,CPU

# 2) 是否 16 核可用
(Get-CimInstance Win32_Processor).NumberOfLogicalProcessors
Get-Counter '\Processor(_Total)\% Processor Utility' -SampleInterval 1 -MaxSamples 3

# 3) WSL 侧负载
wsl -e bash -c "nproc; cat /proc/loadavg"

# 4) 构建产物是否就绪（Linux 通道）
Test-Path 'artifacts/libarchive_linux_build_2026-11-04'
```

## 5. 标准命令块

```powershell
$env:PY = 'd:\课程设计小学期\VulnAgent\.venv\Scripts\python.exe'
# 单文件定向测试
& $env:PY -m pytest tests/unit/fuzz/test_focus_plan.py -q -p no:cacheprovider --basetemp="$env:TEMP\pytest_f02"
# 架构守卫
& $env:PY -m pytest tests/architecture -q -p no:cacheprovider --basetemp="$env:TEMP\pytest_arch"
# 编译检查
& $env:PY -m py_compile src/vulnagent/fuzz/focus_plan.py
```

> `--basetemp` 必须指到仓库外（仓库内临时目录会被环境守卫拒绝并可能污染工作区）。

## 6. 禁止事项（违反即回滚）

- 不新增第二份危险名单 / 第二份覆盖统计 / 第二套并行调度 / 第二套 argv 拼装。
- 不在 `src/` 新增字符串 `taint_status` 的出现点（架构守卫会直接红）。
- 不改 `verification/` 判定、不改 `report/` 状态口径、不改 `severity` 门槛。
- 不 `docker run`、不 pull、不装依赖、不下载语料/模型。
- 不把 `no_observation` / `unknown` / `unavailable` 写成 0 或"通过"。
- 不做 git 写操作（本 Spec 阶段只允许新增 `.trae/specs/PLAN-02-fuzz-amplification/` 文件）。
