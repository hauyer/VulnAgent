# AUD-18 任务清单（v3）

状态：T1/T2/T3 已完成；T4 为 (c) 规格，**待批准后才实现**；D2 未批准。

## T1 规格与证据固化（已完成）

- [x] 1.1 Q1 证据链（`discovery.py:4455-4457/4496/4605-4607/4623/5250-5253/5257/5294`、`program_facts.py:295-334`、`program_index.py:3019-3031`）写入 `spec.md` §2
- [x] 1.2 Q2 实测（404.98 s、20 次刷新/最大 21.36 s/`expired=False`/`lease_lost=False`/`runtime_cancels=[]`/循环停顿 3.35 s/`ensure_taint` 0.019 s）写入 §3
- [x] 1.3 `RunBudget.wall_cap` 缺口与默认值来源（`cli.py:817/1001/1110`、`loader.py:78-80`、`models.py:84`、`run_campaign.py:431-452`）写入 §3

## T2 (b) 落盘缓存（已完成 → 实测否决 → 已回滚留档）

- [x] 2.1 `program_index.py`：`taint_summary_payload` / `taint_summary_from_payload` / `precomputed_taint`（按用户拍板回滚）
- [x] 2.2 `program_facts.py`：`precomputed_taint` 透传（回滚）
- [x] 2.3 `discovery.py`：读写 `program_index_taint.json` + `_TAINT_CACHE_MAX_PATHS=131 072`（回滚）
- [x] 2.4 `tests/research/test_taint_cache.py`（14 个用例，文件已删除）
- [x] 2.5 实测否决：`paths=435 847 > 131 072` → `cache_write=skipped:path_count_too_large bytes=0`；覆盖不了唯一要省的场景
- [x] 2.6 留档：`artifacts/aud18_abandoned_cache/taint_cache_abandoned.patch`（24 510 B、4 个 diff、`git apply --check` 退出码 0）
- [x] 2.7 4 个路径 `git restore` 回干净；**未**改 `_TAINT_CACHE_MAX_PATHS`（源码已无该常量）；**未**提交缓存代码
- [x] 2.8 放弃理由写入 `spec.md` §4.2“明确不采用 (b)”

## T3 D3 focus_plan 归一（已完成并提交）

- [x] 3.1 `fuzz/focus_plan.py`：`_focus_symbol()` 取最后一段裸符号；去重键改为裸符号；`path_id` 仍是身份
- [x] 3.2 `tests/unit/fuzz/test_focus_plan.py`：新增 3 个用例（归一、同尾段去重、`a.b::g` 拒绝并记录），既有断言未改（`deleted_assert_lines=0`）
- [x] 3.3 定向：`tests/unit/fuzz` 226 passed
- [x] 3.4 提交 `792ef8d`（显式路径；未 amend、未 `git add -A`/`-u`；numstat `22/6` + `33/0`）

## T4 (c) 入口集由 request 显式带入（research 侧与透传已提交）

- [x] 4.1 生产者定案：focused-libarchive profile 数据表（见 T4.1）
- [x] 4.2 `ProgramIndex.taint_entry_basis: tuple[str, ...] = ()`（末尾新增、有默认值）
- [x] 4.3 `taint_digest_for` 输入增加 `entry_basis_digest`；同快照不同入口集必须不同 digest
- [x] 4.4 `build_taint_summary(..., entries=...)`：显式入口集替代 `_entry_names` 回落链；空/缺失回落链一字不变
- [x] 4.5 `MAX_TAINT_ENTRY_NAMES = 2048`；超限 → `budget_exhausted` / `taint_budget_exhausted:max_entry_names` / `paths == ()`
- [x] 4.6 `index_from_ingest_and_map(..., taint_entry_names=...)` + `program_facts.build_sync_program_index` 透传 + `discovery.py` 读 `metadata["taint_entry_names"]`
- [x] 4.7 `ensure_taint` 签名不变（digest 只从 index 推导）
- [x] 4.8 新增 `tests/research/test_taint_entry_basis.py`（9 个用例）
- [x] 4.9 真实复算：无线索 / 7z+RAR5 / tar 三请求（本轮 T4.1 端到端复测）
- [x] 4.10 定向 + `tests/research` + `tests/architecture tests/contracts` 回归；`deleted_assert_lines=0`
- [x] 4.11 显式路径提交（`3c0bffa` / `e6c571f` / `e40ed6f`；不 amend、不 `git add -A`/`-u`）

## T4.1 生产者：focused-libarchive profile 数据表（已完成）

- [x] 4.1.1 定案理由写入 `spec.md` §4.3.5（格式知识属 profile 数据，不属 `research/`；单生产者；不引入 CLI 双源）
- [x] 4.1.2 `harness_lifecycle.py`：`FormatEntryNames` + `LifecycleProfile.format_entry_names`；libarchive-focused 声明 `rar5` / `7z` / `xz` 的真实符号与 `source_files`
- [x] 4.1.3 `intake_metadata_with_taint_entries(target_path, metadata)`：匹配 profile、去重保序、无表不写键、>2048 写入并交 research fail-closed
- [x] 4.1.4 intake 调用点：`automation/cli.py` research metadata + `api/routes/tasks.py`
- [x] 4.1.5 测试：①每个格式入口非空且合法 C 符号（正则）②intake 写入后 `build_sync_program_index` / `index.taint_entry_basis` 收到 ③空表/未声明格式 → 键不出现；3 passed
- [x] 4.1.6 定向回归：689 passed, 1 skipped
- [x] 4.1.7 真实端到端一次：preparation 247.51 s / fuzz 预算 309 s / path_count 155 250，**taint `budget_exhausted:max_paths_per_source`**（如实记录，未调常数）
- [x] 4.1.8 `spec.md` §7 / `tasks.md` / `progress.md` 收口，单独 docs commit

## T4.2 Task deadline 与 D2 分账（已完成）

- [x] 4.2.1 事实定位：`core/checkpoint.py` `create_task_execution_identity`（deadline = started + requested，任务启动即计时）；`agent_runtime/runtime.py:194` 路由前检查；`discovery.py` 再校验；`fuzz_agent.py` envelope 白名单
- [x] 4.2.2 选型：research 任务新增 `preparation_budget_seconds=600`，deadline = started + 600 + requested；总上界写死 600 + wall_cap（不选 begin_campaign 重锚，避免改写持久化身份）
- [x] 4.2.3 同步 discovery 校验、fuzz_agent 白名单、checkpoint campaign 偏移复算
- [x] 4.2.4 测试 3 条：247.51 s 形态仍剩满额 campaign；>600 或增量不一致 fail-closed；非 research 330 s 不变
- [x] 4.2.5 定向回归 748 passed, 1 skipped；提交 `2384e81`

## T4.3 A/B 入口层级（已完成，结论保持 A）

- [x] 4.3.1 A=17 API 级（155 250，truncated）、B=20 注册回调（154 500，truncated）、C=2 注册 API（465，非截断）
- [x] 4.3.2 结论：扇出源于 reader 回调而非注册 API；按写死判据保持 A
- [x] 4.3.3 拍板：保持 A、不换 C（C 不携带数据流到 sink，对 focus 无用）；禁止为数字换 C

## T4.4 单源预算重测与上调（已完成）

- [x] 4.4.1 无界测量：17 入口集、七 cap 全 `1<<31`、外部 120 s 硬超时 → `TIMEOUT_AFTER_120s`；parse 45.42 s，逐源日志 0 行（无源完成）
- [x] 4.4.2 无法完成测量 → 按已知下界×2：131 072 处实测 truncated → `max_paths_per_source=262 144`（下界推导，注释与 spec 均标注）
- [x] 4.4.3 其余六个 cap 与 `max_total_paths=1 048 576` 不动；`budget_exhausted ⇒ paths==()` 语义不动
- [x] 4.4.4 既有断言变更仅限 `max_paths_per_source` 的旧默认值 pin（`_CALIBRATION` 拆出 `_LOWER_BOUND_CALIBRATION` + optin pin），新增 2× 下界断言
- [x] 4.4.5 定向回归 `tests/research + tests/architecture + tests/contracts` = 689 passed, 1 skipped（91.63 s）；提交 `2482853`

## T4.5 验收端到端（`--execute`，代码 `2482853`）

- [x] 4.5.1 Task 真正路由到 FuzzAgent：`route_history=["planner","fuzz","report"]`，preparation 265.371 s、`charged_to_fuzz_cap=false`、fuzz 可用 330.0 s（deadline `2384e81` 生效）
- [ ] 4.5.2 污点 `truncated=false` 且 `status=path_found`：**已被 T4.6 作用域方案达成**（同进程探针，非 e2e），历史失败值保留在 spec §10
- [x] 4.5.3 fuzz 真实执行量：0 执行（`executions=0`、`probes=0`、`crashes=0`）；卡点为 harness build 失败（11.46 s，`exit_code=1`），cmake 缺 `build/version`、`cmake/` 模块与 zlib/bzip2/lzma/lz4/zstd；原始输出已贴 spec §10

## T4.6 格式作用域污点（已完成，代码 `228bac9`）

- [x] 4.6.1 `taint.py`：`normalize_taint_scope_files` / `_scope_basis_digest`；`build_taint_summary(..., scope_files=...)`；`taint_digest_for` 纳入 `index.taint_scope_files`
- [x] 4.6.2 `program_index.py`：`ProgramIndex.taint_scope_files`；`index_from_ingest_and_map(..., taint_scope_files=...)` 冻结并在 `source_facts` 释放前构建
- [x] 4.6.3 `program_facts.py` 透传；`discovery.py` 读 `metadata["taint_scope_files"]` 并写入 `program_index.json` 审计字段
- [x] 4.6.4 `harness_lifecycle.py`：`profile_taint_scope_files`；`intake_metadata_with_taint_entries` 同一次写入 `taint_entry_names` + `taint_scope_files`
- [x] 4.6.5 fail-closed 六条：无 scope / 空 list / 零匹配 / 文件不存在（含部分）/ cap 命中 / 入口解析不到；不因作用域为空静默放行
- [x] 4.6.6 新增 `tests/research/test_taint_scope.py` 10 条；定向回归 `tests/research` 590 passed, 1 skipped；`tests/architecture tests/contracts` 109 passed
- [x] 4.6.7 真实同进程探针：S 臂 `path_found` / `truncated=false` / 53 639 / 136.68 s；A 臂 `budget_exhausted:max_steps_per_function` / 155 250 / true / 204.60 s；准备期 ≈187.9 s < 480 s → 判据成立
- [x] 4.6.8 未抬任何 cap、未碰 harness 构建、未跑 `--execute`；`spec.md` §11 / `tasks.md` / `progress.md` 收口

## T4.7 有界路径样本 + distinct sink 汇总（已完成，代码 `d422449`）

- [x] 4.7.1 `taint.py`：`MAX_TAINT_PATH_SAMPLE_PER_TIER = 200`（依据：真实 run write 51 607 / read 2 032，400 行 ≈ 40 KB）；`build_taint_path_sample(summary, *, per_tier=...)`
- [x] 4.7.2 每 tier 按 `path_id` 排序取前 N；每条含 `path_id` / 起点 / 终点符号 / 终点 `file:line` / `sink_tier` / `path_len` / `confidence`
- [x] 4.7.3 落盘同时写 `sample_digest`（锚定 `taint_digest` + 行）与 `sampled_of_total`（`400/53639`）；样本不是全量
- [x] 4.7.4 fail-closed：样本失败只在 `stages["taint"]` 写 `sample_status=failed` + `sample_reason`，`taint_summary.json` 与 `record` 照常；成功路径不新增 stage 键（不改既有断言）
- [x] 4.7.5 新增 `tests/research/test_taint_path_sample.py` 5 条；`tests/research` 595 passed, 1 skipped
- [x] 4.7.6 真实 run `9c761706c9164f488933` 落盘 `taint_paths_sample.json`：`sampled=400`、`total=53639`、`sample_digest=c850b45e…`
- [x] 4.7.7 `artifacts/aud18_sinks_2026-11-05/sinks.md`：117 组、53 639 条；复核后 guarded 67 组/49 568 条、unknown 50 组/4 071 条、unguarded 0
- [x] 4.7.8 `riscv_Convert` 只读核查：**有检查**（`size<8` 早退 + `size-=8` + `i<=size`）；不改代码、不提 issue

## T4.8 单点只读复核（已完成，docs `audit.md`）

- [x] 4.8.1 点 1 `dist_cache_touch` `q[idx]`（`rar5.c:851`，污点组 `854/856`；更正上一版误写的 7zip）：`num ← decode_number(&ld)`，`3519-3521` 分支只剩 258..261 → `idx∈[0,3]`，`q` 定长 4（`280`）；**有界**
- [x] 4.8.2 点 2 `7zip.c:4200`：可证伪断言 A = `s[i]+bytes ≤ A_i`（A_i=4178 malloc 大小），前提 P1-P9 逐项有代码依据；**有界**
- [x] 4.8.3 无静态候选 → 不产出 `candidate.md`，不进台账；`sinks.md` 中 `4200` 由 `unknown` 修订为 `guarded`
- [x] 4.8.4 未改源码、未改测试、未跑 `--execute`、未碰 harness 构建

## T5 单项批准前禁止事项

- [ ] 5.1 不实现 (c) 的任何代码（本规格评审通过后再开 T4）
- [ ] 5.2 不恢复 (b) 代码；补丁只作留档，不在本线重新应用
- [ ] 5.3 不改 `_TAINT_CACHE_MAX_PATHS`，不新增落盘缓存

## T6 未决（需单独批准，不执行）

- [ ] 6.1 D2：首次运行 `wall_cap` 缺口（404.98 s vs 330/300 s）——提高默认预算或把准备期移出 `wall_cap`（`begin_campaign()` + 600 s 准备期硬界）
- [ ] 6.2 AUD-17 T6/T7：D3 已修 focus 归一，但 `focus_plan` 在生产装配中仍未注入（`bootstrap.py` 无 `focus_plan=`）；重开需单独批准
- [ ] 6.3 观测闭环线的 2 个集成失败（`tests/integration/test_harness_pair_formal_task.py`）不属本线，由该线修
