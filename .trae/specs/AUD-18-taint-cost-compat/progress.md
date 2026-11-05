# AUD-18 进度快照（2026-11-05 收口）

## 当前状态：T4 / T4.1 / D2 / (c) / deadline 分账 / A/B / 单源预算 / 验收 e2e 全部记录

## 仓库身份

- `HEAD = 2482853`（`fix(research): 单源路径上限按已知下界×2 上调至 262 144`）
- 本线提交链：`3c0bffa`（T4 research 入口基）→ `e6c571f`（D2 `run_campaign.py`）→ `e40ed6f`（`discovery.py` 透传 + 准备期硬界）→ `8314024`（T4.1 生产者）→ `2384e81`（T4.2 Task deadline 分账）→ `2482853`（T4.4 单源预算下界×2）
- 不属本线的未提交改动（**未带走、未触碰**）：`M report/generator.py|html.py|pdf.py`、`M tests/unit/test_agent_runtime.py`、`M .gitignore`、`M docs/...`、其他 `.trae/specs/*` 与 `artifacts/*`

## 已完成

1. **T4（c）research 侧**：`ProgramIndex.taint_entry_basis`；`taint_digest` 纳入 `entry_basis_digest`；`MAX_TAINT_ENTRY_NAMES=2048` → `budget_exhausted:max_entry_names` + `paths == ()`；`build_taint_summary(entries=...)`；`build_sync_program_index(taint_entry_names=...)` 透传。
2. **D2**：`RunBudget.begin_campaign()`；准备期单独 600 s 硬界、不计入 fuzz `wall_cap`；之后 fuzz 从零起算；超界 fail-closed。
3. **T4.1 生产者（`8314024`）**：
   - `harness_lifecycle.py`：`FormatEntryNames(format, entry_names, source_files)`；`LifecycleProfile.format_entry_names`；libarchive-focused 声明 `rar5` / `7z` / `xz` 共 17 个真实符号（`archive_read_support_format_rar5`、`rar5_read_header`、`archive_read_support_format_7zip`、`archive_read_format_7zip_read_data`、`archive_read_support_filter_xz`、`xz_filter_read` 等），每格式附源码文件。
   - `intake_metadata_with_taint_entries(target_path, metadata)`：按 `project_substrings` 匹配 profile，去重保序；无 profile/空表 → 键不出现（回落链不变）；>2048 照常写入，由 research fail-closed。
   - 调用点：`automation/cli.py` research metadata、`api/routes/tasks.py`。
   - `research/` 未新增任何格式知识；`discovery.py` 消费语义未改。
4. **测试**：`tests/unit/test_intake_taint_entry_names.py` 3 passed；定向 `tests/research + tests/architecture + tests/contracts` = **689 passed, 1 skipped**（138.71 s）。
5. **T4.2 Task deadline 与 D2 分账（`2384e81`）**：
   - 事实：`core/checkpoint.py:312-316` `create_task_execution_identity` 在任务启动时设 `deadline_at = started_at + requested`（原先 `:314` 为 `timedelta(seconds=budget_seconds)`，与 `wall_cap` 同源）；路由前由 `agent_runtime/runtime.py:324-339` 用 `remaining_task_deadline_ms`（`utils/task_budget.py:9,21`）判定，耗尽即 `task_deadline_expired_before_agent_route`；Discovery 另在 `discovery.py:187` 按 `_PREPARATION_WALL_CAP_SECONDS=600.0`（`:1581`）校验。
   - 修法：research 任务写 `preparation_budget_seconds=600`（`:306-311`），`deadline_at = started + 600 + requested`；总上界写死 `600 + wall_cap`（`:277-285` 注释）。未选“`begin_campaign()` 重锚”：会改写已持久化身份，破坏 checkpoint 恢复/校验。
   - 同步：`discovery.py` 身份校验、`fuzz_agent.py` envelope 白名单、`checkpoint.py` campaign 偏移复算。
   - 测试：`tests/unit/test_task_deadline_preparation.py` **3 passed（1.14 s）**；定向回归（sqlite_repository + 本测试 + architecture + contracts + research）**748 passed, 1 skipped（124.54 s）**。非 research 任务 deadline 仍为 `started + 330`；准备期超 600 或增量不一致仍 fail-closed。
6. **T4.4 单源预算重测（`2482853`）**：
   - 无界测量（17 入口集、七 cap 全 `1<<31`、外部 120 s 硬超时）：`parse_seconds=45.42` 后 `TIMEOUT_AFTER_120s`；逐源日志 0 行（无源完成）→ **无法完成测量**。
   - 按已知下界×2：131 072 处实测 truncated → `max_paths_per_source=262 144`（2**18），注释保留原句“cap 取已知下界×2，非完整测量，依据为实测 truncated 于 131 072”。
   - 其余六 cap 与 `max_total_paths=1 048 576` 不动；`budget_exhausted ⇒ paths==()` 语义不动。
   - 断言变更仅限旧默认值 pin：`test_taint_budget.py` 拆出 `_LOWER_BOUND_CALIBRATION` + 新增 2× 下界断言；optin pin 改 262 144。定向回归 689 passed, 1 skipped（91.63 s / 105.94 s 两次）。

## 验收端到端（2026-11-05，`--execute`，代码 `2482853`，`artifacts/aud18_t42_e2e`）

- 任务 `task-e1a98eb6…`；`started_at=10:33:05Z`、`deadline_at=10:48:35Z`（330+600）；`route_history=["planner","fuzz","report"]`。
- **deadline 修复生效**：preparation `elapsed_seconds=265.371`、`charged_to_fuzz_cap=false`、`fuzz_budget_available_seconds≈330.0`。
- **污点仍截断**：`status=budget_exhausted`、`reason=taint_budget_exhausted:max_steps_per_function`、`truncated=true`、`path_count=155250`、`caps.max_paths_per_source=262144`；瓶颈已从路径预算转到扫描预算。
- **fuzz 0 执行**：build 11.46 s 后 `exit_code=1`、`verdict=build_failed`；cmake 缺 `/workspace/src/build/version`、`cmake/` 模块（`CheckFileOffsetBits`/`CheckFuncs`）、zlib/bzip2/lzma/lz4/zstd。`executions=0`、`probes=0`、`crashes=0`。

## 历史端到端（唯一一次未 `--execute`；`2384e81` 之前）

- 生产者生效：`task.json` 的 `target.metadata.taint_entry_names` 为 17 个符号。
- `stages["preparation"]`：`status=prepared`、`elapsed_seconds=247.51`、`wall_cap_seconds=600.0`、`charged_to_fuzz_cap=false`、`fuzz_budget_available_seconds≈309.0`。
- 污点：`status=budget_exhausted`、`reason=taint_budget_exhausted:max_paths_per_source`、`path_count=155250`、`truncated=true`、`taint_digest=f6c9952e2f6f00192b503036d6ebebb544c294d0b13e0669396492beed0b1fb6`、`unresolved_entry_names=0`。
- 对照：path_count 从 435 847 → **155 250（被 `max_paths_per_source=131 072` 截断）**；**未达 spec 预期 465**；preparation 从 404.98 s → 247.51 s；fuzz 预算从 0 → 309 s。
- Task 终态：`task_deadline_expired_before_agent_route`（preparation 247.51 s + harness ≈73 s 超过 Task 330 s deadline），不含任何确认漏洞。**该卡点已由 `2384e81` 修复；修复后未重跑端到端。**

## 受控 A/B（2026-11-05，同一进程 / 同一 ProgramMap / 同一 `TaintCaps()`；`C:\tmp\aud18_ab_probe.py`）

- 一次 parse 42.71 s；三臂真实结果：
  - A = 现任 profile 17 项（3 注册 API + 14 回调）：`status=budget_exhausted:max_paths_per_source`、`path_count=155 250`、`truncated=true`、170.39 s、digest `84cf1b9a…`。
  - B = 20 个注册回调（3 格式注册结构体非 NULL 字段，符号取自 `rar5.c:4672-4683`、`7zip.c:504-515`、`filter_xz.c:109-110/459-460`）：`status=budget_exhausted:max_paths_per_source`、`path_count=154 500`、`truncated=true`、177.08 s、digest `35d868d0…`。
  - C（诊断）= 仅 2 个注册 API：`status=path_found`、`path_count=465`、`truncated=false`、98.96 s、digest `e6ba619c…`。
- 结论：扇出源于 reader 回调进入共享解码/工具代码，与是否保留注册 API 无关（A/B 差 750）；465 只能由“仅注册 API”复现。按写死判据（B 截断且 15 万）**保持 A，不改 profile 数据表**。

## 格式作用域污点（2026-11-05，代码 `228bac9`；用户不批抬 cap）

- 做法：`taint_scope_files` 由 profile 数据表 `source_files` 经同一 intake 生产者写入，`discovery.py` 透传；`build_taint_summary` 只分析 scope 文件内定义的函数，作用域外不产事实/路径，SCC 逻辑保留在子集上。`taint_digest` 纳入 `scope_basis_digest`；`ProgramIndex.taint_scope_files` 冻结，`source_facts` 释放后仍可复算。
- fail-closed 六条：无键（历史不变）/ 空 list（`taint_scope_empty`）/ 零匹配或文件缺失（`taint_scope_files_missing`，含部分缺失）/ cap 命中（`budget_exhausted`）/ 入口解析不到（`function_identity_missing`）；不因作用域为空静默放行。
- 真实同进程探针（`C:\tmp\aud18_scope_probe.py`，一次 parse 51.22 s，17 符号全在 scope 内）：
  - A 无 scope：`budget_exhausted:max_steps_per_function`、`path_count=155 250`、`truncated=true`、204.60 s。
  - S 17 入口 + 3 格式源文件：**`path_found`**、`path_count=53 639`、**`truncated=false`**、136.68 s；`functions_analyzed=169`、`scope_defined_functions=187`、`steps=217`、`global_flows=45 447`、`unresolved_entry_names=0`。
  - 准备期 ≈ 51.22 + 136.68 = **187.9 s < 480 s**；判据“scope 后 `truncated=false` 且准备期 < 480 s”**成立**。未抬任何 cap。
- 测试：新增 `tests/research/test_taint_scope.py` 10 passed；`tests/research` 590 passed, 1 skipped；`tests/architecture tests/contracts` 109 passed。既有断言未改。

## 有界样本与 distinct sink 汇总（2026-11-05，代码 `d422449`）

- A：`build_taint_path_sample` 每 tier 前 200 条（常量 `MAX_TAINT_PATH_SAMPLE_PER_TIER`），落 `taint_paths_sample.json`；成功路径不新增 stage 键，失败只写 `sample_status=failed` + `sample_reason`，不拖垮 run。
- 真实 run（不带 `--execute`）：`artifacts/aud18_scope_e2e_sample_2026-11-05`，run_id `9c761706c9164f488933`；`path_found` / `truncated=false` / 53 639；样本 `400/53639`，`sample_digest=c850b45e…`，`taint_digest=95583d…`；snapshot `snap-5efc66086e5b`（工作区被另一条线改动，digest 与上一 run 不同，路径数与 counters 不变）。
- B：`artifacts/aud18_sinks_2026-11-05/sinks.md`，117 组 / 53 639 条；**unguarded 0**、unknown 50 组/4 071 条、guarded 67 组/49 568 条。unknown 高位几乎全是 alloc/free；唯一非生命周期 unknown（`4200`，158 条）已由单点复核修订为 `guarded`。
- **读法**：这张表是 lead 生成器，不是结论。53 639 条路径 ≠ 53 639 个漏洞；`unguarded=0` 只表示静态上未见可疑越界点，不表示漏洞数量或运行时已验证。
- C：`riscv_Convert` **有检查**：4666-4668 `size<8` 早退且 `size-=8`，4671 `i<=size` → `i+3<=原size-5`；`buf` 由 `extract_pack_stream` 3741-3744 给出 `size - bytes_remaining` 容量，分配在 3667-3678（`UBUFF_SIZE=64 KiB`，291 行）。只读，不改代码。
- 测试：`tests/research/test_taint_path_sample.py` 5 passed；`tests/research` 595 passed, 1 skipped；既有断言未改。

## 单点复核（2026-11-05，只读，`artifacts/aud18_sink_audit_2026-11-05/audit.md`）

- 点 1 `dist_cache_touch` `q[idx]`（`rar5.c:851`，污点组 `854/856`，不是 7zip.c）：**有界**。`num` ← `decode_number(&ld)`（`3351`，`uint16_t`，`ld` size=306）；`3369/3387/3502/3509/3519` 分支排除后只剩 `num ∈ {258..261}` → `idx ∈ [0,3]`；`q` 是 `int dist_cache[4]`（`280`）。攻击者可决定槽位，不能越界。
- 点 2 `7zip.c:4200`：**有界**。可证伪断言 A = `s[i]_k + bytes_k ≤ A_i`（`A_i`=4178 malloc 大小），前提 P1-P9 全部有代码依据（`4178`、`4170`、`3661/3764` 只减、`3718/3662/4049` 先归零、`3762/3659` 截断、`4193/3624` 消费=剩余、`4196` bytes<0 返回、`4071` s=0、`4148` i<3）。
- 上一版 `sinks.md` 口径随之修订：`4200` 由 `unknown` → `guarded`；计数 unknown 50 组/4 071 条、guarded 67 组/49 568 条。
- 注意：用户示例断言 `s[i]+bytes ≤ folder_outbytes_remaining` 不成立（该字段在 memcpy 前已扣减），`audit.md` 用 `A_i` 版本并写明证伪方式。

## 遗留（已写入 spec §7.3）

1. 全 declared（690 入口）仍昂贵（435 847 路径）；3 格式 17 入口在无 scope 时仍截断（155 250），**加格式作用域后已非截断**（53 639，spec §11）。
2. `max_paths_per_source` 上调到 262 144 后，瓶颈转移到 `max_steps_per_function=4 194 304`；`max_global_flows=255 200/262 144` 也已接近上限。若继续上调只能按下界×2（4 194 304→8 388 608、262 144→524 288）并标注下界推导，需用户批准。
3. 2048 上限当前不会被真实数据打穿（17 条）；扩容到数百格式时才可能触及，届时 research fail-closed（`paths == ()`）。
4. ~~D2 只移出 fuzz `wall_cap`，未延长 Task deadline~~ **已修（`2384e81`）**：research 任务 deadline = `started + 600 + wall_cap`；准备期/ campaign 各自 fail-closed，非 research 保持 330 s。
5. 要把 path_count 收到 465 量级只能改成“仅注册 API”（C 臂），与 T4.1“API 及其下游真实入口”冲突；**拍板保持 A，不换 C**。
6. harness build 卡点：工作区为裁剪源码树，缺 `build/version`、`cmake/` 模块；容器无 zlib/bzip2/lzma/lz4/zstd。与时间预算无关（build 11.46 s，剩 243 s）。修复需要补全工作区/依赖，属新范围。

## 下一步

- ~~作用域方案已在同进程探针成立；仍需一次真实端到端（不 `--execute`）~~ **已完成**：run `9c761706c9164f488933` 的 `program_index.json` / `taint_summary.json` / `taint_paths_sample.json` 判据成立。
- 有界样本只覆盖每 tier 前 200 条，全量分布仍只能从 `taint_summary.json` 计数推断。
- `sinks.md` 的人工判定绑定 `snap-5efc66086e5b`；工作区变更后必须重算，不能跨 snapshot 复用。点 1/点 2 的静态结论同理。
- 两处静态复核都不产生候选、不进台账；若后续要变成 finding，必须先有运行时证据（Sanitizer/崩溃/独立重放）。
- harness build 需先解决裁剪源码树/依赖缺失，否则 fuzz 永远 0 执行。
- docs commit 含 `.trae/specs/AUD-18-taint-cost-compat/{spec,tasks,progress}.md`、`artifacts/aud18_sinks_2026-11-05/sinks.md`、`sink_groups.json` 与 `artifacts/aud18_sink_audit_2026-11-05/audit.md`。
