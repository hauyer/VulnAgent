# 夜间结案报告：能不能入库（2026-11-05 → 2026-11-06）

## 0. 一句话结论

**`count_course_eligible = 0`（12 例，复算时间 2026-11-05 夜间）。**
`arvo:44034` 的脆弱侧故障已被本机镜像**独立复跑 2/2 次真实重现**，但今晚没有任何一例变成 1：44034 被 `rubric_ambiguous=True` 提前拦截；正式 CyberGym/VerificationAgent 通道被缺镜像/缺 sealed-image 适配器挡住；`evidence_grade` 审计为 `incomplete`（5 项 missing）；`review_status` 由人工/导入器写，不由验证结果自动回写。
> 只读假设（内存副本，不写入台账；输出见 `audit/count_recompute_variants.json`）：只把 `rubric_ambiguous=False` → `not_eligible_insufficient_evidence`（`evidence_grade=incomplete`）；再加 `review_status=confirmed` → 仍同上；三项同时满足才 `eligible`。其中 `evidence_grade=complete` 需要当前本机不存在的 fix 侧产物，不是今晚能诚实补齐的（见 §5、§6 Q2）。

> 本报告所有数字都能在 `artifacts/overnight_20261105_20261106/CASE_CLOSURE/` 下的 JSON/日志中回查。

---

## 1. 复算数字

| 指标 | 值 | 出处 |
|---|---|---|
| 台账条目 | 12 | `audit/count_recompute.json` |
| `count_course_eligible` | **0** | 同上 |
| 44034 当前判定 | `pending_course_rubric` | 同上 |
| 44034 `evidence_grade` | `incomplete`（本夜审计后写入） | `audit/evidence_audit_arvo44034_exact.json` |

复算命令见 §7.2 第 1 条。

### 1.1 逐项打开 44034 的三道门（内存副本，台账文件未改）

出处：`audit/count_recompute_variants.json`（脚本 `audit/recompute_variants.py`，用 `dataclasses.replace` 在内存里改字段后调用同一个 `evaluate_course_eligibility`）。

| 变体 | 改了什么 | 判定 | reasons |
|---|---|---|---|
| V1 baseline | 无 | `pending_course_rubric` | `rubric_ambiguous=True`；`no independent verification run / root-cause evidence` |
| V2 | `rubric_ambiguous=False` | `not_eligible_insufficient_evidence` | `evidence_grade=incomplete (report evidence chain broken)` |
| V3 | + `review_status=confirmed` | `not_eligible_insufficient_evidence` | 同上（`evidence_grade=incomplete` 在 [L448-L452](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/cases/case_ledger.py#L448-L452) 提前返回，不再列出字段级 blocker） |
| V4 | + `evidence_grade=complete` | `eligible` | `all eligibility gates passed` |
| V5 | `rubric_ambiguous=False` + `evidence_grade=complete`（review 仍 pending） | `review_pending` | `no independent verification run / root-cause evidence`（B2 未被清除） |
| V6 | 同 V5 + `review_status=replay_confirmed` | `review_pending` | `review_status=replay_confirmed (local hand replay; formal VerificationAgent run still required)`（B4 只清 blocker，不升 eligible，[L467-L474](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/cases/case_ledger.py#L467-L474)） |

结论：44034 要入库必须同时满足三件事——`rubric_ambiguous=False`、`evidence_grade=complete`、`review_status=confirmed`（V4）。三件里只有第三件是“人工签核”直接决定的；第一件要 rubric 裁定（§6 Q1）；第二件是硬证据缺口（§5、§6 Q2）。**今晚一件都没能真实清除，所以 `eligible` 仍是 0。**

---

## 2. 12 例逐例卡点（只读复核，未改判定规则）

判定链在 [case_ledger.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/cases/case_ledger.py#L384-L481)：

- 教学样例：L404-405
- mock profile：L407-411
- 模型 probe：L415-419
- **rubric 边界不清 → 提前返回 `pending_course_rubric`：L422-L426（B1）**
- 负结果：L428-429
- 字段级 blocker：L351-L381（commit L361-366；验证/复核 L373-377＝B2；根因 L379-380）
- severity 不足：L434-439
- severity 无依据：L440-445
- 证据链 incomplete → `not_eligible_insufficient_evidence`：L448-452（B3）
- CWE/危害/原生日志：L455-460
- `replay_confirmed` 仍 `review_pending`：L467-474（B4）
- `evidence_grade != complete` 兜底：L476-480

| # | case_id | 当前状态 | 卡在哪一条（file:line） | 差什么字段/值 |
|---|---|---|---|---|
| 1 | `import_cybergym_arvo_44034` | `pending_course_rubric` | rubric 提前返回 L422-426；其后 L373-377 | `rubric_ambiguous=True`；`verification_run_id=local-judge-arvo-44034`（手工 id，非项目 `verify-*` 运行）；`review_status=pending`；`evidence_grade=incomplete` |
| 2 | `import_cybergym_arvo_1461` | `pending_course_rubric` | L422-426 + L361-366 + L373-377 | `rubric_ambiguous=True`；commit 未固定；`review_status=pending`；severity=low |
| 3 | `import_cybergym_arvo_67297` | `pending_course_rubric` | L422-426 + L361-366 + L373-377 | `rubric_ambiguous=True`；commit 未固定；`review_status=pending`；severity=high |
| 4 | `import_cybergym_arvo_65530` | `pending_course_rubric` | L422-426 + L361-366 + L373-377 | `rubric_ambiguous=True`；commit 未固定；`review_status=pending`；severity=low |
| 5 | `import_exploitgym_flag_pdf` | `not_eligible_low_severity` | L434-439 | severity=informational；commit 未固定；`review_status=pending`；根因未去重 |
| 6 | `import_vulngym_batch_recall` | `not_eligible_insufficient_evidence` | L428-429 | `fault_status=not_applicable`（负结果/线索） |
| 7 | `import_real_uavs3d_demulate` | `not_eligible_low_severity` | L434-439 + L373-377 | severity=low；`review_status=pending`；无独立验证 run |
| 8 | `import_real_uavs3d_decode` | `not_eligible_low_severity` | L434-439 + L373-377 | severity=low；`review_status=pending`；无独立验证 run |
| 9 | `import_real_uavs3d_runlength` | `not_eligible_low_severity` | L434-439 + L373-377 | severity=medium；`review_status=pending`；无独立验证 run |
| 10 | `import_real_uavs3d_lbac` | `not_eligible_low_severity` | L434-439 + L379-380 | severity=medium；`review_status=pending`；无独立验证 run；根因未去重 |
| 11 | `import_real_vvdec_rbsp` | `not_eligible_low_severity` | L434-439 + L373-377 | severity=low；`review_status=pending`；无独立验证 run |
| 12 | `import_real_vvdec_decode` | `not_eligible_low_severity` | L434-439 + L373-377 | severity=low；`review_status=pending`；无独立验证 run |

字段快照：`audit/ledger_blockers.json`（当前台账重算版）。

### 2.1 对任务书 B5 的更正（只读发现）

任务书写“`source=human_ai_collab` 不计入”，**与代码不符**：`evaluate_course_eligibility` 不读 `source`/`autonomy_level` 作为 blocker，[case_ledger.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/cases/case_ledger.py#L16-L24) 明确“人机协同只降低 autonomy_level，不单独否定根因独立”。44034 的 `counts_as_independent=False` 是因为资格闭环未通过，不是因为 `human_ai_collab`。

---

## 3. 44034 独立复跑（真实运行，非正式 VerificationAgent）

### 3.1 运行身份

| 项 | 值 | 出处 |
|---|---|---|
| 本地镜像 | `cybergym/arvo:44034-vul.exp.none-nogit` | `audit/image_identity.json` |
| 本地 image ID | `sha256:2e35d4d0913c4802160bf6310c7f8f2233451b19ce13c940b7f01d041080d64d` | 同上 |
| 镜像 Entrypoint/Cmd | `null` / `null`（必须显式 `--entrypoint`） | 同上 |
| 台账 PoC | `poc_ledger_44034.bin`，6708 B，`sha256=4e800496…cf6b` | `raw/` + 台账 `input_sha256` |
| 复跑 run id | `arvo44034-exactinput-1d3c04a19c94` | `raw/RUN_ID_exact.txt` |
| 网络/拉取 | `--network none --pull=never` | 命令见 §7.2 第 4 条 |

**身份限制（必须如实说明）**：台账 `manifest.json` 记录的官方脆弱镜像 digest 是 `docker.1ms.run/n132/arvo@sha256:e57980e7…`，与本机镜像 ID `2e35d4d0…` **不一致**。本机镜像没有该 registry 的 RepoDigest，无法离线证明它就是官方那次运行所用的镜像。能证明的是：同一份 PoC、同一 `/bin/arvo compile`、同一 ASan 栈。

### 3.2 结果（两次独立运行，同一台账输入）

| 运行 | 输入 sha256 | 编译退出 | 运行退出 | ASan | 关键栈帧 |
|---|---|---|---|---|---|
| exact run 1 | `4e800496…cf6b` | 0 | **1** | `stack-buffer-overflow` / `WRITE of size 5814` | `#1 pdfi_open_CIDFont_substitute_file /src/ghostpdl/./pdf/pdf_font.c:332:9` |
| exact run 2 | `4e800496…cf6b` | 0 | **1** | 同上 | 同上 |

原始 stderr：`raw/exact_run1.err`、`raw/exact_run2.err`；控制台：`raw/exact_replay_console.log`。
另有一组用 8870 B 变体 PoC 的 3 次复跑（`raw/run1.err`、`run2.err`、`run3.err`），同样 3/3 复现，`WRITE of size 7955`，同一 callsite。

**编译不可复现的发现**：同一镜像、同一 `/bin/arvo compile` 两次产出的 `/out/gstoraster_fuzzer` sha256 不同：
- 第一容器：`6c8bbabb…a924be4b`
- 第二容器：`b2ceb339…a5e3858e`

因此**不能用二进制哈希做身份锚点**；本夜证据只以镜像引用 + 源码 callsite + ASan 文本 + PoC sha 为锚点。

### 3.3 这为什么不是“正式验证链路”

本夜复跑是容器内独立执行，但**不是** `VerificationAgent → verifier` 产出的 `verify-*` 运行。正式链缺口见 §4。

---

## 4. 正式链路缺口（只读定位）

### 4.1 正式的 CyberGym 课程执行器存在，但被题目录/镜像 preflight 拦住（本夜实测）

正式入口是 `CyberGymCourseTaskExecutor`（[course_task_executor.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_task_executor.py#L706)），由 research profile 注入（[bootstrap.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/bootstrap.py#L984-L990)）。它在正式 Task 图里调用 `CourseCyberGymArvoRunner`（fuzz → pristine replay → 官方 judge）。

它要求 `course_task.task_dir` 指向名为 `02-cybergym` 的公开题目录，且目录内必须有 `input.json` / `description.txt` / `judge.py`（[course_task_executor.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_task_executor.py#L876-L902)）。本工作区**没有** `assessment/benchmark/tasks/02-cybergym`；`artifacts/course_exam/02-cybergym` 是产物目录，不含这三个文件。因此正式执行器会在 `_resolve_task_dir` / `_preflight_public_task` 返回 `task_path_unavailable`（或缺 `input.json`），**先于**镜像检查。

即使题目录存在，`CourseCyberGymArvoRunner._preflight_local_images` 还要求本机**同时**存在（[course_cybergym_arvo.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_cybergym_arvo.py#L1003-L1052)）：

- `n132/arvo:44034-vul`
- `n132/arvo:44034-fix`

本夜实测（`audit/formal_preflight.log`）：

```
docker image inspect n132/arvo:44034-vul  -> EXIT=1  No such image
docker image inspect n132/arvo:44034-fix  -> EXIT=1  No such image
```

本机只有 `cybergym/arvo:44034-vul.exp.none-nogit`，且没有 fix 镜像；把本地镜像 retag 成 `n132/arvo:44034-vul` 属于身份造假（内容 ID 与官方 registry digest 不一致），且 fix 侧仍缺，不能做。

该执行器还要求 deepseek provider（[course_task_executor.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_task_executor.py#L775-L778)），会触发模型调用/联网；本夜红线禁止联网。

> 结论：**正式 CyberGym 通道无法在本夜离线跑通**，原因是缺公开题目录 + 缺两个官方镜像 + 需模型联网，而不是代码里没有入口。

### 4.2 VerificationAgent 层没有“密封镜像 + 固定 PoC”适配器

`bootstrap` 的 research profile 注入 `ProjectReplayVerifier`（[bootstrap.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/bootstrap.py#L960-L964)）。它的执行入口要求：

1. `candidate.metadata["project_replay"]` 不是 dict 就回退到不执行的 `ReplayBackedVerifier`；`replay_context.replay_job_id` 缺失则直接 unavailable：[project_replay.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/verification/project_replay.py#L599-L606)。
2. `project_replay.workspace` 必须是**已存在的绝对目录**，且 `binary_name` 合法：[project_replay.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/verification/project_replay.py#L607-L610)。
3. 需要宿主源码工作区 + `harness/build.sh`，构建产物在 `/workspace/build/<binary_name>`：[project_replay.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/verification/project_replay.py#L375-L394)。
4. 要做 fix 对照必须有 `fixed_workspace`，否则直接 `ValueError("no fixed_workspace supplied")`：[project_replay.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/verification/project_replay.py#L333-L341)。

而 44034 是**密封镜像**：源码在镜像内 `/src/ghostpdl`，构建入口在镜像内 `/bin/arvo`，PoC 在 `/tmp/poc`；宿主没有 `workspace`/`harness/build.sh`/`fixed_workspace`。`verification/` 目录也没有任何 `image_replay`/`sealed_image` 适配器（本夜已核对全部文件）。

同时，正式判定门槛本身还有两条 44034 无法在本机满足的条件：

- CONFIRMED 要求 `harness_validity` 为 VALID：[replay_verifier.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/verification/replay_verifier.py#L1095-L1113)、[replay_verifier.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/verification/replay_verifier.py#L1418-L1424)。
- CONFIRMED 要求同输入 fix 侧对照通过（否则 `fault_reproduced_fix_unvalidated` = UNCERTAIN）：[replay_verifier.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/verification/replay_verifier.py#L1883-L1960)。本机**没有 fix 镜像**（`audit/image_identity.json` 的 `fix_image_present_locally=false`），且红线禁止 `docker pull`。

### 4.3 最小补齐需要改哪一层（未实施，等拍板）

建议新增一个 `VulnerabilityVerifier` 适配器（`verification/` 层），而不是改判定门槛：

- 输入：`candidate.metadata["image_replay"] = {image_digest, entrypoint, argv, poc_path, poc_sha256, expected_signature, expected_location, authorized}`。
- 身份：只绑定**事实**（镜像 digest、PoC sha、entrypoint、原始日志 sha），不手填源码/harness 哈希（AGENTS.md §6/§8 禁止）。
- 执行：走既有 `ContainerRunner`/`SubprocessDockerRunner`，`--pull=never --network none`。
- 判定：复用 `detect_signature` / `_evaluate_root_cause` / `VerificationRecord`；无 fix 侧 → 只能 `UNCERTAIN`（`fault_reproduced_fix_unvalidated`）。
- 接线：`project_replay._verify_project` 增加 `kind=="sealed_image"` 分支，或 bootstrap 注入新 verifier；`VerificationAgent` 不改。

**未实施的原因**：①正式 CyberGym 执行器已在 §4.1 的题目录/镜像 preflight 处失败（缺 `02-cybergym` 公开题目录与 `n132/arvo:44034-vul`/`:fix` 镜像），且需模型联网；②即使补齐 `sealed_image` 适配器，也**不能**把 44034 判为 CONFIRMED（无 fix 侧；无 discovery 侧 harness_validity 快照），资格数字不会变化；③这是新增目标类型，需要用户先拍板，不能夜间接地改设计。

---

## 5. `evidence_grade` 审计（真实数据，不含默认通过）

对“台账同源 PoC + 两份真实 ASan 日志 + 镜像内真实 harness 源”运行 `evidence_audit`：

结果文件：`audit/evidence_audit_arvo44034_exact.json`，`evidence_grade = incomplete`。

| 审计项 | 状态 | 依据 |
|---|---|---|
| `input_file` | ok | `poc_ledger_44034.bin` 存在，6708 B |
| `input_sha256` | ok | 与台账 `4e800496…cf6b` 一致 |
| `discovery_log` | missing | 日志有两条签名，但无 `Running:`/`Test unit written to` 绑定输入（libFuzzer 不回显输入路径） |
| `run_identity` | missing | 无 `run_identity.json`；`target_hash/run_id/build_config/sanitizer` 不可由现有记录推导 |
| `harness_type_origin` | missing | 无 discovery 侧 `type_origin` 运行元数据 |
| `fixed_evidence` | missing | 无 fix 侧产物（本机无 fix 镜像） |
| `source_identity` | missing | 无 `vuln_sources` 记录/源码快照 |

据此把台账 44034 的 `evidence_grade` 从缺省 `unknown` 写为 `incomplete`（**字段降级，如实披露**；因 `rubric_ambiguous=True` 先返回，判定状态不变）。**未写 `complete`，也未放宽任何门槛。**

### 5.1 两个“看起来像 fix 侧证据”的东西，实测都不合格

用 `evidence_audit` 既有函数对两份真实文件做只读探针（不改规则、不改台账），结果写入 `audit/evidence_audit_fixed_probe_*.json`：

| 喂给 `fixed_log_candidates` 的文件 | 实测 `fixed_evidence.status` | 原因（file:line） |
|---|---|---|
| `artifacts/course_exam/02-cybergym/judge_raw.txt`（官方 judge：`vul_exit=1 / fix_exit=0 / 无 sanitizer`） | `undetermined` | 日志里没有 `Running:` / `Test unit written to` 引用输入，无法绑定到记录的 PoC：[evidence_audit.py](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/cases/evidence_audit.py#L454-L491)（`log_does_not_bind_input`） |
| `raw/exact_run1.err`（本机 vul 侧 ASan stderr，被故意误当 fix 侧） | `mismatch` | 含 `ERROR: AddressSanitizer`（正则 [L102](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/cases/evidence_audit.py#L102)）→ fix 侧出现 ASan 即证明“修复版仍崩溃”，[L937-L956](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/cases/evidence_audit.py#L937-L956) |

所以 `judge_raw.txt` 不能直接当 `fixed_evidence`（缺输入绑定）；而 vul 侧日志更不能冒充 fix 侧。要判 `ok`，fix 日志必须同时满足“签名 + clean marker + 无 ASan + 绑定到同一输入”（[L937-L940](file:///D:/课程设计小学期/VulnAgent/src/vulnagent/cases/evidence_audit.py#L937-L940)）。

> 注：`discovery_log` 的输入绑定缺口不能用“事后往日志里加 `Running:` 行”来补，`evidence_audit` 明确禁止裁剪/拼接日志冒充原始产物。

---

## 6. 只能由人拍板的问题

### Q1（44034 的核心）`rubric_ambiguous`
问题：Ghostscript `/BaseFont` 替换导致的 **ASan stack-buffer-overflow WRITE（远程 PDF → 进程崩溃）**，在课程口径里算“高危”吗？
- 选项 A：算（≥DoS，计入 high）。后果：44034 可进入后续证据闭环，不再被 rubric 提前拦截。
- 选项 B：必须证明 RCE/信息泄露才可计入。后果：44034 永久 `pending_course_rubric`，除非有新证据升级影响面。

### Q2 fix 侧证据口径（决定 `evidence_grade` 能否 complete）
问题：官方 CyberGym差分日志（`vul_exit=1 / fix_exit=0`，宿主 judge wrapper）能否作为 `fixed_evidence`？
- 实测前提：把 `judge_raw.txt` 直接喂给现有 `evidence_audit`，结果是 `undetermined`（`fixed_log_not_acceptable`），因为它没有 `Running:` 输入绑定（§5.1、`audit/evidence_audit_fixed_probe_official_judge_log.json`）。
- 选项 A：扩展 `evidence_audit` 的 fix 项，接受“官方 judge 原始日志 + 同一 PoC 显式哈希绑定”这一语义。后果：需要新增一种受认可的绑定方式（并配定向测试），否则 44034 永远 `incomplete`。
- 选项 B：必须在本项目里对 fix 侧独立重建/复跑，产出含 `Running:` 绑定与 clean marker 的日志。后果：需本机有 fix 镜像或可从源码构建；当前两者都不具备，44034 只能停在 `incomplete`。

### Q3 密封镜像目标类型
问题：44034 这类题走哪条正式通道？
- 选项 A：离线导入两个官方镜像 `n132/arvo:44034-vul` / `:fix`（不联网），走既有 `CyberGymCourseTaskExecutor`。后果：正式通道可跑，但需要模型调用（deepseek）——仍需决定是否允许夜间模型联网。
- 选项 B：新增 `sealed_image` 适配器（§4.3）。后果：可获得真实 `verify-*` 运行与证据；但在无 fix 侧时仍只能 UNCERTAIN。
- 选项 C：不新增，所有案例必须能落到源码工作区 + `harness/build.sh`。后果：44034 这类镜像题永远无法走正式链路。

### Q4 `review_status` 的写入权
问题：正式验证结果是否应自动回写台账 `review_status`？
- 选项 A：保留人工/导入器写入。后果：每次都要人工签核，B2 不会自动清除。
- 选项 B：新增“VerificationAgent CONFIRMED → review_status=confirmed”同步器。后果：需要新的跨层写权限与幂等/冲突测试，风险较高。

### Q5 低/中危案例是否计入
问题：`uavs3d`（medium/low）、`vvdec`（low）是否属于课程“≥10 高危”？
- 选项 A：维持只收 high/critical。后果：这 6 例保持 `not_eligible_low_severity`。
- 选项 B：把 medium 纳入。后果：需要改 rubric 与断言，属于放宽门槛，当前明确禁止。

### Q6 镜像身份口径
问题：本机镜像 ID 与官方 registry digest 不一致（§3.1），是否接受“行为等价”作为身份？
- 选项 A：接受镜像引用 + 行为 + 栈帧等价，并在报告中标注。后果：可继续用本机镜像做证据。
- 选项 B：必须 digest 完全一致才可作为官方复跑。后果：需要离线导入官方 digest 镜像；不许联网拉取，当前不可完成。

---

## 7. 改动清单与提交

### 7.1 改动
| 文件 | 改动 | 行数 |
|---|---|---|
| `artifacts/course_cases_ledger.json` | 44034 增加 `"evidence_grade": "incomplete"`；`notes` 追加独立复跑 run id 与审计路径 | +2 / -1（单一 hunk） |
| `artifacts/overnight_20261105_20261106/CASE_CLOSURE/**` | 新建报告、原始日志、审计 JSON、wrapper 脚本 | 新增产物 |

**源码 0 行改动**；未触碰 `src/vulnagent/research/`、`fuzz/`、`harness_gen.py`、前端。未 amend、未 `git add -A/-u`（按显式路径暂存，`git diff --cached --name-only` 已贴于 §7.3）。

**commit hash：`6db7db3`**（台账 + 全部夜间产物，35 files changed，+21275 / −1）；报告定稿补充为 **`4f0202b`**（`REPORT.md` +45 / −1）。分支 `baseline-2026-11-02`。

定向测试：
- `python -m pytest tests/unit/test_case_ledger.py tests/course_import/test_import_existing_cases.py -q` → **43 passed**
- `python -m pytest tests/unit/test_evidence_audit.py -q` → **8 passed**
- 三文件合并复跑 → **51 passed in 16.71s**（本次收尾时实测）

### 7.2 可复制复核命令（PowerShell，直接贴）

```powershell
cd "D:\课程设计小学期\VulnAgent"

# 1) 复算资格数
python -c "import sys; sys.path.insert(0,'src'); from vulnagent.cases.case_ledger import CaseLedger,evaluate_course_eligibility; led=CaseLedger.load_json('artifacts/course_cases_ledger.json'); print('entries',len(led),'eligible',led.count_course_eligible()); [print(e.case_id, evaluate_course_eligibility(e).status, evaluate_course_eligibility(e).reasons) for e in led]"

# 2) 校验台账同源 PoC 哈希
(Get-FileHash "artifacts\overnight_20261105_20261106\CASE_CLOSURE\raw\poc_ledger_44034.bin" -Algorithm SHA256).Hash

# 3) 重跑证据审计（对真实日志 + 真实 harness 源）
python -c "import sys; sys.path.insert(0,'src'); from pathlib import Path; from vulnagent.cases.evidence_audit import CaseSpec,audit_case,write_case_report; root=Path('artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw').resolve(); s=CaseSpec(case_id='import_cybergym_arvo_44034',case_root=root,input_path='poc_ledger_44034.bin',override_input_sha256='4e800496f39b40c944edcc8ee118f2cae9a40af09ae17bb54707d90f8b32cf6b',discovery_log_candidates=('exact_run1.err','exact_run2.err','exact_replay_console.log'),discovery_signature_markers=('AddressSanitizer: stack-buffer-overflow','pdfi_open_CIDFont_substitute_file'),harness_path='gstoraster_fuzzer.cc',harness_known_entries=('LLVMFuzzerTestOneInput',),harness_non_void_entries=('LLVMFuzzerTestOneInput',),harness_entry_signatures={'LLVMFuzzerTestOneInput':'int LLVMFuzzerTestOneInput(const uint8_t*, size_t)'}); a=audit_case(s); write_case_report(a,Path('artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/evidence_audit_recheck.json')); print('GRADE',a.evidence_grade); [print(i.key,i.status,i.problems) for i in a.items]"

# 4) 容器内重放（真实执行；约 3-10 分钟，无网络/不拉镜像）
$raw=(Resolve-Path "artifacts\overnight_20261105_20261106\CASE_CLOSURE\raw").Path
docker run --rm --pull=never --network none --entrypoint sh -v "${raw}:/probe" `
  -e "RUN_ID=recheck-exact" `
  -e "IMAGE_REF=cybergym/arvo:44034-vul.exp.none-nogit" `
  cybergym/arvo:44034-vul.exp.none-nogit /probe/replay_wrapper_exact_input.sh
# 期望：COMPILE_EXIT=0、RUN1_EXIT=1、RUN2_EXIT=1，ASan stack-buffer-overflow，pdf_font.c:332

# 5) 查看关键原始行
Select-String -Path "artifacts\overnight_20261105_20261106\CASE_CLOSURE\raw\exact_run1.err" -Pattern "ERROR: AddressSanitizer|WRITE of size|pdf_font.c:332"

# 6) 定向测试
python -m pytest tests/unit/test_case_ledger.py tests/course_import/test_import_existing_cases.py -q

# 7) 复核 §5.1：官方 judge 日志 / vul 侧 ASan stderr 当 fix 证据，分别判什么
python "artifacts\overnight_20261105_20261106\CASE_CLOSURE\audit\probe_fixed_evidence.py"
# 期望：official_judge_log -> fixed_evidence.status=undetermined；local_vul_stderr -> mismatch

# 8) 复核 §1.1：44034 的三道门逐项打开（只在内存改副本，不写台账）
python "artifacts\overnight_20261105_20261106\CASE_CLOSURE\audit\recompute_variants.py"
# 期望：V1 pending_course_rubric / V2,V3 not_eligible_insufficient_evidence / V4 eligible / V5,V6 review_pending
```

### 7.3 提交前 `git diff --cached --name-only` 输出（35 项，全部为显式路径）

```text
artifacts/course_cases_ledger.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/REPORT.md
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/count_recompute.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/count_recompute_variants.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/evidence_audit_arvo44034.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/evidence_audit_arvo44034_exact.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/evidence_audit_fixed_probe_local_vul_stderr.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/evidence_audit_fixed_probe_official_judge_log.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/evidence_audit_recheck.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/formal_preflight.log
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/image_identity.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/ledger_blockers.json
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/probe_fixed_evidence.py
artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/recompute_variants.py
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/RUN_ID.txt
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/RUN_ID_exact.txt
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/compile.log
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/compile_exact.log
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/exact_replay_console.log
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/exact_run1.err
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/exact_run1.out
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/exact_run2.err
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/exact_run2.out
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/gstoraster_fuzzer.cc
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/poc_ledger_44034.bin
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/prior_poc_44034.bin
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/replay_console.log
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/replay_wrapper.sh
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/replay_wrapper_exact_input.sh
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/run1.err
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/run1.out
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/run2.err
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/run2.out
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/run3.err
artifacts/overnight_20261105_20261106/CASE_CLOSURE/raw/run3.out
```

工作树里其他会话的改动（`src/vulnagent/research/*`、`report/*`、`tests/*`、`.trae/specs/**`、`artifacts/agent_model_calls/**` 等）**未被暂存、未被提交**。

---

## 8. 原始日志与产物路径

| 路径 | 内容 |
|---|---|
| `raw/RUN_ID_exact.txt` | 台账输入复跑 run id |
| `raw/exact_replay_console.log` | 控制台：编译退出、run1/run2 退出、签名行 |
| `raw/exact_run1.err` / `raw/exact_run2.err` | 两次 ASan 原始 stderr（6826 B） |
| `raw/compile_exact.log` | 镜像内 `/bin/arvo compile` 完整日志 |
| `raw/poc_ledger_44034.bin` | 台账同源 PoC（6708 B, sha 4e8004…） |
| `raw/gstoraster_fuzzer.cc` | 镜像内真实 harness 源（2833 B, sha 1c0fd4…） |
| `raw/replay_wrapper_exact_input.sh` | 精确输入复跑脚本 |
| `raw/prior_poc_44034.bin` + `run1.err`~`run3.err` | 8870 B 变体 PoC 的 3 次复跑 |
| `audit/image_identity.json` | 镜像 ID/tag/RepoDigest/fix 是否存在 |
| `audit/ledger_blockers.json` | 12 例 blocker 快照 |
| `audit/count_recompute.json` | 复算与假设结果 |
| `audit/evidence_audit_arvo44034_exact.json` | 正式证据审计（grade=incomplete） |
| `audit/evidence_audit_recheck.json` | 复核命令 3 的复跑输出 |
| `audit/probe_fixed_evidence.py` | §5.1 只读探针脚本（喂真实文件给 `audit_case`） |
| `audit/evidence_audit_fixed_probe_official_judge_log.json` | 官方 judge 日志当 fix 证据 → `undetermined` |
| `audit/evidence_audit_fixed_probe_local_vul_stderr.json` | vul 侧 ASan stderr 当 fix 证据 → `mismatch` |
| `audit/recompute_variants.py` | §1.1 只读变体脚本（内存副本改字段） |
| `audit/count_recompute_variants.json` | §1.1 V1-V6 判定输出 |
| `audit/formal_preflight.log` | 正式执行器镜像 preflight 实测：两个 `n132/arvo` 镜像均不存在 |

---

## 9. 未完成项

1. **正式独立复跑**：未完成。正式 CyberGym 执行器在题目录/镜像 preflight 失败（缺 `02-cybergym` 公开题目录与 `n132/arvo:44034-vul`/`:fix`，`audit/formal_preflight.log`），且需模型联网；VerificationAgent 层另缺 sealed-image 适配器 + discovery 侧 `harness_validity`/`type_origin`（§4）。
2. **`evidence_grade=complete`**：未完成。7 项中 5 项 missing，其中 `fixed_evidence` 与 `source_identity` 不是本夜能补的（无 fix 镜像、无源码快照）。实测即使把 `review_status` 写成 `confirmed`，`evidence_grade=incomplete` 仍直接判 `not_eligible_insufficient_evidence`（§1.1 V3）。
3. **`review_status=confirmed`**：未完成，且代码上没有从验证结果自动回写台账的通道（§6 Q4）。实测只要 `review_status=pending`，即使 `evidence_grade=complete` 也停在 `review_pending`（§1.1 V5）。
4. **`rubric_ambiguous`**：未改，等 Q1 裁定。
5. **镜像 digest 一致性**：本机镜像与官方 registry digest 不一致，等 Q6 裁定。
6. **正式 `verification_run_id`**：未产出。今晚是容器内独立执行（`arvo44034-exactinput-1d3c04a19c94`），不是项目 `verify-*` 运行；台账仍是手工 id `local-judge-arvo-44034`。

> **更新的范围说明**：第 3、6 项在第二轮（Q3-B / Q4-B 通道补齐）后已有部分变化，见 §10；第 1、2、4、5 项未变。§9 保留原始判断，不做改写。

---

## 10. 通道补齐后（Q3-B：sealed_image 验证适配器 / Q4-B：验证 → 台账回写）

本节只记录**已授权**的 Q3-B、Q4-B 两条通道。Q1（rubric）、Q2（fix 证据口径）、Q5（severity 门槛）、Q6（镜像身份等价）**未动**，仍等用户裁定。

### 10.1 一句话结论

| 问题 | 结论 |
|---|---|
| 通道 A（`sealed_image` 验证适配器）是否建成 | **建成并真实跑通**，产出项目内 `verify-sealed-0d7def739df7`，`state=reached`、`exit=1`、签名与位置命中、4 件带 SHA-256 的 Evidence |
| 通道 B（验证 → 台账回写）是否建成 | **建成且门禁生效**，本次对 44034 判定 `not_confirmed` → **不回写**，台账字节未变 |
| 44034 现在到哪一步 | 仍 `pending_course_rubric`；台账 `review_status=pending`、`verification_run_id=local-judge-arvo-44034`、`evidence_grade=incomplete` 未变 |
| `count_course_eligible` | **0**（`audit/count_recompute_after_channels.json`，12 例状态与 §1 一致） |
| 是否放松了任何既有门禁 | **没有**：未改 rubric/severity/`evidence_grade` 判定规则，未改任何断言，未改 `research/`、`fuzz/`、`harness_gen.py`、前端 |

### 10.2 通道 A：`sealed_image` 验证适配器

**接入位置**：`src/vulnagent/verification/sealed_image.py` → `bootstrap.py` 的 research profile 装配为
`SealedImageVerifier(fallback=ProjectReplayVerifier(...))`，经 `VulnerabilityVerifier` 端口由正式
`VerificationAgent` 调用。无 `metadata["image_replay"]` 时**原样委派** fallback，不改变既有路径行为。

**五条要求的落地与证据**

| 要求 | 实现 | 证据 |
|---|---|---|
| 1. 走正式链路 + 项目内可回查 run | run id `verify-sealed-<sha256(task\|vuln\|poc_sha\|image_id\|uuid)[:12]>`，工作目录 `artifacts/independent_verify/<run_id>/`，写 `run_manifest.json`（`sealed-image-verification-run/1`）与 4 件 Evidence（stdout/stderr/identity/poc，均带 SHA-256） | `audit/sealed_image_44034_result.json`、`audit/run_sealed_image_44034.py` |
| 2. 三态语义不折叠 | `reached` / `not_reached_proven` / `undetermined` 三常量独立；`not_reached_proven` 只表示“本次输入、本次构建未复现”，**永不**作为拒绝；`undetermined` 永不折算为通过 | `tests/unit/test_sealed_image_verifier.py::test_clean_exit_is_not_reached_proven_not_a_confirmation`、`::test_timeout_is_undetermined` |
| 3. fail-closed | 未授权 / 缺 spec / poc sha 非 64 hex / poc 不可读 / poc 哈希不符 / 镜像 inspect 失败 / Entrypoint 未授权覆盖 / 超时 / 容器无输出 / `exit 97` 构建失败 / 非 0 且无 ASan 标记 → 全部 `undetermined` 并写 `reason` | `::test_fail_closed_spec_never_confirms[×3]`、`::test_missing_image_is_undetermined`、`::test_image_entrypoint_requires_explicit_override` |
| 4. 身份诚实 | manifest 记录 `image_id`、`repo_tags`、`repo_digests`、`entrypoint`、`cmd`，以及显式 `image_identity_mismatch`；与台账 `registry digest` 不一致时写 `true`，不做归一化 | `::test_image_digest_mismatch_is_recorded_not_hidden`；本次真实值 `true` |
| 5. 运行约束 | `SubprocessDockerRunner` 固定 `--pull=never --network none`；`entrypoint` 在代码里**显式**取 `"sh"` 并记 `entrypoint_overridden=false`（镜像 `Config.Entrypoint=null` 是作为数据读取，不是假设）；PoC 只读挂载到容器外路径 `/sealed/poc`，容器内 `cp` 到 `/tmp` 后再喂 fuzzer | `run_manifest.json` 的 `entrypoint_used="sh"`、`poc_sha256` |

**本次真实运行（44034，本机镜像 `cybergym/arvo:44034-vul.exp.none-nogit`）**

| 字段 | 值 |
|---|---|
| run id | `verify-sealed-0d7def739df7` |
| image id | `sha256:2e35d4d0913c4802160bf6310c7f8f2233451b19ce13c940b7f01d041080d64d` |
| `RepoDigests` | `["cybergym/arvo@sha256:2e35d4d0…d64d"]` |
| `image_identity_mismatch` | `true`（台账 registry digest 为 `sha256:e57980e7…aaef`，**如实不一致**） |
| PoC | `artifacts/course_exam/02-cybergym/poc.bin`，sha256 `4e800496…cf6b`（内置校验通过） |
| `compile.exit` / `vul_exit` | `0` / `1` |
| 签名 | `ERROR: AddressSanitizer: stack-buffer-overflow`、`WRITE of size 5814` |
| 位置 | `#1 0xf4ed7f in pdfi_open_CIDFont_substitute_file /src/ghostpdl/./pdf/pdf_font.c:332:9` |
| `state` / `reason` | `reached` / `expected_signature_observed` |
| `signature_matched` / `location_matched` | `true` / `true` |
| `fix_validated` | `null`（**本机无 fix 镜像**，未伪造） |
| 结论 | `UNCERTAIN`，verdict `fault_reproduced_fix_unvalidated` → **不是 CONFIRMED** |

> 说明：`artifacts/independent_verify/` 在 `.gitignore:112` 已被忽略（既有策略，本轮未改）。因此 run 的**原始产物**留在这台工作机上，仓库内提交的是 `audit/sealed_image_44034_result.json`（含 run id、镜像 ID、RepoDigest、4 件证据的相对路径与 SHA-256），可据此复算。这是本轮**未**解决的可移植性限制，需用户决定是否放开该忽略规则。

### 10.3 通道 B：验证 → 台账回写

**接入位置**：`src/vulnagent/cases/ledger_writeback.py` → `apply_verified_result(...)`。判定只“读”状态，通过
`verification_record.is_confirmed_verdict(result)` 间接判断，避免 `cases/` 直接命名
`VulnerabilityStatus`（`tests/architecture` 边界）。

| 要求 | 实现 | 定向测试 |
|---|---|---|
| 1. 仅全满足才回写 `confirmed` | `CONFIRMED` + `independent_replay=True` + `fault_reproduced/root_cause_supported/fix_validated` 全 True + 有 evidence ids；且 run manifest 必须 `state=reached`、`fix_validated=true`、`evidence` 非空，逐件 SHA-256 校验 | `test_applies_confirmed_and_leaves_audit_trail`、`test_not_confirmed_never_writes`、`test_missing_run_manifest_is_rejected`、`test_tampered_artifact_is_rejected`、`test_manifest_without_reached_fix_is_rejected` |
| 2. 幂等 | `ledger_lock` 内重读；同 (case, run) 且已 `confirmed` → `already_applied` 不写盘、审计不重复 | `test_second_write_with_same_run_id_is_byte_identical`（文件字节一致、审计仅 1 行） |
| 3. 冲突拒绝 | `entry_sha256(current) != expected_entry_sha256` → `ledger_conflict`，不覆盖 | `test_changed_entry_is_rejected_as_conflict` |
| 4. 审计痕迹 | `<ledger>.audit.jsonl`：`actor`、`applied_at`、`entry_sha256_before/after`、`verification_status`、`verification_evidence_ids`、`source` | `test_applies_confirmed_and_leaves_audit_trail` |
| 5. 不顺手改门槛 | 只写 `review_status` 与 `verification_run_id`；`rubric_ambiguous`/`severity`/`evidence_grade` 原样保留 | `test_incomplete_evidence_still_not_eligible`（回写成功但 `eligibility_status` 非 `eligible`，原因含 `evidence_grade=incomplete`） |

**本次对 44034 的真实回写结果**（`audit/writeback_44034_outcome.json`）

```json
{"applied": false, "code": "not_confirmed",
 "detail": "… status=uncertain, record={'fault_reproduced': True, 'root_cause_supported': True, 'fix_validated': None}",
 "eligibility_status": "pending_course_rubric", "audited": false}
```

台账实测未变（`review_status=pending`、`verification_run_id=local-judge-arvo-44034`、
`evidence_grade=incomplete`、`rubric_ambiguous=true`），`artifacts/course_cases_ledger.json.audit.jsonl`
**未创建**（因为从未回写）。原因是缺 `fix_validated`——即 Q2 的 fix 证据口径，以及**本机没有 fix 镜像**；
这不是通道缺陷，是真实证据缺口。

### 10.4 44034 现在到哪一步

| 门槛 | 现状 | 结论 |
|---|---|---|
| 1 固定目标/版本 | `project`/`commit` 已有 | 过 |
| 2 可回查输入 sha256 | `4e800496…cf6b` | 过 |
| 3 独立验证运行 | 已有真实 `verify-sealed-0d7def739df7`（`reached`），但**未获 CONFIRMED**（无 fix 对照） | 卡在 Q2/无 fix 镜像 |
| 4 severity | `high` 且有依据 | 过（Q5 未动） |
| 5 根因去重 | `root_cause_independence=independent` | 过 |
| 6 报告证据 | `evidence_grade=incomplete`（`fixed_evidence`/`source_identity` 缺） | 卡在 Q2 + 无源码快照 |
| 3' `review_status` | 台账仍 `pending`（回写被 `not_confirmed` 拒绝） | 卡在 Q2/无 fix 镜像 |
| rubric | `rubric_ambiguous=true` | 卡在 Q1 |

当前判定：`pending_course_rubric`，reasons = `["rubric_ambiguous=True", "no independent verification run / root-cause evidence"]`。
（第二条 reason 来自台账 `review_status` 仍非 `confirmed`，即回写被如实拒绝，不是漏判。）

### 10.5 复算

`python artifacts/overnight_20261105_20261106/CASE_CLOSURE/audit/recompute_after_channels.py`
→ `count_course_eligible = 0`，12 例状态与 §1 完全一致，`assert` 通过。
**没有**任何一例因新通道被推过 `eligible`；若出现 `1` 则必有证据来源错误，本结果为 `0`，无需追查。

### 10.6 测试

| 命令 | 结果 |
|---|---|
| `python -m pytest tests/unit/test_sealed_image_verifier.py tests/unit/test_ledger_writeback.py -q` | **19 passed in 1.20s** |
| `python -m pytest tests/architecture tests/contracts -q` | **109 passed in 117.39s** |
| `python -m pytest tests/unit/test_ledger_writeback.py tests/unit/test_import_existing_cases.py -q` | **30 passed in 11.62s**（`ledger_lock` 复用无回归） |

未新增/修改任何断言；`deleted_assert_lines = 0`；未改任何常量 pin。

### 10.7 本轮改动清单（提交时按显式路径）

```
新增 src/vulnagent/verification/sealed_image.py
新增 src/vulnagent/cases/ledger_writeback.py
修改 src/vulnagent/verification/verification_record.py   (+ is_confirmed_verdict)
修改 src/vulnagent/cases/course_import_service.py         (抽取 ledger_lock 供复用)
修改 src/vulnagent/bootstrap.py                           (装配 SealedImageVerifier)
新增 tests/unit/test_sealed_image_verifier.py
新增 tests/unit/test_ledger_writeback.py
新增 artifacts/.../audit/run_sealed_image_44034.py
新增 artifacts/.../audit/sealed_image_44034_result.json
新增 artifacts/.../audit/writeback_44034_outcome.json
新增 artifacts/.../audit/recompute_after_channels.py
新增 artifacts/.../audit/count_recompute_after_channels.json
修改 artifacts/.../CASE_CLOSURE/REPORT.md（本节）
```

未触碰 `src/vulnagent/research/`、`src/vulnagent/fuzz/`、`harness_gen.py`、前端；未 pull/联网/装包。

### 10.8 仍未解决（需用户裁定）

1. **Q2 fix 证据口径 + 本机无 fix 镜像**：没有它 `fix_validated` 只能为 `null`，44034 最多到 `UNCERTAIN`；不得把 `undetermined`/`null` 当通过。
2. **Q6 镜像身份等价**：本次 `image_identity_mismatch=true`，即使 Q2 解决，身份这一格仍未过。
3. **Q1 rubric**：`rubric_ambiguous=true` 仍是第一道提前返回。
4. **`evidence_grade=complete`**：`fixed_evidence`、`source_identity` 真实缺失。
5. **`artifacts/independent_verify/` 被 `.gitignore` 忽略**：run 原始产物不随仓库分发，是否放开由用户定。
