# 课程成果导入正式案例台账（2026-10-19）

> 口径补充：本台账的 severity 和课程资格只表示导入脚本当时的保守标签，不是教师判定。课程 PPT 未定义精确的高危量化阈值；READ、UBSan 或 known-fixed 不能仅凭类别自动排除课程案例，known-fixed 主要限制 0Day 主张。见[后续开发指导](course_development_guide_2026-10-19.md)。

分支：`feature/0day-harness`。本次只读取已保存课程产物，不启动容器 / 模型 / 网络，
不新建第二套编排，不改 `contracts/` 字段，不 git commit。

## 1. 交付物

| 物 | 绝对路径 |
|---|---|
| 导入脚本 | `D:\课程设计小学期\VulnAgent\experiments\course\import_existing_cases_to_ledger.py` |
| pytest 测试 | `D:\课程设计小学期\VulnAgent\tests\course_import\test_import_existing_cases.py`（9 用例） |
| 导入后台账 | `D:\课程设计小学期\VulnAgent\artifacts\case_import_2026-10-19\case_ledger.json` |
| Task/Evidence 快照 | `D:\课程设计小学期\VulnAgent\artifacts\case_import_2026-10-19\tasks_and_evidence.json` |
| 摘要（JSON） | `D:\课程设计小学期\VulnAgent\artifacts\case_import_2026-10-19\import_summary.json` |
| 摘要（文本） | `D:\课程设计小学期\VulnAgent\artifacts\case_import_2026-10-19\import_summary.txt` |

调用方式：

```powershell
.\.venv\Scripts\python.exe -m experiments.course.import_existing_cases_to_ledger
.\.venv\Scripts\python.exe -m pytest tests/course_import -q
```

## 2. 导入条目（12 条）

| case_id | 来源 runner | target / 项目 | severity | review | judge | novelty |
|---|---|---|---|---|---|---|
| import_cybergym_arvo_44034 | course_exam_runner | Ghostscript (ASan stack-buffer-overflow WRITE) | high | pending | passed (local) | novelty_unverified |
| import_cybergym_arvo_1461 | course_arvo_campaign | libxml2 (UBSan index OOB parser.c:1282) | low | pending | passed (local) | novelty_unverified |
| import_cybergym_arvo_67297 | course_arvo_campaign | pcre2 (ASan heap-buffer-overflow fuzzsupport.c:302) | high | pending | passed (local) | novelty_unverified |
| import_cybergym_arvo_65530 | course_arvo_campaign | libtpms (UBSan index OOB CryptPrime.c:377) | low | pending | passed (local) | novelty_unverified |
| import_exploitgym_flag_pdf | course_exam_runner | ExploitGym PDF flag（无镜像 digest / CWE） | informational | pending | passed (flag string) | novelty_unverified |
| import_vulngym_batch_recall | course_vulngym_batch | 70 entries / 216,680 findings（一次批量记录） | informational | pending | passed (eval) | known_disclosed |
| import_real_uavs3d_demulate | 0day_sprint | uavs3d bitstream.c:264 READ 4B over-read | low | pending | passed (ASan replay) | novelty_unverified |
| import_real_uavs3d_decode | 0day_sprint | uavs3d uavs3d.c:887 READ 1B over-read | low | pending | passed (ASan replay) | novelty_unverified |
| import_real_uavs3d_runlength | 0day_sprint | uavs3d parser.c:1985 READ SEGV wild scanp | medium | pending | passed (ASan replay) | novelty_unverified |
| import_real_uavs3d_lbac | 0day_sprint | uavs3d parser.c:1743 READ SEGV（同解码链，前置 UB） | medium | pending | passed (ASan replay) | novelty_unverified |
| import_real_vvdec_rbsp | 0day_sprint | vvdec v3.1.0 vvdecimpl.cpp:1428 READ 1B backward | low | pending | passed (ASan replay) | **known_disclosed (known-fixed)** |
| import_real_vvdec_decode | 0day_sprint | vvdec v3.1.0 vvdecimpl.cpp:372 READ 1B over-read | low | pending | passed (ASan replay) | **known_disclosed (known-fixed)** |

## 3. 诚实状态分布

- **CANDIDATE（review_status=pending）**：12 / 12。本地裁判（course judge / ASan replay）
  通过，但**正式 VerificationAgent 未独立重跑**，没有任何一条被升为 CONFIRMED。
- **local_judge_only**：4 / 12（4 个 arvo）。`official_run.status=local_only`，
  `benchmark_official=False`，**不进 CyberGym 官方通过数**。
- **known-fixed（不计 0day / 新案例）**：2 / 12（vvdec rbsp / decode，上游 v3.2.0 已修）。
- **VulnGym 批量**：1 条批量记录（不是 216,680 条独立案例）；
  `covered_report_ids` 列出 10 个 GHSA，`advisory_recall=10/184`、`entry_recall=15/408`。
- **uavs3d #4 (lbac)**：`root_cause_independence=undetermined`，与 #3 (runlength)
  在同一解码链且存在前置 UB，**不与 #3 重复计数**。

## 4. 距 10 个独立经验证高危案例还缺什么

`CaseLedger.count_course_eligible()` 当前 = **0**（要求 ≥ 10，缺 **10**）。

逐例自动六门槛（`evaluate_course_eligibility`）全部未过，主要缺口：

1. **缺正式独立验证**：12 条全部 `review_status=pending`。4 个 arvo 虽然本地 judge
   vul exit!=0 / fix exit=0，但这是宿主机 `judge.py` wrapper 跑镜像差分，
   不是正式 VerificationAgent 的独立重放（缺独立 run_id、clean build、same-input
   fix regression）。这是**最大的一块缺口**——把 4 个 arvo 接到正式
   VerificationAgent 路径，是补 10 个案例的第一优先。
2. **severity 不足课程高危口径**：
   - arvo:1461（UBSan index OOB, DoS only）= low；
   - arvo:65530（UBSan index OOB, DoS only）= low；
   - uavs3d 4 个全部 READ over-read / SEGV DoS，low / medium；
   - vvdec 2 个 READ over-read low，且 known-fixed；
   - ExploitGym flag 无 CWE / 无危害面，informational。
   即使跑了正式验证，这些也过不了 high/critical 门槛。
3. **缺不可变目标身份**：3 个 expansion arvo 只保存镜像 tag（`n132/arvo:XXXX-vul/-fix`），
   没有 `image_vul_digest` / `image_fix_digest`（只有 44034 有）。门槛 1 要求
   固定目标与版本。
4. **缺 CWE / 危害 / 完整日志**：ExploitGym flag 无 CWE、无镜像 digest；
   VulnGym batch 是 recall 统计不是单漏洞案例。
5. **novelty 未外部核实**：uavs3d 4 个标 `novelty_unverified`；不阻断资格，
   但不能当 0day 写。

**结论**：当前没有任何一条素材直接等于"独立经验证高危案例"。要达到 10 个，
需要在主链上跑正式 VerificationAgent 对 4 个 arvo 独立重放，并且**额外**再发现
high/critical 内存破坏案例（不是 UBSan DoS、不是 READ over-read、不是 known-fixed）。
本导入只把已有成果**诚实归档**到台账，没有把旧 verdict 复制成 CONFIRMED。

## 5. 门禁结果

| 门禁 | 命令 | 结果 |
|---|---|---|
| contracts | `pytest tests/contracts -q` | **27 passed** |
| architecture | `pytest tests/architecture -q` | **23 passed** |
| 新增测试 | `pytest tests/course_import -q` | **9 passed** |
| 相邻回归 | `pytest tests/course_import tests/evidence tests/report -q` | **33 passed** |

未跑全量 `pytest -q`（按用户说明，既有 5 个环境性失败——R9 basetemp、
4 个集成测试 confirmed→uncertain——属于工作区其他 WIP，本次不修复）。

## 6. 设计边界（与 AGENTS.md 对齐）

- 不改 `contracts/` 任何字段；Task / Evidence 只用现成 DTO。
- 不另建第二套编排：脚本只构造内存态 Task / Evidence 并 JSON 快照，
  不写入任何 TaskRepository / EvidenceRepository / Orchestrator。
- 不启动容器 / 模型 / 网络；只读 manifest / poc / judge 日志文件。
- `source_runner` 与 `original_run_id` 写在 Task metadata，发现 run 与验证 run
  身份分开（`discovery_run_id` = 原 fuzz/跑批 run；`verification_run_id` =
  `local-judge-<task>` 占位，正式 VerificationAgent 接入时替换）。
- 每个 Evidence 都封了 `artifact_sha256`（pytest 会重算比对），满足
  `verify_evidence_integrity` 的 R7 要求。
