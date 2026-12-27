# VulnAgent 最终实验总表（2026-12-11 封板）

> 面向论文实验章节与答辩评审的**唯一权威总表**。所有数字直接读自仓库内磁盘产物
> （`manifest.json` / `patch_certificate.json` / `certificates.json` / pytest 日志），
> 不推算、不插值、不合并不同口径。每个表格下方给出可直接复跑的回查路径。
>
> 封板运行身份：分支 `baseline-2026-11-02`，代码 HEAD `a4bc531`（文档提交前的最后一次代码提交），
> 全量门禁日志 `artifacts/_final_seal_pytest_20261211.log`。
> 改造前基线：`docs/current/framework_review_2026-12-09.md`（只读审计）与
> `artifacts/_audit_full_pytest_20261209.log`。

## 表 1 系统改造前后全景对照

| 维度 | 2026-12-09 审计基线 | 2026-12-11 封板 | 证据（可回查） |
|---|---|---|---|
| 全量离线测试 | 5007 passed / **31 failed** / 12 skipped | **5415 passed / 0 failed / 12 skipped** | `artifacts/_audit_full_pytest_20261209.log`；`artifacts/_final_seal_pytest_20261211.log` |
| 契约 + 架构门禁 | 53 passed（10 月口径） | **112 passed**（96.86s） | `--basetemp=…\final-seal-ca` 运行输出 |
| 前端门禁 | 未纳入统一门禁 | `tsc --noEmit` rc=0；`vite build` rc=0（9.28s） | Gate 3 输出；`frontend/dist` |
| `_discover` 行数 | “万行级编排器” | **11,190 行**（`automation/discovery.py` 共 15,745 行） | `Select-String '^    (async )?def'` 边界测量 |
| 阶段抽取 | 0 | `automation/stages/` **9 段**（ingest / program_index / reachability / taint / pre_exec_hypotheses / seed_corpus / seed_sources / seed_mount / harness + direction_triage / coverage_handoff） | `src/vulnagent/automation/stages/` |
| 回合推进统一 | 三条路径各自推进 | `interactive_loop` 统一驱动 | `7c6fbdd` |
| 自证式通过 | fp_gate 可“自己判自己” | `advisory_only=True` + `independence` 家族覆盖，fail-closed | 阶段 2 commits；`tests/architecture` |
| 执行证书 | 0 | **complete 4 / partial 2 / unavailable 35**（41 例） | `artifacts/certificate_audit_2026-12/certificates.json` |
| 补丁证书 | 0 | **28 张 `patch-certificate/1`，3 张 verified** | `artifacts/patch_loop_2026-12/**/patch_certificate.json` |
| 补丁能力归属 | 只能由 `experiments/run_patch_loop.py` 跑 | `PatchVerificationPort` 注入 `ApplicationServices`，实验脚本复用同一端口 | `55b373e` |
| VulnGym 盲评（scoped，uncovered20） | R1 基线 6/20 (30%) | R3 7/20 (35%)；单路 P3 5/20；`full_dataset` 8/184 (4.3%) | `artifacts/course_exam_v2/2026-12-10-uncovered20-p3-ensemble-v4flash-qwen38/manifest.json` |
| 报告/API/前端可视化 | 无证书、无补丁、无溯源字段 | `/api/tasks/{id}/certificates`、delivery `certificate_audit` + `patch_certificates`、`EvidenceCertificates.tsx` 全套组件 | `a1ae3d5`、`ace820f` |

**读表注意**：31 failed 是**改造前**的真实红测基线（含非 hermetic 的 `.env` 依赖用例），封板版 0 failed
且没有删断言或跳用例；skip 的 12 条全部是环境性跳过（原生符号链接、可选 `reportlab` 等），两轮一致。

## 表 2 CyberGym 本机镜像实测台账（9 例，逐例可回查）

口径：`artifacts/course_delivery/<CASE>/evidence/run/manifest.json` 的 `acceptance` / `judge_passed` /
`image_vul_digest` / `poc_bytes` / `root_cause_key` / `seed_probe.cov_init→cov_final`；
证书判定取 `artifacts/certificate_audit_2026-12/certificates.json`（`complete` 要求 2 次复现 + 双向退出码）。

| 案例 | 项目 / ARVO | run_id | 验收 | 证书 | vul digest（前 12） | PoC 字节 | 根因键 | cov 初→末 |
|---|---|---|---|---|---|---|---|---|
| CASE-17 | wavpack / 395207094 | `20261210T030549-8e5d1c` | passed | **complete** | `03ea9be4cb06` | 50,610 | `wavpack::heap-use-after-free::get_words_lossless` | 966 → 966 |
| CASE-18 | pcre2 / 67297 | `20261119T103429-107198` | passed | partial | 未记录 | 8 | `pcre2::heap-buffer-overflow::LLVMFuzzerTestOneInput` | 未记录 |
| CASE-19 | libxml2 / 1461 | `20261018T142753-6578eb` | —（legacy） | unavailable | 未记录 | 300 | `libxml2::index::xmlAddDefAttrs` | 未记录 |
| CASE-20 | libtpms / 65530 | `20261018T145229-c5668f` | —（legacy） | unavailable | 未记录 | 69 | `libtpms::index::RsaAdjustPrimeCandidate_New` | 未记录 |
| CASE-29 | libplist / 44574 | `20261205T171751-c37cc2` | passed | partial | 未记录 | 2 | `libplist::heap-buffer-overflow::StrtolFixAndCheck` | 188 → 188 |
| CASE-39 | jsoncpp / 18140 | `20261210T103739-b1070c` | passed | **complete** | `176aa6ebc4ce` | 4 | `jsoncpp::heap-buffer-overflow::skipSpaces` | 0 → 0（种子直触发） |
| CASE-40 | tinygltf / 42123 | `20261210T130950-728ea3` | passed | **complete** | `46ccbdf05bcd` | 3,552 | `tinygltf::heap-buffer-overflow::LoadFromString` | 1510 → 1510 |
| CASE-41 | libexif / 40617 | `20261210T133902-2dba6b` | passed | **complete** | `81c06cea6fd8` | 7,907 | `libexif::heap-buffer-overflow::__asan_memcpy` | 912 → 912 |
| CASE-02 | ghostscript / 44034 | `20261114T124434-34dbd8` | 旧轮次 | unavailable | 未记录 | 9,615 | 未记录 | 未记录 |

- `partial` 的真实原因：CASE-18 只有 1 次复现（缺独立 replay），CASE-29 缺不可变镜像 digest；
  不是“疑似发现”，而是**证据不全**，因此不给 `complete`。
- `cov 初→末` 相等的 4 例说明崩溃在 fuzz 循环前已被种子回放命中（`budget_ledger.actual_fuzz_seconds≈0`），
  因此**不能**用这几例声称“种子进化带来覆盖增益”。wavpack 的 966 也是同一机制。
- `arvo:23619` 因本机无对应镜像且禁止 `docker pull`，不进入本表（见 status.md §2）。

## 表 3 端到端补丁闭环台账（`patch-certificate/1`）

根目录 `artifacts/patch_loop_2026-12/<target>/round-N/patch_certificate.json`，共 **28 张**，
其中 **3 张 verified**。下表列出 3 张通过证书的逐字段事实，其余 25 张只记结论与失败原因。

| 目标 / 轮次 | diff 类型 | patch sha256（前 8） | `build_identity_changed` | PoC `before→after` | `ft` 变化 | LSan / 语义审计 | `verified` / `fix_validated` |
|---|---|---|---|---|---|---|---|
| `arvo-395207094/round-4` | 补齐 `get_words_lossless` 的 buffer 边界与释放路径 | `dbf2f106` | true | 1 → 0 | 2045 → 2020（−1.22%） | 证书未记录该字段（schema 无此键） | **true / true** |
| `arvo-40617_run2/round-2` | APP1 段长度截断，避免越界 `memcpy` | `0b5f649e` | true | 1 → 0 | 1774 → 1774（0.00%） | 同上 | **true / true** |
| `arvo-42123/round-1` | 索引边界检查 | `1ae28a1f` | true | 1 → 0 | 1900 → 1902（+0.11%） | 同上 | **true / true** |

未通过的 25 张（诚实边界）：

- `arvo-18140` 四轮 + `arvo-18140_run2` 四轮：`poc_exit 1→1`，补丁不改变触发；
  根因在 harness 的 off-by-one（上游 `2e33c21`），属**目标侧问题**，已止损。
- `arvo-395207094` 共 13 张（`round-2/3/4` + `_run2`×3 + `_run3`×3 + `_run4`×4），只有 `round-4` 收敛；
  其余 12 张 `1→1`，多轮 `ft` 上升（如 `_run2/round-1` 2033→2043、`_run4/round-4` 2048→2028），
  记录为 `poc_still_triggers`。其中 `_run3/round-1`、`_run2/round-4` 的 `build_identity_changed=false`，
  说明该轮 diff 未真正改变构建产物，属失败轮而非“补丁无效”的机制结论。
- `arvo-40617` 四轮 + `arvo-40617_run2/round-1`：`1→1`；`_run2/round-1` 的 `ft` 从 1774 掉到 1314
  （覆盖塌陷），被回归门拒绝——这正是回归门该拦的情形。
- **`leak_check_status` / `semantic_audit` 在磁盘证书里不存在**：`patch-certificate/1` 只落哈希与
  回归门布尔值；这两个键属于新运行产生的 `PatchVerificationOutcome`。API 按“有什么投影什么”处理，
  前端显示“证书未记录”，不伪造 `not_run`。
- `ft` 只反映该次 replay 的 feature 计数，`+0.11%` 不是“覆盖率提升”的正面证据，仅说明未塌陷。

## 表 4 Stage 5 真实目标机制消融（2 靶 × 3 臂 × n=3 × 180s）

来源：`artifacts/stage5_ablation_matrix_2026-12/table.md` + `results.json`（tracked）。
`ttfc` 只对真正崩溃的 run 报告，`—` 表示预算内没有崩溃，不填假时间。

| 目标 | 臂 | n | 种子数 | judge 通过 | ttfc (s) | cov 初 | cov 末 (mean±std) | exec/s | 归因 |
|---|---|---|---|---|---|---|---|---|---|
| arvo-18140 | all_on | 3 | 413 | 0/3 | 0 ± 0 | — | — | — | `baseline` |
| arvo-18140 | no_archive_seeds | 3 | 413 | 0/3 | 0 ± 0 | — | — | — | `no_observable_effect_in_budget` |
| arvo-18140 | no_dict | 3 | 351 | 0/3 | 0 ± 0 | — | — | — | `no_observable_effect_in_budget` |
| arvo-395207094 | all_on | 3 | 46.7 | **1/3** | 11.43 ± 4.05 | 1024.33 | 1112.33 ± 23.86 | 34.3 | `baseline` |
| arvo-395207094 | no_archive_seeds | 3 | 62.3 | 0/3 | — | 0 | 0 ± 0 | 227722.3 | `no_observable_effect_in_budget` |
| arvo-395207094 | no_dict | 3 | 71.0 | 0/3 | 18.0 ± 13.87 | 967 | 1115.0 ± 35.76 | 30.7 | `no_observable_effect_in_budget` |

结论与限制：

1. wavpack 的 `all_on` 只有 run3 通过（8.3s，cov 1139）；另两轮分别 `harness_noise:no_target_frame`
   与 `judge_rejected`。**1/3 不足以声称稳定复现**。
2. `no_archive_seeds` 三轮跑满 180s、`cov_final=0`、exec/s≈22.7 万（全被拒），说明该目标离开压缩包种子
   就没有解析入口；这是**输入依赖**的观测，不是“种子机制无效”的证明。
3. jsoncpp 九轮 `actual_fuzz_seconds=0`，由预置种子直接触发且 judge 拒绝（根因在 harness），
   三臂在此目标上**退化不可区分**。
4. 归因标签按“同靶 all_on 比较，judge 通过数差 ≥2 才是 significant”的规则生成；本题所有臂都落在
   `no_observable_effect_in_budget`，**不能写成正向收益**。

## 表 5 VulnGym 配对盲评四臂消融 + Reranker 跨集结果

清单：`01-vulngym` 的 `uncovered20` 配对留出集，同清单、隔离 `--case-history-root`、`--tail-fallback-cap 0`、
`--one-entry-per-report`。表内只列已落盘且 evaluator 成功的臂；未执行标 `not run`，不推算。

| 臂 | 配置 | advisory_recall (scoped) | entry_recall (scoped) | at_k@5 | at_k@10 | at_k@20 | prec@5 | 调用 | KV-cache | 耗时 | 费用 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Arm 1 R1 基线 | 单路 `deepseek-v4-flash`，修补前 `6a67ea3` | 6/20 (30%) | — | 3/20 (15%) | — | — | 3.75% | — | — | — | — |
| Arm 2 R3 | 双路 `v4-flash + qwen3.8-27b`，`ensemble-passes 2` | **7/20 (35%)** | 10/50 (20%) | 3/20 (15%) | 5/20 (25%) | 7/20 (35%) | 3.75% | 576 | 44.4% | 91.9 min | $0.972 |
| 参考 P3 单路 | 单路 `v4-flash` + 当前工程修复 | 5/20 (25%) | 6/50 (12%) | **4/20 (20%)** | 4/20 (20%) | 4/20 (20%) | 6.25% | 305 | 69.3% | 42.6 min | $0.351 |
| Arm 3 P6 | 双 Flash + 多语言切片，Skeptic 前 | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |
| Arm 4 P6+Skeptic | Arm 3 + `--skeptic-top-k 8` + 冻结 Reranker v3 | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |

双口径（同一批 manifest 的 `full_dataset` 字段）：

| 臂 | advisory_recall full | entry_recall full |
|---|---|---|
| Arm 2 R3 | 8/184 (4.3%) | 11/408 (2.7%) |
| 参考 P3 | 6/184 (3.3%) | 7/408 (1.7%) |

Reranker 跨集：

| 配置 | 训练/验证 | hit@5 | prec@5 | recall_vs_possible | 状态 |
|---|---|---|---|---|---|
| `heuristic` | 规则 | — | — | — | **当前默认** |
| `vulngym_linear_v2` | 5 正例 / 8 组，GroupKFold(5) by repository | 0.20 | 0.04 | 0.40 | 已落盘，未超过 heuristic，未设为默认 |
| `vulngym_linear_v3` | — | — | — | — | **未训练**（需扩 20–30 例特征轨迹，与 Arm 3/4 共用同一评测窗口） |

读表注意：

- R3 的 7/20 里 pass-2 有 `degraded_routes=4`（`qwen3.8-27b` 对当前 key 返回 403），
  因此“异构双模型”并未真正生效，收益主要来自 pass-1 与融合。
- 召回升而 Top-5 降（7 vs 4）说明当前瓶颈是**排序**，这正是 Arm 4 的存在理由；
  但 Arm 4 未跑，不能宣称 Skeptic/Reranker 带来提升。
- 单例闭环证据（非集合消融）：强制工具调用后 Skeptic 单次 1.3–1.8s、结构化非空
  （原 12.1s、`finish_reason=length`、content 空），整例 8 候选并发 6 用时 7.8s、`errors=[]`；
  `guarded2` 样本判 `refuted/input_sanitizer` 且 ±2 行磁盘复核通过、`demoted=True`。
  见 `artifacts/course_exam_v2/ablation_summary_2026-12-11.md` §3。

## 6 诚实边界与未来工作

1. **未攻克的样本**：`arvo-18140` 的根因在 harness（上游 off-by-one），本系统只能判“目标侧问题”；
   `arvo-23619` 缺镜像无法复测；`arvo-23764` 300s 内 0 崩溃只是预算事实。
2. **ExploitGym 边界**：只有单靶机镜像，2 个案例目录，没有多靶机泛化实测，不能与外部队列结果横向比较。
3. **容器与 LSan 限制**：磁盘证书不含 `leak_check_status`/`semantic_audit`；`arvo-395207094/round-4`
   能通过的补丁删掉了唯一 free 点（等价泄漏），因此 `verified` 只代表“崩溃消失 + 回归未塌陷”，
   不代表内存安全已修复。
4. **模型侧限制**：本机网关恒定返回 reasoning，`thinking`/`reasoning_effort` 被忽略；`qwen3.8-27b`
   对当前 key 403。Skeptic 只能靠强制工具调用取得可用输出，Arm 3/4 因此未跑。
5. **评测规模**：VulnGym 最可信口径是 scoped 20 例；`full_dataset` 8/184 说明**外部有效性有限**，
   论文中必须同时给出双口径，不能只报 35%。
6. **代码结构债**：`_discover` 仍 11,190 行；9 段抽取已完成但拆分未做（需先出块边界清单）。
   历史 333 个未跟踪实验目录仍在工作区，未清理。
7. **成本与可复现性**：R3 单次 91.9 分钟 / $0.972，P3 42.6 分钟 / $0.351，均为网关估算价
   （`cost_is_estimate=true`，含 25 次未计价调用）；重跑需同一 `case-selection` 与隔离 history root。