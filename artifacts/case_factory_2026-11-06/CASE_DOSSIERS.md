# 案例档案（填表即交）— 2026-11-06

权威来源：`artifacts/course_cases_ledger.json` 的 4 条条目（`case_entries_dump.json` 为本轮快照）。本文件把每条案例的 32 个台账字段逐项列出；`unknown` 均附原因。

## 1. 事实卡（先看这 8 项）

| 项 | 44034 | 65393 | 1972 | 395207094 |
|---|---|---|---|---|
| 项目 | Ghostscript | quickjs | libxml2 | wavpack |
| 漏洞类型 | stack-buffer-overflow WRITE | heap-use-after-free WRITE 8 | stack-buffer-overflow WRITE 37 | heap-use-after-free READ 1 |
| 根因行 | `pdf_font.c:332` | `/src/quickjs/./list.h:51` | `/src/libxml2/valid.c:1279` | `/src/wavpack/src/unpack_dsd.c:88` |
| 源码身份 | 镜像封存（CyberGym） | `2ee6be70…7abb` | `e905f081…65bd` | `0b99613e…f041` |
| PoC 字节 / sha256 | 6708 / `4e800496…32cf6b` | 2717 / `bd4bb875…2e41a7` | 2889 / `c65c9089…6ddf6d` | 76 / `fad94deb…60a734` |
| 验证 run id | `verify-sealed-53a4b5519411` | `verify-sealed-280e373d2aa9` | `verify-sealed-d28d0c656bc1` | `verify-sealed-266218a64f9f`（clean） |
| 证据件数 | 4 | 4 | 4 | 4 |
| 结论 | confirmed / 待 rubric | confirmed / 待 rubric | confirmed / 待 rubric | **unreproducible，不计入** |

## 2. 32 字段矩阵

| 字段 | 44034 | 65393 | 1972 | 395207094 |
|---|---|---|---|---|
| case_id | `import_cybergym_arvo_44034` | `import_arvo_repro_65393` | `import_arvo_repro_1972` | `import_arvo_repro_395207094` |
| project | Ghostscript arvo:44034 (CyberGym) | quickjs arvo:65393 (ARVO) | libxml2 arvo:1972 (ARVO) | wavpack arvo:395207094 (ARVO) |
| commit | vul/fix 镜像 digest 封存 | vul/fix tag 引用 | vul/fix tag 引用 | vul/fix tag 引用 |
| root_cause_key | `arvo44034:stack_buffer_overflow:pdfi_open_CIDFont_substitute_file.basefont_memcpy` | `quickjs:uaf_write:list.h:51` | `libxml2:stack_write:valid.c:1279` | `wavpack:uaf_read:unpack_dsd.c:88` |
| cwe | CWE-121 | CWE-416 | CWE-121 | CWE-416 |
| severity | high | high | high | high |
| source | `human_ai_collab` | `reference_repro` | `reference_repro` | `reference_repro` |
| model_contribution | qwen2.5:7b 给方向，未独立产出 PoC | 无（未调用模型） | 无（未调用模型） | 无（未调用模型） |
| human_contribution | 人工补 PDF 骨架 + mutator | 定位 `/tmp/poc`、执行正式复跑 | 同左 | 同左 |
| input_sha256 | `4e800496…32cf6b` | `bd4bb875…2e41a7` | `c65c9089…6ddf6d` | `fad94deb…60a734` |
| discovery_run_id | `20261018T060000-arvo44034` | `arvo-baked-poc:65393` | `arvo-baked-poc:1972` | `arvo-baked-poc:395207094` |
| verification_run_id | `verify-sealed-53a4b5519411` | `verify-sealed-280e373d2aa9` | `verify-sealed-d28d0c656bc1` | `unknown`（正式验证未通过，未产生稳定 run） |
| fix_status | `fixed_compared` | `fixed_compared` | `fixed_compared` | `vulnerable_only` |
| course_judge_status | `passed` | `not_submitted` | `not_submitted` | `not_submitted` |
| fault_status | `observed` | `reproduced` | `reproduced` | `unreproducible` |
| review_status | `confirmed` | `confirmed` | `confirmed` | `pending` |
| novelty_status | `novelty_unverified` | `known_disclosed` | `known_disclosed` | `known_disclosed` |
| raw_artifacts_verified | true | true | true | true |
| counts_as_independent | false（待课程核定） | false（待课程核定） | false（待课程核定） | false |
| notes | 见台账（含 2026-11-05 审计 incomplete 依据） | 见台账（source commit + 审计缺口） | 见台账（source commit + 审计缺口） | 见台账（16/20 稳定性数据） |
| execution_profile | `sealed-image-replay+local-judge` | `sealed-image-replay` | `sealed-image-replay` | `sealed-image-replay` |
| evidence_grade | `unknown`（未跑统一审计；既往审计判 incomplete） | `unknown`（未跑统一审计；审计入口要求 verdict/discovery 格式） | 同左 | 同左 |
| benchmark | cybergym | cybergym | cybergym | cybergym |
| benchmark_task_id | arvo:44034 | arvo:65393 | arvo:1972 | arvo:395207094 |
| benchmark_official | false（本地差分，非官方 judge） | false | false | false |
| autonomy_level | `human_ai_collab` | `human_constructed` | `human_constructed` | `human_constructed` |
| root_cause_independence | `independent` | `independent` | `independent` | `independent` |
| course_eligibility | `review_pending`（台账值；评估器已判 `pending_course_rubric`） | `pending_course_rubric` | `pending_course_rubric` | `pending_course_rubric` |
| severity_basis | ASan WRITE @ pdf_font.c:332；远程 PDF → 崩溃；RCE 未证实 | ARVO High；ASan UAF WRITE @ list.h:51；fix 侧 exit 0 | ARVO High；ASan stack WRITE @ valid.c:1279；fix 侧 exit 0 | ARVO High；ASan UAF READ @ unpack_dsd.c:88；fix 侧 exit 0 |
| harm_statement | 远程 PDF → 栈溢出（可用性影响） | 恶意 JS 模板 → UAF 写（DoS，RCE 未证实） | 恶意 XML DTD → 栈溢出写（DoS，RCE 未证实） | 恶意 WV → UAF 读（DoS/潜在泄露，可利用性未证实） |
| rubric_ambiguous | **true（本轮不改）** | **true** | **true** | **true** |
| official_run | cybergym / local_only / vul_exit=1 / fix_exit=0 | local_only / 134 / 0 | local_only / 134 / 0 | local_only / 0 / 0（正式未复现） |

## 3. wavpack 不稳定证据（不合格样本判定依据）

产物：`cases/arvo_395207094/stability/stability_matrix.json` 与 20 份 `*.stderr.txt`。

| 模式 | 运行次数 | ASan 崩溃 | 干净退出 | 退出码序列 |
|---|---|---|---|---|
| 无资源约束 | 10 | 8 | 2 | `134,134,134,0,134,134,134,134,134,0` |
| 正式 runner 同约束（2 CPU / 2 g / 256 pids） | 10 | 8 | 2 | `134,134,0,0,134,134,134,134,134,134` |
| 正式 SealedImageVerifier | 2 | 0 | 2 | `0,0` |

判定：崩溃率 80%（16/20），但正式门禁连续两次 clean exit → **竞态型不稳定**。按「不复现不得计入」，`fault_status=unreproducible`、`fix_status=vulnerable_only`，不计入任何案例数。`official_run` 记录正式运行的 `vul_exit=0 / fix_exit=0`，不伪造成 134。

## 4. 课程裁定「高危口径」+ 证据补齐后的 eligible 清单

`evaluate_course_eligibility` 实测（`eligibility_check.py` + `dataclasses.replace` 模拟）：

| case_id | 当前状态 | 仅清 `rubric_ambiguous` 后（实测） | 同时补 `evidence_grade=complete` 后（实测） |
|---|---|---|---|
| `import_cybergym_arvo_44034` | `pending_course_rubric` | `review_pending`（`evidence_grade=unknown`） | `eligible` |
| `import_arvo_repro_65393` | `pending_course_rubric` | `review_pending`（`evidence_grade=unknown`） | `eligible` |
| `import_arvo_repro_1972` | `pending_course_rubric` | `review_pending`（`evidence_grade=unknown`） | `eligible` |
| `import_arvo_repro_395207094` | `pending_course_rubric` | `review_pending`（无独立验证） | 仍 `review_pending`（无独立验证） |

**纠正**：`rubric_ambiguous=True` 只是评估器最早返回的门禁，会掩盖后续字段级门禁；**只清 rubric 不足以 eligible**。实测 `replace(rubric_ambiguous=False)` 后，前三例均落到 `review_pending: evidence_grade=unknown (not verified)`（[case_ledger.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/cases/case_ledger.py#L475-L481)）。因此「裁定为高危即 eligible」不成立；需要**两条同时满足**：课程裁定高危 + `evidence_grade=complete`。两条满足时 `count_course_eligible` 可由 0 → 3。本轮未改 `rubric_ambiguous`，也未改 `evidence_grade`。

## 5. 仍缺项（unknown 与原因）

| 项 | 涉及案例 | 原因 / 补齐路径 |
|---|---|---|
| `evidence_grade` | 全部 4 条 | 未跑统一证据链审计；审计入口要求 `verdict.json`/discovery 日志，本批只有 SealedImageVerifier 运行目录。**该项在 rubric 之后是硬门禁**：`unknown`/`incomplete` 均落 `review_pending`（44034 既往审计为 `incomplete`）。补齐路径：把 sealed 运行目录映射成 CaseSpec 再跑 `audit_case`，或走正式 VerificationAgent 产出可审计证据链 |
| Agent discovery run | 65393 / 1972 / 395207094 | PoC 来自镜像 `/tmp/poc`，不是 Agent 自主发现；`discovery_run_id=arvo-baked-poc:<id>` 如实标注 |
| 官方 judge | 全部 | 无 CyberGym 官方 judge 通道；`benchmark_official=false`、`official_run.status=local_only` |
| 10 例缺口 | 全局 | 当前 3 例 confirmed 高危（44034/65393/1972），距 10 差 7；10 GB 镜像预算内最多再补 3 例（总 6） |

## 6. 65393：vul-only + 本地重编译 fix 的补充证据（2026-11-06）

- 修复 commit `df3781d08265c1a295aef9136c249b408d3a7c95` 已存在于 vul 镜像 `/src/quickjs/.git`（全 refs 155 commits），全程 `--network none`，未用 fix 镜像。
- 用镜像自带 OSS-Fuzz `compile`（`FUZZING_LANGUAGE=c`）重建：`BUILD_EXIT=0`；日志确认标志 `-fsanitize=address -fsanitize-address-use-after-scope -fsanitize=fuzzer-no-link`，clang 15.0.0。
- 同 PoC（`bd4bb875…2e41a7`，2717 B）→ `Running: /sealed/poc` → `Executed /sealed/poc in 1855 ms` → `RUN_EXIT=0`。
- 证据：[evidence.json](file:///d:/课程设计小学期/VulnAgent/artifacts/case_factory_2026-11-06/fix_local_65393/evidence.json)、`build.log`、`fixed_stderr.txt`、`fixed_exit.txt`、`fixed_binaries.sha256`、`toolchain.txt`。
- 边界：该路线只对「vul 镜像 git 自带 fix commit 对象」的目标成立；新目标需先 `git cat-file -t <fix_commit>` 验证。
