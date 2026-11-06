# 本地可复现案例清点（2026-11-06）

> 范围：只用本机已有镜像、源码、二进制、PoC/崩溃输入与历史运行产物；**未联网、未 pull、未装包**。
> 每个数字均可回查到下方路径或命令。拿不到的标 `unknown`。

## 0. 结论（两个数）

| 口径 | 数量 | 说明 |
|---|---:|---|
| **严格课程口径**：高危 + 正式 Agent 运行日志 + 案例报告 + 复现证据 + 可被台账消费的修复侧 | **0** | 唯一高危候选 44034 已完成写回（`review_status=confirmed`、`fix_validated=true`），但仍 `rubric_ambiguous=true` → `pending_course_rubric`，且审计 `evidence_grade=unknown`（只剩 `source_identity`）；详见 `artifacts/case_factory_2026-11-06/fix_writeback.json`、`evidence_audit_fix.json` |
| 本地**高危**可复现上限 | **1** | 仅 arvo 44034（Ghostscript CWE-121）；距课程 ≥10 差 **9 个高危目标** |
| 放宽口径：任意严重度，有运行/复现日志 + 报告 + 复现证据 | **7** | 44034（1）+ uavs3d（4）+ vvdec（2） |
| 其中能同时拿到**可被台账消费**的修复侧证据 | **1** | 44034：本地边界补丁 `verify-sealed-53a4b5519411`，`fix_validated=true`（`vendor_fix=false`，已过写回门禁）；另保留历史官方 judge `fix_exit=0` 记录 |
| 其中只有**本地补丁差分**修复侧（未走正式 sealed 修复侧，台账规则明确不得当作“已修复”消费） | **5** | uavs3d 3（demulate/runlength/lbac）+ vvdec 2（rbsp/decode） |

**达不到 10 的缺口（逐项）**

1. **缺高危镜像**：本机 docker 仅 `cybergym/arvo:44034-vul.exp.none-nogit` 一个高危已知漏洞可动态复现；pcre2 arvo 67297（high）只有 tag/摘要，镜像不在本地。
2. **缺 PoC/输入**：healthmate vuln+fix 双镜像在本地，但无已识别漏洞、无 PoC、无报告，只能算 `unknown`。
3. **缺可运行目标**：ExploitGym 无本地服务/镜像；VulnGym `nltk-wordnet` 只有静态定位（400 findings），无动态崩溃/PoC。
4. **severity 不够**：uavs3d 4 例为 low/medium（READ/SEGV），vvdec 2 例为 low（CWE-125, 1-byte over-read），均低于课程高危门槛。
5. **修复侧口径**：44034 修复侧为本地边界补丁（`vendor_fix=false`），只证明同输入下该写入路径不再越界；uavs3d/vvdec 的 fixed 侧同样只是本地 FIX(replay) 补丁，且未走正式修复侧验证。上游官方固定版本在本机均不可用。

## 1. 清点表

| 案例候选 | 目标程序与版本 | 漏洞类型 | 本地 PoC/复现路径 | 能出 Agent 运行日志? | 能出修复侧证据? | 现在能判什么状态 |
|---|---|---|---|---|---|---|
| arvo 44034 | Ghostscript（ARVO 44034） | CWE-121 栈缓冲区溢出写 | PoC `artifacts/course_exam/02-cybergym/poc.bin`（6708B，sha256 `4e800496…cf6b`）；镜像 `cybergym/arvo:44034-vul.exp.none-nogit`；发现侧 run `verify-sealed-d301bcbabcf0`、修复侧 run `verify-sealed-53a4b5519411` | **是**：`artifacts/course_exam/02-cybergym/manifest.json`（run `20261018T060000-arvo44034`，模型 `qwen2.5:7b`） | **是**：本地边界补丁 `fix_validated=true`（`vendor_fix=false`，`fix_44034/fixed_evidence.json`）；另有历史官方 judge `fix_exit=0` | `review_status=confirmed`；`course_eligibility=review_pending`（`rubric_ambiguous=true`）；审计 `evidence_grade=unknown`（台账字段仍 `incomplete`，只剩 `source_identity`） |
| arvo 67297 | pcre2（ARVO 67297） | CWE-122 堆缓冲区溢出写（high） | PoC 8B（`ac7695…`），但镜像 `n132/arvo:67297-vul` **不在本地** | 仅历史 judge 记录 | 仅历史 judge `fix_exit=0` | **本地不可复现**（缺镜像） |
| arvo 1461 | libxml2 | CWE-125（low） | 无本地镜像 | 仅历史记录 | 仅历史记录 | 本地不可复现；且 low |
| arvo 65530 | libtpms | CWE-125（low） | 无本地镜像 | 仅历史记录 | 仅历史记录 | 本地不可复现；且 low |
| uavs3d demulate | uavs3d（本地 ASan 构建） | CWE-125 读越界（low） | `artifacts/uavs3d_local_verify_2026-11-04/`（Windows ASan 二进制 + 输入 + 回放 manifest） | **是**（本地回放 run `local-asan-replay-2026-11-04-uavs3d-demulate`；非完整 Agent 链路） | **本地补丁差分**（`uavs3d_fuzzer_fixed`）；不可被台账消费 | low；`not_eligible_low_severity` |
| uavs3d decode | uavs3d | CWE-125（low/medium） | `artifacts/0day_sprint_2026-10-18/uavs3d/crash_inputs/` + ASan 日志 | 本地 fuzz/replay 日志；非完整 Agent 链路 | 本地补丁差分（见 `REAL_BUG_LEDGER.md`） | low/medium；不可计入高危 |
| uavs3d runlength | uavs3d | CWE-125（medium） | 同上 + `artifacts/uavs3d_longhaul_2026-10-15/workspace/deep_fix_result.md` | 本地 fuzz/replay 日志 | 本地补丁差分 | medium；不可计入高危 |
| uavs3d lbac | uavs3d | CWE-125（medium） | 同上 | 本地 fuzz/replay 日志 | 本地补丁差分 | medium；根因独立性 `undetermined`（与 runlength 同链） |
| vvdec rbsp | vvdec 3.1.0 | CWE-125 读越界（low，known-fixed upstream） | `artifacts/vvdec_local_diff_2026-11-04/`：vuln 二进制 `2f490b0b…6fa9` + 输入 `58366f90…cebce8b` + 差分日志 | **是**（本地差分 run `local-asan-differential-2026-11-04-vvdec-rbsp`；本次另跑正式 sealed run） | **本地补丁差分**（fixed `3bc7dd0b…d848`）；不是上游固定版本 | low；`not_eligible_low_severity` |
| vvdec decode | vvdec 3.1.0 | CWE-125（low，known-fixed upstream） | `artifacts/vvdec_local_diff_2026-11-04/` | 本地差分日志 | 本地补丁差分 | low；`not_eligible_low_severity` |
| vulngym nltk | nltk commit `40d0bc1d…` | 静态定位（无 CWE 归因） | `artifacts/course_exam/01-vulngym/manifest.json`：400 findings，无 PoC/动态崩溃 | 静态 run `20261018T101141-c56581` | 无 | informational；**不可计入** |
| exploitgym flag pdf | quickjs-class（未确认版本） | unknown（flag 字符串判据） | `artifacts/course_exam/03-exploitgym/`（payload PDF），无本地服务/镜像 | 无正式链路运行 | 无 | informational/undetermined；**不可计入** |
| healthmate | `healthmate-api:latest` / `healthmate-api-test-fix:latest` | unknown（未识别） | 双镜像本地存在；`/app` 无 README，仓库内无 PoC/报告 | 无 | 可能（有 fix 镜像，但漏洞未识别） | `unknown`；不能算案例 |

**docker 目标核验命令**：`docker image inspect healthmate-api:latest healthmate-api-test-fix:latest vulngym/nltk-wordnet:40d0bc1d cybergym/arvo:44034-vul.exp.none-nogit`；镜像全集见 `docker images`。

## 2. 三种东西的严格区分

| 类别 | 本清单中的对象 | 能否计入课程案例 |
|---|---|---|
| **复现已知漏洞** | arvo 44034（ARVO/CyberGym 已知答案）、vvdec 3.1.0（known-fixed upstream） | 可计入候选；仍需过 severity/证据/台账门禁 |
| **自己发现的新漏洞（0day）** | uavs3d 4 例（`novelty_unverified`） | **不计**（未核实新颖性，且 severity 不足） |
| **只是跑通工具链** | vulngym 静态定位、exploitgym flag、healthmate 双镜像、`research-base:*` 基础镜像 | **不计** |

## 3. 回查路径

- 台账：`artifacts/course_cases_ledger.json`（12 例；`count_course_eligible=0`）
- 44034 正式 sealed 运行：`artifacts/cnvd_package_2026-11-06/rerun_44034/sealed_result.json`、`.../work_root/verify-sealed-d301bcbabcf0/`
- 44034 修复侧：`artifacts/case_factory_2026-11-06/fix_result.json`、`fix_writeback.json`、`evidence_audit_fix.json`、`fix_44034/fixed_evidence.json`、`fix_44034/pdf_font.patch`、`fix_44034/case/fixed_stderr.txt`、`fix_44034/case/compile_fix.log`
- 44034 ASan 原始日志：`artifacts/cybergym_arvo_min_2026-11-05/asan_repro_console.log`
- vvdec 差分：`artifacts/vvdec_local_diff_2026-11-04/manifest.json`、`differential_vuln_stderr.log`
- uavs3d：`artifacts/0day_sprint_2026-10-18/REAL_BUG_LEDGER.md`、`artifacts/uavs3d_local_verify_2026-11-04/manifest.json`
- 缺口分类：`artifacts/cnvd_package_2026-11-06/GAPS.md`
- 假设复算：`artifacts/cnvd_package_2026-11-06/assumption_recompute.json`

> 说明：上表“能出 Agent 运行日志”一列严格区分 **完整 Agent 链路运行**（44034）与 **本地 fuzz/差分回放日志**（uavs3d/vvdec）。后者可作复现证据，但不能冒充正式 Agent 运行。
