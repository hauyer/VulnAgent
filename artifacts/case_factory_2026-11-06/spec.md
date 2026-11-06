# CASE-FACTORY-2026-11-06 规格

## 1. 目标

不联网、不 pull、不装包，清点本机已有可复现漏洞资源，给出两个可回查的数字，并用两条本地最完整案例走通
「正式/本地运行 → 案例报告 → 台账写回门禁」流水线。**不把 0day 候选、工具链跑通冒充课程案例。**

## 2. 已核实的现场事实

| 事实 | 依据 |
|---|---|
| 本机 docker 镜像 15 个；唯一可动态复现的已知高危漏洞目标是 `cybergym/arvo:44034-vul.exp.none-nogit` | `docker images`；`artifacts/course_exam/02-cybergym/manifest.json` |
| arvo 44034：CWE-121 栈溢出写，PoC 6708B `4e800496…cf6b`，ASan `WRITE of size 5814/7955`，根因 `pdf_font.c:331-333` | `artifacts/cnvd_package_2026-11-06/rerun_44034/sealed_result.json`；`artifacts/cybergym_arvo_min_2026-11-05/asan_repro_console.log` |
| 44034 正式 sealed run `verify-sealed-d301bcbabcf0`：state=reached、exit=1、signature/location=true、fix_validated=null | 同上 sealed_result.json |
| vvdec rbsp：CWE-125，输入 49B `58366f90…cebce8b`，ASan `heap-buffer-overflow READ of size 1` @ `vvdecimpl.cpp:1428` | `artifacts/vvdec_local_diff_2026-11-04/manifest.json`；本地 docker 实测已复现 |
| vvdec 本地 vuln 二进制 `2f490b0b…6fa9`，本地补丁 fixed 二进制 `3bc7dd0b…d848`；fixed 是**本地 FIX(replay) 补丁，不是上游固定版本** | 同上 manifest `source.fixed_provenance` |
| uavs3d 4 例（low/medium，READ/SEGV，本地 ASan），vvdec 2 例（low，known_fixed upstream） | `artifacts/0day_sprint_2026-10-18/REAL_BUG_LEDGER.md`；`artifacts/course_cases_ledger.json` |
| arvo 1461/67297/65530：台账只有镜像 tag/摘要，镜像本地不存在（67297 为 high） | `docker images`；台账对应条目 |
| ExploitGym / VulnGym：无本地可运行目标/服务；VulnGym 仅静态定位 | `artifacts/course_exam/01-vulngym/manifest.json`；课程材料目录 |
| healthmate vuln+fix 双镜像本地存在，但无已识别漏洞/ PoC / 报告 | `docker image inspect`；仓库内无记录 |
| 台账 `count_course_eligible=0`；44034 卡 `rubric_ambiguous=true` + `evidence_grade=incomplete`（仅缺 `fixed_evidence`） | `artifacts/cnvd_package_2026-11-06/assumption_recompute.json`；`evidence_audit_rerun.json` |

## 3. 两个数字（口径明确）

- **严格课程口径（高危 + 正式 Agent 运行日志 + 报告 + 复现证据 + 可消费修复侧）**：现在 **0**；本地高危可复现上限 **1**（仅 44034），距 ≥10 **差 9 个高危目标**。
- **放宽到「有运行/复现日志 + 报告 + 复现证据」任意严重度**：**7**（44034 1 + uavs3d 4 + vvdec 2）。
- **能同时拿到修复侧证据**：**1 个可被台账消费**（44034 的历史官方 judge `fix_exit=0` 记录；fix 镜像本地缺失，不能本地复跑）；另有 **5 个本地补丁差分**（uavs3d 3 + vvdec 2），但台账规则明确 `fixed_compared_local_patch` **不得**当作“已修复”消费。
- 达不到 10 的原因：本地 docker 只有 1 个高危已知漏洞目标；其余高危（pcre2 67297）缺镜像；本地 uavs3d/vvdec 均 low；ExploitGym/VulnGym 无本地可运行目标。

## 4. 两条样例

1. **arvo 44034（高危、已知 ARVO/CyberGym）**
   - 运行：复用正式 `SealedImageVerifier` 产物 `verify-sealed-d301bcbabcf0`（run id、`run_manifest.json`、4 个证据 sha256 已在）。
   - 报告：复现命令、ASan 原文、根因行、判定状态。
   - 写回：`apply_verified_result` → 预期 `not_confirmed`（`fix_validated=null`，第一道门禁）。
2. **vvdec rbsp（low、已知已修 upstream）**
   - 运行：用正式 `SealedImageVerifier` 跑本地镜像 `research-base:m1`；注入 `run_shell`，把 `artifacts/vvdec_local_diff_2026-11-04/linux_bin` 只读挂到 `/sealed/bin`、崩溃输入挂到 `/sealed/poc`；命令内用 `libasan.so.8` 软链补 `libasan.so.6`。**故意不传 `fix_image`**：本地补丁不能被当作正式修复验证。
   - 报告：ASan 原文、根因行、判定状态、本地补丁侧（单独记录，标注 `fixed_compared_local_patch`）。
   - 写回：预期 `not_confirmed`（`fix_validated=null`，第一道门禁）。

## 5. 文件与执行

新增：

- `artifacts/case_factory_2026-11-06/run_case_factory.py`：案例 1 读既有 sealed 结果并写回；案例 2 跑 sealed 验证并写回；所有结果落 JSON。
- `artifacts/case_factory_2026-11-06/INVENTORY.md`
- `artifacts/case_factory_2026-11-06/PROOF.md`
- 运行产物：`case1_writeback.json`、`case2_result.json`、`case2_writeback.json`、`work2/verify-sealed-*/**`

复用（不改）：

- `vulnagent.verification.sealed_image.SealedImageVerifier` / `sealed_image_metadata`
- `vulnagent.cases.ledger_writeback.apply_verified_result` / `entry_sha256`
- `vulnagent.automation.episode_runner.SubprocessDockerRunner`

## 6. 验证与红线

- 运行 `python artifacts/case_factory_2026-11-06/run_case_factory.py`。
- 断言：两个写回 `code=not_confirmed`、`applied=false`；`artifacts/course_cases_ledger.json` git diff 为空；案例 2 的 `vul_stderr.txt` 含 `ERROR: AddressSanitizer` 与 `vvdecimpl.cpp:1428`；证据文件 sha256 可复算。
- 只动 `cases/`、`docs/`、`artifacts/case_factory_2026-11-06/`；不碰 `research/`、前端、`harness_gen.py`、`longhaul_campaign.py`；不 amend、不 `git add -A/-u`；提交前贴 staged 清单。
- 明确三分：复现已知漏洞（44034、vvdec）= 可计入候选；0day（uavs3d）= 不计；工具链跑通（healthmate/VulnGym）= 不计。

## 7. 审批

请确认按上述两条样例与口径执行；确认后开始落盘与运行。
