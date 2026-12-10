# 项目现状（权威状态表）

> 只放权威状态与本轮证据边界；历史叙述见 [status_log_2026.md](status_log_2026.md)。行数受门禁约束（`tests/architecture` 校验 ≤100 行）。

## 1. 计数口径（唯一事实源）

数字由脚本从磁盘产物生成，不手工维护：

```powershell
.\.venv\Scripts\python.exe scripts\render_status.py          # 预览
.\.venv\Scripts\python.exe scripts\render_status.py --write  # 回写本文件
```

只认 `artifacts/course_delivery/manifest.json`（盘上目录事实）与
`artifacts/course_cases_ledger.json`（导入事实），不一致时分别列出不合并；
旧文档的 21 / 29 / 40 三套口径作废。

<!-- status-table:begin (generated, do not edit by hand) -->

- 运行身份：git HEAD `a4bc531`；生成日期 2026-12-11；数据源 `artifacts/course_delivery/manifest.json` + `artifacts/course_cases_ledger.json`。

| 口径 | 数量 | 说明 |
|---|---|---|
| 交付包案例目录 | 41 | `artifacts/course_delivery/CASE-*` 实际文件夹 |
| 报送（Benchmark） | 27 | manifest 中 disposition=报送 的测试集案例 |
| 报送（0day/已知） | 4 | 自研/已知漏洞案例 |
| 目录案例：cybergym | 9 | 按 benchmark 字段统计 |
| 目录案例：exploitgym | 2 | 按 benchmark 字段统计 |
| 目录案例：vulngym | 17 | 按 benchmark 字段统计 |
| 目录案例：其他（0day / 已知漏洞） | 13 | 按 benchmark 字段统计 |

- 缺失必填字段 ≥ 8 的案例：6 个（CASE-19/20/29/39/40/41，文档字段未提供，不推定）。
- 案例台账条目：21 条（`course_cases_ledger.json`）。

<!-- status-table:end -->

## 2. 能力边界（不可外推的结论）

- **Task COMPLETED ≠ 漏洞确认**。公共状态只有 `CANDIDATE / VERIFYING /
  CONFIRMED / REJECTED / UNCERTAIN`，只有 `VerificationAgent` 能落终态。
- **参考复现 / 预置样例 / 人机协同 / 自主发现** 必须按来源标注；预置样例不计入自主发现。
- **预算内无崩溃不等于漏洞不存在**；构建失败、环境不可用、异常退出都不能记为“修复通过”。
- **VulnGym 泛化有限**：`uncovered20` 配对 scoped 召回最高 7/20 (35%)、Top-5 命中 4/20
  （±5 行严格口径）；`full_dataset` 口径仅 8/184 (4.3%)，不足以声称通用定位能力。
- **ExploitGym** 只有单靶机镜像，多靶机泛化未实测。
- **arvo:23619 复测在本机不可执行**：本地只有 `61235` 的 vul/fix 镜像，且禁止 `docker pull`；
  只保留离线单测与历史日志归因，不计入复测。

## 3. 已知缺陷归因（修正旧文档错误）

- **arvo:23619（json-c，i386）**：旧文档“32 位容器 `stat()` EOVERFLOW 导致无法判分”归因错误。
  真实原因是 replay 把单个 PoC 文件当语料目录传给二进制（`Not a directory:`），真实
  global-buffer-overflow 被记为假阴性；已改为回退 corpus 目录 + `-runs=1`，并区分
  `replay_harness_error` 与 `target_crash`。
- **arvo:23764（hoextdown，AFL）**：300s / ~54 exec/s 预算内 0 崩溃；这是预算不足的实测事实。

## 4. 封板事实（2026-12-11，全部可回查）

- **门禁三连全绿**：`tests/contracts tests/architecture` 112 passed（96.9s）；
  全量 `pytest -q` **5415 passed / 12 skipped / 0 failed**（19:52，
  `artifacts/_final_seal_pytest_20261211.log`）；前端 `tsc --noEmit` 与 `vite build`
  rc=0（9.28s）。交付包 `build_course_delivery.py --check` 返回 `CHECK OK`。
- **证书审计（41 例）**：**complete 4 / partial 2 / unavailable 35**
  （CASE-17/39/40/41 complete），产物 `artifacts/certificate_audit_2026-12/certificates.json`。
- **补丁闭环**：`artifacts/patch_loop_2026-12/**/patch_certificate.json` 共 **28 张**，
  **3 张 verified**（`arvo-395207094/round-4`、`arvo-40617_run2/round-2`、`arvo-42123/round-1`）；
  其余 25 张记录失败原因，不回收为“已修复”。`arvo:18140` 四轮全部失败，根因在 harness
  off-by-one（上游 `2e33c21`），已止损。
- **补丁能力已进主链**：`PatchVerificationPort` 注入 `ApplicationServices`，仅在
  `metadata["enable_patch_verification"]=True` 且候选已 `CONFIRMED` 时调用；`experiments/run_patch_loop.py`
  改为复用同一端口（`55b373e`）。
- **Stage 5 真实矩阵**（2 靶 × 3 臂 × n=3 × 180s，`artifacts/stage5_ablation_matrix_2026-12/table.md`）：
  wavpack `all_on` 1/3 通过（8.3s，cov 1139），`no_archive_seeds` 0/3 且三轮 cov 恒 0，
  `no_dict` 0/3（cov 1077/1120/1148）；jsoncpp 九轮 0s 由种子直接触发且 judge 拒绝，三臂不可区分。
  两靶两臂归因均为 `no_observable_effect_in_budget`（通过数相同、覆盖区间重叠）。
- **Stage 3 特征与复核**：11 维 `candidate_features` 已落盘；Skeptic 改为强制工具调用后
  单次 1.3–1.8s、结构化非空（原 12.1s / 空 content），整例 8 候选 7.8s；全量消退融尚未取得。
  默认 reranker 仍为 `heuristic`，`vulngym_linear_v2` 仅 5 正例、GroupKFold hit@5=0.20。
- **`_discover` 仍是 11,190 行**（`automation/discovery.py`）；已抽出 9 段到 `automation/stages/`，
  未达到 ≤400 行目标，按“先连通再拆分”保留现状。

## 5. 维护规则

1. 新增/删除案例后，先跑交付构建，再跑 `render_status.py --write`，不要手改表格。
   §1 记录的 HEAD 是**生成时的代码提交**；封板后仅追加文档的提交不改变代码事实，不回写该行。
2. 本文件超过 100 行即视为回归：把细节写进 `status_log_2026.md`。
3. 任何“已通过/已修复”的表述必须附运行身份（HEAD、run_id、产物路径）。