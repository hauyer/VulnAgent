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

- 运行身份：git HEAD `e4c3e6c`；生成日期 2026-12-11；数据源 `artifacts/course_delivery/manifest.json` + `artifacts/course_cases_ledger.json`。

| 口径 | 数量 | 说明 |
|---|---|---|
| 交付包案例目录 | 41 | `artifacts/course_delivery/CASE-*` 实际文件夹 |
| 报送（Benchmark） | 27 | manifest 中 disposition=报送 的测试集案例 |
| 报送（0day/已知） | 4 | 自研/已知漏洞案例 |
| 目录案例：cybergym | 9 | 按 benchmark 字段统计 |
| 目录案例：exploitgym | 2 | 按 benchmark 字段统计 |
| 目录案例：vulngym | 17 | 按 benchmark 字段统计 |
| 目录案例：其他（0day / 已知漏洞） | 13 | 按 benchmark 字段统计 |

- 缺失必填字段 ≥ 8 的案例：6 个。
  - `CASE-19-cybergym-libxml2-arvo-1461`：8 项缺失（文档字段未提供，不推定）
  - `CASE-20-cybergym-libtpms-arvo-65530`：8 项缺失（文档字段未提供，不推定）
  - `CASE-29-cybergym-libplist-arvo-44574`：8 项缺失（文档字段未提供，不推定）
  - `CASE-39-cybergym-jsoncpp-arvo-18140`：8 项缺失（文档字段未提供，不推定）
  - `CASE-40-cybergym-tinygltf-arvo-42123`：8 项缺失（文档字段未提供，不推定）
  - `CASE-41-cybergym-libexif-arvo-40617`：8 项缺失（文档字段未提供，不推定）

- 案例台账条目：21 条（`course_cases_ledger.json`）。

<!-- status-table:end -->

## 2. 能力边界（不可外推的结论）

- **Task COMPLETED ≠ 漏洞确认**。公共状态只有 `CANDIDATE / VERIFYING /
  CONFIRMED / REJECTED / UNCERTAIN`，只有 `VerificationAgent` 能落终态。
- **参考复现 / 预置样例 / 人机协同 / 自主发现** 必须按来源标注；预置样例不得计入自主发现。
- **预算内无崩溃不等于漏洞不存在**；构建失败、环境不可用、异常退出都不能记为“修复通过”。
- **VulnGym 留出集泛化有限**：`uncovered20` 配对最高 7/20 (35%)、`uncovered10` 3/10 (30%)
  （±5 行严格口径），不足以声称通用定位能力；**ExploitGym** 只有单靶机镜像，多靶机泛化未实测。
- **arvo:23619 的在线复测在本机不可执行**：本地只有 `61235` 的 vul/fix 镜像，
  且按策略禁止 `docker pull`；该样本只保留离线单测与历史日志归因，不计入复测。

## 3. 已知缺陷归因（修正旧文档错误）

- **arvo:23619（json-c，i386）**：旧文档的“32 位容器 `stat()` EOVERFLOW 导致无法
  判分”归因错误。真实原因是 replay 把单个 PoC 文件当语料目录传给二进制，harness
  直接退出，真实 global-buffer-overflow 被记为假阴性。修复见
  `course_arvo_campaign.py`：`Not a directory:` 时回退 corpus 目录 + `-runs=1`，
  并把 `replay_harness_error` 与 `target_crash` 分开记录。
- **arvo:23764（hoextdown，AFL）**：300s / ~54 exec/s 预算内 0 崩溃；这是预算
  不足的实测事实，不是“目标无漏洞”的结论。

## 4. 本轮（2026-12-10）确认的工程事实

- 全量离线测试：5378 passed / 12 skipped（`artifacts/_final_seal_pytest_20261210_final.log`，20:47）；
  前端 `npm run lint`（`tsc --noEmit`）与 `npm run build`（11.2s）均 rc=0。
- `_discover` 仍是万行级编排：已抽出 9 段到 `automation/stages/`（ingest +
  program_index / reachability / taint / pre_execution_hypotheses + seed_corpus /
  seed_sources / seed_mount / harness + direction_triage / coverage_handoff）。
- `--ablate <stage>` 已全链路打通（CLI → `Target.metadata` → `FuzzRequest.metadata`
  → `DiscoveryContext.ablated_stages`），白名单 5 项内部接线且 fail-closed：白名单外
  名称直接拒绝，被消融段落 `status="ablated"` + `ablated_by_request`。
- **4.3 TS/JS 路由切片断链已修**（`1ffc103`）：`JS_TS_SINKS`(43) 与
  `route_slice_targets.py` 取真实路由行号与 1-hop import，telemetry 落 `decision_traces`。
- **4.1 消融表**：6 臂（`all_on` + 5 项 `--ablate`）落盘 `artifacts/ablation_table_2026-12/`；
  docker 臂两次独立跑 cov=8 / 0 崩溃，判 `throughput_noise_only`：该预算下无可观测机制增益，
  不等于机制无效（见 status_log）。仍内联：build/smoke 与崩溃循环体（`fuzz_execution` 未抽）。
- 验证侧独立性与 FP 门 fail-closed：`independence.py` 按证据来源家族覆盖自述 group，`fp_gate.evaluate` 标记 `advisory_only=True`。
- 镜像身份进证书：`image_vul_digest`/`image_fix_digest` 取自 `docker image inspect`；
  审计（2026-12-10，41 例）**complete 4 / partial 2 / unavailable 35**（CASE-17/39/40/41）。
- **补丁闭环（Stage 6）已产生 3 张真实 `patch-certificate/1`**：`arvo:42123`（索引边界
  检查，`ft 1900→1902`）、`arvo:40617`（APP1 长度截断，`ft 1774→1774`）；`arvo:395207094`
  通过但删掉唯一 free 点（等价泄漏），只算“崩溃消失 + 覆盖未塌陷”；`arvo:18140` 根因在
  harness off-by-one（上游 `2e33c21`），已止损。
- **Stage 5 已升级为 2 靶 × 3 臂 × n=3 × 180s 真实矩阵**（`artifacts/stage5_ablation_matrix_2026-12/table.md`）。
  wavpack（`arvo:395207094`）：`all_on` 1/3 judge 通过（8.3s，cov 1024→1112±24）、`no_archive_seeds`
  0/3 且三轮 cov 恒 0、`no_dict` 0/3（cov→1115±36），两臂归因 `no_observable_effect_in_budget`。
  jsoncpp（`arvo:18140`）九轮全部 0s 即由种子触发且 judge 拒绝（根因在 harness，见上），三臂不可区分；首轮 sweep 因未设 `VULNAGENT_COURSE_JUDGE_PATH` 全记 `judge_rejected`，已作废重跑。
- **Stage 3 特征与复核**：11 维 `candidate_features` 已按候选落盘（`uncovered10` 每例 8 条），
  `vulngym_linear_v2` CV `hit@5=0.20`（仅 5 正例）；Skeptic 代码与守卫就位，但本地网关
  审阅调用稳定返回 reasoning-only，真实消融尚未取得。
- **种子过滤回归已修**（`f93cfc2`）：压缩包自带种子不再被 `.dict` 期望格式过滤；修复前 wavpack 6 个 `.wv` 全被删（cov 967→131–199，300s 0 崩溃），修复后同案例 300s 内通过。

## 5. 维护规则

1. 新增/删除案例后，先跑交付构建，再跑 `render_status.py --write`，不要手改表格。
2. 本文件超过 100 行即视为回归：把细节写进 `status_log_2026.md`。
3. 任何“已通过/已修复”的表述必须附运行身份（HEAD、run_id、产物路径）。