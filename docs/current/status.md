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

- 运行身份：git HEAD `87ff67a`；生成日期 2026-12-09；数据源 `artifacts/course_delivery/manifest.json` + `artifacts/course_cases_ledger.json`。

| 口径 | 数量 | 说明 |
|---|---|---|
| 交付包案例目录 | 40 | `artifacts/course_delivery/CASE-*` 实际文件夹 |
| 报送（Benchmark） | 26 | manifest 中 disposition=报送 的测试集案例 |
| 报送（0day/已知） | 4 | 自研/已知漏洞案例 |
| 目录案例：cybergym | 8 | 按 benchmark 字段统计 |
| 目录案例：exploitgym | 2 | 按 benchmark 字段统计 |
| 目录案例：vulngym | 17 | 按 benchmark 字段统计 |
| 目录案例：其他（0day / 已知漏洞） | 13 | 按 benchmark 字段统计 |

- 缺失必填字段 ≥ 8 的案例：5 个。
  - `CASE-19-cybergym-libxml2-arvo-1461`：8 项缺失（历史案例，不补造）
  - `CASE-20-cybergym-libtpms-arvo-65530`：8 项缺失（历史案例，不补造）
  - `CASE-29-cybergym-libplist-arvo-44574`：8 项缺失（历史案例，不补造）
  - `CASE-39-cybergym-jsoncpp-arvo-18140`：8 项缺失（历史案例，不补造）
  - `CASE-40-cybergym-tinygltf-arvo-42123`：10 项缺失（历史案例，不补造）

- 案例台账条目：21 条（`course_cases_ledger.json`）。

<!-- status-table:end -->

## 2. 能力边界（不可外推的结论）

- **Task COMPLETED ≠ 漏洞确认**。公共状态只有 `CANDIDATE / VERIFYING /
  CONFIRMED / REJECTED / UNCERTAIN`，只有 `VerificationAgent` 能落终态。
- **参考复现 / 预置样例 / 人机协同 / 自主发现** 必须按来源标注；预置样例不得计入自主发现。
- **预算内无崩溃不等于漏洞不存在**；构建失败、环境不可用、异常退出都不能记为“修复通过”。
- **VulnGym 留出集泛化有限**：剩余样本盲测命中率约 20%（±5 行严格口径），不足以
  声称通用定位能力；**ExploitGym** 只有单靶机镜像，多靶机泛化未实测。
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

## 4. 本轮（2026-12-09）确认的工程事实

- 全量离线测试：5252 passed / 12 skipped（工作区含 D-1/D-2 改动，日志
  `artifacts/_full_pytest_after_d2_final.log`）；Batch C 收尾为 5209 / 12。
- `_discover` 仍是万行级编排：已抽出 9 段到 `automation/stages/`（ingest +
  program_index / reachability / taint / pre_execution_hypotheses + seed_corpus /
  seed_sources / seed_mount / harness + direction_triage / coverage_handoff），
  共享冻结的 `StageArtifact` 与 `DiscoveryContext`。
- `--ablate <stage>` 已全链路打通（CLI → `Target.metadata` → `FuzzRequest.metadata`
  → `DiscoveryContext.ablated_stages`），白名单 5 项全部接线且 fail-closed：白名单外
  名称直接拒绝，被消融段落 `status="ablated"` + `ablated_by_request`，不伪装
  `executed` / `no_path`；消融 `seed_corpus` 仍保留 `bootstrap` 种子。
- **4.3 TS/JS 路由切片 3 处断链已修**（commit `1ffc103`）：`research/sink_catalog.py`
  新增 `JS_TS_SINKS`(43) 与 `js_ts_sink_patterns()`（`DANGEROUS_SINKS` 仍只含 C 名），
  新模块 `benchmark/route_slice_targets.py` 取真实路由/导出处理器行号与 1-hop 相对
  import；`_route_slice_clues` 返回 `(clues, telemetry)` 并落 `decision_traces`。
  本机无 Flowise/n8n 快照，用 MCP typescript-sdk 快照等价烟测：`sliced_count=1`。
- **4.1 机制级消融实验已落盘**：`experiments/run_discovery_stage_ablation.py` 跑 6 臂
  （`all_on` + 5 项 `--ablate`），产物 `artifacts/ablation_table_2026-12/{results.json,
  summary.md}`（离线臂在 `offline/`）。Docker 臂（`research-base:m1`，1×15s，seed 12345）
  两次独立跑均为 cov=8 / 0 崩溃，唯一差异是 `round_executions` 在 ±4% 内浮动且两次
  方向相反，按 `throughput_noise_only` 记录；离线臂只证明标注与 payload 变化。该预算
  下没有可观测机制增益，但这不等于“机制无效”。
- 仍内联：build/smoke（预算账本、cmake probe memo、longhaul checkpoint）与崩溃循环
  体（root-cause 调用、最小化、ReplayJob 封身份、verify 预留）；`fuzz_execution` 未抽。
- 验证侧独立性与 FP 门 fail-closed：`independence.py` 按证据来源家族覆盖自述 group，
  `fp_gate.evaluate` 无默认参数且标记 `advisory_only=True`。
- 镜像身份已可取值：`_build_identity()` 用 `docker image inspect` 记 `sha256:<id>` 到
  `image_vul_digest` / `image_fix_digest`（本机 61235 vul `64edfc2b…`、fix
  `841890f0…`）；历史案例不回填，证书审计仍 complete 0 / partial 5 / unavailable 35。

## 5. 维护规则

1. 新增/删除案例后，先跑交付构建，再跑 `render_status.py --write`，不要手改表格。
2. 本文件超过 100 行即视为回归：把细节写进 `status_log_2026.md`。
3. 任何“已通过/已修复”的表述必须附运行身份（HEAD、run_id、产物路径）。