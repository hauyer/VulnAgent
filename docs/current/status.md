# 项目现状（权威状态表）

> 本文件只放权威状态与本轮证据边界。历史叙述已归档到
> [status_log_2026.md](status_log_2026.md)，按时间倒序追加。
> 本文件行数受门禁约束（≤100 行，`tests/architecture` 校验）。

## 1. 计数口径（唯一事实源）

数字由脚本从磁盘产物生成，不手工维护：

```powershell
.\.venv\Scripts\python.exe scripts\render_status.py          # 预览
.\.venv\Scripts\python.exe scripts\render_status.py --write  # 回写本文件
```

此前文档里并存 21 / 29 / 40 三套口径，分别来自案例台账、旧的手写统计和交付包
manifest；现在只认 `artifacts/course_delivery/manifest.json`（盘上目录）与
`artifacts/course_cases_ledger.json`（台账），两者不一致时以 manifest 为目录事实、
台账为导入事实，分别列出，不合并。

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
- **参考复现 / 预置样例 / 人机协同 / 自主发现** 必须按来源标注；预置样例不得
  计入自主发现。
- **预算内无崩溃不等于漏洞不存在**；构建失败、环境不可用、异常退出都不能记为
  “修复通过”。
- **VulnGym 留出集泛化有限**：剩余样本盲测命中率约 20%（±5 行严格口径），
  不足以声称通用定位能力。
- **ExploitGym** 目前只有单靶机镜像，多靶机泛化未实测。
- **arvo:23619 的在线复测在本机不可执行**：本地只有 `61235` 的 vul/fix 镜像，
  且按策略禁止 `docker pull`；该样本只保留离线单测与历史日志归因，不计入复测。

## 3. 已知缺陷归因（修正旧文档错误）

- **arvo:23619（json-c，i386）**：旧文档写成“32 位容器 `stat()` EOVERFLOW 导致
  无法判分”，归因错误。真实原因是旧版 libFuzzer 目标的 replay 调用方式不对
  （把单个 PoC 文件当语料目录传给二进制，harness 直接退出），使真实
  global-buffer-overflow 被记为假阴性。修复见 `course_arvo_campaign.py` 的
  `build_reproduce_corpus_dir_cmd` 与 `classify_replay_output`：pristine replay
  失败且输出含 `Not a directory:` 时回退到 corpus 目录 + `-runs=1`，并把
  `replay_harness_error` 与 `target_crash` 分开记录。
- **arvo:23764（hoextdown，AFL）**：300s / ~54 exec/s 预算内 0 崩溃；这是预算
  不足的实测事实，不是“目标无漏洞”的结论。

## 4. 本轮（2026-12-09）确认的工程事实

- 全量离线测试基线（HEAD `87ff67a` 之前一次）：5007 passed / 31 failed，见
  `artifacts/_audit_full_pytest_20261209.log`；那 31 条已由 `87ff67a` 修复。
- `automation/discovery.py` 的 `_discover` 仍是万行级编排：已抽出 7 段
  （`automation/stages/`：ingest + program_index / reachability / taint /
  pre_execution_hypotheses + seed_corpus / seed_sources / seed_mount + harness），
  共享冻结的 `StageArtifact` 与 `DiscoveryContext`；`DiscoveryContext.ablated_stages`
  只读槽位已就位（默认空集合、零行为变化），但 `--ablate <stage>` 与消费方未接入。
  剩余 3 段（direction_triage → fuzz_execution → coverage_handoff）未落地，因此
  “机制级归因”暂不可得。
- Batch B 的边界：runner 侧 build/smoke 执行、cmake probe memo、longhaul checkpoint
  与 `task_budget` / `preparation_budget_seconds` 扣账仍留在 `_discover` 内联，
  只把 harness 生成、不可变 `harness-v0` 快照（`stages/snapshot.py`）移出。
- 验证侧的独立性与 FP 门已改为 fail-closed：`independence.py` 按证据来源家族
  覆盖自述 group，`fp_gate.evaluate` 参数无默认值且结果标记
  `advisory_only=True`。
- 镜像身份已可取值：`_build_identity()` 用 `docker image inspect --format "{{.Id}}"`
  记录不可变 `sha256:<id>` 到 `manifest.json` 的 `image_vul_digest` /
  `image_fix_digest`（本机实测 61235 vul `64edfc2b…`、fix `841890f0…`）。历史
  案例不回填，证书审计仍为 complete 0 / partial 5 / unavailable 35。

## 5. 维护规则

1. 新增/删除案例后，先跑交付构建，再跑 `render_status.py --write`，不要手改表格。
2. 本文件超过 100 行即视为回归：把细节写进 `status_log_2026.md`。
3. 任何“已通过/已修复”的表述必须附运行身份（HEAD、run_id、产物路径）。