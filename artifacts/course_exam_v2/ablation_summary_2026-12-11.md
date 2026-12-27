# VulnGym `uncovered20` 四臂消融 + 全库批量攻关（2026-12-12 更新）

范围：`01-vulngym` 的 `uncovered20` 配对留出集，同清单、同隔离 `--case-history-root`、`--tail-fallback-cap 0`、`--one-entry-per-report`。
本表只汇总**已落盘且 evaluator 成功**的 manifest；本轮已无 `not run` 单元。数字全部取自本机 `manifest.json`、`evaluate/eval_report.*.json` 与 `decision_traces/`，真值文件（`entries.jsonl` 标签、`answers/`、`patch.diff`）未读取。

## 1. 四臂总表（`uncovered20`，20 条公告 / 50 条 entry）

| 臂 | 配置 | advisory (scoped) | entry (scoped) | at_k@5 | at_k@10 | at_k@20 | precision@5 | 调用数 | KV-cache | 耗时 | 费用 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Arm 1 R1 | 单路 `deepseek-v4-flash`，`2026-12-09-uncovered20-p3-bupt-v4flash` | 5/20 (25%) | 6/50 (12%) | **4/20 (20%)** | 4/20 (20%) | 4/20 (20%) | 6.25% | 305 | 69.3% | 42.6 min | $0.351 |
| Arm 2 R3 | 双路 `v4-flash + qwen3.8-27b`，`ensemble-passes 2` | **7/20 (35%)** | 10/50 (20%) | 3/20 (15%) | 5/20 (25%) | 7/20 (35%) | 3.75% | 576 | 47.5% | 91.9 min | $0.972 |
| Arm 3 P6 | 双 `v4-flash + v4.1-flash`，`ensemble-passes 2`，`--semantic-search --neural-rerank`，Skeptic 排序前 | **7/20 (35%)** | 10/50 (20%) | **5/20 (25%)** | 6/20 (30%) | 6/20 (30%) | 8.75% | 471（同一次运行） | 50.9% | 运行时 3h00m（含 13 次建索引） | $0.387（同一次运行） |
| Arm 4 P6+Skeptic | Arm 3 + `--enable-skeptic --skeptic-top-k 8`（强制工具调用 + 磁盘 ±2 行校验） | **7/20 (35%)** | 10/50 (20%) | **6/20 (30%)** | 6/20 (30%) | 6/20 (30%) | 10.0% | 471 | 50.9% | 3h00m | $0.387 |

数据来源：Arm 1/2 见 `2026-12-09-uncovered20-p3-bupt-v4flash/manifest.json`、`2026-12-10-uncovered20-p3-ensemble-v4flash-qwen38/manifest.json`；Arm 3/4 见 `2026-12-11-uncovered20-p6-semantic-neural-skeptic/manifest.json` 与 `derived_arms/arm3_arm4_summary.json`、`eval_report.arm3.json`、`findings_arm3.jsonl`。

full-dataset 口径（同一批 findings 在 184 公告 / 408 entry 全库上去重）：R1 `advisory 6/184 / entry 7/408`，R3 `8/184 / 11/408`，P6 `8/184 / 11/408`。P6 与 R3 在全库口径打平，但费用只有 R3 的 40%（$0.387 vs $0.972）、耗时 3.0h vs 1.5h（P6 多出的时间是 13 次冷建语义索引）。

**Arm 3 与 Arm 4 的拆分方式**：同一次运行同时保存了 Skeptic 判决和排序前的候选序列，`derived_arms/derive_arms.py` 以确定性规则重放两种排序（去掉/保留 `demoted` 候选），并用同一 evaluator 重新评分。这不是估算：`findings_arm3.jsonl` 是落盘产物，`eval_report.arm3.json` 是 evaluator 真实输出（`evaluator_exit=0`）。

## 2. 本轮确证的结论

1. **`at_k@5` 的真实跃升成立**：R1 `4/20` → R3 `3/20` → Arm 3 `5/20` → Arm 4 `6/20`；`at_k@10` 从 R3 的 `5/20` 到 P6 的 `6/20`，`precision@5` 从 `3.75%` 提升到 `10.0%`（同 5 个候选位里正确条目更集中）。R3 的"召回升、Top-5 降"倒挂在 P6 被修正。
2. **advisory 总召回没有突破 7/20**：语义检索 + 交叉编码精排把"已经召回到的正确文件"排得更靠前，但**没有让新的公告进入候选池**。P6 的 13 个未命中案例里，`findings>0` 且候选池非空，说明瓶颈是"候选根本不含正确文件"，不是排序。要涨 advisory 需要更强的召回（阶段 3+）。
3. **Skeptic 从"结构性惰性"变成"能真正降权"**：P6 运行时 `reviewed=107 / timed_out=44`，44 次超时全部静默跳过，Arm 4 ≈ Arm 3。根因是 `max_concurrency=6` 与两条探索路同时压网关，单次强制工具调用超过 20s 上限。已改为 `max_concurrency=3` + `total_timeout=90s`（commit `1448aaf`）。随后三个攻关批次实测：**reviewed=322、timed_out=3（0.9%）、demoted=3、refuted=3，3 条降权全部 `quote_verified=True`**。
4. **`qwen3.8-27b` 不在本 key 的可用模型内**（`HTTP 403 key not allowed to access model`）。R3 的 `degraded_routes=4` 即此原因；R3 的 7/20 由 pass-1 与融合产生，不是"异构双模型"的功劳。R3 的 576 次调用中 pass-2 有 4 条路由整体未生效，这是它耗时 91.9 分钟、费用接近 P6 2.5 倍的原因。
5. **Reranker v3 打平 heuristic，未击败**：见第 4 节，默认排序继续保持 `heuristic`。

## 3. 全库批量攻关（`01-vulngym` 184 公告）

三批均用 `--model deepseek-v4-flash --semantic-search --neural-rerank --enable-skeptic --skeptic-top-k 6 --tail-fallback-cap 0 --one-entry-per-report`，隔离 `--case-history-root`，只使用本机已有离线快照（0 网络下载）。

| 批次 | 题数 | 命中公告 | 其中新增独立公告 | 累计去重 | 费用 | 墙钟 | `n_entries_failed` |
|---|---|---|---|---|---|---|---|
| 基线（历史全部运行去重） | — | 44 | — | 44/184 | — | — | — |
| `2026-12-11-conquest-batch1` | 20 | 8 | **+7** | 51/184 | $0.130 | 2h02m | 0 |
| `2026-12-11-conquest-batch2` | 20 | 2 | **+1** | 52/184 | $0.150 | 2h56m | 0 |
| `2026-12-11-conquest-batch3` | 17 | 1 | **+1** | 53/184 | $0.120 | 2h28m | 0 |
| 合计 | **57** | 11 | **+9** | **53/184 (28.8%)** | $0.400 | 7h26m | 0 |

每批 `case_selection.json` 的 sha256 与 `selected_entry_ids` 见各自目录；`semantic_cache` 复用使 batch2/3 的建索引数从 18 降到 15/12（每仓一次性 ~5 分钟，网关限流 24 req/min 决定）。

**诚实的差距**：目标是把累计推到 65–85/184，实际 53/184（+9）。三批的单批命中率分别是 40%、10%、5.9%，均值约 19%；按这个命中率，要达到 65/184 还需要约 60–70 道未覆盖公告（约 3 个批次、7 小时、$0.4）。本阶段按"最多 3 批"的止损规则停在 57 道，没有用超预算换数字。

## 4. `vulngym_linear_v3.json` 跨集评估

训练集：三个攻关批次的 1,029 个真实候选（18 个正例，10 个仓库组），GroupKFold(4) 按仓库分组。
留出集：`uncovered20` P6 的 476 个候选（10 个正例，5 个有正例的仓库组），与训练批次**完全互斥**。

| 排序器 | hit@5 | precision@5 | recall_vs_possible |
|---|---|---|---|
| `vulngym_linear_v3` | 1.00 | 0.240 | 0.70 |
| `heuristic`（原排序） | 1.00 | 0.240 | 0.70 |
| `bge-reranker-v2-m3` 分数单用 | 1.00 | 0.240 | 0.70 |
| `vulngym_linear_v2` | 0.20 | 0.040 | 0.20 |

结论：**v3 打平 heuristic，不构成提升**，配置里固化了 `"holdout_beats_heuristic": false`。三条信号在留出集上完全同序，说明当前 20 题 × 5 组的留出样本不足以区分排序器（三者在 Top-5 里都命中，precision 一致）。v3 相对 v2 的提升（0.20 → 1.00）主要来自新增的 `neural_rerank_score` 与 `heuristic_score` 两维，而不是 11 维表格特征本身的重新加权。默认排序维持 `heuristic`，v3 仅作为冻结产物待更多正例后重评。

## 5. 未达标项与下一步

1. `uncovered20` advisory 目标 9–11/20 未达成（实际 7/20）。已定位为召回瓶颈：需要扩大候选池而非继续调排序。建议阶段 3 做"调用图反向切片 + 组件级粗召回"，把正确文件先纳入 Top-50。
2. 全库 65–85/184 未达成（实际 53/184）。剩余 30 道本机有快照的未覆盖公告可直接续跑，命令与批次结构已在 `2026-12-11-conquest/plan.json` 与 `_tools/run_batch23.ps1` 中固化。
3. 6/20 的 P6 案例以 `max_turns` 结束；在召回不足的前提下加轮次收益有限，未单独做加轮实验。