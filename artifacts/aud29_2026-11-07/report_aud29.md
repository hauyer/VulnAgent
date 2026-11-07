# AUD-29 W1 报告：静态污点摘要传播与深度墙降级

- 日期：2026-11-07
- 基线提交：`c1b818d`（未 amend；本轮改动未提交时工作树见文末）
- 设计依据：`ARCHITECTURE_LIMIT.md`；spec：`.trae/specs/AUD-29-summary-propagation/`
- 代码：`src/vulnagent/research/taint.py`、`tests/research/test_taint_budget.py`、
  `tests/research/test_taint_summary_projection.py`

## 1. 结论摘要

W1 已实现并在正式入口生效（`ensure_taint` 默认 `projection="auto"`），五条冻结契约逐条保持。
盲测最低标准**部分达成**：

| 用例 | 终版状态 | paths | 结论 |
|---|---|---|---|
| quickjs arvo-65393 | `path_found`，`truncated=True` | 2（1 个 lead） | 达成：不再 exhausted，paths 非空 |
| libxml2 arvo-1972 | `budget_exhausted:max_paths_per_source` | 0 | **未达成**：摘要替代产出为空，见 §5 根因 |

没有放宽任何 cap，没有伪造路径，没有把 `undetermined/unknown` 折算成 `ok/no_path`。

## 2. 断线自检

- 工作树只改了：`taint.py`（+759/−15）、`test_taint_budget.py`（+10）、
  新增 `test_taint_summary_projection.py`、`.trae/specs/AUD-29-summary-propagation/`。
  其余 `??` 均为历史 artifacts / `BOOT-INF/`，未删未动。
- 断点定向测试：24 passed / 1 failed。失败仅因新增测试把 **per-source** 上界写成
  全局上界（实际 2048 = `dst`/`src` 两个源各 1024）。生产代码自洽，判定“继续补完”，
  改断言后 25 passed。
- 全量：`tests/research tests/architecture` **730 passed, 1 skipped**（基线 719 + 本轮 11）。

## 3. 实现内容（W1）

1. `TaintPath.witness_kind`：默认 `"steps"`；摘要路径为 `"summary_only"`，
   明确“参数→sink 的摘要证据”，不是具体运行链。
2. `_closure_summary` / `_propagation_summaries`：函数内 `masks`（局部名 → 参数位集合）
   污点闭包，SCC 自底向上把 callee 的 `param_to_sinks` / `param_to_return` 上提。
   **没有改动** `_direct_summary` / `_substitute`，legacy 与 opt-in 行为保持原样。
3. `_sink_site_table` / `_SinkSite` / `_summary_projection`：入口形参 × `param_to_sinks`
   产出有界路径；预算超限 fail-closed。
4. `_LazyPropagationSummaries`：只有真正触发深度墙才构建摘要；libarchive baseline
   `summary_hops=0`，因此零额外成本（见 §4 耗时）。
5. `auto` 深度墙 per-branch 降级：能发摘要证据就发 `summary_only` 路径并终止该分支；
   否则只跳过该分支计入 `unresolved_hops`。`legacy` 仍硬失败 `max_path_len`。
6. `_SUMMARY_HOP_LIMIT=1024`（每条 source）：防止新生产者在一次运行里把
   `max_paths_per_source` 吃穿；命中只截断 lead 面，不会凭空恢复证据。
7. tracer 失败时 `try/finally` 回流真实计数（`paths_visited` / `paths_merged` /
   `global_flows` / hops），修复此前 `paths_visited=0` 的诊断盲区。
8. `auto` 第二条兜底：仅当 tracer 因 **`max_paths_per_source`** 抛出时，丢弃其部分枚举，
   在同一 `TaintCaps` 下改用摘要投影；其他 cap 仍硬 fail-closed，`legacy` 永不兜底；
   摘要投影自身超预算仍 `budget_exhausted ⇒ paths==()`；替代产出为空时保留原 cap 失败。
   成功后 `truncated=True`、`reason=""`、`counters["tracer_budget_fallback"]=1`，
   且 `analysis_complete=False`，未覆盖 callsite 只能是 `unknown`。

## 4. 数字对照

### 4.1 libarchive 03b4260 baseline（契约 #4）

| 阶段 | status | paths | lead locations | digest | 耗时 |
|---|---|---|---|---|---|
| 改动前（AUD-28 冻结） | path_found | 1151 | 369 | 同下 | 407.3s |
| 急切构建摘要 | path_found | 1151 | 369 | 一致 | 611s |
| 懒构建 | path_found | 1151 | 369 | 一致 | 471.76s |
| **本轮终版** | path_found | 1151 | 369 | `7d9dc399…` | **491.96s** |

逐项对比 `results_lazy` 与 `results_final`：

- `taint_digest` **相同**（`7d9dc3990f5209d2787d495e7fd4aafcad426cdc0cdfd29a62b062465ee9f8fb`）
- `lead_locations=369`、`location_count=372`、`lead_path_count=1039` 相同
- `tier_counts={"write":319,"read":832}` 相同
- `by_tier` 相同：write 106 locations；read 266 locations / 263 leads / 3 demoted
- `by_reason` 相同：`redundant_fanout` 3、`deep_global_chain` 109
- `capacity` 完全相同：`capacity_proven_bounded=97`、`capacity_unresolved=272`、
  `capacity_violatible=0`
- counters 唯一差异是新增 `summary_paths=0` 键；`summary_hops=0`、`unresolved_hops=0`
- 终版比懒构建版慢 20.2s（+4.3%），来自 `try/finally` 计数回流与 `summary_paths`
  的末尾统计，不是摘要构建（未触发）。

> `results_lazy` 的 `capacity` 与终版逐字节相同，说明三态分布未改数。

### 4.2 4/4 exact（契约 #3）

| 用例 | verdict | exact_at_lead | paths | leads | 耗时 |
|---|---|---|---|---|---|
| ghostscript-44034 | exact（truth line 332） | True | 526 | 73 | 29.99s |
| ghostscript-44034-real-entry | exact（truth line 332） | True | 30 | 27 | 27.35s |
| libmspack-2004-chmd | exact（truth line 374） | True | 313 | 47 | 2.81s |
| vvdec-3.1.0-rbsp | exact（truth line 1428） | True | 257 | 43 | 199.67s |

### 4.3 盲测（冻结 runner `run_blind.py`，config/runner sha256 未变）

| tag | 代码状态 | libxml2 arvo-1972 | quickjs arvo-65393 |
|---|---|---|---|
| `run_round2`（AUD-29 前） | 路径枚举 | `budget_exhausted:max_path_len`，0 paths，557.73s | `budget_exhausted:max_path_len`，0 paths，29.44s |
| `run_arvo`（另一次前基线） | 路径枚举 | `max_global_flows`，0 paths，388.79s | `max_path_len`，0 paths，34.32s |
| `aud29` | 摘要 hop（无上界） | `max_paths_per_source`，0，1013.09s | `max_paths_per_source`，0，1081.98s |
| `aud29b` | 摘要 hop + 去重 | `max_paths_per_source`，0，1016.39s | `max_paths_per_source`，0，421.79s |
| `aud29c` | 去重 + 1024 上界 | `max_paths_per_source`，0，1230.05s | `max_paths_per_source`，0，302.77s |
| `aud29d` | 摘要兜底（旧空兜底口径） | `unknown/function_identity_missing`，0，1039.97s | **`path_found`，2 paths / 1 lead，202.57s** |
| **`aud29e`（终版）** | 兜底 + 空兜底回退 cap | `budget_exhausted:max_paths_per_source`，0，691.28s | **`path_found`，2 paths / 1 lead，167.51s** |

`aud29d` 诊断计数（首次成功回流）：libxml2 `paths_visited=262145`、
`paths_merged=261953`（仅 192 条不同代表）、`global_flows=287`、`summary_hops=0`；
quickjs 同样 262145 次访问、`unresolved_hops=4320`；兜底后 2 条
`fuzz_eval.c:59` `Data[Size-1]` `array_index_read`（CWE-125，`capacity_state=""`）。

## 5. libxml2 未达成根因（有事实、不猜）

1. **入口污点在 fact 层丢失**：`libxml2_xml_read_memory_fuzzer.cc` 的
   `LLVMFuzzerTestOneInput` 共 29 条 fact，第 24 行
   `std::string data_string(reinterpret_cast<const char*>(data), size)` **没有对应 fact**。
   后续 `xmlReadMemory(data_string.c_str(), …)` 的参数标识符为
   `["data_string","c_str"]`，而 `masks` 里没有 `data_string`，因此摘要闭包对入口
   得到 **0 条 `param_to_sinks`**（`summary_entries=1`、`summary_paths=0`）。
   这是 fact 提取（C++ 构造声明）缺口，不是摘要算法本身。
2. **全局伪源造成组合扇出**：tracer 把全局变量当作低可信污点源（`global_flows=287`），
   于是大量 in<32 层的路由被反复枚举；`paths_visited=262145` 时折叠后只剩 192 条代表，
   在到达 32 层深度墙之前就顶穿 `max_paths_per_source`。摘要 hop 只在深度墙触发，
   所以对这条失败路径无效。
3. 在“所有 cap fail-closed、`budget_exhausted ⇒ paths==()`”约束下，不允许把 tracer
   的部分代表路径升级为 `path_found` 返回。若要救回 libxml2，需要 W2（全局 summary 传播）
   与/或 fact 层补 C++ 构造声明，不能在 W1 内绕过。

## 6. 未达成项与限制

- W2–W7 未开工（输出参数流、返回形状、全局 summary、witness 报告口径、字段写 sink、
  预算/三态收尾）。
- libxml2 盲测仍 0 paths，原因见 §5；quickjs 的 2 条 lead 位于 harness
  `fuzz_eval.c:59`，**不是**解析器内部目标位置；本报告不以真值命中作为成功判据。
- `test_taint_real_libarchive_optin.py` 会 monkeypatch 7 参 `_substitute`；本轮未改
  `_substitute` 也未让生产调用它，本地 skip 保持绿。若启用 opt-in，其 `_substitute`
  peak 断言不再代表生产路径，需要单独更新（本轮未改，不伪造通过）。
- `aud29d` 的 `unknown/function_identity_missing` 是旧空兜底口径的伪 reason，终版已改为
  “替代产出为空 → 保留原 cap 失败”。

## 7. 复现命令

```powershell
# 全量门禁
python -m pytest tests/research tests/architecture -q

# baseline 369 / 三态
python experiments/taint_recall_eval.py --only libarchive-03b4260-baseline --out artifacts/aud29_2026-11-07/results_final

# 4/4 exact（--only 只接受单个 id，分四次跑）
python experiments/taint_recall_eval.py --only ghostscript-44034 --out artifacts/aud29_2026-11-07/results_exact
python experiments/taint_recall_eval.py --only ghostscript-44034-real-entry --out artifacts/aud29_2026-11-07/results_exact
python experiments/taint_recall_eval.py --only libmspack-2004-chmd --out artifacts/aud29_2026-11-07/results_exact
python experiments/taint_recall_eval.py --only vvdec-3.1.0-rbsp --out artifacts/aud29_2026-11-07/results_exact

# 盲测终版
$env:AUD27_TAG='aud29e'; python artifacts/blind_recall_2026-11-06/run_blind.py
```

## 8. 改动文件

- `src/vulnagent/research/taint.py`
- `tests/research/test_taint_budget.py`
- `tests/research/test_taint_summary_projection.py`（新增）
- `.trae/specs/AUD-29-summary-propagation/`（spec / tasks / checklist / progress）
- 本报告与 `artifacts/aud29_2026-11-07/` 下的结果 JSON
