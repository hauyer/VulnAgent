# AUD-27 泛化修复 — 规格

日期：2026-11-06。范围：只修“换库就 0 路径”的预算/作用域与 sink 登记问题，并用同一冻结配置复跑 AUD-26 盲测。
不改 `taint.py` 三态契约，不提高任何 cap 数值冒充修复，不动 `cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`。

## 0. 已确认的输入事实

| 目标 | 首轮结果 | 计数证据（T1，默认 caps 复跑） |
|---|---|---|
| libxml2 1972 | `budget_exhausted:max_global_flows`，paths=0 | 1 入口 / 2 源；262,143 次全局流时仅第一个源已产生 88,932 条路径（write 17,952 / read 70,980）；增长近线性，无平台期；`max_edges=32` 同时触顶 |
| quickjs 65393 | `budget_exhausted:max_path_len`，paths=0 | 1 入口；仅 453 次 walk、1,205 次全局流；`max_edges=32`、函数跨度 33，链停在 `libbf` 分配器一族 |

结论：不是“入口太多”；libxml2 是单源扇出爆炸 + 长链，quickjs 是纯单链过深。

## 1. T1 诊断判据（可复算）

- 入口数来自冻结配置：两个目标各 1 个 `LLVMFuzzerTestOneInput`，不是扇出来源。
- 扇出证据：每 8,192 次全局流采样 `_Tracer.per_source` 与分 tier 路径计数，增长无平台期即判“扇出爆炸”。
- 深度证据：包装 `_Tracer._walk` 记录 `edges`、`len({step.function})`，达到 `max_path_len-1` 即判“单链过深”。
- 复跑脚本：`artifacts/aud27_2026-11-06/diagnose_budget.py`，产物 `budget_arvo-*.json`；不修改生产规则，只做外部观测。

## 2. T2 预算/作用域修复

### 选定方案
**全局流预算按 `(function, global)` 去重计费（按函数分层配额的最小实现）。**
同一源 trace 内，同一函数重复读取同一全局只计 1 次预算；taint 命中、`used_global`、路径集合完全不变。理由：原计数把“不同调用上下文再次走到同一函数、读同一全局”重复收费，属于预算记账错误，不是分析语义；去重后预算只反映新增工作。

### 否决的方案与理由
1. **直接调大 cap**：否决。属于推迟而非修复，且违反任务硬约束。
2. **回归可达子图裁剪（仅保留能到达 sink 的函数）**：实现后被否决。全局变量不是调用图边：`load_global` 写 `g_cur`、`store_global` 读 `g_cur` 的路径会被误裁，`TestCapsFailClosed` 的 `max_global_flows=0` 断言由 `budget_exhausted` 变成不触发，测试失败。该方案会静默删掉真实路径，fail-closed 不成立。
3. **cap 命中时保留已产路径 / 深度裁剪继续**：否决。与既有契约测试冲突（`max_paths_per_source=1`、`max_path_len=1` 必须返回 `budget_exhausted` 且 paths==()），也违反“`budget_exhausted ⇒ paths==()`”红线。

### 验收判据
- libxml2：不再以 `max_global_flows` 结束（预算不再第一个触顶）。
- 若仍 exhausted，下一个触顶 cap 必须被如实记录，不得调到不 exhausted。
- `budget_exhausted ⇒ paths==()`、三态契约、`max_path_len=1` 与 `max_global_flows=0` 的行为保持不变（`tests/research/test_taint_budget.py`）。

## 3. T3 “宏内 sink”结论（与任务假设不同）

证据（`artifacts/aud27_2026-11-06/t3_quickjs_probe.json`）：
- `list.h` 被正常索引：`__list_add`、`list_add`、`list_add_tail` 都有函数事实。
- 真值行 `list.h:51` 位于 **static inline 函数 `__list_add`**，不是 `#define` 宏。
- 该赋值事实的写目标为 `kind="field"`、`index=null`（`prev->next = el`）；现有 sink 目录只把 `kind="index"` 的写入计为 write sink，字段写只做传播、不产生路径。

因此本目标的漏检根因是 **字段写 sink 未登记**，不是宏展开。修复它等于把所有 `obj->field = expr` 变成 lead，属于新 sink 规则，会整体改变 lead 集，不能在盲测轮内静默加入；本轮按 fail-closed 不登记。

**当前必然漏（明确清单）**
- 所有 `kind="field"` 的赋值写入，包括 `list.h:51-54`（`__list_add`）与 `quickjs.c:5574-5575`（`add_gc_object` 的 `h->mark` / `h->gc_obj_type`）。
- 头文件 inline 函数中的字段写（即使函数本身已被索引）。
- 未进入 `write_targets` 的写入形态（如经函数式封装、联合体/位域、汇编）。

## 4. T4 复跑规则

- 使用 `artifacts/blind_recall_2026-11-06/blind_config.json` 原文件，sha256 不变；只改生产代码（T2）。
- 判定严格：真值行不在 lead 集即 `miss`，名次为空；若 0 lead 如实报 0。

## 5. 回归红线

- libarchive baseline：369 leads、`path_found`；libarchive 4/4 `exact` 保持。
- `budget_exhausted ⇒ paths==()`、三态契约不变。
- `tests/research` 与 `tests/architecture` 全量通过；跳过项单独报。
