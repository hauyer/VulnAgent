# AUD-23 Progress

## 2026-11-06

- 已完成：可行性勘察（`tree_sitter_c` 本地可用；`native_parser.py` 已产出 `array_declaration` / `condition.comparisons` / `call` / `index` 事实；`TaintStep` 仍无 condition）。
- 已完成：spec / tasks / checklist 落盘。
- 已完成：`capacity_facts.py`（F1–F4 + `classify_sink` 三态）。
- 已完成：`taint_triage.py` 五个容量字段与 `capacity` 摘要；`discovery.py` / `taint_recall_eval.py` 接线。
- 已完成：定向测试 11 条全过；`results_aud23/` 重跑；`report_aud23.md` 落盘。

## 实测（`results_aud23/libarchive-03b4260-baseline.json`）

- 369 个 lead 位置：`capacity_proven_bounded` 107 / `capacity_unresolved` 262 / `capacity_violatible` 0。
- 依据：声明容量 24、显式比较 79、位宽上界 3、堆容量 1。
- 事实量：3 文件、43 数组（30 有容量）、37 堆分配（29 有容量）、359 位宽、158 guard、3 哨兵排除。
- `rar5.c:2882` = `capacity_proven_bounded` / `width_bound`；`7z.c:3869` = `capacity_proven_bounded` / `explicit_comparison`。
- 4/4 `exact` 保持；lead 位置集合与名次与 `results_aud22` 逐条相同（测试断言）。
- 基线全流程 456.24 s → 399.23 s（同机抖动）；容量事实构建 0.418 s。
- 其余案例：ghostscript 6 bounded（含此前 2 条误报 `violatible` 已修正）、其余 3 案例 0 bounded，4/4 `exact`。
- AUD-22 前 12：5 条自动 bounded（rank 5–9），7 条 unresolved 并写明缺失事实（指针别名 / 配对计数不变量 / 跨函数形参容量）。

## 实现中修正的缺陷（留档）

- `->` 被当成二元 `-` 拆分（影响容器名与 `16 - quick_bits` 位移域）。
- 结构体字段名是 `field_identifier`，早期漏采导致 `quick_len` 无容量。
- 循环计数器误当常量下标（`_constant_write_value` 需排除含 `inc` 写入的名字）。
- 逃逸式 guard 作用域过短（改为函数体作用域 + 写入失效 + 循环头复检）。
- `&&` 合取链只取第一个比较（改为逐个登记，`||` 不登记）。
- 上界开闭区间写反（`v < C` 的上界是 `C-1`，`v >= C` 逃逸后是 `C-1`），曾把 `wbox[i+6]` 误判 `violatible`。
