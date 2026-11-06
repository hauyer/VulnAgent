# AUD-25 进度

## 2026-11-06

### 开工前结论（已写入 spec，未事后补）
- T1 做到“结构化条件 + 极性 + 合取/循环头/逃逸/未登记原因”，止于源码 AST 近似。
- T2 只做前向单入口词法块支配，不做支配树；判据表与反例已固定。
- T3 只接受同一数组声明/同一分配点/≤3 跳纯绑定链/一致形参槽位；7z `numFolders`
  继续 `alias_absent`。
- T4 多站点：全数值取 min、同符号取符号、混合/异符号/失败拒绝。
- 预计 unresolved→bounded 约 5–12 条；实际 8 条。

### 实现
- T1 完成：`_Guard` 四字段 + `unregistered_conditions` 七类原因；
  `goto` 不再作为逃逸（守卫 209 → 194）。
- T2 完成：branch 范围收紧了 `inside`/`loop_head`；`return`/`break/continue`/`goto`
  三种逃逸分别处理。
- T3 完成：`_resolve_capacity` 多跳（≤3）并接入 `_classify_index`；`_object_identity`
  四种机械证据。新增 8 条 bounded 全部来自 rar5 `dist_cache` 的 L1 别名。
- T4 完成：`C1min` / 冲突 reason / 常量偏移。
- 定向测试 29 passed（19 旧 + 10 新）。

### 评测（results_aud25）
- libarchive：89/280/0 → **97/272/0**；新增 bounded 8，回落 0，violatible 0。
- 其他 4 案例三态不变；4/4 `exact_at_lead`；lead 集 369 逐条不变。
- 耗时：248.75 s（首跑）/ 225.98 s（复跑），对照 AUD-24 340.77 s。

### 验证与交付
- `tests/research` 642 passed / 1 skipped（real libarchive opt-in 未开）。
- `tests/architecture` 76 passed。
- 报告：`artifacts/taint_recall_2026-11-05/report_aud25.md`。
- 附带修复既有失败测试 `test_taint_path_sample.py::_boom` 签名（`capacity_index`）。
