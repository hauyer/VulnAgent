# AUD-25 任务分解

顺序执行，每个 T 完成后单独报一次（内容：改了什么、定向测试、三态变化）。

## T1 条件事实（结构化 polarity/conjunct）
- [x] `_Guard` 增加 `polarity` / `source` / `conjunct_index` / `conjunct_total`。
- [x] `_record_guard` / `_record_loop_guard` / `_record_condition` 填值；`goto` 不再作为逃逸。
- [x] `unregistered_conditions`（`disjunction/goto_escape/exception_path/complex_condition/
      else_branch/unresolved_comparison/unscoped_escape`）落库并计数。
- [x] 测试：正例 `if (v >= C) return` 后使用 bounded；`&&` 合取；循环头复检；
      反例 `||`、`goto`、else、条件含调用。

## T2 同函数块支配
- [x] `inside_branch` / `loop_head` 守卫只在其 branch 范围内适用（修掉 else 泄漏）。
- [x] `escape` 守卫 scope：`return`→function；`break/continue`→最近循环；`goto`→不登记。
- [x] `_Guard.dominance_scope` 写入并进入 digest。
- [x] 测试：§3.2 四个反例 + 一个正例（`return` 守卫跨块仍可用）。

## T3 别名 L3
- [x] 新增 `_object_identity`：array 声明 / heap 分配点 / 多次局部绑定链 / 形参槽位。
- [x] `_alias_matches` 在 L0/L1/L2 之后比较身份，命中写 `alias:L3(array@L) / L3(heap@L)`。
- [x] `_resolve_capacity` 支持深度 ≤ 3 的纯 `=` 绑定链；`_classify_index` 接入该解析。
- [x] 测试：多跳绑定正例；二次写、末级同名、调用点不一致反例。

## T4 形参容量摘要
- [x] `_param_capacity` 返回 `(cap, note, reason)`；数值取 min、符号一致取符号、
      混合/不同符号/失败拒绝。
- [x] 常量偏移 `dst + k` 从容量扣除；符号容量带偏移拒绝。
- [x] 测试：多站点数值不等取 min；混合符号数值拒绝；常量偏移正例；无调用点保持 unavailable。

## 回归与量化
- [x] `pytest tests/research/test_capacity_facts.py` 29 passed。
- [x] 5 案例评测到 `artifacts/taint_recall_2026-11-05/results_aud25/`；
      89/280/0 → 97/272/0；+8 bounded；回落 0；violatible 0。
- [x] `pytest tests/research -q` 642 passed / 1 skipped；`pytest tests/architecture -q` 76 passed。
- [x] 写 `report_aud25.md`；更新 checklist/progress；显式 git add 后贴 staged 清单并提交。
