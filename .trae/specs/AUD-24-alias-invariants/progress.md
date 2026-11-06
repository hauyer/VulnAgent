# AUD-24 Progress

## 2026-11-06

- 起点：AUD-23 107 bounded / 262 unresolved / 0 violatible，369 个位置，libarchive 案例 399.23 s。
- 已完成 A/B/C 实现：
  - A：L0 规范文本、L1 同函数绑定、L2 一级形参；L3 末级同名明确不算证明。
  - B：B1 单调剩余量、B2 lockstep（含配对更新校验、min-branch 下界）。
  - C：同文件全部调用点容量摘要，全部解析且一致才生效。
- 事实修复：`_DEFINE_RE` 增加 `re.MULTILINE`，真实文件中位于许可证注释后的 `#define` 数值现在可解析。
- 测试：`tests/research/test_capacity_facts.py` 19 passed（含 A/L1、A 证不出、B1、B2、B2 断链、C1、C 缺调用点、后置 `#define`）。
- 结果：libarchive 89 / 280 / 0（AUD-23 107 / 262 / 0）；相对 AUD-23 降级 19（14 `identifier_without_bound` + 5 `alias_absent:member_name_only`）、升级 1（rank 3）。
- 7 条 AUD-23 unresolved：rank 3 消解；rank 1、2、4、10、11、12 未消解。
- `capacity_violatible`：5 个案例均为 0。
- 4/4 `exact`；lead 集 369 / 73 / 27 / 47 / 43 与顺序不变。
- 耗时：libarchive 340.77 s（AUD-23 399.23 s）；五案例合计 546.72 s；容量事实 0.342 s。
- 报告：`artifacts/taint_recall_2026-11-05/report_aud24.md`。
