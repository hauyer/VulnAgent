# AUD-23 Checklist

## 事实正确性
- [x] `1 << 10` 求值为 1024；`2 + 3` 求值为 5；十六进制/八进制正确
- [x] 未解析容量保留 `expr + unresolved`，不猜值；`sizeof(T)` 无精确元素字节时保留表达式
- [x] `calloc(n, sizeof(T))` 合成 `n * sizeof(T)` 并把 `n` 记为容量符号
- [x] 精确位宽只认 `(u)int8/16/32/64_t` / `_Bool`；`int`/`long`/`size_t` 不记上界
- [x] 显式比较只在同函数、使用点之前登记（逃逸式作用域到函数体 + 写入失效 + 循环头复检 + `&&` 链）
- [x] 成员生产点：无界生产点使结果 `unresolved`；负哨兵 + `continue` 单独计数（3 条）

## 判定
- [x] `rar5.c:2882` = `capacity_proven_bounded` / `width_bound`
- [x] `7z.c:3869` = `capacity_proven_bounded` / `explicit_comparison`（producer，连带 3873/3884）
- [x] 三态互斥且覆盖 369 个位置（107 / 262 / 0）
- [x] `violatible` 只在“已知容量 + 常量越界 / 显式允许越界”时出现（本次基线 0 条；`wbox[i+6]` 在修正开闭区间后由误报转为 bounded）

## 不改变既有结论
- [x] lead 位置集合与 `results_aud22` 完全一致（测试断言 `(file, line, subtype, rank)`）
- [x] 4/4 `exact` 保持（测试断言）
- [x] `taint.py` 零改动；`budget_exhausted ⇒ paths==()`、`truncated` 不变
- [x] 排序键与名次不变

## 交付
- [x] spec 先于代码落盘
- [x] `report_aud23.md` 含三态分布、依据分布、前 12 逐条、耗时、诚实段落
- [x] 每个数字可用 `results_aud23/*.json` 回查
- [ ] 提交前贴 `git diff --cached --name-only`；未暂存他人文件
