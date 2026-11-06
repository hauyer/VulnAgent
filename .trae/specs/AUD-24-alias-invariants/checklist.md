# AUD-24 Checklist

## A 别名
- [x] L0 表达式规范化相同算证明，note 记 `alias:L0`
- [x] L1 同函数局部 `p = &E` 绑定算证明，note 记 `alias:L1`
- [x] L2 一级形参绑定算证明，note 记 `alias:L2`
- [x] 仅末级同名（L3）**不**算证明，状态回落 `unresolved` 且写明 `alias_absent:member_name_only`（实测 5 条）

## B 不变量
- [x] B1：`r = CAP` 后只减不增 ⇒ `r <= CAP`
- [x] B2：`p = base`、`r = CAP`、同一块内 `p += k` 与 `r -= k` 配对 ⇒ `offset + r <= CAP`
- [x] 破坏链（第三处赋值 / k 不一致 / 只加不减）回落 unresolved 并写原因
- [x] min-branch：`if (r > C) b = C; else b = r` ⇒ `b <= r`（新增 `lower` guard 事实）
- [x] `#define` 常量解析修复（`re.MULTILINE`），否则真实文件的数值界全部丢失

## C 形参
- [x] 同文件枚举全部调用点，全部解析且容量一致才取摘要
- [x] 解析失败/不一致/跨文件 ⇒ unresolved，note 记 `param_summary_unavailable`

## 判定与不变量
- [x] 369 三态新分布已统计：89 / 280 / 0（对照 107 / 262 / 0）
- [x] `violatible` 计数：5 个案例均为 0；非 0 时应附四项证据（本批不适用）
- [x] 4/4 `exact`（测试断言通过）
- [x] lead 位置集合与名次不变（测试断言通过）
- [x] `taint.py` 零改动（git status 确认）

## 交付
- [x] `report_aud24.md`
- [x] 7 条 AUD-23 unresolved 逐条判定（消解 1 条：rank 3）
- [x] 提交前贴 `git diff --cached --name-only`；未暂存他人文件
