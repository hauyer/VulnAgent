# AUD-22 Checklist

## 规格
- [x] 四条信号逐条写“需要什么事实 / 有没有 / 否决理由”。
- [x] 否决表写明缺什么事实，不用近似替代。
- [x] 排序键字段、顺序、tie-break 全部写死。

## 约束
- [x] 只排序：lead 位置集合与 AUD-21 完全一致（数量、位置逐一相同）。
- [x] 路径总数、`by_reason` 计数不变（180,061；64,744 / 114,278；369 位置；3 整体降级）。
- [x] `taint.py` 零改动（`git diff` 为空），`budget_exhausted` / `truncated` 语义不动。
- [x] 4/4 `exact` 位置仍在 lead 视图，且给出新 `rank`（A 11/73、A2 11/27、B 4/47、C 30/43）。
- [x] 排序完全可复算（同 `taint_digest` → 同顺序）。

## 度量
- [x] 4 案例 `rank` / 总数。
- [x] AUD-21 前 12 条 read lead 的新 `rank`（107–138），12/12 仍存在。
- [x] 基线新前 12 条逐条源码判定（N=12，1/12 有信号）。
- [x] 耗时与回查命令。

## 交付
- [x] `report_aud22.md`。
- [x] `results_aud22/*.json`。
- [x] 定向测试通过（28 passed）。
- [ ] 提交前贴 `git diff --cached --name-only`。
