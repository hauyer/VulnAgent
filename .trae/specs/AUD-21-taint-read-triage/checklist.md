# AUD-21 Checklist

## 规格
- [x] spec 写死 R1/R2 判定与阈值 8。
- [x] spec 记录规则 1/2/3 的否决依据（含 C/B 的 exact 反例）。
- [x] spec 给出 fail-closed 三态（`triaged` / `triaged_partial` / `not_applicable`）。
- [x] 执行修订记录（`spec.md §8`）：逐路径台账未入库、`exact` 判定单位与代表 id 表述。

## 实现
- [x] 分诊只读：`TaintSummary.paths` 条数与内容不变（A/A2/B/C 重跑路径数 1,019 / 114 / 323 / 375 与 AUD-20 一致）。
- [x] `budget_exhausted ⇒ paths==()` 一字不动（`taint.py` 无改动）。
- [x] `truncated` 产生条件一字不动（`taint.py` 无改动）。
- [x] `TaintCaps` 默认值不变（`taint.py` 无改动）。
- [x] R1 每条抑制路径可按四元键找到代表（程序断言）。
- [x] R2 只在 read 层、`confidence=low` 且 `path_len>=8` 生效。
- [x] 位置整体降级单独计数（基线 3）。
- [x] lead 视图有上限且 0 处截断（`leads_truncated=false`，369 < 4,096）。
- [x] 分诊异常不改变 `taint_summary.json`，隔离为 `lead_status="failed"`（测试覆盖）。

## 重测
- [x] A、A2、B、C `exact@full` 与 `exact@lead` 均为 exact，且列出 `path_id`。
- [x] 基线路径数/位置数/R1/R2 计数与 JSON 可回查（`by_reason` 64,744 / 114,278；`by_tier` 求和 = 180,061）。
- [x] `truncated=false`、无 `budget_exhausted`。
- [x] R2 抽查 N=20，逐条 `path_id` + 判定 + 依据，误抑率给出（0/20；整体降级 0/3）。

## 交付
- [x] `report_aud21.md` 含结论 / 对照表 / 代价 / 诚实段落。
- [x] `report_aud20.md` 新增“分诊后是否仍 exact”列，历史数字不改。
- [x] 定向测试通过。
- [x] 提交前贴 `git diff --cached --name-only`；未暂存他人文件。
