# AUD-21 Progress

## 2026-11-06 — 规格冻结前只读测量

- 新建 `artifacts/_aud21_probe/probe_paths.py`（临时探针，不入库），对 B/C/基线做一次只读分布测量，输出 `artifacts/_aud21_probe/distribution.json`。
- 关键读数：
  - 基线 `array_index_read` 126,380 条路径 → **240 个不同 sink 位置**、19 个不同源；单源 `archive_read_format_7zip_read_header:a` 占 121,027 条（95.8%）。
  - 基线 `path_len>=8` 的路径 112,393（88.9%）；`confidence` 全部 `low`。
  - B（mspack）198 条 → 27 个位置；`path_len` 最大 2，`confidence` 有 24 条 medium。
  - C（vvdec）375 条 → 43 个位置；`path_len` 最大 3；`exact` 路径 `679fcba9bdeab8ad` 为 `path_len=0`、同函数、medium。
  - A/A2 的 `exact` 属 write 层（`path_len=4`、low），本线分诊不触及 write 层。
- 结论：噪声明细是**扇出**，主收益在按 sink 位置折叠（R1）；R2 仅清理深链 + 全局跳转残余。规则 1（同函数短路径抑制）会直接抑制 C 的 exact，否决。

## 2026-11-06 — 实现

- 新增 `src/vulnagent/research/taint_triage.py`（只读），`tests/research/test_taint_triage.py`（11 例）。
- `automation/discovery.py` 追加 `taint_leads.json` + `stage["lead_view"]`，异常隔离。
- `experiments/taint_recall_eval.py` 追加 `triage` / `verdict_lead` / `exact_at_lead`。

## 2026-11-06 — 重测结果

| 案例 | 路径数 | 判定 | `exact@lead` | 代表 `path_id` | lead 位置 | 折叠 / 降级 |
|---|---|---|---|---|---|---|
| A | 1,019 | exact | True | `1698ba04805452a4` | 73 | 490 / 6 |
| A2 | 114 | exact | True | `431407522a976720` | 27 | 86 / 0 |
| B | 323 | exact | True | `2700c4c9d26a2b88` | 47 | 10 / 0 |
| C | 375 | exact | True | `679fcba9bdeab8ad` | 43 | 118 / 0 |

基线 libarchive：180,061 路径 → **1,039 代表 / 369 位置**（372 位置中 3 个整体降级）；R1=64,744、R2=114,278；耗时 280.94 s；`truncated=false`，无 `budget_exhausted`。

误抑：R1 程序断言 0；R2 抽样 20 条 → 0/20（20/20 位置仍可见）；整体降级 3 个位置 → 0/3（`rar5.c circular_memcpy` 的 mask 夹紧，源码已核对）。

## 2026-11-06 — 收尾

- 报告 `artifacts/taint_recall_2026-11-05/report_aud21.md`；`report_aud20.md` 对照表加“分诊后是否仍 exact”列。
- `spec.md §8` 记录两处执行修订（台账不入库、exact 判定单位与代表 id 表述）。
- 删除临时探针目录 `artifacts/_aud21_probe/`。
