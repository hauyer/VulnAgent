# REACH-JUDGE Progress

## 2026-11-06

- 已完成：`spec.md`、`tasks.md`、`checklist.md` 落盘；范例字段表来自 `artifacts/rar5_filter_seed_2026-11-06/REPORT.md`。
- 首个案例（RAR5 `circular_memcpy` 539/540/542）：`confirmed_reached`；`dst` 三点均 `bounded`。
- 本批扫描（rank 1–4、10–12）：
  - `7z:4200` `confirmed_reached` / `bounded`（gdb 6；运行时 `cap0=1132=s0+bytes`）。
  - `7z:3095` `confirmed_reached` / `bounded`（gdb 2；`ll=nb=b=14, offset=0`）。
  - `7z:1821` `confirmed_reached` / `bounded`（gdb 2；`t_avail_out=32768, bytes=24220`）。
  - `7z:3714` `undetermined`（65 个有效输入 gdb 0；缺 7z 写入器构造 encoded header）/ `bounded`（静态不变量）。
  - `rar5:539/540/542` 沿用 Task 3：`confirmed_reached` / `bounded`。
- 计数：`violatible` = 0；本批 `unresolved` = 0；AUD-23 其余 262 条未判。
- 方法发现：7z 行级 PC 表会把 gdb 已执行的行标为 `UNCOVERED_PC`，已写入 `spec.md` 步骤 3；行级以 gdb 为准。
- 环境：`research-base:libarchive-2026-10-23-deps` 本地可用；无联网/pull/装包。
