# REACH-JUDGE Tasks

## A. 固化方法

1. [x] 落盘 `spec.md`（四步法、三态判据、红线）。
2. [x] 写 `arm_dupstream.rar` 完整字段构造表（字段 → 位宽/编码 → 约束 → 源码行；构造步骤；输入身份；覆盖/gdb；容量关系）。
3. [x] 写 `tasks.md` / `checklist.md` / `progress.md`。

## B. 扫描 AUD-23 剩余 `capacity_unresolved`

以 `artifacts/taint_recall_2026-11-05/report_aud23.md` §4 为准（rank 1–4、10–12）：

1. [x] `7z:4200` `b[i]+s[i]` — `confirmed_reached` / `bounded`。
2. [x] `7z:3714` `uncompressed_buffer_bytes_remaining` — `undetermined`（缺构造工具）/ `bounded`（静态）。
3. [x] `7z:3095` `np` — `confirmed_reached` / `bounded`。
4. [x] `7z:1821` `t_next_out` — `confirmed_reached` / `bounded`。
5. [x] `rar5:539` / `540`（一组，Task 3 已判）— 复述证据。
6. [x] `rar5:542`（Task 3 已判）— 复述证据。

每条上限 30 分钟；到点写结论，不拖。

## C. 报告与提交

1. [x] 总表：位置 → 到达 → 容量 → 依据 → 耗时；表头写明 `bounded ≠ 安全`。
2. [x] 两个必报数：`violatible` 总数 = 0、本批 `unresolved` = 0。
3. [x] 写“在这一批 lead 范围内，未发现可越界点”并列出边界（262 条未判、3714 未运行时复核）。
4. [x] 显式路径提交 `artifacts/rar5_filter_seed_2026-11-06/`（只该目录）。
5. [x] 提交前贴 `git diff --cached --name-status`；核对 `docker ps -a --filter name=va-lh-` 为 0。
