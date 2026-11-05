# LONGHAUL-ROBUST 验收清单

## 通用

- [ ] 每条 T 单独提交，提交前贴 `git diff --cached --name-only`，不出现他人文件（`research/`、`cases/`、前端、`harness_gen.py`）。
- [ ] 不使用 `git add -A/-u`，不 amend。
- [ ] 只跑相关测试文件，不跑全量 pytest。
- [ ] 不 pull / 联网 / 装包；不动他人容器（前缀 `va-lh-`）。

## T1 merge 不变量

- [ ] merge 前后均有文件名水位；`last_merge` 含 before/after/new/attributed/unattributed。
- [ ] 新增单元全部可归因 seed → `merge_invariant_observed_writes` 且 campaign 继续。
- [ ] 任一无法归因的新增 → `merge_invariant_violated` 硬停（原码不变）。
- [ ] 名单不可用 + 计数增长 → 仍硬停。
- [ ] 守卫函数 `enforce_merge_invariant` 未被删除或放宽。

## T2 终止码

- [ ] 四个事实码存在且优先级固定：`merge_invariant_violated > chunk_failed > wall_cap_truncated > budget_exhausted > chunk_plan_exhausted > no_productivity_signal`。
- [ ] `no_productivity_signal` 只在 ft 无增长且无崩溃时出现。
- [ ] longhaul 停止码不被 research turn loop 的 `no_signal` 覆盖。
- [ ] 报告映射不含 `completed` 式结论；新码进入白名单。

## T3 ASLR

- [ ] `--disable-aslr/--no-disable-aslr` 存在，默认开启。
- [ ] `launch.json` 有 `aslr_disabled` / `aslr_prefix`；task metadata 有 `fuzz_launch`。
- [ ] chunk 命令含 `setarch x86_64 -R`；merge 命令不含。
- [ ] 二进制哈希/身份校验语义未变。

## T4 预算

- [ ] `--time-budget` help 明确为 fuzz 预算（不含准备/构建/triage）。
- [ ] `begin_campaign()` 在 build + triage 之后调用；准备成本不进 fuzz `available`。
- [ ] `PREPARATION_ALLOWANCE_SECONDS` = 1200，deadline = requested + 1200。
- [ ] 实测 `effective_fuzz ≈ time_budget`，`total_wall ≈ preparation + fuzz`，给出数字。

## 最终短验证

- [ ] 2 chunk × 600 s / W=4 / rar5 跑完，无 merge 硬停。
- [ ] 终止码与 ft 事实一致。
- [ ] launch 留痕可见。
- [ ] `artifacts/overnight_20261105_20261106/LONGHAUL_FIX/REPORT.md` 含改动清单、测试清单、前后对照、可复现命令。
