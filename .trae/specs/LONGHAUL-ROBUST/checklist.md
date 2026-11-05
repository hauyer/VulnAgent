# LONGHAUL-ROBUST 验收清单

## 通用

- [x] 每条 T 单独提交，提交前贴 `git diff --cached --name-only`，不出现他人文件（`research/`、`cases/`、前端、`harness_gen.py`）。
- [x] 不使用 `git add -A/-u`，不 amend。
- [x] 只跑相关测试文件，不跑全量 pytest。
- [x] 不 pull / 联网 / 装包；只启动/停止本 run 的容器，未触碰 `buildx_buildkit_default` 与他人容器。

## T1 merge 不变量

- [x] merge 前后均有文件名水位；`last_merge` 含 before/after/new/attributed/unattributed。
- [x] 新增单元全部可归因 seed → `merge_invariant_observed_writes` 且 campaign 继续（run4：23/23 归因，继续跑到 chunk 4）。
- [x] 任一无法归因的新增 → `merge_invariant_violated` 硬停（原码不变；单测覆盖）。
- [x] 名单不可用 + 计数增长 → 仍硬停。
- [x] 守卫函数 `enforce_merge_invariant` 未被删除或放宽。

## T2 终止码

- [x] 事实码存在且优先级固定：`merge_invariant_violated > chunk_failed > budget_exhausted > wall_cap_truncated > chunk_plan_exhausted > no_productivity_signal`（2026-11-06 按 run4 修订：有 deferred chunk 时 `budget_exhausted` 优先，截短作为成因另记）。
- [x] `no_productivity_signal` 只在 ft 无增长且无崩溃时出现（run4 ft 28,385 → 32,588，未出现该码）。
- [x] longhaul 停止码不被 research turn loop 的 `no_signal` 覆盖（run4 `turn_decision.longhaul_stop_reason=budget_exhausted`）。
- [x] 报告映射不含 `completed` 式结论；新码进入白名单（run4 headline“因预算耗尽而停止”，`status=partial`）。
- [x] 截短 / deferred 事实进入 verdict（`truncated_chunks` / `deferred_chunks` / 每 chunk `truncated`，`9a28fa6`；单测覆盖）。

## T3 ASLR

- [x] `--disable-aslr/--no-disable-aslr` 存在，**默认关闭、显式 opt-in**（2026-11-06 实测修订：Docker 默认 seccomp 拒绝 `personality`，默认开启会让每轮长跑失败）。
- [x] `launch.json` 有 `aslr_disabled` / `aslr_prefix` / `aslr_applied` / `aslr_status`；task 有 `fuzz_launch` 段（run4 实测）。
- [x] 主机侧（`container_backed=False`）时 chunk 命令含 `setarch x86_64 -R`；merge 命令不含（单测覆盖）。容器内记录 `unsupported_in_container_seccomp` 且不应用。
- [x] 二进制哈希/身份校验语义未变；只有实际生效的前缀进入 `execution_config` 快照。

## T4 预算

- [x] `--time-budget` help 明确为 fuzz 预算（不含准备/构建/triage）。
- [x] `begin_campaign()` 在 build + triage 之后调用；准备成本不进 fuzz `available`（run4：准备 663.637 s，`charged_to_fuzz_cap=false`）。
- [x] `PREPARATION_ALLOWANCE_SECONDS` = 1200，deadline = requested + 1200。
- [x] 实测 `effective_fuzz ≈ time_budget − chunk 预留`，`total_wall ≈ preparation + fuzz`（3600 → 计划 3239 s，实跑 2,781 s；总墙钟 ≈ 663.6 + 2,781 s + 导出）。

## 最终验证

- [x] longhaul 验证跑完且无 merge 硬停（run4：6 chunk 计划、执行 5 个；merge 后继续）。
- [x] 终止码与 ft 事实一致（`budget_exhausted` + chunk 4 截短 + chunk 5 deferred）。
- [x] launch 留痕可见。
- [x] `artifacts/overnight_20261105_20261106/LONGHAUL_FIX/REPORT.md` 含改动清单、测试清单、前后对照、可复现命令。
- [ ] “2 chunk × 600 s”未按字面执行：`longhaul_threshold` 固定 3600 s，1200 s 预算走短路径。已在 REPORT §3/§6 说明；如需字面 2×600 s，须新增阈值开关（本轮未做）。
