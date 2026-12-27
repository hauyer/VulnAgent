# LONGHAUL-ROBUST 规格（长跑稳定性与终止语义）

日期：2026-11-06。来源：`artifacts/overnight_20261105_20261106/CAMPAIGN/REPORT.md` §9 的四个结构性缺口。

## 1. 目标

让正式 research 链路的长时间 fuzz campaign 能**稳定跑满**请求预算，并让终止原因、预算口径、ASLR 状态都可审计、与事实一致。四项改动互不依赖，逐条实现、逐条提交。

## 2. 冻结决策

### D1 merge 不变量

- 不删除 `merge_invariant_violated` 守卫，不改成“有增长就继续”。
- merge 前记录 corpus 水位：`find -maxdepth 1 -type f -printf '%f\n'` 得到的文件名集合（libFuzzer unit 名即内容哈希，可直接复算）。
- merge 后新增单元若能与只读 seed corpus 建立**可复算**的对应关系，则可归因为“merge 从只读种子目录并入”，记状态 `merge_invariant_observed_writes`、计数 `attributed_units`、`attribution_source`，并**继续**。
- 对应关系有两种（2026-11-06 修订）：① 文件名与 seed 文件名集合相同；② 单元名等于某个 seed 文件的内容 SHA1。第二种是实测必需：libFuzzer 把并入的 seed unit **重命名为内容 SHA1**，仅比对文件名会把 13 个合法并入判为“无法归因”（run3：`before=4722 after=4735`，`seed_files=63` 中恰有 13 个 SHA1 出现在 corpus）。
- 任何无法归因的新增（既不在 seed 名单、也不等于任何 seed 内容 SHA1，或水位读取失败）仍按原错误码硬停。
- 记录 `merge_before_units / merge_after_units / new_units / attributed_units / unattributed_units / attribution_source` 到 merge 结果。

### D2 终止码

新增 / 明确以下码，优先级从高到低：

| 码 | 含义 |
|---|---|
| `merge_invariant_violated` | 合并不变量无法归因，硬停 |
| `chunk_failed` | 某个 chunk 非 clean 且无更具体原因 |
| `budget_exhausted` | 有 deferred chunk（计划预算不足以跑完计划）；与截短并存时取此码 |
| `wall_cap_truncated` | 计划 chunk 被 runner 可用墙钟截短（实际秒 < 计划秒），且没有 deferred chunk |
| `chunk_plan_exhausted` | 所有计划 chunk 按计划跑完（计划本身结束） |
| `no_productivity_signal` | 仅当所有已执行 chunk 的 ft 无增长（末片 ft ≤ 首片 ft）时使用 |

- `stages["termination_reason"]` 必须取上述事实码，不再由 research turn loop 的 `no_signal` 覆盖。
- 报告标题（`report/generator.py` 的 `_derive_termination_reason`）对上述码给出“未完整跑满/按计划结束”的准确措辞；**只有** `chunk_plan_exhausted` 且 ft 有增长时允许中性表述，禁止写 `completed` 式结论。
- 覆盖率事实取自同一 run 的 `seed_gate` / chunk ft 差值，随码一起落 JSON。
- （2026-11-06 修订，run4 实测）`wall_cap_truncated` 与 `budget_exhausted` 同时成立时，**以 `budget_exhausted` 为准**：只要计划仍有 chunk 未执行，读者最需要知道的是“预算不够跑完计划”，而截短只是其成因。截短不因此消失：verdict 的 `longhaul` 段同时记录 `truncated_chunks`（被 runner 墙钟截短的 chunk 序号）、`deferred_chunks`（从未启动的 chunk 序号）与每个 chunk 的 `truncated` 布尔。仅当**没有** deferred chunk 时，截短才单独成为 `wall_cap_truncated`（既有单测 `test_wall_cap_truncation_is_its_own_stop_code` 覆盖）。

### D3 ASLR（2026-11-06 修订：默认改为关闭）

- 新增 CLI 开关 `--disable-aslr / --no-disable-aslr`，**默认关闭、显式 opt-in**。原计划默认开启，短验证证伪：正式链路在容器内执行，Docker 默认 seccomp 拒绝 `personality(ADDR_NO_RANDOMIZE)`，chunk 0 原始日志为 `setarch: failed to set personality to x86_64: Operation not permitted`，随后 `target_exit_1` 使整轮 campaign 立即终止（run2，2026-11-06）。默认开启等于默认让每一轮长跑失败，因此改为 opt-in。
- 语义：请求的前缀 `setarch x86_64 -R` 在**容器执行**下记为 `aslr_status=unsupported_in_container_seccomp`、`aslr_applied=false`，不进入命令；只有主机侧执行（`container_backed=False`）才真正加前缀。容器内不需要该前缀：既有 campaign 在容器内 1,460 万次执行 0 崩溃/0 假失败。
- 只作用于 fuzz chunk 命令（merge 命令不包）。
- 留痕：`workspace/launch.json` 的 `aslr_disabled` / `aslr_prefix` / `aslr_applied` / `aslr_status`，以及每个 chunk 结果的 `command_prefix`；task `fuzz_launch` 段同步。
- 身份语义：只有**实际生效**的前缀进入 `execution_config` 快照（另加 `command_prefix_status`）；请求的原文只留在 launch 记录。恢复时用 checkpoint 里的生效前缀重建，翻转请求不会造成身份歧义。

### D4 预算口径

- `--time-budget` 语义写死为 **fuzz 预算**（campaign 可用的 fuzz 墙钟），不是含准备的整轮墙钟。CLI help 同步。
- 复用已有 `preparation_budget_seconds` 语义，把**准备期 + harness 构建 + 方向 triage** 都归入 preparation：在这些动作结束后才调用 `task_budget.begin_campaign()`，其成本不进入 fuzz 墙钟。
- `PREPARATION_ALLOWANCE_SECONDS` 从 600 提到 1200，依据：run2 实测 prep 332.4 s + build 309.9 s + triage 72.0 s = 714.3 s；1200 s 给 1.68× 余量，同时总上界仍写死为 `preparation + requested`。
- 不改 `begin_campaign()` 本体（`src/vulnagent/research/` 禁止改动），只改调用时机。

## 3. 非目标

- 不扩展研究算法、不新增 Agent、不改 harness 生成、不改验证/报告结论。
- 不做多方向并行 campaign。
- 不降低任何既有守卫（merge 不变量、预算 fail-closed、身份校验）。

## 4. 影响面

| 文件 | 改动 |
|---|---|
| `src/vulnagent/automation/longhaul_campaign.py` | D1 merge 归因、D2 终止码、D3 命令前缀与留痕 |
| `src/vulnagent/fuzz/longhaul.py` | D2 终止码常量/结果字段（如需要） |
| `src/vulnagent/automation/discovery.py` | D2 终止码落 stages、D3 launch 元数据、D4 begin_campaign 时机 |
| `src/vulnagent/automation/cli.py` | D3 开关、D4 help |
| `src/vulnagent/core/checkpoint.py` | D4 准备期上界常量与注释 |
| `src/vulnagent/report/generator.py` | D2 新码标题映射（仅追加分支） |

## 5. 风险与回滚

- D4 改变 deadline 上界与 campaign 起点，影响恢复/证据校验的既有断言：逐条定向测试验证 `research-task-budget-snapshot/3` 的 `campaign.wall_offset` 与 available 等式。
- D3 默认关闭，不再给所有 chunk 命令加前缀；开关语义与容器能力绑定，测试覆盖「容器内记录但不应用」与「主机侧真正应用」两条路径。
- 任一 T 的定向测试失败即停在实现前上报，不改设计。
