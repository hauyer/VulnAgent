# AUD-17 实施进度（progress.md）

- 只记录已执行任务与真实测试输出；不做 git 写操作之外的推断。
- 每个 T 完成后追加一条；断言只新增/收紧。

---

## T1 DirectionHint DTO 与确定性指纹

- 改动：新增 `src/vulnagent/fuzz/direction_hint.py`；新增 `tests/unit/fuzz/test_direction_hint.py`
- 断言：`hint_key`/`effective_digest` 稳定；ready 必须是候选严格排列且带事实引用；disabled/degraded 严格保持 `input_order`；`evidence-` 前缀被拒。
- 命令：`python -m pytest tests/unit/fuzz/test_direction_hint.py -q`
- 结果：`5 passed in 0.36s`

## T2 提示投影

- 改动：`direction_hint.py` 增加 `HINT_OBSERVATION_KEYS`、`build_hint_prompt`、`hint_fact_refs`、`_format_fact`
- 断言：无源码/绝对路径；非 MEASURED 写成 `unavailable` 而非 0；ledger 顺序反转 digest 不变；候选截断 8；判定类观测键零出现。
- 命令：同上
- 结果：`11 passed`

## T3 执行与失败关闭

- 改动：`direction_hint.py` 增加 `_parse_order`、`plan_direction_hint`；新增 `HINT_ORDER_ACCEPTED`
- 断言：关闭/无候选 0 调用；不可用/非法标识符/未知函数/超时/非 JSON/多字段/非排列全部保持 `input_order`；超时与解析失败均只调用 1 次；cache 命中 0 调用且首次顺序优先；非 MEASURED 观测不进 `evidence_refs`。
- 命令：`python -m pytest tests/unit/fuzz/test_direction_hint.py -q`
- 结果：`26 passed`

## T4 focus_plan 可选 hint

- 改动：`focus_plan.py` 增加 `hint=None`、`hint_provider=None`、`_hint_rank`；新增 `tests/unit/fuzz/test_focus_plan_hint.py`
- 断言：`hint=None`/disabled 与基线全等；ready 只在同 tier 重排；跨 tier/增删名/降级/畸形 hint 全部等于基线；top-N 变化只来自同 tier 顺序；provider 抛异常被吞。
- 命令：`python -m pytest tests/unit/fuzz/test_focus_plan.py tests/unit/fuzz/test_focus_plan_hint.py -q`
- 结果：`33 passed`；`git diff -U0 -- tests` 删除断言行 `0`

## T5 架构守卫

- 改动：新增 `tests/architecture/test_direction_hint_is_order_only.py`
- 断言：判定词汇零出现且豁免表为空；无第二份危险名单/`sink_catalog` import；import 白名单；`focus_plan.py` 的 `status/reason/applied/degraded_reason/evidence` 赋值与 `FocusPlan(...)` 不引用 hint；正控命中 `plan.severity` 且不误伤排序键。
- 修正：`_hint_rank` 内部局部变量改名为 `hint_status/hint_functions`，避免与 FocusPlan 状态字段同名造成假阳性（不削弱守卫）。
- 命令：`python -m pytest tests/architecture/test_direction_hint_is_order_only.py tests/architecture/test_dependency_rules.py tests/architecture/test_taint_is_annotation_only.py tests/unit/fuzz/test_focus_plan.py tests/unit/fuzz/test_focus_plan_hint.py tests/unit/fuzz/test_direction_hint.py -q`
- 结果：`87 passed`

## T6 接线 — 阻塞，未实施

- 已核对 `src/vulnagent/bootstrap.py:798-815`：`fuzz_engine=NativeCampaignEngine(resolved_settings)`，未传 `focus_plan`；全仓无 `focus_plan=` 调用点。
- 结构阻塞：
  1. `NativeCampaignEngine` 的 `focus_plan` 是**构造期静态参数**（`native_campaign.py:105-120`），而 `build_native_application` 在 CLI 启动时只构造一次，早于 Task/Target 出现。
  2. 引擎运行期只有 `FuzzRequest.task_id/target_id/target_path/metadata`，不含 `TaintSummary`；`taint_summary.json`（`discovery.py:1331-1348`）只存计数与 digest，**不存 paths**，无法反推 focus。
  3. 因此"一处 factory"必须是 `Callable[[FuzzRequest], FocusPlan | None]` 并在引擎 `run` 内解析；这会改动引擎内部（与 Q1 约束 2「不许改引擎内部逻辑」冲突），且 native 路径**没有 TaintSummary 生产者**。
- 结论：按用户规则"发现不通立即停下上报，不得就地改设计"，T6/T7 暂停，等待选择生产点。

## T6/T7 — 永久关闭（2026-11-05 前置 A/B 实测）

- 目的：先测 `-focus_function` 是否真能改变结果，再决定是否为它接线。
- 二进制：`/root/libarchive_bin_2026-11-04/7z_fuzzer`，sha256 `e3e468fa3712ce0bee5fe35e010b27a6c58a2e4fd7fe7d36c3748542bbceddae`；`-help=1` 明确列出 `-focus_function`。
- 语料：`artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/corpus_7z`，1745 文件 / 41,186,513 字节（A 臂日志第 5–6 行复述一致）。
- A 臂（无 focus，60s）：337,777 execs、5,537 exec/s、INITED cov 3674 / ft 11360、末 cov 3674 / ft 11457、末 60 秒新增边 **0**、new units 85、crashes/timeouts/UBSan 0、退出 0。
- B 臂（计划带 3 个真实函数名）：**未执行**。只读执行仓库自身链路 `TargetIngestor → build_sync_program_index → ensure_taint` 于目标源码得到 `status=unknown / reason=no_entry_points / path_count=0 / paths_by_callsite=0`（`functions_analyzed=2561`、`declared_entries=537`、`call_sites=1293`）；全仓 5 份 `taint_summary.json` 也全部 `path_count=0`。不存在可引用的 path/sink，手写函数名被规则禁止。
- 判定：`unavailable`（不是 `ineffective`）。依据预注册分流，T6/T7 永久关闭；`focus_plan` / `direction_hint` 保留能力但不接线。
- 产物：`artifacts/focus_lever_ab_2026-11-05/summary.json`、`a/run.log`、`b/run.log`；规格 `spec.md §6.1`。


