# Battle 1 真配对（40617 / 42123）2026-12-13

本文件记录第一次真实付费的 `legacy` vs `investigator` 补丁配对。所有数字来自
`artifacts/battle1_patch_paired_20261213/` 下的证书、轮次记录和 SpendLedger 快照
（`model_usage.json`），没有把“PoC 不再崩溃”写成“已验证修复”。

## 1. 执行口径

- 模型：`deepseek-v4-flash`（北邮网关，`reasoning` 模型），未启用 `ESCALATION_*`。
- 授权：`REMOTE_MODEL_CALLS_ENABLED=true`、`REMOTE_CODE_UPLOAD_ENABLED=true`
  （`chat_contains_source` 默认 True，chat 即源码出境）；embedding/rerank 关闭。
- 预算：`MODEL_DAILY/ACCOUNT_TOKEN_BUDGET=3,000,000`，`MODEL_TASK_TOKEN_BUDGET=640,000`
  （40617 调查臂），余额按差量重定基自 smoke 留下的 1024。
- 目标：本机 `n132/arvo:40617-vul`（libexif，`exif_from_data_fuzzer`）与
  `n132/arvo:42123-vul`（tinygltf，`fuzz_gltf`）。`max_rounds=4`（42123 调查臂为 3）。
- 语料：`artifacts/battle1_patch_paired_20261213/corpus/<id>/seed.bin`，即该靶 PoC 本身。
- 产物：`artifacts/battle1_patch_paired_20261213/<id>-<arm>/`。

## 2. 本轮新增/修改的接线

1. `verification/patch_stress_tester.py`：`run(..., apply_patch=False)`。调查臂的暖容器
   挂载的是调查者正在编辑的源码树，压力门只重建+攻击当前树，不再快照/回滚，避免破坏
   调用者的编辑；`restore_compile_rc` 保持 `None`。
2. `experiments/run_patch_loop.py`：
   - `--runtime-probe`：为调查者启动 `WarmArvoContainer`（挂载导出源码树）并作为
     `runtime` 注入 `InvestigatorPatchGenerator`，这是 `probe_runtime_values` 的真实通道；
   - `--stress-gate`：每轮 `verified` 后对当前树跑压力门；`bandaid_patch_bypassed`
     写入该轮记录、回灌下一轮反馈，并阻止 `strict_verified`；
   - `summary.json` 增加 `generator / runtime_probe / stress_gate / stress_status /
     strict_verified`；仅 `strict_verified` 让进程返回 0。
3. `verification/patch_investigator.py`：
   - 每步改走 `4096(enable_thinking=False) → 4096(reasoning_effort=off) → 8192`
     的有界令牌阶梯。此前 `max_tokens=2048` 在 reasoning 模型上只返回思维链，
     4/4 轮“无 diff”；
   - `tool_schema()` 展开 `root_cause_memo` 的五个必填键；拒绝时回传 `required` 列表。
     此前 4/4 轮因 `root_cause_memo_missing_*` 被拒；
   - 每轮写 `investigator-work/round-N/investigation.json`（工具调用、真实观测、
     编译结果），不再只留补丁。
4. 单测：`tests/verification/test_patch_stress_tester.py` 增加“调用者树不被快照/回滚”，
   `tests/verification/test_patch_investigator.py` 增加令牌阶梯恢复与轨迹落盘断言。

## 3. 结果

| 靶 | 臂 | 轮数 | PoC 消除 | apply/compile | leak | ft_baseline / ft_fixed | verified | 终态原因 |
|---|---|---|---|---|---|---|---|---|
| 40617 | legacy | 4 | 0/4 | 4/4 应用并编译 | not_run | null / null | 否 | `poc_still_triggers`, `regression_gate_failed` |
| 40617 | investigator | 4 | 0/3（第 4 轮 `budget_exhausted`） | 3/3 | not_run | null / null | 否 | 同上；第 4 轮 12 步未提交计划 |
| 40617 | investigator（1 轮，补轨迹） | 1 | 1/1 | 1/1 | clean | null / 171 | 否 | `regression_gate_failed`（无功能基线） |
| 42123 | legacy | 4 | 4/4 | 4/4 | clean | null / 938 | 否 | `regression_gate_failed`（无覆盖基线） |
| 42123 | investigator | 3 | 3/3 | 3/3 | clean | null / 938–939 | 否 | 同上 |

两臂都没有拿到 `verified=true`；**没有任何补丁被认证为修复**。

## 4. 关键发现

1. **40617 的 legacy 臂 4 轮全败且自我重复。** 第 1 轮把 `if (ds < 8) return;` 插进
   `if/else if/else` 链中间，`semantic_audit` 仍判 `passed=true`，容器实测
   `poc_exit_code_after=1`；第 2、4 轮补丁哈希与第 1/2 轮完全相同（build sha
   `8904fdf5…`），只有第 3 轮换了写法，仍未消除 PoC。
2. **40617 的调查臂在修复令牌阶梯后能提交计划，但主跑 3 轮都是无效补丁。** 第 1 轮
   `if (len < 2 || len - 2 > ds)` 插在 `ds = len - 2` 之后，比较恒假；第 2、3 轮
   哈希相同（build sha `2dbce6a8…`）；第 4 轮 12 步预算耗尽。
3. **补轨迹的单轮调查（第 1 轮）消除了 PoC，但不是可接受的修复。** 它写了
   `if (ds < 2) …; ds -= 2; if (len < 2 || len - 2 > ds) …`：`ds` 此时已是 `len - 2`，
   再减 2 后 `len - 2 > len - 4` 恒真，等于对所有 `len ≥ 4` 的 APP1 直接返回。
   T0–T4 因为 `ft_baseline=null`（无功能/覆盖基线）拒绝认证；压力门对它返回
   `clean`（16 个变体 0 崩溃），说明**压力门只能发现“补丁没堵住崩溃”，不能发现
   “补丁把功能关掉”**。
4. **42123 两臂首轮都给出同一边界检查补丁**（`accessors` 越界 + `bufferView` 负值/
   越界），PoC `rc=0`、leak `clean`；但镜像无覆盖基线（`ft_baseline=null`），
   `regression_gates.coverage_not_collapsed=null`，门禁按“缺基线不得视为通过”拒绝。
   这是当前**所有补丁都无法 certified 的最大阻塞**，不是模型能力问题。
5. **上游 40617 参考补丁本身不合格**（`len > ds` 漏 `len < 2`，离线压力门已判
   `bandaid_patch_bypassed`）。本轮没有出现“调查臂修得比上游更完整”的正面证据；
   唯一消除 PoC 的调查补丁是过宽早退，不能算修复。

## 5. 用量（账本实测）

- 100 次 HTTP 尝试、`427,244` tokens（`model_usage.json`）；按 1M ≈ 1 点估算约 0.43 点，
  远低于 3M 硬顶。`escalation:strong-reasoner` 未被调用（30 次 / 300k 未动）。
- 干净窗口：40617 legacy 4 次 / 29,455 tokens。
- 失败尝试计入总量：40617 调查臂首两次（空内容、memo 缺字段）共 33 次 /
  120,179 tokens，是修复前诊断成本。
- 42123 legacy 与 40617 调查臂在时间窗上重叠，未按臂拆分，避免估算冒充实测。

## 6. 复现

环境变量只在执行进程内注入（`_battle1_launcher.py` 从 `.env` 经 `Settings` 读取，
不落盘）。典型命令：

```text
python artifacts/experiments/_battle1_launcher.py --task arvo-40617 --project libexif \
  --image n132/arvo:40617-vul --fuzzer exif_from_data_fuzzer \
  --poc artifacts/experiments/t0t4_script_40617_v2_20261213/poc.bin \
  --corpus artifacts/battle1_patch_paired_20261213/corpus/40617 \
  --crash-log artifacts/experiments/t0t4_script_40617_v2_20261213/poc_before.log \
  --crash-frame "/src/libexif/libexif/exif-data.c:960" \
  --root-cause "<本轮使用的根因描述>" \
  --out-dir artifacts/battle1_patch_paired_20261213/40617-investigator \
  --max-rounds 4 --generator investigator --runtime-probe --stress-gate \
  --stress-fuzz-seconds 20 --stress-variants 16
```

## 7. 尚未完成

- Battle 2（`61235/1972/65393/37575` 纯 fuzz vs 前沿破壁）与 Battle 3（8 仓 L3+L4）
  未开跑。
- 覆盖/功能基线缺失：需要为 ARVO 镜像建立可复现的 `ft_baseline`（或接入可信
  `BehaviorReceipt`），否则任何补丁都无法通过 T0–T4 的 `verified` 门。
- 40617 主跑第 4 轮的 `budget_exhausted` 说明 12 步/轮的上限对长调查偏紧，下一轮
  应调大 `max_steps` 或把计划提交放在更早的步骤。
- 终版 Word/PPT 未刷新（按约定等 Battle 1–3 全部跑完）。
